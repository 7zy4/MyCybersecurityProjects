import base64
import hashlib
import json
import logging
import os
import sqlite3
import stat
import subprocess  # nosec B404
import sys
import sysconfig
import tempfile
import time
from datetime import timedelta
from pathlib import Path

from flask import current_app

from .analysis_transport import AnalysisUnavailableError
from .autopsy_domain import canonical, custody
from .case_states import NO_NEW_WORK
from .db import database_is_busy, get_db, transaction
from .operational import case_visible
from .security import cipher, has_permission
from .timeutils import iso_now, iso_stamp, parse_timestamp, utc_now

# The isolated renderer's budgets. Operators on slow hardware or with very large cases raise them; the bounds keep a
# typo from disabling the limit (a value outside them, or not a number, stops the analysis service at start, naming it).
# The defaults are sized on a large case, measured in the analysis image with its two CPUs: an investigation with 427
# network flows, 318 enriched indicators and 137 logons (about 18,700 report lines, a 897-page PDF) takes 42 to 44 CPU
# seconds for every format of its Arabic report, nearly all of it laying out the PDF, and 24 to 25 for its English one;
# the same Arabic render took 52 on a busy host. The Arabic PDF costs more because each Latin value beside an Arabic
# label is a left-to-right isolate the PDF lays out as a box of its own (about 17,000 of them, against about 1,000 in
# English). With 40 CPU seconds such a report failed every attempt; 90 leaves it at about half the budget, and the wall
# clock stays a little above the CPU budget, as before.
ANALYSIS_LIMITS = {
    "SOCIFY_ANALYSIS_TIMEOUT_SECONDS": (120, 20, 600),  # wall clock for one report, seconds
    "SOCIFY_ANALYSIS_CPU_SECONDS": (90, 15, 600),  # CPU seconds the report process may use
}


def analysis_limit(name: str) -> int:
    from .config import bounded_setting

    default, low, high = ANALYSIS_LIMITS[name]
    return bounded_setting(name, default, low, high)


def report_timeout() -> int:
    return analysis_limit("SOCIFY_ANALYSIS_TIMEOUT_SECONDS")


# A claimed job's lease outlasts the report budget, with room for the request to reach the analysis service and the
# result to be written: a result written after the lease ended is thrown away (current_job_claim), so a lease shorter
# than a budget raised for large cases would fail every long report after its retries.
JOB_LEASE_SECONDS = 120
JOB_LEASE_MARGIN_SECONDS = 60


def job_lease_seconds() -> int:
    """How long a claimed job is leased: the report budget plus a margin, never less than JOB_LEASE_SECONDS."""
    return max(JOB_LEASE_SECONDS, report_timeout() + JOB_LEASE_MARGIN_SECONDS)


# What the isolated analysis process computes: a report, a quarantined sample's analysis, the self-check, a YARA pack's
# validation, and the quick static triage of an upload (a file, a message with its attachments, a quarantined message).
ANALYSIS_OPERATIONS = frozenset({"report", "sample", "probe", "yara_validation", "triage"})
TRIAGE_KINDS = ("file", "email", "email_review")


def deny_network(*args, **kwargs):
    raise PermissionError("Network access is disabled for SOCify local analysis")


def read_artifact(path, maximum=20 * 1024 * 1024):
    if sys.platform == "win32" and os.path.islink(path):
        raise ValueError("Analysis output must be a bounded regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as content:
        metadata = os.fstat(content.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size > maximum:
            raise ValueError("Analysis output must be a bounded regular file")
        result = content.read(maximum + 1)
        if len(result) > maximum:
            raise ValueError("Analysis output exceeds the configured limit")
        return result


class AnalysisChild:
    """One isolated analysis process, for exactly one request.

    The process starts before its request exists: it loads its interpreter and the selected engine, then waits on
    stdin. Only after reading the request does it apply its resource limits, Landlock and seccomp and compute, exactly
    as a process started on demand. The analysis service keeps the next report process waiting this way, so a report
    no longer pays for interpreter start-up and cold imports (seconds on a loaded host, and the first report after a
    restart used to time out once)."""

    def __init__(self, operation, isolated_container=False):
        if sys.platform != "linux":
            raise AnalysisUnavailableError("Local analysis requires Linux isolation; start the Docker analysis service and set SOCIFY_ANALYSIS_SOCKET")
        self.operation = operation
        self._scratch = tempfile.TemporaryDirectory(prefix="socify-local-report-")
        self.directory = Path(self._scratch.name)
        root = str(Path(__file__).resolve().parent.parent)
        environment = {
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONPATH": os.pathsep.join([root, sysconfig.get_path("purelib")]),
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": str(self.directory),
            "XDG_CACHE_HOME": str(self.directory / "cache"),
            "SOCIFY_ANALYSIS_OPERATION": operation,
            "SOCIFY_ANALYSIS_OUTPUT": str(self.directory),
            "SOCIFY_ANALYSIS_CPU_SECONDS": str(analysis_limit("SOCIFY_ANALYSIS_CPU_SECONDS")),
        }
        if isolated_container:
            environment["SOCIFY_ISOLATED_ANALYSIS_CONTAINER"] = "1"
        try:
            self.process = subprocess.Popen(  # nosec B603
                ["/proc/self/exe", "-m", "socify.analysis_sandbox"],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=environment,
                cwd=root,
                shell=False,
            )
        except OSError as exc:
            self._scratch.cleanup()
            raise AnalysisUnavailableError("The Linux analysis process could not start; verify procfs or use the isolated Docker analysis service") from exc

    def waiting(self) -> bool:
        """Whether the process is still alive and has not been given a request."""
        return self.process.poll() is None and self.process.stdin is not None and not self.process.stdin.closed

    def run(self, encoded, formats, timeout):
        """Hand the request over, wait for the result within ``timeout`` and remove the scratch directory."""
        try:
            try:
                self.process.communicate(input=encoded, timeout=timeout)
            except subprocess.TimeoutExpired as exc:
                raise TimeoutError("Local analysis exceeded its time limit") from exc
            if self.process.returncode != 0 or not (self.directory / "done").exists():
                diagnostic = self.directory / "diagnostic.json"
                if diagnostic.exists():
                    try:
                        safe = json.loads(read_artifact(diagnostic, 1024))
                        logging.getLogger(__name__).error(
                            "analysis_child_failed operation=%s phase=%s error_type=%s errno=%s",
                            self.operation,
                            safe.get("phase"),
                            safe.get("error_type"),
                            safe.get("errno"),
                        )
                    except (ValueError, OSError):
                        pass
                raise ValueError("Local analysis failed to enforce its operating-system boundary or compute the result")
            return {kind: read_artifact(self.directory / kind) for kind in formats}
        finally:
            self.close()

    def close(self):
        """Stop the process if it still runs and remove its scratch directory."""
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        if self.process.stdin is not None and not self.process.stdin.closed:
            self.process.stdin.close()
        self._scratch.cleanup()


def compute_artifacts(payload, operation, formats, timeout, isolated_container=False, child=None):
    """Compute in an isolated process. ``child`` is a waiting AnalysisChild for this operation (the analysis service's
    prepared report process); without one, a process is started for the request."""
    if operation not in ANALYSIS_OPERATIONS or set(formats) - {
        "json",
        "html",
        "md",
        "docx",
        "pdf",
        "analysis",
        "probe",
        "validation",
        "triage",
    }:
        raise ValueError("Unknown local analysis operation")
    if not isolated_container and os.environ.get("SOCIFY_ANALYSIS_SOCKET"):
        from .analysis_transport import remote_artifacts

        return remote_artifacts(os.environ["SOCIFY_ANALYSIS_SOCKET"], payload, operation, formats, timeout)
    encoded = canonical(payload).encode()
    if len(encoded) > 24 * 1024 * 1024:
        raise ValueError("Analysis request exceeds the configured limit")
    if sys.platform != "linux":
        raise AnalysisUnavailableError("Local analysis requires Linux isolation; start the Docker analysis service and set SOCIFY_ANALYSIS_SOCKET")
    if child is None or child.operation != operation or not child.waiting():
        if child is not None:
            child.close()
        child = AnalysisChild(operation, isolated_container)
    return child.run(encoded, formats, timeout)


def compute_report(payload, timeout=None):
    from .autopsy_report_render import FORMATS

    return compute_artifacts(payload, "report", FORMATS, timeout or report_timeout())


def compute_sample(payload, timeout=30):
    return json.loads(compute_artifacts(payload, "sample", ["analysis"], timeout)["analysis"])


def compute_triage(kind, content, filename="", declared_mime=None, yara_source=None, timeout=30):
    """Statically inspect an untrusted upload in the isolated analysis process, never in the web process: a file's quick
    triage, a message with its attachments' triage, or a quarantined message's review. Input the inspection itself
    refuses (empty, too large, malformed MIME) comes back as that ValidationError, by one of the inspectors' own
    messages; an analysis service that cannot answer raises as it does for any other analysis."""
    from .email_static import TRIAGE_REFUSALS
    from .validation import ValidationError

    if kind not in TRIAGE_KINDS:
        raise ValueError("Unknown triage kind")
    payload = {
        "kind": kind,
        "content": base64.b64encode(content).decode("ascii"),
        "filename": filename,
        "declared_mime": declared_mime,
        "yara_source": yara_source,
    }
    answer = json.loads(compute_artifacts(payload, "triage", ["triage"], timeout)["triage"])
    if not isinstance(answer, dict) or len(answer) != 1:
        raise ValueError("Isolated triage returned an invalid result")
    if "refused" in answer:
        # Only a message the inspectors are known to raise reaches the person, never text the analysis process chose.
        if answer["refused"] not in TRIAGE_REFUSALS:
            raise ValueError("Isolated triage refused the input")
        raise ValidationError(answer["refused"])
    if not isinstance(answer.get("result"), dict):
        raise ValueError("Isolated triage returned an invalid result")
    return answer["result"]


def claim_job(identity):
    try:
        return claim_job_locked(identity)
    except sqlite3.OperationalError as exc:
        if not database_is_busy(exc):
            raise
        return None


def claim_job_locked(identity):
    # Read before the transaction: a budget set out of bounds stops the worker naming the setting, as it stops the
    # analysis service, and never inside a write.
    lease_seconds = job_lease_seconds()
    now = iso_now()
    with transaction(wait=False):
        get_db().execute(
            "UPDATE autopsy_jobs SET state = CASE WHEN attempts >= 3 THEN 'failed' ELSE 'queued' END, worker_id = NULL, lease_expires_at = NULL, error_code = 'LEASE_EXPIRED' WHERE state = 'processing' AND lease_expires_at <= ?",
            (now,),
        )
        job = (
            get_db()
            .execute("SELECT * FROM autopsy_jobs WHERE state = 'queued' AND COALESCE(available_at,created_at)<=? ORDER BY id LIMIT 1", (now,))
            .fetchone()
        )
        if not job:
            return None
        lease = iso_stamp(utc_now() + timedelta(seconds=lease_seconds))
        get_db().execute(
            "UPDATE autopsy_jobs SET state = 'processing', attempts = attempts + 1, worker_id = ?, lease_expires_at = ?, started_at = COALESCE(started_at, ?), error_code = NULL WHERE id = ?",
            (identity, lease, now, job["id"]),
        )
        return dict(get_db().execute("SELECT * FROM autopsy_jobs WHERE id=?", (job["id"],)).fetchone())


class JobClaimLostError(RuntimeError):
    """The work belongs to an expired, cancelled or superseded claim."""


def current_job_claim(job):
    """Validate the complete claim; callers that write must hold a transaction."""
    current = (
        get_db()
        .execute(
            "SELECT * FROM autopsy_jobs WHERE id=? AND state='processing' AND worker_id=? AND attempts=? AND lease_expires_at=?",
            (job["id"], job["worker_id"], job["attempts"], job["lease_expires_at"]),
        )
        .fetchone()
    )
    if current:
        try:
            if parse_timestamp(current["lease_expires_at"]) > utc_now():
                return current
        except ValueError:
            return None
    return None


def job_authorized(job):
    from .autopsy_workspace import case_approved

    if not case_approved(job["case_id"]):
        return False
    user = get_db().execute("SELECT id, workspace_id, role, delegate_of FROM users WHERE id = ? AND is_active = 1", (job["created_by"],)).fetchone()
    if not user or not case_visible(job["case_id"], dict(user)):
        return False
    if user["delegate_of"] is not None:
        from .mssp import grant_active

        # A job queued through a linked MSSP account runs only while its owner is active and the grant still stands.
        if not grant_active(int(user["id"]), int(user["delegate_of"])):
            return False
    principal = {key: user[key] for key in ("id", "workspace_id", "role")}
    policy = (
        get_db().execute("SELECT permissions FROM team_role_permissions WHERE workspace_id = ? AND role = ?", (user["workspace_id"], user["role"])).fetchone()
    )
    if policy:
        principal["role_permissions"] = json.loads(policy[0])
    from .autopsy_pipeline import case_full_access

    if not case_full_access(job["case_id"], principal):
        return False
    if job["kind"] == "sample":
        status = get_db().execute("SELECT status FROM incident_cases WHERE id=?", (job["case_id"],)).fetchone()
        return bool(status) and status["status"] not in NO_NEW_WORK and has_permission(principal, "cases.update")
    if job["kind"] == "detection":
        return has_permission(principal, "cases.update")
    report = (
        get_db()
        .execute("SELECT payload FROM autopsy_reports WHERE id = ? AND case_id = ?", (json.loads(job["parameters"]).get("report_id"), job["case_id"]))
        .fetchone()
    )
    return (
        job["kind"] == "report"
        and bool(report)
        and has_permission(principal, "cases.read")
        and (json.loads(report["payload"])["profile"] != "full" or has_permission(principal, "evidence.download"))
    )


def _log_finished(job, state, error_code, attempt, started):
    """One line per finished job: identifiers, state and timing only; payloads and file names stay out of the log."""
    logging.getLogger("socify.workers").info(
        "autopsy_job_finished job_id=%s kind=%s case_id=%s state=%s error_code=%s attempt=%s duration_ms=%.1f",
        job["id"],
        job["kind"],
        job["case_id"],
        state,
        error_code or "-",
        attempt if attempt is not None else "-",
        (time.perf_counter() - started) * 1000,
    )


def run_autopsy_worker_once(identity="local-autopsy-worker"):
    job = claim_job(identity)
    if not job:
        return None
    if job["worker_id"] != identity or not current_job_claim(job):
        return job["id"]
    started = time.perf_counter()
    error, files, analysis = None, None, None
    try:
        if not job_authorized(job):
            raise PermissionError("Job creator no longer has access")
        parameters = json.loads(job["parameters"])
        if job["kind"] == "report":
            report = get_db().execute("SELECT * FROM autopsy_reports WHERE id = ? AND case_id = ?", (parameters["report_id"], job["case_id"])).fetchone()
            if not report or hashlib.sha256(report["payload"].encode()).hexdigest() != report["sha256"]:
                raise ValueError("Report snapshot integrity failed")
            files = compute_report(json.loads(report["payload"]))
        elif job["kind"] == "sample":
            import base64

            sample = get_db().execute("SELECT * FROM autopsy_samples WHERE id = ? AND case_id = ?", (parameters["sample_id"], job["case_id"])).fetchone()
            if not sample:
                raise ValueError("Quarantined sample is missing")
            content = cipher().decrypt(sample["ciphertext"])
            payload = {
                "sample_id": sample["id"],
                "evidence_id": sample["evidence_id"],
                "sha256": sample["sha256"],
                "content": base64.b64encode(content).decode(),
            }
            if parameters.get("yara_pack_id") is not None:
                pack = (
                    get_db()
                    .execute(
                        "SELECT p.* FROM autopsy_yara_packs p JOIN incident_cases c ON c.workspace_id=p.workspace_id WHERE p.id=? AND c.id=?",
                        (parameters["yara_pack_id"], job["case_id"]),
                    )
                    .fetchone()
                )
                if not pack or hashlib.sha256(pack["source"].encode()).hexdigest() != parameters.get("yara_pack_sha256"):
                    raise ValueError("YARA snapshot integrity failed")
                payload.update(
                    rules=pack["source"],
                    rules_source=pack["origin"],
                    yara_pack={key: pack[key] for key in ("id", "name", "version", "license", "origin", "sha256")},
                )
            analysis = compute_sample(payload)
            analysis["filename"] = sample["filename"]
        elif job["kind"] == "detection":
            from .autopsy_detection import run_detection_job

            analysis = run_detection_job(job)
        else:
            raise ValueError("Unknown local analysis job")
    except JobClaimLostError:
        _log_finished(job, "claim_lost", None, None, started)
        return job["id"]
    except Exception as exc:
        current_app.logger.error("autopsy_job_failed id=%s error_type=%s", job["id"], type(exc).__name__)
        error = (
            "ANALYSIS_UNAVAILABLE"
            if isinstance(exc, AnalysisUnavailableError)
            else "ACCESS_REVOKED"
            if isinstance(exc, PermissionError)
            else "RESOURCE_LIMIT"
            if isinstance(exc, TimeoutError)
            else "LOCAL_RENDER_FAILED"
        )
    outcome: tuple[str, str | None, int | None] | None = None
    try:
        with transaction():
            current = current_job_claim(job)
            if not current:
                outcome = ("claim_lost", None, None)
                return job["id"]
            if not job_authorized(job):
                error = "ACCESS_REVOKED"
            if error == "ANALYSIS_UNAVAILABLE" and current["attempts"] < 3:
                available = iso_stamp(utc_now() + timedelta(seconds=5 * 2 ** (current["attempts"] - 1)))
                get_db().execute(
                    "UPDATE autopsy_jobs SET state='queued',error_code=?,available_at=?,worker_id=NULL,lease_expires_at=NULL WHERE id=?",
                    (error, available, job["id"]),
                )
                outcome = ("queued", error, current["attempts"])
                return job["id"]
            if error is None and files is not None:
                for kind, content in files.items():
                    get_db().execute(
                        "INSERT OR IGNORE INTO autopsy_report_files(report_id, format, content, sha256) VALUES (?, ?, ?, ?)",
                        (parameters["report_id"], kind, cipher().encrypt(content), hashlib.sha256(content).hexdigest()),
                    )
                custody(job["case_id"], "report_rendered", {"report_id": parameters["report_id"], "formats": sorted(files)}, actor=job["created_by"])
            result = {"report_id": json.loads(job["parameters"]).get("report_id")}
            if error is None and analysis is not None:
                from .autopsy_api import insert_record

                result = {"record_id": insert_record(job["case_id"], "analysis", analysis, actor=job["created_by"])}
            get_db().execute(
                "UPDATE autopsy_jobs SET state = ?, result = ?, error_code = ?, completed_at = ?, worker_id = NULL, lease_expires_at = NULL WHERE id = ?",
                ("failed" if error else "completed", canonical(result), error, iso_now(), job["id"]),
            )
            outcome = ("failed" if error else "completed", error, current["attempts"])
    except BaseException:
        outcome = None  # the state change did not commit, so nothing finished
        raise
    finally:
        if outcome:
            _log_finished(job, *outcome, started)
    return job["id"]
