import argparse
import base64
import hashlib
import hmac
import http.client
import json
import secrets
import shutil
import struct
import subprocess
import time
from http.cookies import SimpleCookie
from pathlib import Path

# Run from the repository root (python -m tests.container.verify_recovery), so the shared bounded wait is importable.
from tests.waiting import wait_until

OUTAGE = "ANALYSIS_UNAVAILABLE"


def wait_for_outage_backoff(read_job, timeout: float = 15, interval: float = 0.1) -> dict:
    """Wait until the worker has put a job back in the queue because the analysis service is down; return the job.

    The worker's claim commits `processing` and counts the attempt before it tries the analysis socket, which it tries
    four times with back-off, so for most of a second the job reads `processing`, attempt 1, no error. Only the outage
    code proves the worker saw the outage and wrote it back, so the wait is for that code, never for the attempt count.
    """
    job = wait_until(
        lambda: (read := read_job())["error_code"] == OUTAGE and read, timeout, interval=interval, message="Worker did not observe the isolated backend outage"
    )
    assert job["state"] == "queued" and job["attempts"] >= 1 and job["available_at"], job
    return job


def totp_code(secret: str, moment: float | None = None) -> str:
    """The authenticator code for a base32 secret at ``moment`` (now by default): SHA-1, six digits, 30-second steps.

    It must stay equal to socify.security.totp_code, the code the server checks (tests/unit/test_container_acceptance.py
    compares the two). This script runs in a job that has none of the application's packages, so it cannot import it.
    """
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", int(time.time() if moment is None else moment) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def evidence_digests(case: dict) -> dict:
    """The digest of each evidence file of a case view; a case with none leaves nothing to compare after the restart."""
    digests = {row["id"]: row["sha256"] for row in case["evidence"]}
    assert digests, "the completed import added no evidence to compare after the restart"
    return digests


def restarted_services(before: dict, after: dict) -> list[str]:
    """The services whose container started again between two readings of each service's start time."""
    return sorted(service for service, started in after.items() if started != before.get(service))


SESSION_FIELDS = ("user", "permissions", "session_restriction")


def same_session(identity: dict, current: dict) -> bool:
    """Whether /api/auth/me still answers for the same person, rights and session state. The rest of the answer changes
    by itself: the CSRF token is signed with the time of the call, and a security notice is shown once."""
    return all(current.get(field) == identity.get(field) for field in SESSION_FIELDS)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--env-file", required=True)
    parser.add_argument("--project", default="socify-v3-verification")
    parser.add_argument("--port", type=int, default=15005)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    if options.project != "socify-v3-verification":
        raise SystemExit("This test is limited to the isolated synthetic verification project")
    compose = ["compose", "--env-file", options.env_file, "--project-name", options.project]
    docker = shutil.which("docker")
    if not docker or not Path(docker).is_absolute():
        raise SystemExit("A trusted absolute Docker executable is required")

    def run(arguments, content=None):
        if not arguments or arguments[0] not in {"compose", "inspect"}:
            raise ValueError("Unknown synthetic deployment test command")
        result = subprocess.run([docker, *arguments], input=content, capture_output=True, check=True, shell=False)  # noqa: S603
        return result.stdout

    email = "recovery-" + secrets.token_hex(6) + "@example.test"
    password = secrets.token_urlsafe(28) + "Aa9!"
    bootstrap = "import json,sys; from scripts.bootstrap_team import create_manager; from socify import create_app; p=json.load(sys.stdin); create_manager(create_app(),p['email'],'Synthetic recovery owner','Synthetic recovery team',p['access_value'])"
    run(compose + ["exec", "-T", "socify", "python", "-c", bootstrap], json.dumps({"email": email, "access_value": password}).encode())
    cookie = ""

    def call(path, body=None, raw=False):
        nonlocal cookie
        headers = {"Host": "localhost", "Content-Type": "application/json"}
        if body is not None:
            headers["X-CSRFToken"] = call("/api/auth/csrf")["csrf_token"]
        if cookie:
            headers["Cookie"] = cookie
        connection = http.client.HTTPConnection("127.0.0.1", options.port, timeout=55)
        try:
            connection.request("GET" if body is None else "POST", path, body=None if body is None else json.dumps(body), headers=headers)
            response = connection.getresponse()
            data = response.read()
            if response.getheader("Set-Cookie"):
                parsed = SimpleCookie(response.getheader("Set-Cookie"))
                if "session" in parsed:
                    cookie = "session=" + parsed["session"].value
            assert response.status < 400, (path, response.status)
            return (data, dict(response.getheaders())) if raw else json.loads(data)
        finally:
            connection.close()

    def wait(path, field, pending):
        return wait_until(
            lambda: (result := call(path))[field] not in pending and result, 90, interval=0.2, message="Synthetic recovery acceptance deadline exceeded"
        )

    signed_in = call("/api/auth/login", {"email": email, "password": password})
    # The bootstrapped account is a team administrator with a temporary password: its first session can only replace
    # that password and then, when the server requires MFA of managers, enrol MFA, before anything else.
    if signed_in.get("session_restriction") == "password_change":
        replacement = secrets.token_urlsafe(28) + "Bb8!"
        call("/api/profile/password", {"current_password": password, "new_password": replacement})
        password = replacement
    if call("/api/auth/me").get("session_restriction") == "mfa_enrolment":
        enrolment = call("/api/auth/mfa/enroll", {"current_password": password})
        call("/api/auth/mfa/verify", {"code": totp_code(enrolment["secret"])})
    identity = call("/api/auth/me")
    assert identity.get("session_restriction") is None
    created = call(
        "/api/cases",
        {"title": "Synthetic restart recovery", "reason": "forensic_review", "objective": "Prove session jobs evidence and custody survive service restart"},
    )
    base = "/api/cases/" + str(created["id"])
    # Chosen into the workspace as the interface does, so the run also passes where the server requires that choice.
    call("/api/investigation-selection", {"case_ids": [created["id"]]})
    original = call(base + "/imports", {"filename": "before.json", "content": '[{"title":"Evidence retained before restart"}]'})
    assert wait(base + "/imports/" + str(original["id"]), "status", {"queued", "processing", "interrupted"})["status"] == "completed"
    original_hashes = evidence_digests(call(base))

    def start_times():
        containers = json.loads(run(["inspect", *run(compose + ["ps", "--all", "--quiet"]).decode().split()]))
        return {container["Config"]["Labels"]["com.docker.compose.service"]: container["State"]["StartedAt"] for container in containers}

    # Every service running now must have started again once the restart is over; the result names them.
    running = set(run(compose + ["ps", "--services"]).decode().split())
    started_before = start_times()
    run(compose + ["stop", "--timeout", "60", "import-worker", "autopsy-worker"])
    restarted = time.monotonic()
    try:
        pending_import = call(base + "/imports", {"filename": "pending.json", "content": '[{"title":"Queued work survives all services restart"}]'})
        pending_report = call(base + "/reports", {"version": call(base)["version"]})
        assert call(base + "/imports/" + str(pending_import["id"]))["status"] == "queued"
        assert call(base + "/jobs/" + str(pending_report["job_id"]))["state"] == "queued"
        run(compose + ["restart", "--timeout", "60"])
    finally:
        run(compose + ["start", "import-worker", "autopsy-worker"])

    def signed_in_again():
        try:
            return same_session(identity, call("/api/auth/me"))
        except (OSError, http.client.HTTPException, AssertionError):
            return False

    wait_until(signed_in_again, 60, interval=0.5, message="The session did not survive the restart")
    restarted_names = restarted_services(started_before, start_times())
    assert running <= set(restarted_names), (sorted(running), restarted_names)
    assert wait(base + "/imports/" + str(pending_import["id"]), "status", {"queued", "processing", "interrupted"})["status"] == "completed"
    assert wait(base + "/jobs/" + str(pending_report["job_id"]), "state", {"queued", "processing"})["state"] == "completed"
    assert call(base + "/logs")["total"] == 2
    after = {row["id"]: row["sha256"] for row in call(base)["evidence"]}
    assert all(after[key] == value for key, value in original_hashes.items())
    assert call(base + "/custody")["integrity_valid"]
    pdf, headers = call(base + "/reports/" + str(pending_report["id"]) + "/files/pdf", raw=True)
    assert pdf.startswith(b"%PDF-") and hashlib.sha256(pdf).hexdigest() == headers["X-Content-SHA256"]
    run(compose + ["stop", "--timeout", "60", "analysis"])
    try:
        outage_report = call(base + "/reports", {"version": call(base)["version"]})
        job_path = base + "/jobs/" + str(outage_report["job_id"])
        wait_for_outage_backoff(lambda: call(job_path))
    finally:
        run(compose + ["start", "analysis"])
    recovered_analysis = wait(job_path, "state", {"queued", "processing"})
    assert recovered_analysis["state"] == "completed" and recovered_analysis["attempts"] >= 2, recovered_analysis
    isolation = {}
    probe = 'import socket,json; s=socket.socket(); s.settimeout(1);\ntry: s.connect(("192.0.2.1",443)); result={"blocked":False}\nexcept OSError as e: result={"blocked":e.errno in (1,13,101,113),"errno":e.errno}\nprint(json.dumps(result))'
    for service in ("socify", "import-worker", "autopsy-worker", "analysis"):
        identifier = run(compose + ["ps", "-q", service]).decode().strip()
        inspected = json.loads(run(["inspect", identifier]))[0]
        host = inspected["HostConfig"]
        assert inspected["Config"]["User"] not in {"", "root", "0"}
        assert host["ReadonlyRootfs"] and "ALL" in host["CapDrop"]
        assert any("no-new-privileges" in value for value in host["SecurityOpt"])
        network = json.loads(run(compose + ["exec", "-T", service, "python", "-c", probe]))
        assert network["blocked"], service
        if service == "analysis":
            assert not any(row["Destination"] == "/data" for row in inspected["Mounts"])
            assert not any(value.startswith(("SOCIFY_SECRET_KEY=", "SOCIFY_CREDENTIAL_KEY=")) for value in inspected["Config"]["Env"])
        isolation[service] = {
            "image": inspected["Image"],
            "network_mode": host["NetworkMode"],
            "nonroot": True,
            "read_only_root": True,
            "capabilities_dropped": True,
            "egress": network,
        }
    result = {
        "schema": "socify-v3-production-recovery/1",
        "synthetic_only": True,
        "existing_authenticated_session_retained": True,
        "services_restarted": restarted_names,
        "queued_import_and_report_completed": True,
        "original_evidence_hashes_retained": True,
        "custody_chain_valid": True,
        "pdf_sha256_verified": True,
        "analysis_outage_backoff_and_automatic_recovery": True,
        "seconds": round(time.monotonic() - restarted, 3),
        "isolation": isolation,
        "limitations": [
            "Queued work and authenticated continuity tested; in-flight lease expiration has separate integration tests",
            "Ingress proxies fixed internal upstream and intentionally receives browser traffic; network probes here cover data-processing services",
            "Host administrators remain trusted",
        ],
    }
    options.output.parent.mkdir(parents=True, exist_ok=True)
    options.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
