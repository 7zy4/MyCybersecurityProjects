import argparse
import logging
import time
import uuid
from pathlib import Path

from flask import Flask

from scripts.environment import load_checkout_environment
from socify import create_app
from socify.autopsy_worker import run_autopsy_worker_once
from socify.containment import sync_all_teams
from socify.db import get_db
from socify.notifications import check_sla_deadlines
from socify.outbox import prune_outbox
from socify.worker_health import Heartbeat, StopRequest

SLA_CHECK_SECONDS = 60
# How often finished containment orders are read back from the outbox and recorded (socify.containment.sync_all_teams).
CONTAINMENT_SYNC_SECONDS = 15
# How often old sent and failed outbox messages are deleted (socify.outbox.prune_outbox).
OUTBOX_PRUNE_SECONDS = 3600


class PeriodicDuties:
    """The case worker's duties besides its jobs, run between jobs inside an application context: once a minute it
    checks response deadlines and notifies the people of cases that reach 80% or run out, every
    CONTAINMENT_SYNC_SECONDS it records the results of containment orders the egress service finished, and every
    OUTBOX_PRUNE_SECONDS it deletes old sent and failed outbox messages. The Compose case worker and the one a checkout
    starts (scripts/local_services.py) share it, so a trial raises the same deadline notifications."""

    def __init__(self) -> None:
        # When each duty last ran (time.monotonic()); None runs it at the first call.
        self.checked: float | None = None
        self.synced: float | None = None
        self.pruned: float | None = None

    @staticmethod
    def _due(last: float | None, interval: float) -> bool:
        return last is None or time.monotonic() - last >= interval

    def run(self) -> None:
        log = logging.getLogger("socify.workers")
        if self._due(self.checked, SLA_CHECK_SECONDS):
            self.checked = time.monotonic()
            try:
                check_sla_deadlines()
            except Exception as exc:  # The deadline sweep never keeps queued jobs from running; it runs again next minute.
                log.error("deadline_sweep_failed error_type=%s", type(exc).__name__)
        if self._due(self.synced, CONTAINMENT_SYNC_SECONDS):
            self.synced = time.monotonic()
            try:
                sync_all_teams()
            except Exception as exc:  # Reading containment results back never keeps queued jobs from running; it runs again next interval.
                log.error("containment_sync_failed error_type=%s", type(exc).__name__)
        if self._due(self.pruned, OUTBOX_PRUNE_SECONDS):
            self.pruned = time.monotonic()
            try:
                prune_outbox()
            except Exception as exc:  # Outbox retention never keeps queued jobs from running; it runs again next interval.
                log.error("outbox_prune_failed error_type=%s", type(exc).__name__)


def serve(application: Flask, identity: str, poll_seconds: float, once: bool = False, stop: StopRequest | None = None) -> None:
    """Process case jobs until stopped, recording a heartbeat on start, after each job and every 30 seconds while idle,
    and running the periodic duties between jobs (PeriodicDuties). A stop request ends the loop after the job in hand
    (socify.worker_health.StopRequest).
    """
    stop = stop or StopRequest()
    heartbeat = Heartbeat("autopsy-worker", identity)
    duties = PeriodicDuties()
    with application.app_context():
        heartbeat.beat(get_db(), "ready", force=True)
        while not stop():
            duties.run()
            # A stop asked for during the sweeps above claims no new job: the worker leaves with nothing in hand.
            if stop():
                break
            job = run_autopsy_worker_once(identity)
            heartbeat.beat(get_db(), "idle" if job is None else "active", force=job is not None)
            if once:
                break
            if job is None:
                stop.wait(poll_seconds)
        if stop():
            heartbeat.beat(get_db(), "stopped", force=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--poll-seconds", type=float, default=1.0)
    arguments = parser.parse_args()
    if not 0.1 <= arguments.poll_seconds <= 60:
        parser.error("poll seconds must be between 0.1 and 60")
    # SOCIFY_ENV is read as the application reads it, so "Production" is production here too, not a checkout.
    load_checkout_environment(Path(__file__).resolve().parent.parent)
    serve(create_app(), f"autopsy-worker-{uuid.uuid4().hex}", arguments.poll_seconds, arguments.once, StopRequest().install())


if __name__ == "__main__":
    main()
