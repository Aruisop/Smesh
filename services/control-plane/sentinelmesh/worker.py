"""Lease-based worker that converts observations into durable findings."""

from datetime import datetime, timezone
from ipaddress import ip_address
import logging
import signal
import time

from prometheus_client import Counter, Gauge, Histogram, start_http_server

from .config import Settings, get_settings
from .db import get_session_factory
from .detection import ConnectionFact, detect_port_scan
from .repository import (
    ClaimedJob,
    claim_job,
    complete_job,
    eligible_job_count,
    fail_job,
    flow_window,
    load_job_observation,
    persist_port_scan,
)


LOGGER = logging.getLogger("sentinelmesh.worker")
PROCESSED_TOTAL = Counter(
    "sentinelmesh_worker_jobs_total",
    "Durable processing jobs handled by outcome.",
    ("outcome",),
)
PROCESS_SECONDS = Histogram(
    "sentinelmesh_worker_job_duration_seconds",
    "Time spent processing one durable job.",
)
ELIGIBLE_JOBS = Gauge(
    "sentinelmesh_worker_eligible_jobs",
    "Jobs currently eligible for a worker claim.",
)
LAST_SUCCESS = Gauge(
    "sentinelmesh_worker_last_success_timestamp_seconds",
    "Unix timestamp of the most recent completed job.",
)


class Worker:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.sessions = get_session_factory()
        self.running = True

    def stop(self, *_args: object) -> None:
        self.running = False

    def claim(self) -> ClaimedJob | None:
        with self.sessions() as session, session.begin():
            return claim_job(
                session,
                worker_id=self.settings.worker_id,
                lease_seconds=self.settings.worker_lease_seconds,
            )

    def process(self, claim: ClaimedJob) -> str:
        started = time.monotonic()
        try:
            with self.sessions() as session, session.begin():
                job, observation = load_job_observation(session, claim.job_id)
                if (
                    job.status != "processing"
                    or job.lease_owner != self.settings.worker_id
                    or job.lease_token != claim.lease_token
                ):
                    outcome = "stale-owner"
                else:
                    rows = flow_window(
                        session,
                        observation,
                        window_seconds=self.settings.port_scan_window_seconds,
                    )
                    facts = [
                        ConnectionFact(
                            occurred_at=row.occurred_at,
                            src_ip=ip_address(row.src_ip),
                            dst_ip=ip_address(row.dst_ip),
                            dst_port=row.dst_port,
                        )
                        for row in rows
                    ]
                    finding = detect_port_scan(
                        facts,
                        as_of=observation.occurred_at,
                        window_seconds=self.settings.port_scan_window_seconds,
                        threshold=self.settings.port_scan_threshold,
                    )
                    outcome = "no-finding"
                    if finding:
                        persist_port_scan(
                            session,
                            observation=observation,
                            evidence={
                                "src_ip": str(finding.src_ip),
                                "dst_ip": str(finding.dst_ip),
                                "window_start": finding.window_start.isoformat(),
                                "window_end": finding.window_end.isoformat(),
                                "window_seconds": self.settings.port_scan_window_seconds,
                                "distinct_destination_ports": list(finding.distinct_destination_ports),
                                "distinct_destination_port_count": len(finding.distinct_destination_ports),
                                "threshold": finding.threshold,
                            },
                        )
                        outcome = "finding"

                    if not complete_job(
                        session,
                        claim.job_id,
                        worker_id=self.settings.worker_id,
                        lease_token=claim.lease_token,
                    ):
                        raise RuntimeError("processing lease was lost before completion")
        except Exception as error:
            LOGGER.exception("job %s failed", claim.job_id)
            with self.sessions() as session, session.begin():
                outcome = fail_job(
                    session,
                    claim.job_id,
                    error,
                    worker_id=self.settings.worker_id,
                    lease_token=claim.lease_token,
                )
        finally:
            PROCESS_SECONDS.observe(time.monotonic() - started)

        PROCESSED_TOTAL.labels(outcome).inc()
        if outcome in {"finding", "no-finding"}:
            LAST_SUCCESS.set(datetime.now(timezone.utc).timestamp())
        return outcome

    def update_backlog_metric(self) -> None:
        try:
            with self.sessions() as session:
                ELIGIBLE_JOBS.set(eligible_job_count(session))
        except Exception:
            LOGGER.exception("could not measure worker backlog")

    def run(self) -> None:
        while self.running:
            try:
                claim = self.claim()
            except Exception:
                LOGGER.exception("could not claim a processing job")
                PROCESSED_TOTAL.labels("claim-failed").inc()
                time.sleep(self.settings.worker_poll_seconds)
                continue
            if claim is None:
                self.update_backlog_metric()
                time.sleep(self.settings.worker_poll_seconds)
                continue
            self.process(claim)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    settings = get_settings()
    start_http_server(settings.worker_metrics_port)
    worker = Worker(settings)
    signal.signal(signal.SIGTERM, worker.stop)
    signal.signal(signal.SIGINT, worker.stop)
    worker.run()


if __name__ == "__main__":
    main()
