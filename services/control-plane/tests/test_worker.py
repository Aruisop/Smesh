from contextlib import contextmanager
from uuid import uuid4

from sentinelmesh.config import Settings
from sentinelmesh.repository import ClaimedJob
from sentinelmesh import worker as worker_module


class DummyMetric:
    def observe(self, _value):
        pass

    def labels(self, *_values):
        return self

    def inc(self):
        pass


class DummySession:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    @contextmanager
    def begin(self):
        yield self


def test_worker_records_processing_error_against_claim(monkeypatch):
    failure = RuntimeError("simulated processing failure")
    failed = {}

    def raise_processing_error(_session, _job_id):
        raise failure

    def record_failure(_session, job_id, error, **kwargs):
        failed.update(job_id=job_id, error=error, **kwargs)
        return "retry"

    worker = worker_module.Worker.__new__(worker_module.Worker)
    worker.settings = Settings(
        database_url="postgresql+psycopg://unused:unused@localhost/unused",
        worker_id="worker-a",
    )
    worker.sessions = DummySession
    claim = ClaimedJob(uuid4(), uuid4())
    monkeypatch.setattr(worker_module, "load_job_observation", raise_processing_error)
    monkeypatch.setattr(worker_module, "fail_job", record_failure)
    monkeypatch.setattr(worker_module, "PROCESS_SECONDS", DummyMetric())
    monkeypatch.setattr(worker_module, "PROCESSED_TOTAL", DummyMetric())

    outcome = worker.process(claim)

    assert outcome == "retry"
    assert failed["job_id"] == claim.job_id
    assert failed["error"] is failure
    assert failed["lease_token"] == claim.lease_token
