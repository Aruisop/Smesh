from types import SimpleNamespace
from uuid import uuid4

from sentinelmesh.repository import fail_job


class FakeSession:
    def __init__(self, job):
        self.job = job

    def get(self, _model, _job_id, *, with_for_update=False):
        assert with_for_update
        return self.job


def test_stale_lease_token_cannot_fail_reclaimed_job():
    current_token = uuid4()
    job = SimpleNamespace(
        status="processing",
        lease_owner="same-worker-id",
        lease_token=current_token,
        attempts=2,
        max_attempts=5,
    )

    outcome = fail_job(
        FakeSession(job),
        uuid4(),
        RuntimeError("old worker finished late"),
        worker_id="same-worker-id",
        lease_token=uuid4(),
    )

    assert outcome == "stale-owner"
    assert job.status == "processing"
    assert job.lease_owner == "same-worker-id"
    assert job.lease_token == current_token
