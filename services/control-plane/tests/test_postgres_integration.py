"""PostgreSQL behavior tests; set SMESH_TEST_DATABASE_URL to enable them."""

from datetime import datetime, timedelta, timezone
import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from sentinelmesh.models import Observation, ProcessingJob
from sentinelmesh.repository import claim_job, complete_job, fail_job, ingest_observation
from sentinelmesh.schemas import ConnectionObservationIn


TEST_DATABASE_URL = os.getenv("SMESH_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="set SMESH_TEST_DATABASE_URL to run PostgreSQL integration checks",
)


@pytest.fixture
def sessions():
    engine = create_engine(TEST_DATABASE_URL, pool_pre_ping=True)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    try:
        yield factory
    finally:
        engine.dispose()


def observation(source_record_id: str) -> ConnectionObservationIn:
    return ConnectionObservationIn.model_validate(
        {
            "schema_version": "sentinel.connection-observation.v1",
            "source_type": "replay",
            "source_record_id": source_record_id,
            "occurred_at": datetime.now(timezone.utc).isoformat(),
            "src_ip": "198.51.100.10",
            "dst_ip": "192.0.2.20",
            "src_port": 49152,
            "dst_port": 443,
            "protocol": "tcp",
        }
    )


def test_duplicate_ingestion_creates_one_observation_and_job(sessions):
    source_record_id = f"integration-{uuid4()}"
    event = observation(source_record_id)

    with sessions.begin() as session:
        first = ingest_observation(session, event)
    with sessions.begin() as session:
        second = ingest_observation(session, event)
        observation_count = session.scalar(
            select(func.count()).select_from(Observation).where(
                Observation.source_type == event.source_type,
                Observation.source_record_id == source_record_id,
            )
        )
        job_count = session.scalar(
            select(func.count())
            .select_from(ProcessingJob)
            .where(ProcessingJob.observation_id == first.observation_id)
        )

    assert not first.duplicate
    assert second.duplicate
    assert second.observation_id == first.observation_id
    assert observation_count == 1
    assert job_count == 1


def test_reclaimed_lease_fences_old_attempt(sessions):
    source_record_id = f"lease-integration-{uuid4()}"
    event = observation(source_record_id)
    worker_id = "replicated-worker"

    with sessions.begin() as session:
        ingested = ingest_observation(session, event)
    first_now = datetime.now(timezone.utc) + timedelta(seconds=2)
    with sessions.begin() as session:
        first = claim_job(
            session,
            worker_id=worker_id,
            lease_seconds=5,
            now=first_now,
        )
    assert first is not None

    second_now = first_now + timedelta(seconds=6)
    with sessions.begin() as session:
        second = claim_job(
            session,
            worker_id=worker_id,
            lease_seconds=30,
            now=second_now,
        )
    assert second is not None
    assert second.job_id == first.job_id
    assert second.lease_token != first.lease_token

    with sessions.begin() as session:
        stale_failure = fail_job(
            session,
            first.job_id,
            RuntimeError("late completion from expired attempt"),
            worker_id=worker_id,
            lease_token=first.lease_token,
            now=second_now,
        )
        stale_completion = complete_job(
            session,
            first.job_id,
            worker_id=worker_id,
            lease_token=first.lease_token,
            now=second_now,
        )
    assert stale_failure == "stale-owner"
    assert not stale_completion

    with sessions.begin() as session:
        current_completion = complete_job(
            session,
            second.job_id,
            worker_id=worker_id,
            lease_token=second.lease_token,
            now=second_now,
        )
        job = session.scalar(
            select(ProcessingJob).where(
                ProcessingJob.observation_id == ingested.observation_id
            )
        )
        assert job is not None
        assert job.status == "completed"
    assert current_completion
