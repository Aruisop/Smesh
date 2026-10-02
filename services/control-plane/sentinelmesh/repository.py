"""Transactional database operations for ingestion and worker processing."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .models import (
    Finding,
    Incident,
    IncidentFinding,
    Observation,
    OutboxEvent,
    ProcessingJob,
)
from .schemas import ConnectionObservationIn


@dataclass(frozen=True)
class IngestResult:
    observation_id: UUID
    duplicate: bool
    processing_status: str


@dataclass(frozen=True)
class ClaimedJob:
    job_id: UUID
    lease_token: UUID


def ingest_observation(session: Session, observation: ConnectionObservationIn) -> IngestResult:
    observation_id = uuid4()
    payload = observation.model_dump(mode="json")
    statement = (
        insert(Observation)
        .values(
            id=observation_id,
            schema_version=observation.schema_version,
            source_type=observation.source_type,
            source_record_id=observation.source_record_id,
            occurred_at=observation.occurred_at,
            src_ip=str(observation.src_ip),
            dst_ip=str(observation.dst_ip),
            src_port=observation.src_port,
            dst_port=observation.dst_port,
            protocol=observation.protocol,
            synthetic=observation.synthetic,
            payload=payload,
        )
        .on_conflict_do_nothing(
            constraint="uq_observation_source_record"
        )
        .returning(Observation.id)
    )
    inserted_id = session.execute(statement).scalar_one_or_none()
    duplicate = inserted_id is None

    if duplicate:
        inserted_id = session.execute(
            select(Observation.id).where(
                Observation.source_type == observation.source_type,
                Observation.source_record_id == observation.source_record_id,
            )
        ).scalar_one()
    else:
        session.add(ProcessingJob(observation_id=inserted_id))

    job_status = session.execute(
        select(ProcessingJob.status).where(ProcessingJob.observation_id == inserted_id)
    ).scalar_one()
    return IngestResult(inserted_id, duplicate, job_status)


def claim_job(
    session: Session,
    *,
    worker_id: str,
    lease_seconds: int,
    now: datetime | None = None,
) -> ClaimedJob | None:
    now = now or datetime.now(timezone.utc)
    # A worker may die during its final permitted attempt. Close that abandoned
    # lease explicitly instead of leaving an unclaimable "processing" row.
    session.execute(
        update(ProcessingJob)
        .where(
            ProcessingJob.status == "processing",
            ProcessingJob.lease_expires_at < now,
            ProcessingJob.attempts >= ProcessingJob.max_attempts,
        )
        .values(
            status="failed",
            lease_owner=None,
            lease_token=None,
            lease_expires_at=None,
            last_error="processing lease expired after final permitted attempt",
        )
    )
    eligible = or_(
        and_(
            ProcessingJob.status.in_(("queued", "retry")),
            ProcessingJob.available_at <= now,
        ),
        and_(
            ProcessingJob.status == "processing",
            ProcessingJob.lease_expires_at < now,
        ),
    )
    job = session.execute(
        select(ProcessingJob)
        .where(eligible, ProcessingJob.attempts < ProcessingJob.max_attempts)
        .order_by(ProcessingJob.available_at, ProcessingJob.created_at)
        .with_for_update(skip_locked=True)
        .limit(1)
    ).scalar_one_or_none()
    if job is None:
        return None

    job.status = "processing"
    job.attempts += 1
    job.lease_owner = worker_id
    lease_token = uuid4()
    job.lease_token = lease_token
    job.lease_expires_at = now + timedelta(seconds=lease_seconds)
    job.last_error = None
    return ClaimedJob(job.id, lease_token)


def load_job_observation(session: Session, job_id: UUID) -> tuple[ProcessingJob, Observation]:
    job, observation = session.execute(
        select(ProcessingJob, Observation)
        .join(Observation, Observation.id == ProcessingJob.observation_id)
        .where(ProcessingJob.id == job_id)
    ).one()
    return job, observation


def flow_window(
    session: Session,
    observation: Observation,
    *,
    window_seconds: int,
) -> list[Observation]:
    window_start = observation.occurred_at - timedelta(seconds=window_seconds)
    return list(
        session.scalars(
            select(Observation)
            .where(
                Observation.src_ip == observation.src_ip,
                Observation.dst_ip == observation.dst_ip,
                Observation.occurred_at >= window_start,
                Observation.occurred_at <= observation.occurred_at,
            )
            .order_by(Observation.occurred_at, Observation.id)
        )
    )


def persist_port_scan(
    session: Session,
    *,
    observation: Observation,
    evidence: dict[str, Any],
) -> UUID:
    finding_id = uuid4()
    finding_statement = (
        insert(Finding)
        .values(
            id=finding_id,
            observation_id=observation.id,
            finding_type="possible_port_scan",
            detector_name="distinct-destination-port-rule",
            detector_version="port-scan.v1",
            score=None,
            score_semantics="not scored; deterministic threshold rule",
            evidence=evidence,
        )
        .on_conflict_do_nothing(constraint="uq_finding_detector_observation")
        .returning(Finding.id)
    )
    persisted_finding_id = session.execute(finding_statement).scalar_one_or_none()
    if persisted_finding_id is None:
        persisted_finding_id = session.execute(
            select(Finding.id).where(
                Finding.observation_id == observation.id,
                Finding.detector_name == "distinct-destination-port-rule",
                Finding.detector_version == "port-scan.v1",
            )
        ).scalar_one()

    bucket = int(observation.occurred_at.timestamp()) // 300
    grouping_key = f"port-scan:{observation.src_ip}:{observation.dst_ip}:{bucket}"
    incident_id = uuid4()
    incident_statement = (
        insert(Incident)
        .values(
            id=incident_id,
            grouping_key=grouping_key,
            title=f"Possible port scan from {observation.src_ip} to {observation.dst_ip}",
            status="open",
            priority="medium",
        )
        .on_conflict_do_nothing(index_elements=[Incident.grouping_key])
        .returning(Incident.id)
    )
    persisted_incident_id = session.execute(incident_statement).scalar_one_or_none()
    if persisted_incident_id is None:
        persisted_incident_id = session.execute(
            select(Incident.id).where(Incident.grouping_key == grouping_key)
        ).scalar_one()

    link_statement = (
        insert(IncidentFinding)
        .values(incident_id=persisted_incident_id, finding_id=persisted_finding_id)
        .on_conflict_do_nothing()
    )
    session.execute(link_statement)
    session.execute(
        insert(OutboxEvent)
        .values(
            dedupe_key=f"finding-created:{persisted_finding_id}",
            event_type="finding.created.v1",
            aggregate_type="incident",
            aggregate_id=persisted_incident_id,
            payload={
                "incident_id": str(persisted_incident_id),
                "finding_id": str(persisted_finding_id),
                "finding_type": "possible_port_scan",
            },
        )
        .on_conflict_do_nothing(constraint="uq_outbox_dedupe_key")
    )
    return persisted_incident_id


def complete_job(
    session: Session,
    job_id: UUID,
    *,
    worker_id: str,
    lease_token: UUID,
    now: datetime | None = None,
) -> bool:
    now = now or datetime.now(timezone.utc)
    result = session.execute(
        update(ProcessingJob)
        .where(
            ProcessingJob.id == job_id,
            ProcessingJob.status == "processing",
            ProcessingJob.lease_owner == worker_id,
            ProcessingJob.lease_token == lease_token,
        )
        .values(
            status="completed",
            completed_at=now,
            lease_owner=None,
            lease_token=None,
            lease_expires_at=None,
        )
    )
    return result.rowcount == 1


def fail_job(
    session: Session,
    job_id: UUID,
    error: Exception,
    *,
    worker_id: str,
    lease_token: UUID,
    now: datetime | None = None,
) -> str:
    now = now or datetime.now(timezone.utc)
    job = session.get(ProcessingJob, job_id, with_for_update=True)
    if job is None:
        return "missing"
    if (
        job.status != "processing"
        or job.lease_owner != worker_id
        or job.lease_token != lease_token
    ):
        return "stale-owner"
    exhausted = job.attempts >= job.max_attempts
    job.status = "failed" if exhausted else "retry"
    job.available_at = now + timedelta(seconds=min(300, 2 ** job.attempts))
    job.lease_owner = None
    job.lease_token = None
    job.lease_expires_at = None
    job.last_error = f"{type(error).__name__}: {error}"[:2000]
    return job.status


def eligible_job_count(session: Session, *, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    return int(
        session.scalar(
            select(func.count()).select_from(ProcessingJob).where(
                ProcessingJob.attempts < ProcessingJob.max_attempts,
                or_(
                    and_(
                        ProcessingJob.status.in_(("queued", "retry")),
                        ProcessingJob.available_at <= now,
                    ),
                    and_(
                        ProcessingJob.status == "processing",
                        ProcessingJob.lease_expires_at < now,
                    ),
                ),
            )
        )
        or 0
    )
