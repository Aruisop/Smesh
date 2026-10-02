"""HTTP ingestion and health surface for the durable control plane."""

from time import perf_counter
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Response, status
from prometheus_client import Counter, Histogram, make_asgi_app
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from . import __version__
from .config import Settings, get_settings
from .db import session_dependency
from .repository import ingest_observation
from .schemas import ConnectionObservationIn, ObservationAccepted
from .security import bearer_token, token_matches


INGEST_TOTAL = Counter(
    "sentinelmesh_observations_ingested_total",
    "Connection observations accepted by the durable control plane.",
    ("source_type", "outcome"),
)
INGEST_SECONDS = Histogram(
    "sentinelmesh_observation_ingest_duration_seconds",
    "Time spent validating and durably accepting one observation.",
)

app = FastAPI(
    title="SentinelMesh Control Plane",
    version=__version__,
    docs_url="/docs",
    redoc_url=None,
)
app.mount("/metrics", make_asgi_app())


def require_collector(
    authorization: Annotated[str | None, Header()] = None,
    settings: Settings = Depends(get_settings),
) -> None:
    if not settings.collector_token or not token_matches(
        bearer_token(authorization), settings.collector_token
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="collector authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "alive", "version": __version__}


@app.get("/health/ready")
def readiness(response: Response, session: Session = Depends(session_dependency)) -> dict[str, str]:
    try:
        session.execute(text("SELECT 1"))
    except SQLAlchemyError:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "not_ready", "database": "unavailable"}
    return {"status": "ready", "database": "connected"}


@app.post(
    "/v1/observations/connections",
    response_model=ObservationAccepted,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_collector)],
)
def accept_connection(
    observation: ConnectionObservationIn,
    session: Session = Depends(session_dependency),
) -> ObservationAccepted:
    started = perf_counter()
    try:
        with session.begin():
            result = ingest_observation(session, observation)
    except SQLAlchemyError as error:
        INGEST_TOTAL.labels(observation.source_type, "failed").inc()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="observation could not be persisted",
        ) from error
    finally:
        INGEST_SECONDS.observe(perf_counter() - started)

    outcome = "duplicate" if result.duplicate else "accepted"
    INGEST_TOTAL.labels(observation.source_type, outcome).inc()
    return ObservationAccepted(
        observation_id=result.observation_id,
        duplicate=result.duplicate,
        processing_status=result.processing_status,
    )
