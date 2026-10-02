FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --disable-pip-version-check --requirement requirements.txt

COPY --chown=65532:65532 alembic.ini ./
COPY --chown=65532:65532 migrations ./migrations
COPY --chown=65532:65532 sentinelmesh ./sentinelmesh

USER 65532:65532

EXPOSE 8000 9101

CMD ["uvicorn", "sentinelmesh.api:app", "--host", "0.0.0.0", "--port", "8000"]
