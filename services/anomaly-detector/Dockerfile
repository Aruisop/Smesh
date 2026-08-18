FROM python:3.11-slim

WORKDIR /app

RUN addgroup --system sentinel && adduser --system --ingroup sentinel sentinel \
    && mkdir -p /app/data /app/models \
    && chown -R sentinel:sentinel /app/data /app/models

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=sentinel:sentinel . .

USER sentinel

# Train the model at build time so it's ready
RUN python model.py

CMD ["python", "-u", "main.py"]
