FROM python:3.11-slim

WORKDIR /app

RUN addgroup --system sentinel && adduser --system --ingroup sentinel sentinel

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=sentinel:sentinel . .

USER sentinel

CMD ["python", "-u", "main.py"]
