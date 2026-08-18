"""
Anomaly Detection Service — Main Entry Point.

Consumes logs from Redis Stream 'network_logs',
runs Isolation Forest inference, and publishes results
to Redis Stream 'anomaly_results'.
"""

import json
import os
import time
import numpy as np
import redis

from event_contract import build_anomaly_result, normalize_network_event
from model import load_model, score_log_entry
from stream_delivery import (
    build_consumer_name,
    claim_stale_messages,
    complete_message,
    record_failure,
)

REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", 6379))
INPUT_STREAM = "network_logs"
OUTPUT_STREAM = "anomaly_results"
CONSUMER_GROUP = "anomaly_detector_group"
CONSUMER_NAME = build_consumer_name(
    "detector", os.getenv("ANOMALY_CONSUMER_NAME")
)
DEAD_LETTER_STREAM = f"{INPUT_STREAM}:dlq"
RECOVERY_IDLE_MS = int(os.getenv("STREAM_RECOVERY_IDLE_MS", "60000"))
RECOVERY_INTERVAL_SECONDS = int(os.getenv("STREAM_RECOVERY_INTERVAL_SECONDS", "30"))
MAX_RETRIES = int(os.getenv("STREAM_MAX_RETRIES", "3"))

# Mapping from log fields to model feature positions
# The model uses NSL-KDD features; we map our simulated log fields to the closest equivalents
FEATURE_MAPPING = {
    "duration": lambda log: 0,  # simulated logs don't have duration
    "src_bytes": lambda log: log.get("packet_size", 0),
    "dst_bytes": lambda log: log.get("packet_size", 0) // 2,
    "count": lambda log: int(log.get("request_rate", 1)),
    "srv_count": lambda log: int(log.get("request_rate", 1) * 0.8),
    "num_failed_logins": lambda log: log.get("failed_auth", 0),
    "serror_rate": lambda log: 0.8 if log.get("event_type") in ["port_scan", "brute_force"] else 0.02,
    "rerror_rate": lambda log: 0.6 if log.get("event_type") == "port_scan" else 0.01,
    "same_srv_rate": lambda log: 0.1 if log.get("event_type") == "port_scan" else 0.9,
    "diff_srv_rate": lambda log: 0.9 if log.get("event_type") == "port_scan" else 0.1,
    "dst_host_count": lambda log: int(log.get("request_rate", 1) * 2),
    "dst_host_srv_count": lambda log: int(log.get("request_rate", 1)),
    "dst_host_same_srv_rate": lambda log: 0.2 if log.get("event_type") in ["port_scan", "dns_anomaly"] else 0.85,
    "dst_host_diff_srv_rate": lambda log: 0.8 if log.get("event_type") == "port_scan" else 0.15,
    "dst_host_serror_rate": lambda log: 0.7 if log.get("event_type") in ["port_scan", "brute_force"] else 0.03,
    "dst_host_rerror_rate": lambda log: 0.5 if log.get("event_type") == "port_scan" else 0.02,
    "hot": lambda log: 1 if log.get("failed_auth", 0) > 0 else 0,
    "num_compromised": lambda log: min(log.get("failed_auth", 0), 10),
    "protocol_type_encoded": lambda log: {"TCP": 0, "UDP": 1, "ICMP": 2, "DNS": 1}.get(log.get("protocol", "TCP"), 0),
    "service_encoded": lambda log: {22: 0, 53: 1, 80: 2, 443: 3, 3306: 4, 3389: 5, 5432: 6, 8080: 7}.get(log.get("dst_port", 80), 2),
    "flag_encoded": lambda log: 0 if log.get("event_type") == "normal" else 5,
}


def extract_features(log_entry, feature_cols):
    """Extract feature vector from a log entry dict."""
    features = []
    for col in feature_cols:
        mapper = FEATURE_MAPPING.get(col)
        if mapper:
            features.append(float(mapper(log_entry)))
        else:
            features.append(0.0)
    return np.array(features)


def process_message(redis_client, model, scaler, feature_cols, msg_id, msg_data):
    """Score and atomically finalize one stream message."""
    raw_data = msg_data.get("data", "{}")
    try:
        source_event = normalize_network_event(json.loads(raw_data), msg_id)
        features = extract_features(source_event, feature_cols)
        anomaly_score, is_anomalous = score_log_entry(model, scaler, features)
        result = build_anomaly_result(source_event, anomaly_score, is_anomalous)
        published = complete_message(
            redis_client,
            INPUT_STREAM,
            OUTPUT_STREAM,
            CONSUMER_GROUP,
            msg_id,
            result,
        )
        return "published" if published else "duplicate"
    except Exception as error:
        dead_lettered, attempts = record_failure(
            redis_client,
            INPUT_STREAM,
            DEAD_LETTER_STREAM,
            CONSUMER_GROUP,
            msg_id,
            raw_data,
            error,
            max_retries=MAX_RETRIES,
        )
        disposition = "dead-lettered" if dead_lettered else "pending-retry"
        print(
            f"[AnomalyDetector] Message {msg_id} {disposition} "
            f"(attempt {attempts}/{MAX_RETRIES}): {type(error).__name__}: {error}"
        )
        return disposition


def process_entries(redis_client, model, scaler, feature_cols, entries):
    counts = {"published": 0, "duplicate": 0, "pending-retry": 0, "dead-lettered": 0}
    for msg_id, msg_data in entries:
        disposition = process_message(
            redis_client, model, scaler, feature_cols, msg_id, msg_data
        )
        counts[disposition] += 1
    return counts


def main():
    print("[AnomalyDetector] Loading model...")
    model, scaler, feature_cols = load_model()
    print(f"[AnomalyDetector] Model loaded with {len(feature_cols)} features.")

    print(f"[AnomalyDetector] Connecting to Redis at {REDIS_HOST}:{REDIS_PORT}")
    
    redis_password = os.getenv("REDIS_PASSWORD")
    redis_username = os.getenv("REDIS_USERNAME", "default")
    r = redis.Redis(
        host=REDIS_HOST,
        port=REDIS_PORT,
        username=redis_username,
        password=redis_password,
        decode_responses=True
    )

    # Wait for Redis
    while True:
        try:
            r.ping()
            print("[AnomalyDetector] Successfully Connected to Redis!")
            break
        except redis.ConnectionError as e:
            print(f"[AnomalyDetector] Waiting for Redis... ({e})")
            time.sleep(2)

    # Create consumer group
    try:
        r.xgroup_create(INPUT_STREAM, CONSUMER_GROUP, id="0", mkstream=True)
    except redis.exceptions.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise

    print(
        f"[AnomalyDetector] Listening on stream '{INPUT_STREAM}' "
        f"as consumer '{CONSUMER_NAME}'..."
    )
    processed = 0
    last_recovery = 0.0

    while True:
        try:
            now = time.monotonic()
            if now - last_recovery >= RECOVERY_INTERVAL_SECONDS:
                claimed = claim_stale_messages(
                    r,
                    INPUT_STREAM,
                    CONSUMER_GROUP,
                    CONSUMER_NAME,
                    RECOVERY_IDLE_MS,
                )
                if claimed:
                    recovery_counts = process_entries(
                        r, model, scaler, feature_cols, claimed
                    )
                    processed += recovery_counts["published"]
                    print(
                        f"[AnomalyDetector] Recovered {len(claimed)} pending messages: "
                        f"{recovery_counts}"
                    )
                last_recovery = now

            messages = r.xreadgroup(
                CONSUMER_GROUP, CONSUMER_NAME,
                {INPUT_STREAM: ">"},
                count=10, block=2000
            )

            if not messages:
                continue

            for _stream_name, entries in messages:
                counts = process_entries(r, model, scaler, feature_cols, entries)
                processed += counts["published"]
                if processed and processed % 20 < counts["published"]:
                    print(
                        f"[AnomalyDetector] Published {processed} anomaly results "
                        f"(batch={counts})"
                    )

        except Exception as e:
            print(f"[AnomalyDetector] Stream error: {e}")
            time.sleep(2)


if __name__ == "__main__":
    main()
