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

# Observable-only mapping to the closest NSL-KDD fields. Values unavailable from
# a single event use a neutral default rather than the simulator's ground-truth label.
FEATURE_MAPPING = {
    "duration": lambda log: 0,
    "src_bytes": lambda log: log.get("packet_size", 0),
    "dst_bytes": lambda log: log.get("packet_size", 0) // 2,
    "count": lambda log: int(log.get("request_rate", 1)),
    "srv_count": lambda log: int(log.get("request_rate", 1)),
    "num_failed_logins": lambda log: log.get("failed_auth", 0),
    "serror_rate": lambda log: min(
        1.0,
        float(log.get("failed_auth", 0)) / max(float(log.get("request_rate", 1)), 1.0),
    ),
    "rerror_rate": lambda log: 0.0,
    "same_srv_rate": lambda log: 1.0,
    "diff_srv_rate": lambda log: 0.0,
    "dst_host_count": lambda log: int(log.get("request_rate", 1) * 2),
    "dst_host_srv_count": lambda log: int(log.get("request_rate", 1)),
    "dst_host_same_srv_rate": lambda log: 1.0,
    "dst_host_diff_srv_rate": lambda log: 0.0,
    "dst_host_serror_rate": lambda log: min(
        1.0,
        float(log.get("failed_auth", 0)) / max(float(log.get("request_rate", 1)), 1.0),
    ),
    "dst_host_rerror_rate": lambda log: 0.0,
    "hot": lambda log: 0,
    "num_compromised": lambda log: 0,
}

PROTOCOL_TO_NSL = {"TCP": "tcp", "UDP": "udp", "ICMP": "icmp", "DNS": "udp"}
PORT_TO_NSL_SERVICE = {
    20: "ftp_data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "domain_u", 80: "http", 110: "pop_3", 143: "imap4",
    443: "http_443", 3306: "sql_net", 5432: "sql_net",
}


def encode_live_category(category_maps, column, value):
    """Use the training artifact's code and preserve unknown as -1."""
    return category_maps.get(column, {}).get(str(value), -1)


def extract_features(log_entry, feature_cols, category_maps):
    """Extract a leakage-free feature vector using training-time category maps."""
    features = []
    for col in feature_cols:
        if col == "protocol_type_encoded":
            protocol = PROTOCOL_TO_NSL.get(str(log_entry.get("protocol", "")).upper(), "unknown")
            features.append(float(encode_live_category(category_maps, "protocol_type", protocol)))
        elif col == "service_encoded":
            service = PORT_TO_NSL_SERVICE.get(int(log_entry.get("dst_port", 0)), "unknown")
            features.append(float(encode_live_category(category_maps, "service", service)))
        elif col == "flag_encoded":
            features.append(float(encode_live_category(category_maps, "flag", "SF")))
        elif mapper := FEATURE_MAPPING.get(col):
            features.append(float(mapper(log_entry)))
        else:
            features.append(0.0)
    return np.array(features)


def process_message(
    redis_client,
    model,
    scaler,
    feature_cols,
    category_maps,
    calibration,
    model_metadata,
    msg_id,
    msg_data,
):
    """Score and atomically finalize one stream message."""
    raw_data = msg_data.get("data", "{}")
    try:
        source_event = normalize_network_event(json.loads(raw_data), msg_id)
        features = extract_features(source_event, feature_cols, category_maps)
        anomaly_score, is_anomalous = score_log_entry(
            model, scaler, features, calibration
        )
        result = build_anomaly_result(
            source_event,
            anomaly_score,
            is_anomalous,
            model_metadata={
                "name": model_metadata["model_name"],
                "version": model_metadata["artifact_version"],
                "feature_schema_version": model_metadata["feature_schema_version"],
                "score_semantics": model_metadata["score_semantics"],
            },
        )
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


def process_entries(
    redis_client,
    model,
    scaler,
    feature_cols,
    category_maps,
    calibration,
    model_metadata,
    entries,
):
    counts = {"published": 0, "duplicate": 0, "pending-retry": 0, "dead-lettered": 0}
    for msg_id, msg_data in entries:
        disposition = process_message(
            redis_client,
            model,
            scaler,
            feature_cols,
            category_maps,
            calibration,
            model_metadata,
            msg_id,
            msg_data,
        )
        counts[disposition] += 1
    return counts


def main():
    print("[AnomalyDetector] Loading model...")
    model, scaler, feature_cols, category_maps, calibration, model_metadata = load_model()
    print(
        f"[AnomalyDetector] Loaded {model_metadata['artifact_version']} "
        f"with {len(feature_cols)} features."
    )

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
                        r,
                        model,
                        scaler,
                        feature_cols,
                        category_maps,
                        calibration,
                        model_metadata,
                        claimed,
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
                counts = process_entries(
                    r,
                    model,
                    scaler,
                    feature_cols,
                    category_maps,
                    calibration,
                    model_metadata,
                    entries,
                )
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
