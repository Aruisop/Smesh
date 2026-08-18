"""Redis Stream delivery primitives with recovery, deduplication, and a DLQ."""

import json
import os
import socket


SUCCESS_SCRIPT = """
if redis.call('EXISTS', KEYS[3]) == 1 then
  redis.call('XACK', KEYS[1], ARGV[1], ARGV[2])
  redis.call('HDEL', KEYS[4], ARGV[2])
  return 0
end
redis.call('XADD', KEYS[2], 'MAXLEN', '~', ARGV[3], '*', 'data', ARGV[4])
redis.call('SET', KEYS[3], '1', 'EX', ARGV[5])
redis.call('XACK', KEYS[1], ARGV[1], ARGV[2])
redis.call('HDEL', KEYS[4], ARGV[2])
return 1
"""

DEAD_LETTER_SCRIPT = """
redis.call('XADD', KEYS[2], 'MAXLEN', '~', ARGV[3], '*',
  'source_stream', KEYS[1],
  'source_message_id', ARGV[2],
  'consumer_group', ARGV[1],
  'error', ARGV[4],
  'data', ARGV[5])
redis.call('XACK', KEYS[1], ARGV[1], ARGV[2])
redis.call('HDEL', KEYS[3], ARGV[2])
return 1
"""


def build_consumer_name(service, configured_name=None):
    """Return a per-process consumer identity unless explicitly configured."""
    if configured_name:
        return configured_name
    hostname = socket.gethostname().replace(" ", "-")
    return f"{service}-{hostname}-{os.getpid()}"


def complete_message(
    redis_client,
    input_stream,
    output_stream,
    consumer_group,
    message_id,
    result,
    output_maxlen=10000,
    dedupe_ttl_seconds=604800,
):
    """Atomically publish one result, mark it processed, and acknowledge input."""
    dedupe_identity = result.get("event_id") or message_id
    dedupe_key = f"dedupe:{consumer_group}:{dedupe_identity}"
    retry_key = f"retries:{input_stream}:{consumer_group}"
    return redis_client.eval(
        SUCCESS_SCRIPT,
        4,
        input_stream,
        output_stream,
        dedupe_key,
        retry_key,
        consumer_group,
        message_id,
        output_maxlen,
        json.dumps(result, separators=(",", ":")),
        dedupe_ttl_seconds,
    )


def record_failure(
    redis_client,
    input_stream,
    dead_letter_stream,
    consumer_group,
    message_id,
    raw_data,
    error,
    max_retries=3,
    dead_letter_maxlen=5000,
):
    """Increment retry state and move exhausted messages to a dead-letter stream."""
    retry_key = f"retries:{input_stream}:{consumer_group}"
    attempts = redis_client.hincrby(retry_key, message_id, 1)
    if attempts < max_retries:
        return False, attempts

    redis_client.eval(
        DEAD_LETTER_SCRIPT,
        3,
        input_stream,
        dead_letter_stream,
        retry_key,
        consumer_group,
        message_id,
        dead_letter_maxlen,
        f"{type(error).__name__}: {error}"[:1000],
        str(raw_data)[:10000],
    )
    return True, attempts


def claim_stale_messages(
    redis_client,
    input_stream,
    consumer_group,
    consumer_name,
    min_idle_ms,
    count=10,
):
    """Claim abandoned pending work so a restarted replica can finish it."""
    result = redis_client.xautoclaim(
        input_stream,
        consumer_group,
        consumer_name,
        min_idle_ms,
        "0-0",
        count=count,
    )
    return result[1] if len(result) > 1 else []
