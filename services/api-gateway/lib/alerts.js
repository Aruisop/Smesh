"use strict";

const ALERTS_TIME_INDEX = "alerts_by_time";
const ALERTS_SCORE_INDEX = "alerts_by_score";

function parseBoundedInteger(value, fallback, maximum) {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed) || parsed < 0) return fallback;
  return Math.min(parsed, maximum);
}

async function selectAlertIndex(redisClient) {
  const chronologicalCount = await redisClient.zCard(ALERTS_TIME_INDEX);
  return chronologicalCount > 0
    ? { key: ALERTS_TIME_INDEX, total: chronologicalCount, ordering: "occurred_at_desc" }
    : {
        key: ALERTS_SCORE_INDEX,
        total: await redisClient.zCard(ALERTS_SCORE_INDEX),
        ordering: "threat_score_desc_legacy",
      };
}

async function readAlerts(redisClient, { offset = 0, limit = 50 } = {}) {
  const safeOffset = parseBoundedInteger(offset, 0, 1_000_000);
  const safeLimit = parseBoundedInteger(limit, 50, 200) || 50;
  const index = await selectAlertIndex(redisClient);
  const rawAlerts = await redisClient.zRange(
    index.key,
    safeOffset,
    safeOffset + safeLimit - 1,
    { REV: true }
  );
  return { ...index, rawAlerts, offset: safeOffset, limit: safeLimit };
}

async function readTopAttackers(redisClient, limit = 10) {
  const safeLimit = parseBoundedInteger(limit, 10, 50) || 10;
  const rows = await redisClient.zRangeWithScores(
    "attacker_ips",
    0,
    safeLimit - 1,
    { REV: true }
  );
  return rows.map(({ value, score }) => ({
    ip: value,
    threat_score: Math.round(Number(score) * 100) / 100,
  }));
}

function createEventDeduplicator({ ttlMs = 5 * 60 * 1000, maxEntries = 10_000 } = {}) {
  const seen = new Map();
  return function isNew(event, now = Date.now()) {
    const identity = event?.event_id || event?.id;
    if (!identity) return true;

    const previous = seen.get(identity);
    if (previous && now - previous < ttlMs) return false;
    seen.set(identity, now);

    if (seen.size > maxEntries) {
      for (const [key, timestamp] of seen) {
        if (now - timestamp >= ttlMs || seen.size > maxEntries) seen.delete(key);
        if (seen.size <= maxEntries) break;
      }
    }
    return true;
  };
}

module.exports = {
  ALERTS_SCORE_INDEX,
  ALERTS_TIME_INDEX,
  createEventDeduplicator,
  parseBoundedInteger,
  readAlerts,
  readTopAttackers,
  selectAlertIndex,
};
