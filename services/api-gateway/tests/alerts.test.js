const {
  createEventDeduplicator,
  parseBoundedInteger,
  readAlerts,
  readTopAttackers,
} = require("../lib/alerts");

describe("alert data access", () => {
  test("uses the chronological index when next-generation alerts exist", async () => {
    const redis = {
      zCard: jest.fn().mockResolvedValue(3),
      zRange: jest.fn().mockResolvedValue(["newest", "older"]),
    };

    const result = await readAlerts(redis, { offset: 0, limit: 2 });

    expect(result.ordering).toBe("occurred_at_desc");
    expect(redis.zRange).toHaveBeenCalledWith("alerts_by_time", 0, 1, { REV: true });
  });

  test("falls back to the legacy score index during rolling deployment", async () => {
    const redis = {
      zCard: jest.fn().mockResolvedValueOnce(0).mockResolvedValueOnce(7),
      zRange: jest.fn().mockResolvedValue([]),
    };

    const result = await readAlerts(redis, { limit: 20 });

    expect(result.key).toBe("alerts_by_score");
    expect(result.total).toBe(7);
  });

  test("reads attacker values with their Redis scores", async () => {
    const redis = {
      zRangeWithScores: jest.fn().mockResolvedValue([
        { value: "192.0.2.1", score: 4.236 },
      ]),
    };

    await expect(readTopAttackers(redis, 5)).resolves.toEqual([
      { ip: "192.0.2.1", threat_score: 4.24 },
    ]);
  });
});

describe("realtime event deduplication", () => {
  test("suppresses the same event across pubsub and polling paths", () => {
    const isNew = createEventDeduplicator({ ttlMs: 1000 });
    const event = { event_id: "alert-123" };

    expect(isNew(event, 100)).toBe(true);
    expect(isNew(event, 200)).toBe(false);
    expect(isNew(event, 1200)).toBe(true);
  });

  test("allows legacy events with distinct alert IDs", () => {
    const isNew = createEventDeduplicator();
    expect(isNew({ id: "ALERT-1" }, 100)).toBe(true);
    expect(isNew({ id: "ALERT-2" }, 100)).toBe(true);
  });
});

describe("bounded integer parsing", () => {
  test.each([
    ["25", 5, 50, 25],
    ["100", 5, 50, 50],
    ["-1", 5, 50, 5],
    ["bad", 5, 50, 5],
  ])("parses %p", (value, fallback, maximum, expected) => {
    expect(parseBoundedInteger(value, fallback, maximum)).toBe(expected);
  });
});
