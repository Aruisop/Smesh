from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from sentinelmesh.detection import ConnectionFact, detect_port_scan


NOW = datetime(2026, 10, 2, 12, 0, tzinfo=timezone.utc)
SRC = ip_address("198.51.100.10")
DST = ip_address("192.0.2.20")


def fact(port: int, *, seconds_ago: int = 0, src=SRC, dst=DST) -> ConnectionFact:
    return ConnectionFact(NOW - timedelta(seconds=seconds_ago), src, dst, port)


def test_distinct_ports_at_threshold_create_explainable_finding():
    finding = detect_port_scan(
        [fact(port, seconds_ago=10) for port in range(20, 40)],
        as_of=NOW,
        window_seconds=60,
        threshold=20,
    )

    assert finding is not None
    assert finding.distinct_destination_ports == tuple(range(20, 40))


def test_duplicate_ports_do_not_inflate_count():
    finding = detect_port_scan(
        [fact(22), fact(22), fact(80)],
        as_of=NOW,
        window_seconds=60,
        threshold=3,
    )

    assert finding is None


def test_unrelated_or_old_flows_are_excluded():
    other_destination = ip_address("192.0.2.99")
    facts = [fact(22), fact(23)]
    facts.extend(fact(port, dst=other_destination) for port in range(100, 120))
    facts.extend(fact(port, seconds_ago=61) for port in range(200, 220))

    finding = detect_port_scan(
        facts,
        as_of=NOW,
        window_seconds=60,
        threshold=3,
    )

    assert finding is None
