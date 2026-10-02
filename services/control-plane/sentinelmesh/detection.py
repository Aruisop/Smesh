"""Pure, explainable detectors over measured connection facts."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv6Address


IpAddress = IPv4Address | IPv6Address


@dataclass(frozen=True)
class ConnectionFact:
    occurred_at: datetime
    src_ip: IpAddress
    dst_ip: IpAddress
    dst_port: int


@dataclass(frozen=True)
class PortScanFinding:
    src_ip: IpAddress
    dst_ip: IpAddress
    window_start: datetime
    window_end: datetime
    distinct_destination_ports: tuple[int, ...]
    threshold: int


def detect_port_scan(
    facts: list[ConnectionFact],
    *,
    as_of: datetime,
    window_seconds: int,
    threshold: int,
) -> PortScanFinding | None:
    if not facts:
        return None

    exemplar = facts[-1]
    window_start = as_of - timedelta(seconds=window_seconds)
    ports = tuple(
        sorted(
            {
                fact.dst_port
                for fact in facts
                if fact.src_ip == exemplar.src_ip
                and fact.dst_ip == exemplar.dst_ip
                and window_start <= fact.occurred_at <= as_of
            }
        )
    )
    if len(ports) < threshold:
        return None

    return PortScanFinding(
        src_ip=exemplar.src_ip,
        dst_ip=exemplar.dst_ip,
        window_start=window_start,
        window_end=as_of,
        distinct_destination_ports=ports,
        threshold=threshold,
    )
