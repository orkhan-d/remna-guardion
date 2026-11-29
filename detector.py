"""Access-log detection. All windows use the node's event time."""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from ipaddress import ip_address

LINE = re.compile(
    r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)(?:\.\d+)? from (?:tcp:)?(\S+) accepted tcp:(\S+) \[([^\]]+)\] email: (\S+)\s*$"
)


@lru_cache(maxsize=2)
def epoch_second(stamp, zone):
    ts = datetime.strptime(stamp, "%Y/%m/%d %H:%M:%S").replace(tzinfo=zone)
    return int(ts.timestamp())


def parse(line, zone):
    match = LINE.match(line)
    if not match:
        return None
    stamp, peer, endpoint, route, user = match.groups()
    try:
        source, _, sport = peer.rpartition(":")
        host, _, port = endpoint.rpartition(":")
        if not host or not 0 < int(port) <= 65535 or not 0 < int(sport) <= 65535:
            return None
        return (
            epoch_second(stamp, zone),
            user,
            str(ip_address(source.strip("[]"))),
            host.strip("[]").lower(),
            int(port),
            route,
        )
    except ValueError:
        return None


@dataclass(frozen=True)
class Limits:
    connections: int = 300
    concentration: float = 0.85
    ports: int = 30
    addresses: int = 100


class Detector:
    def __init__(self, limits=None):
        self.limits = limits or Limits()
        self.bucket = None
        self.counts = defaultdict(Counter)
        self.history = {}

    def feed(self, event):
        stamp, user, source, host, port, route = event
        bucket = stamp // 10
        if self.bucket is not None and bucket < self.bucket:
            return []
        reports = self.advance(bucket)
        self.counts[user, source, route][host, port] += 1
        return reports

    def advance(self, bucket):
        if self.bucket == bucket:
            return []
        reports = []
        active = {}
        for (user, source, route), counts in self.counts.items():
            total = counts.total()
            if total < self.limits.connections and len(counts) < min(
                self.limits.ports, self.limits.addresses
            ):
                continue
            (host, port), peak = counts.most_common(1)[0]
            ports = Counter()
            addresses = Counter()
            for h, p in counts:
                ports[h] += 1
                try:
                    ip_address(h)
                except ValueError:
                    continue
                addresses[p] += 1
            signals = []
            if (
                peak >= self.limits.connections
                and peak / total >= self.limits.concentration
            ):
                signals.append(("tcp_flood", f"{host}:{port}", peak))
            signals.extend(
                ("port_scan", h, n) for h, n in ports.items() if n >= self.limits.ports
            )
            signals.extend(
                ("ip_scan", str(p), n)
                for p, n in addresses.items()
                if n >= self.limits.addresses
            )
            for kind, target, count in signals:
                key = user, source, route, kind, target
                previous, streak = self.history.get(key, (-2, 0))
                streak = streak + 1 if previous == self.bucket - 1 else 1
                active[key] = self.bucket, streak
                if streak == 3 or (streak > 3 and (streak - 3) % 60 == 0):
                    reports.append(
                        {
                            "user": user,
                            "source": source,
                            "route": route,
                            "detector": kind,
                            "target": target,
                            "count": count,
                            "sessions": total,
                            "windows": streak,
                            "window_end": (self.bucket + 1) * 10,
                        }
                    )
        self.history = active
        self.counts.clear()
        self.bucket = bucket
        return reports
