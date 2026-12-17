"""C07. Causal reference calculations for small, symbolic C06 fixtures only."""
from collections import defaultdict
from dataclasses import dataclass
from statistics import mean, median, stdev

from .state import Scope, State


@dataclass(frozen=True)
class Event:
    scope: Scope
    ms: int
    target: str
    response: bool
    status: str
    ready: bool
    claim: tuple = ()
    conflict: bool = False
    repeated: bool = False
    authorized: bool = False
    mismatch: bool | None = None
    latency: int | None = None
    source_incompatible: bool = False


def observe(scope, messages, *, start):
    """Each fixture represents exactly one continuously covered scope."""
    state = State(scope)
    state.tick(start)
    for ms, target, fields in messages:
        if target == "arp":
            sa = fields.get("sa")
            t = state.arp(ms, **{k: v for k, v in fields.items() if k != "sa"})
            valid = t.status not in {"probe", "proxy", "incomplete"}
            claim = (fields["spa"], fields["sha"]) if valid else ()
            yield Event(scope, ms, target, fields["op"] == 2, t.status, t.history_ready,
                        claim, t.change == "conflict", t.repeated_conflict,
                        fields.get("authorized", False), None if not sa else sa != fields["sha"])
        elif target == "dns":
            t = state.dns(ms, **fields)
            yield Event(scope, ms, target, fields.get("response", False), t.status,
                        t.history_ready, latency=t.latency)
        else:
            raise ValueError("target")


@dataclass
class Window:
    values: dict
    reasons: dict
    support: dict


def window_count(duration, width=5000, step=1000):
    if duration < 0 or width <= 0 or step <= 0:
        raise ValueError("invalid interval")
    return max(0, (duration - width) // step + 1)


def interval(events, start, end):
    scope = None
    previous = start
    for e in events:
        if e.ms >= end:
            continue
        if e.ms < previous or (scope is not None and scope != e.scope):
            raise ValueError("time or scope")
        previous, scope = e.ms, e.scope
        yield e


def window(events, end, *, start, width=5000, covered=True):
    """Closed at end, excluding that instant. Input times are availability times."""
    if not 0 < width <= 60000 or end < start:
        raise ValueError("invalid window")
    history = [e for e in interval(events, start, end) if e.ms >= end - 60000]
    current = [e for e in history if e.ms >= end - width]
    values, reasons, support = {}, {}, {}
    if not covered or end - start < 62000 or any(not e.ready for e in current):
        reason = "warmup" if end - start < 62000 else "coverage"
        ids = ("A02", "A03", "A06", "A07", "A09", "D03", "D04", "D05")
        return Window(dict.fromkeys(ids), dict.fromkeys(ids, reason), {})

    def ratio(name, numerator, denominator):
        support[name] = numerator, denominator
        values[name] = numerator / denominator if denominator else None
        if not denominator:
            reasons[name] = "denominator"

    arp = [e for e in current if e.target == "arp" and e.status != "incomplete"]
    replies = [e for e in arp if e.response]
    ratio("A02", len(replies), 1 + len(arp) - len(replies))
    ordinary = [e for e in replies if e.status in ("paired", "missing")]
    ratio("A03", sum(e.status == "missing" for e in ordinary), len(ordinary))
    claims, times = defaultdict(set), defaultdict(list)
    for e in history:
        if e.target == "arp" and e.claim:
            ip, mac = e.claim
            claims[ip].add(mac)
            if e.response:
                times[e.claim].append(e.ms)
    values["A06"] = max(map(len, claims.values()), default=None)
    if not claims:
        reasons["A06"] = "no_claims"
    values["A07"] = sum(len(macs) >= 2 for macs in claims.values())
    # Dict insertion order breaks count ties by earliest observed reply.
    series = max(times.values(), key=len, default=[])
    gaps = [b - a for a, b in zip(series, series[1:])]
    values["A09"] = None
    if len(gaps) >= 3 and mean(gaps) > 0:
        values["A09"] = stdev(gaps) / mean(gaps)
    else:
        reasons["A09"] = "intervals"

    dns = [e for e in current if e.target == "dns" and e.response
           and e.status in ("paired", "same", "different")]
    ratio("D03", sum(e.status != "paired" for e in dns), len(dns))
    ratio("D04", sum(e.status == "different" for e in dns), len(dns))
    lat = [e.latency for e in history if e.target == "dns" and e.latency is not None]
    recent = [e.latency for e in dns if e.latency is not None]
    values["D05"] = None
    if recent and median(lat) > 0:
        ratio("D05", min(recent), median(lat))
    else:
        reasons["D05"] = "missing_or_zero_latency"
    return Window(values, reasons, support)
