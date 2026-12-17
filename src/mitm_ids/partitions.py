"""C05. Validate an explicit synthetic plan, never assign or open captures."""
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from itertools import combinations


@dataclass(frozen=True)
class Group:
    name: str
    destination: str
    start: int
    end: int
    hashes: tuple[str, ...]
    sessions: tuple[str, ...]
    episodes: tuple[str, ...]
    observations: tuple[str, ...]


@dataclass(frozen=True)
class Vector:
    group: str
    end: int
    extra_history: int = 0


def audit_plan(groups, sequences, *, horizon=60, timeout=2, step=5):
    """Intervals are half-open, in seconds on each group's own timeline.

    Components sharing any provenance key must be joined before validation.
    A sequence must stay within one component, even within one destination.
    """
    groups = tuple(groups)
    sequences = tuple(tuple(seq) for seq in sequences)
    if not groups or any(type(k) is not int or k <= 0 for k in (horizon, timeout, step)):
        raise ValueError("empty plan or invalid timing")
    index, seen, by_dest = {}, set(), {}
    for g in groups:
        if (not g.name or g.name in index or g.destination not in
                {"train", "validation", "test", "external"} or
                type(g.start) is not int or type(g.end) is not int or g.start >= g.end):
            raise ValueError("invalid group")
        index[g.name] = g
        for key in ("hashes", "sessions", "episodes", "observations"):
            values = getattr(g, key)
            if not isinstance(values, tuple) or not values:
                raise ValueError("missing " + key)
            for value in values:
                if not isinstance(value, str) or not value.strip() or (key, value) in seen:
                    raise ValueError("duplicate or invalid " + key)
                if key == "hashes" and not re.fullmatch("[a-f0-9]{64}", value):
                    raise ValueError("invalid hashes")
                seen.add((key, value))
        names, raw = by_dest.setdefault(g.destination, (set(), set()))
        names.add(g.name)
        raw.update(g.observations)

    ranges = []
    for seq in sequences:
        if not seq or seq[0].group not in index:
            raise ValueError("missing group")
        group = index[seq[0].group]
        start = group.end
        for i, v in enumerate(seq):
            if v.group != group.name:
                raise ValueError("mixed groups or partitions")
            if (type(v.end) is not int or type(v.extra_history) is not int or
                    v.extra_history < 0 or (i and v.end - seq[i - 1].end != step)):
                raise ValueError("gap or invalid timing")
            start = min(start, v.end - horizon - timeout - v.extra_history)
            if start < group.start or v.end > group.end:
                raise ValueError("dependency crosses boundary")
        ranges.append((group.name, start, seq[-1].end))

    overlap = {a + "/" + b: tuple(len(x & y) for x, y in zip(by_dest[a], by_dest[b]))
               for a, b in combinations(by_dest, 2)}
    support = {dest: (len(names), len(raw), sum(k in names for k, _, _ in ranges))
               for dest, (names, raw) in by_dest.items()}
    payload = {"version": 1, "groups": [asdict(g) for g in groups],
               "sequences": [[asdict(v) for v in seq] for seq in sequences],
               "timing": (horizon, timeout, step)}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return dict(ranges=ranges, overlap=overlap, support=support,
                sha256=hashlib.sha256(encoded).hexdigest())
