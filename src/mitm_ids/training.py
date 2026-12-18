"""C09 synthetic input contracts. No data loader, estimator, tuning or persistence."""
from dataclasses import dataclass
from itertools import groupby
from math import isfinite

TABULAR = ("logistic", "tree", "Random Forest", "XGBoost", "LightGBM")
TEMPORAL = ("LSTM", "1D-CNN")
ALLOWED = {"arp": {"A02", "A03", "A06", "A07", "A09"}, "dns": {"D03", "D04", "D05"}}


@dataclass(frozen=True)
class Row:
    uid: str
    group: str
    split: str
    protocol: str
    end_ms: int
    values: dict
    label: int


@dataclass(frozen=True)
class Sample:
    ids: tuple
    x: tuple
    target: int


@dataclass(frozen=True)
class Plan:
    columns: tuple
    train: tuple
    validation: tuple
    blocked: str | None
    threshold: float = 0.5  # Fixture constant, never a selected operating point.


def _samples(rows, columns, length):
    """All inputs have [steps, features] shape. Trees consume the single last row."""
    for _, grouped in groupby(rows, key=lambda r: r.group):
        past = []
        for row in grouped:
            if past and row.end_ms - past[-1].end_ms != 5000:
                past.clear()
            past.append(row)
            past = past[-length:]
            if len(past) == length:
                yield Sample(tuple(r.uid for r in past),
                             tuple(tuple(r.values[c] for c in columns) for r in past),
                             row.label)


def prepare(rows, protocol, *, origins_ms=None, common=False):
    """Check synthetic metadata first. Reserved rows contribute no labels or features.

    C05 isolation is a prerequisite outside this contract. No imputation on missing
    values in this fixture. Each group represents one isolated timeline.
    Supply group origins to sample a 5 s grid from dense eligible rows. Missing
    instants stay missing. common restricts tabular inputs to sequence endpoints.
    """
    if protocol not in ALLOWED:
        raise ValueError("unknown protocol")
    dev = {"train": [], "validation": []}
    seen, groups, times = set(), {}, set()
    columns = None
    for r in rows:
        if (r.protocol != protocol or not r.uid or not r.group or r.uid in seen
                or r.split not in ("train", "validation", "test", "external")
                or groups.setdefault(r.group, r.split) != r.split):
            raise ValueError("identity or split")
        seen.add(r.uid)
        if r.split not in dev:
            continue
        if type(r.end_ms) is not int or r.end_ms < 0 or (r.group, r.end_ms) in times:
            raise ValueError("invalid or duplicate instant")
        times.add((r.group, r.end_ms))
        if origins_ms is not None:
            origin = origins_ms.get(r.group)
            if type(origin) is not int or not 0 <= origin <= r.end_ms:
                raise ValueError("invalid group origin")
            if (r.end_ms - origin) % 5000:
                continue
        if not r.values or not set(r.values) <= ALLOWED[protocol]:
            raise ValueError("disallowed feature")
        schema = tuple(sorted(r.values))
        if columns is None:
            columns = schema
        if (columns != schema or r.label not in (0, 1)
                or any(type(v) not in (int, float) or not isfinite(v) for v in r.values.values())):
            raise ValueError("invalid schema, label or value")
        dev[r.split].append(r)
    for records in dev.values():
        if {r.label for r in records} != {0, 1}:
            raise ValueError("development split lacks a class")
        records.sort(key=lambda r: (r.group, r.end_ms))

    plans = {}
    for names, length in ((TEMPORAL, 10), (TABULAR, 1)):
        train, valid = (tuple(_samples(dev[k], columns, length)) for k in ("train", "validation"))
        if common and length == 1:
            seq = plans[TEMPORAL[0]]
            endpoints = {s.ids[-1] for split in (seq.train, seq.validation) for s in split}
            train, valid = (tuple(s for s in split if s.ids[-1] in endpoints)
                            for split in (train, valid))
        valid_support = all({s.target for s in split} == {0, 1} for split in (train, valid))
        reason = None if valid_support else "missing contiguous sequences or classes"
        for name in names:
            plans[name] = Plan(columns, train, valid, reason)
    return plans
