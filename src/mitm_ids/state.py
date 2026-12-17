"""C06 synthetic, single-view state. No capture input, scoring or traffic."""
from dataclasses import dataclass, field
from collections import Counter
import json


@dataclass(frozen=True)
class Scope:
    partition: str
    session: str
    domain: str
    view: str


@dataclass(frozen=True)
class Entry:
    kind: str
    key: tuple
    number: int
    until: int
    value: tuple = ()

    @property
    def size(self):
        return len(json.dumps(vars(self), separators=(",", ":")).encode())


@dataclass
class Transition:
    number: int
    before: int
    status: str = "tick"
    after: int = 0
    size: int = 0
    expired: tuple = ()
    dropped: list = field(default_factory=list)
    previous: tuple = ()
    last_claim: tuple = ()
    latency: int | None = None
    repeated_conflict: bool = False
    candidates: tuple = ()
    related: tuple = ()
    change: str = ""
    warming: bool = False
    degraded: bool = False

    @property
    def history_ready(self):
        return not self.warming and not self.degraded

    @property
    def abstain(self):
        # Refers to the requested correlation, never to authenticity.
        return self.degraded or self.status in {
            "missing", "ambiguous", "incomplete", "truncated", "unsupported"
        }


def symbol(value):
    return isinstance(value, str) and 0 < len(value) <= 255 and value.isascii()


def endpoint(value):
    return (isinstance(value, tuple) and len(value) == 2 and symbol(value[0])
            and type(value[1]) is int and 0 < value[1] <= 65535)


class State:
    """One instance per immutable scope. Milliseconds, exclusive expiry.

    Limits apply to retained entries and their serialized payload size, not RSS.
    The caller consumes transitions. No unbounded trace is kept here.
    """
    def __init__(self, scope, *, max_entries=256, max_bytes=65536,
                 timeout=2000, horizon=60000):
        if (not isinstance(scope, Scope) or not all(map(symbol, vars(scope).values()))
                or any(type(k) is not int or k < 1
                       for k in (max_entries, max_bytes, timeout, horizon))):
            raise ValueError("invalid scope or limits")
        self._scope = scope
        self.max_entries, self.max_bytes = max_entries, max_bytes
        self.timeout, self.horizon = timeout, horizon
        self._rows = []
        self._time = self._number = self._recover = 0
        self._start = None
        self.expirations = Counter()
        self.losses = Counter()

    @property
    def scope(self):
        return self._scope

    def _begin(self, now):
        if type(now) is not int or now < self._time:
            raise ValueError("nonmonotonic time")
        if self._start is None:
            self._start = now
        self._time = now
        self._number += 1
        t = Transition(self._number, len(self._rows))
        t.expired = tuple(e.kind for e in self._rows if e.until <= now)
        self.expirations.update(t.expired)
        self._rows = [e for e in self._rows if e.until > now]
        t.warming = now - self._start < max(self.horizon, self.timeout)
        return t

    def _finish(self, t, *new):
        size = sum(e.size for e in self._rows)
        for entry in new:
            cost = entry.size
            if cost > self.max_bytes:
                t.dropped.append((entry.number, entry.kind, "oversize"))
                continue
            while len(self._rows) >= self.max_entries or size + cost > self.max_bytes:
                reason = "entries" if len(self._rows) >= self.max_entries else "bytes"
                old = self._rows.pop(0)
                t.dropped.append((old.number, old.kind, reason))
                size -= old.size
            self._rows.append(entry)
            size += cost
        if t.dropped:
            self.losses.update(reason for _, _, reason in t.dropped)
            self._recover = self._time + max(self.horizon, self.timeout)
        t.degraded = self._time < self._recover
        t.after, t.size = len(self._rows), size
        return t

    def tick(self, now):
        return self._finish(self._begin(now))

    def _match(self, t, kind, key):
        hits = [e for e in self._rows if e.kind == kind and e.key == key]
        t.candidates = tuple(e.number for e in hits)
        if len(hits) == 1:
            t.status = "paired"
            return hits[0]
        t.status = "ambiguous" if hits else "missing"
        return None

    def arp(self, now, *, op, spa, sha, tpa, tha=None, broadcast=False,
            authorized=False, proxy=False):
        """Symbol '0' denotes unspecified SPA. Exceptions come from the fixture."""
        t = self._begin(now)
        if (op not in (1, 2) or not all(map(symbol, (spa, sha, tpa)))
                or (op == 2 and not symbol(tha)) or tpa == "0" or sha == "0"):
            t.status = "incomplete"
            return self._finish(t)
        if spa == "0":
            t.status = "probe" if op == 1 and broadcast else "incomplete"
            return self._finish(t)
        claims = [e for e in self._rows if e.kind == "claim" and e.key == (spa,)]
        t.previous = tuple(dict.fromkeys(e.value[0] for e in claims))
        if claims:
            last = claims[-1]
            t.last_claim = (last.value[0], last.until - self.horizon, last.number)
        if proxy:
            t.status = "proxy"
            return self._finish(t)
        if authorized:
            t.change = "authorized"
        elif t.last_claim and sha != t.last_claim[0]:
            t.change = "conflict"
        elif len(t.previous) > 1:
            # A documented reassignment interrupts the earlier conflict.
            for prior in reversed(claims):
                if prior.value[1] == "authorized":
                    break
                if prior.value == (sha, "conflict"):
                    t.repeated_conflict = True
                    break
        new = [Entry("claim", (spa,), t.number, now + self.horizon, (sha, t.change))]
        if op == 1 and spa == tpa and broadcast:
            t.status = "announcement"
        elif op == 1:
            t.status = "request"
            new.append(Entry("request", (sha, tpa, spa), t.number, now + self.timeout))
        elif spa == tpa:
            t.status = "spontaneous"
        else:
            self._match(t, "request", (tha, spa, tpa))
        return self._finish(t, *new)

    def dns(self, now, *, src, dst, ident, question, response=False,
            transport="udp", connection=None, opcode=0, qtype="A", qclass="IN",
            answers=None, truncated=False):
        """Single ASCII question. Compare only complete, successful direct A/IN sets.

        A symbol represents one address. No interpretation of wire bytes or CNAME.
        """
        t = self._begin(now)
        if (not endpoint(src) or not endpoint(dst) or type(ident) is not int
                or not 0 <= ident <= 65535 or type(opcode) is not int
                or not 0 <= opcode <= 15 or not all(map(symbol, (question, qtype, qclass)))
                or not all(question.removesuffix(".").split("."))
                or transport not in ("udp", "tcp")
                or (transport == "tcp" and not symbol(connection))
                or (transport == "udp" and connection is not None)):
            t.status = "incomplete"
            return self._finish(t)
        client, server = (dst, src) if response else (src, dst)
        context = (client[0], server[0], server[1], opcode,
                   question.removesuffix(".").lower(), qtype, qclass)
        key = (context, client[1], transport, connection, ident)
        if not response:
            t.status = "query"
            if transport == "tcp":
                # A possible link to UDP, never identity or proof of causality.
                t.related = tuple(dict.fromkeys(e.value[0] for e in self._rows
                                                if e.kind == "tc" and e.key == context))
            return self._finish(t, Entry("query", key, t.number, now + self.timeout))
        query = self._match(t, "query", key)
        if query is None:
            return self._finish(t)
        if truncated:
            t.status = "truncated"
            if transport == "udp":
                return self._finish(t, Entry("tc", context, t.number, query.until,
                                             (query.number,)))
            return self._finish(t)
        if (qtype, qclass, opcode) != ("A", "IN", 0):
            t.status = "unsupported"
            return self._finish(t)
        if not isinstance(answers, tuple) or not answers or not all(map(symbol, answers)):
            t.status = "incomplete"
            return self._finish(t)
        canonical = tuple(sorted(set(answers)))
        prior = [e for e in self._rows if e.kind == "answer" and e.key == (query.number,)]
        if prior:
            t.previous = prior[-1].value
            # M04 uses the first complete set for this query generation.
            t.status = "same" if prior[0].value == canonical else "different"
        else:
            t.latency = now - (query.until - self.timeout)
        return self._finish(t, Entry("answer", (query.number,), t.number,
                                     query.until, canonical))
