"""C10 fixture: logical clock over synthetic C07 events in one scope."""
from collections import deque
from dataclasses import dataclass

from .features import Event, Window, window
from .rules import combine
from .state import Scope

_COMMON = {"paired", "ambiguous", "missing", "incomplete"}
_STATES = {
    "arp": _COMMON | {"probe", "proxy", "announcement", "request", "spontaneous"},
    "dns": _COMMON | {"query", "truncated", "unsupported", "same", "different"},
}


@dataclass(frozen=True)
class Closing:
    scope: Scope
    end: int
    count: int
    window: Window
    alerts: dict


@dataclass(frozen=True)
class Run:
    rows: tuple[Closing, ...]
    received: int
    tail_ms: int
    tail_events: int


def replay(events, *, scope, start, stop, schema="symbolic-v1", covered=True, capacity=4096):
    """Consume one ordered iterator. Times in ms, session [start, stop).

    Coverage is a session-wide fixture assumption. Incomplete coverage disables
    both controls. Keep only 60 s of already computed events, fail on overflow.
    Output rows are materialized for comparison with the small batch oracle.
    """
    if (schema != "symbolic-v1" or not isinstance(scope, Scope) or type(covered) is not bool
            or any(type(x) is not int for x in (start, stop, capacity))
            or not 0 <= start < stop or capacity < 1):
        raise ValueError("invalid fixture setup")
    history = deque()
    rows = []
    previous = last_close = start
    end = start + 5000
    received = tail_events = 0

    def close_until(now):
        nonlocal end, last_close, tail_events
        while end <= now:
            while history and history[0].ms < end - 60000:
                history.popleft()
            features = window(history, end, start=start, covered=covered)
            alerts = (combine(history, end=end, covered=True)
                      if covered and end - start >= 62000 else {"arp": None, "dns": None})
            count = sum(e.ms >= end - 5000 for e in history)
            rows.append(Closing(scope, end, count, features, alerts))
            tail_events = 0
            last_close = end
            end += 1000

    for event in events:
        if (type(event) is not Event or event.scope != scope or type(event.ms) is not int
                or not previous <= event.ms < stop or event.target not in ("arp", "dns")
                or not isinstance(event.status, str) or event.status not in _STATES[event.target]
                or type(event.ready) is not bool or type(event.response) is not bool):
            raise ValueError("incompatible event, scope or time")
        # The closing at t precedes all records stamped t. Never reorder ties.
        close_until(event.ms)
        if len(history) >= capacity:
            raise OverflowError("fixture history capacity exceeded")
        history.append(event)
        previous = event.ms
        received += 1
        tail_events += 1
    close_until(stop)
    return Run(tuple(rows), received, stop - last_close, tail_events)
