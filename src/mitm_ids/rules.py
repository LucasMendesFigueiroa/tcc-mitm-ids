"""C08 offline controls over symbolic events. No packet or network access."""
from dataclasses import dataclass
from .features import interval


@dataclass(frozen=True)
class Decision:
    alert: bool | None
    reason: str


def baseline(method, *, supported, ready=True, response=True,
             indicator=False, retransmitted=False):
    """Emulate conditional indicators, not Wireshark dissection."""
    if method not in {"B1", "B2"}:
        raise ValueError("method")
    if not supported or not ready:
        return Decision(None, "unavailable")
    if method == "B2" and not response:
        return Decision(None, "not_response")
    hit = indicator or (method == "B2" and retransmitted)
    return Decision(hit, "indicator" if hit else "conditional_absent")


def decide(e):
    if not e.ready or e.status in ("incomplete", "ambiguous", "unsupported", "truncated"):
        return Decision(None, "insufficient_history_or_fields")
    if e.target == "arp":
        if e.authorized or e.status in ("probe", "proxy"):
            return Decision(False, "exception")
        if e.repeated:
            return Decision(True, "repeated_conflict")
        if e.conflict:
            if e.mismatch or (e.response and e.status == "missing"):
                return Decision(True, "corroborated_conflict")
            if e.mismatch is None:
                return Decision(None, "missing_link_address")
        return Decision(False, "insufficient_signals")
    if e.target != "dns":
        raise ValueError("target")
    if e.response and e.source_incompatible:
        return Decision(True, "source_incompatible")
    if e.response and e.status == "different":
        return Decision(True, "different_from_first")
    return Decision(False, "unmatched_only" if e.status == "missing" else "no_difference")


def combine(events, *, end, covered, width=5000):
    """Positive evidence prevails. Absence requires observed coverage."""
    if width <= 0:
        raise ValueError("width")
    results = {"arp": False if covered else None, "dns": False if covered else None}
    for event in interval(events, 0, end):
        if event.ms < end - width:
            continue
        alert = decide(event).alert
        if alert is not False and results[event.target] is not True:
            results[event.target] = alert
    return results
