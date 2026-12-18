"""C11 hand-checkable binary counts and single-episode diagnostics on fixtures."""


def _unique(pairs, allowed):
    result = {}
    for key, value in pairs:
        if key is None or key in result or value not in allowed:
            raise ValueError("invalid key, duplicate or value")
        result[key] = value
    return result


def _ratio(num, den):
    return num / den if den else None


def evaluate(reference, predictions):
    """One population, method, reference type and protocol per call.

    All keys must match. None as prediction means explicit abstention.
    Coverage and abstention use only units eligible under the reference.
    """
    truth = _unique(reference, (0, 1, -1, None))
    predicted = _unique(predictions, (0, 1, None))
    if truth.keys() != predicted.keys():
        raise ValueError("unmatched keys")
    counts = dict.fromkeys(("tp", "fp", "tn", "fn", "unknown", "abstained", "transition"), 0)
    for key, actual in truth.items():
        guess = predicted[key]
        if actual is None:
            bucket = "unknown"
        elif actual == -1:
            bucket = "transition"
        elif guess is None:
            bucket = "abstained"
        elif actual:
            bucket = "tp" if guess else "fn"
        else:
            bucket = "fp" if guess else "tn"
        counts[bucket] += 1
    tp, fp, tn, fn = (counts[k] for k in ("tp", "fp", "tn", "fn"))
    n = tp + fp + tn + fn
    return dict(counts, total=len(truth), scored=n, coverage=_ratio(n, n + counts["abstained"]),
                both_classes=bool((tp + fn) and (fp + tn)), precision=_ratio(tp, tp + fp),
                recall=_ratio(tp, tp + fn), fpr=_ratio(fp, fp + tn),
                f1=_ratio(2 * tp, 2 * tp + fp + fn))


def paired(reference, rules, models):
    """One protocol and one population. Agreement is relative to the supplied reference."""
    truth = _unique(reference, (0, 1, -1, None))
    rule = _unique(rules, (0, 1, None))
    model = _unique(models, (0, 1, None))
    if not truth.keys() == rule.keys() == model.keys():
        raise ValueError("unmatched keys")
    keys = ("total", "common", "rule_only", "model_only", "neither",
            "both_match", "rule_match", "model_match", "neither_match",
            "rule_only_match", "model_only_match")
    classes = {k: dict.fromkeys(keys, 0) for k in (0, 1)}
    out = dict(unknown=0, transition=0, classes=classes)
    for uid, actual in truth.items():
        if actual in (None, -1):
            out["unknown" if actual is None else "transition"] += 1
            continue
        row = classes[actual]
        row["total"] += 1
        r, m = rule[uid], model[uid]
        if r is None and m is None:
            row["neither"] += 1
        elif r is None or m is None:
            key = "model_only" if r is None else "rule_only"
            row[key] += 1
            row[key + "_match"] += int(actual in (r, m))
        else:
            row["common"] += 1
            name = (("neither_match", "model_match"), ("rule_match", "both_match"))
            row[name[r == actual][m == actual]] += 1
    for row in classes.values():
        row["coverage"] = _ratio(row["common"], row["total"])
        for method in ("rule", "model"):
            row[method + "_only_rate"] = _ratio(row[method + "_only_match"], row[method + "_only"])
            matches = row["both_match"] + row[method + "_match"]
            row[method + "_common_rate"] = _ratio(matches, row["common"])
    out["both_classes"] = all(row["common"] > 0 for row in classes.values())
    return out


def episode(start, end, alerts):
    """Relative times, continuous observation, half-open periods. No double counting."""
    if start >= end:
        raise ValueError("empty episode")
    seen = set()
    prior = covered = 0
    first = None
    cursor = start
    for lo, hi in sorted(alerts):
        if lo >= hi or (lo, hi) in seen:
            raise ValueError("empty or duplicate alert")
        seen.add((lo, hi))
        if hi <= start or lo >= end:
            continue
        if lo < start:
            prior += 1
        elif first is None:
            first = lo
        covered += max(0, min(end, hi) - max(cursor, lo))
        cursor = max(cursor, hi)
    return dict(prior=prior, delay=None if first is None else first-start,
                censored=first is None, fraction=covered / (end-start))
