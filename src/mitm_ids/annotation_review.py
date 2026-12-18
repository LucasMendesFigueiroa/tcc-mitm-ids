"""Aggregate-only agreement with the AWID3 public Website_spoofing display filter."""
from collections import Counter
import csv
import io
import json
import re
from .audit import published
from .boundaries import PARTS, ROOT
from .sources import manifest, verified

URL = "https://icsdweb.aegean.gr/awid/awid3"
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
FIELDS = ("frame.number", "wlan.sa", "wlan.da", "arp.opcode", "dns.flags.response", "label")


def selection(frame, src, dst, participants):
    if not 16410 <= frame <= 2668583:
        return "fora"
    if src in participants or dst in participants:
        return "dentro"
    if MAC.fullmatch(src) and MAC.fullmatch(dst):
        return "fora"
    return "incerto"


def review(participants, cases=None):
    if len(participants) != 4 or not all(MAC.fullmatch(x) for x in participants):
        raise ValueError("unexpected public filter")
    groups = {name: Counter() for name in ("todos", "arp", "dns")}
    items = [e for e in manifest() if e["perfil"] == "AC"]
    if tuple(e["id"] for e in items) != PARTS:
        raise ValueError("input list")
    last = 0
    for item in items:
        with verified(item) as f, io.TextIOWrapper(f, encoding="latin1", newline="") as text:
            reader = csv.reader(text, strict=True)
            h = [v.strip().lower() for v in next(reader)]
            if len(h) != 254 or any(h.count(k) != 1 for k in FIELDS):
                raise ValueError("schema")
            idx = [h.index(k) for k in FIELDS]
            for row in reader:
                if len(row) != 254:
                    raise ValueError("width")
                n, src, dst, op, qr, raw = (row[j].strip().lower() for j in idx)
                if not n.isdecimal() or not last < int(n) <= 2668583:
                    raise ValueError("frame order")
                last = int(n)
                outcome = selection(last, src, dst, participants)
                key = published(raw, "AC") + "_" + outcome
                groups["todos"][key] += 1
                if (cases is not None and (op == "2" or qr == "1") and
                        key not in ("normal_fora", "cenario_dentro")):
                    cases.append((item["id"], n, "1", "arp" if op == "2" else "dns",
                                  published(raw, "AC"), outcome, "pendente"))
                if op == "2":
                    groups["arp"][key] += 1
                if qr == "1":
                    groups["dns"][key] += 1
        print(item["id"], "OK", flush=True)
    for name, normal, scenario in (("todos", 2263446, 405121), ("arp", 134, 314051), ("dns", 2093, 2606)):
        for label, total in (("normal", normal), ("cenario", scenario)):
            if sum(groups[name][label+"_"+v] for v in ("fora","dentro","incerto")) != total:
                raise ValueError("margins")
    return dict(fonte=URL, data="2026-12-17", filtro="Website_spoofing", quadros=[16410,2668583],
                participantes=4, grupos=groups)


if __name__ == "__main__":
    import sys
    cases = []
    result = review(set(json.load(sys.stdin)), cases)
    print(result["grupos"])
    path = ROOT/"reports/revisao-rotulos-012.json"
    if path.exists():
        if json.loads(path.read_text(encoding="utf8")) != result:
            raise ValueError("different result")
    else:
        with path.open("x", encoding="utf8") as f:
            json.dump(result, f, indent=2)
    counts = Counter((r[3], r[4], r[5]) for r in cases)
    if counts != Counter({("arp","normal","dentro"): 23, ("dns","normal","dentro"): 262,
                          ("dns","normal","incerto"): 2}):
        raise ValueError("unexpected review scope")
    directory = ROOT / "results/revisao-012"
    directory.mkdir(exist_ok=False)
    with (directory/"pendentes.csv").open("x", encoding="utf8", newline="") as f:
        w = csv.writer(f)
        w.writerow(("fonte","frame_declarado","mensagem","alvo","classe_publicada","filtro","revisao"))
        w.writerows(cases)

