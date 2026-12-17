"""Regressão das evidências agregadas da execução 001. Não reabre bases."""
import csv
import gzip
import json
from collections import Counter
from pathlib import Path

from .sources import manifest


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def table(path):
    with path.open(encoding="utf8", newline="") as f:
        yield from csv.DictReader(f)


def verify(base=Path("results")):
    c2, c3, c4 = (base / d for d in ("C02-001", "C03-001", "C04-001"))
    sources = manifest()
    ids = [s["id"] for s in sources]
    rows = list(table(c2 / "matriz.csv"))
    mapping = list(table(c3 / "reconciliacao.csv"))
    check([r["id"] for r in rows] == [r["fonte"] for r in mapping] == ids, "lista")
    last, observed, totals, dispositions = Counter(), Counter(), Counter(), Counter()
    with gzip.open(c3 / "destinos.csv.gz", "rt", newline="") as f:
        for row in csv.DictReader(f):
            sid = row["fonte"]
            start, end = int(row["inicio"]), int(row["fim"])
            check(sid in ids and last[sid] + 1 == start <= end, "intervalo")
            last[sid] = end
            dispositions[sid, row["destino"].removesuffix("_retry")] += end - start + 1
    previous = {}
    with gzip.open(c3 / "eventos.csv.gz", "rt", newline="") as f:
        for event in csv.DictReader(f):
            sid = event["fonte"]
            key = int(event["ordinal"]), int(event["mensagem"])
            check(previous.get(sid, (0, 0)) < key and key[0] <= last[sid], "chave")
            check(all(0 < int(n) <= key[0] for n in event["origens"].split("|")), "origens")
            previous[sid] = key
            observed[sid, event["alvo"]] += 1
    for entry, row, mapped in zip(sources, rows, mapping, strict=True):
        sid = entry["id"]
        result = json.loads((c2 / (sid + ".json")).read_text(encoding="utf8"))
        check(result["erro_estrutural"] is None, "estrutura")
        original, = result["interfaces"]
        n = int(row["n"])
        check(last[sid] == original["n"] == n == int(mapped["n"]), "cardinalidade")
        check(n == int(row["validos"]) + int(row["rejeitados"]) ==
              int(mapped["com_evento"]) + int(mapped["sem_evento"]), "denominador")
        if entry["caminho"].endswith(".pcap"):
            for reason, count in original["erros"].items():
                check(dispositions[sid, reason] == count, "motivo")
        for protocol in ("arp", "dns"):
            check(observed[sid, protocol] == int(mapped[protocol]) ==
                  int(row[protocol + "_registros"]), "mensagens_reais")
        totals[entry["caminho"].split(".")[-1]] += n
        totals["rejeitados"] += int(row["rejeitados"])
    check(totals == {"pcap": 2865062, "csv": 2722113, "rejeitados": 475}, "totais")
    reference = list(table(c4 / "referencia.csv"))
    check(len(reference) == 2 * len(sources), "referencia")
    for r in reference:
        total = sum(int(r[k]) for k in ("normal_nulo", "cenario_nulo", "sem_rotulo_nulo"))
        check(total == int(r["total"]) == observed[r["id"], r["alvo"]], "nulos")
        check(int(r["referencia_0"]) == int(r["referencia_1"]) == 0, "rotulos_fortes")
    audit = {r["id"]: r for r in table(c4 / "contingencias.csv")}
    check(len(audit) == 57, "56_csv_e_ac_total")
    ac = audit["AC_total"]
    for k in ac:
        if k != "id":
            check(int(ac[k]) == sum(int(audit[f"A-{i:02}"][k]) for i in range(54)), "AC")
    check([int(ac[k]) for k in ("normal_arp", "normal_qr_sem_arp", "normal_demais",
                                 "cenario_arp", "cenario_qr_sem_arp", "cenario_demais")]
          == [368, 6843, 2256235, 314114, 4938, 86069], "referencia_awid")
    a, d = audit["W-ARP-C"], audit["W-DNS-C"]
    check(int(a["cenario_arp"]) == int(a["cenario"]) == 965 and int(a["normal_arp"]) == 0,
          "coincidencia_arp")
    check(int(d["cenario_qr_1"]) == int(d["cenario"]) == 628 and int(d["normal_qr_1"]) == 0,
          "coincidencia_dns")
    check(int(d["normal_arp"]) == 913 and int(d["normal_qr_0"]) == 647, "componente_arp")
    checks = json.loads((c4 / "conferencia.json").read_text(encoding="utf8"))
    for sid, expected in (("W-ARP-C", (424, 8152, 174)), ("W-DNS-C", (367, 7058, 29))):
        result = checks["tempos"][sid]
        check((result["amplitude_s"], result["normais_internos"], result["segundos_mistos"])
              == expected, "tempos")
    check(checks["observacoes_sem_referencia"] == observed.total() == 333257, "eventos")
    print("OK", len(sources), "fontes", last.total(), "registros", observed.total(), "observacoes")


if __name__ == "__main__":
    verify()
