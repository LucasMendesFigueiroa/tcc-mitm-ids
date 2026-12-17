"""C04 / EXP-001. Anotação de cenário, indicador e referência são variáveis distintas."""
import csv
import gzip
import json
from collections import Counter
from io import TextIOWrapper
from pathlib import Path
from .capture import Invalid
from .events import epoch, rows_csv
from .measure import write_csv
from .sources import manifest, verified


def adjudicate(evidence):
    """Somente registros externos válidos no instante e vinculados à mensagem."""
    if not evidence or not all(evidence.get(k) is True for k in
                               ("independente", "vigente", "vinculo_inequivoco")):
        return None
    return {"legitimo": 0, "falsificado": 1}.get(evidence.get("parecer"))


def targets(arp=None, dns=None):
    return adjudicate(arp), adjudicate(dns)


def temporal(records):
    times = [t for t, positive in records if positive and t is not None]
    if not times or any(t is None for t, _ in records):
        raise Invalid("tempo_incompleto")
    lo, hi = min(times), max(times)
    normals = [t for t, positive in records if not positive]
    return dict(amplitude_s=(hi-lo)/10**9,
                normais_internos=sum(lo < t < hi for t in normals),
                segundos_mistos=len({t // 10**9 for t in times} & {t // 10**9 for t in normals}))


def published(label, profile):
    cleaned = label.lower().replace("_", "").replace(" ", "").replace("-", "")
    if cleaned == "normal":
        return "normal"
    if cleaned == {"AC": "websitespoofing", "AWC": "arpspoofing", "DWC": "dnsspoofing"}[profile]:
        return "cenario"
    raise Invalid("rotulo_nao_mapeado")


def control(c, label, arp, qr):
    c[label] += 1
    c[label + ("_arp" if arp else "_sem_arp")] += 1
    if arp:
        c[label + "_oper_" + (arp if arp in ("1", "2") else "outro")] += 1
    if qr:
        c[label + "_qr"] += 1
        c[label + "_qr_" + (qr if qr in ("1", "0") else "incerto")] += 1
    if not arp:
        c[label + ("_qr_sem_arp" if qr else "_demais")] += 1
    if arp and qr:
        c[label + "_ambos"] += 1


def audit_csv(stream, item, expected, events, sample, frames):
    sid, profile = item["id"], item["perfil"]
    counts, times = Counter(), []
    width = 254 if profile == "AC" else 154
    for n, row in rows_csv(stream, width):
        if row is None:
            raise Invalid("linha_rejeitada")
        number, stamp, arp, qr, raw = row
        label = published(raw, profile)
        control(counts, label, arp, qr)
        counts["n"] += 1
        if profile != "AC":
            times.append((epoch(stamp), label == "cenario"))
        else:
            if not number.isdecimal() or not 1 <= int(number) < len(frames):
                raise Invalid("frame_fora_faixa")
            if frames[int(number)]:
                counts["frame_repetido"] += 1
            frames[int(number)] = 1
        for kind, value in (("arp", arp), ("dns", qr)):
            if not value:
                continue
            event = next(events, None)
            if not event or (event["fonte"], event["ordinal"], event["alvo"]) != (sid, str(n), kind):
                raise Invalid("origem_c03_divergente")
            scalar = value if value in (("1", "2") if kind == "arp" else ("0", "1")) else ""
            if event["op_ou_qr"] != scalar:
                raise Invalid("campo_c03_divergente")
            sample.setdefault((profile, kind, label, scalar), {
                "id": sid, "linha": n, "alvo": kind, "op_ou_qr": scalar or "ND",
                "classe_publicada": label, "referencia": None,
                "motivo": "sem_ancora_independente"})
    if counts["n"] != int(expected["n"]):
        raise Invalid("total_c03_divergente")
    for label in ("normal", "cenario"):
        if counts[label] != sum(counts[label + k] for k in ("_arp", "_qr_sem_arp", "_demais")):
            raise Invalid("particao_inconsistente")
    return counts, temporal(times) if times else None


def run(directory, previous):
    directory.mkdir(parents=True, exist_ok=False)
    with (previous / "reconciliacao.csv").open(encoding="utf8") as f:
        expected = {r["fonte"]: r for r in csv.DictReader(f)}
    entries = manifest()
    frames = bytearray(int(expected["A-PC"]["n"]) + 1)
    sample, counts, temporal_rows, agreement = {}, {}, {}, []
    awid = Counter()
    with gzip.open(previous / "eventos.csv.gz", "rt", encoding="utf8", newline="") as f:
        events = iter(csv.DictReader(f))
        for item in entries:
            sid, profile = item["id"], item["perfil"]
            summary = expected[sid]
            with verified(item) as stream:
                if profile in ("AC", "AWC", "DWC"):
                    with TextIOWrapper(stream, encoding="latin1", newline="") as text:
                        c, timing = audit_csv(text, item, summary, events, sample, frames)
                    counts[sid] = c
                    if timing:
                        temporal_rows[sid] = timing
                    else:
                        awid.update(c)
                    for kind in ("arp", "dns"):
                        key = "_arp" if kind == "arp" else "_qr"
                        total = c["normal"+key] + c["cenario"+key]
                        if total != int(summary[kind]):
                            raise Invalid("indicadores_c03")
                        agreement.append(dict(id=sid, alvo=kind, normal_nulo=c["normal"+key],
                                              cenario_nulo=c["cenario"+key], sem_rotulo_nulo=0,
                                              referencia_0=0, referencia_1=0, total=total))
                else:
                    messages = Counter()
                    for _ in range(int(summary["arp"]) + int(summary["dns"])):
                        event = next(events, None)
                        if not event or event["fonte"] != sid:
                            raise Invalid("evento_pcap_divergente")
                        messages[event["alvo"]] += 1
                    for kind in ("arp", "dns"):
                        if messages[kind] != int(summary[kind]):
                            raise Invalid("contagem_pcap_divergente")
                        agreement.append(dict(id=sid, alvo=kind, normal_nulo=0, cenario_nulo=0,
                                              sem_rotulo_nulo=messages[kind], referencia_0=0,
                                              referencia_1=0, total=messages[kind]))
            print(sid, "ok", flush=True)
        if next(events, None) is not None:
            raise Invalid("eventos_excedentes")
    counts["AC_total"] = awid
    metrics = sorted(set().union(*(c.keys() for c in counts.values())))
    table = [dict(id=sid, **{k: c[k] for k in metrics}) for sid, c in counts.items()]
    write_csv(directory / "contingencias.csv", table)
    write_csv(directory / "referencia.csv", agreement)
    write_csv(directory / "amostra.csv", list(sample.values()))
    checks = {
        "AWID3": {k: awid[k] for k in ("normal_arp", "normal_qr_sem_arp", "normal_demais",
                    "cenario_arp", "cenario_qr_sem_arp", "cenario_demais")},
        "AWID3_lacunas": frames.count(0)-1,
        "AWID3_repetidos": awid["frame_repetido"],
        "WPA3_ARP": counts["W-ARP-C"]["cenario_arp"],
        "WPA3_DNS": counts["W-DNS-C"]["cenario_qr_1"],
        "ARP_normal_em_DNS": counts["W-DNS-C"]["normal_arp"],
        "tempos": temporal_rows,
        "observacoes_sem_referencia": sum(r["total"] for r in agreement),
    }
    with (directory / "conferencia.json").open("x", encoding="utf8") as f:
        json.dump(checks, f, indent=2)
    return checks


if __name__ == "__main__":
    print(run(Path("results/C04-001"), Path("results/C03-001")))
