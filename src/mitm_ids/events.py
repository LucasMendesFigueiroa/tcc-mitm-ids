"""C03. Trilhas por ordinal e eventos sanitizados, sem pareamento heurístico."""
import csv
import gzip
import json
from collections import Counter
from decimal import Decimal, InvalidOperation
from io import TextIOWrapper
from pathlib import Path

from .capture import Invalid, packets
from .decode import Decoder
from .measure import write_csv
from .sources import manifest, verified


class Registry:
    """Um ordinal lógico por artefato validado, não por conteúdo do pacote."""
    def __init__(self):
        self.artifacts = {}

    def register(self, source, digest):
        return self.artifacts.setdefault(digest, source)


class Timeline:
    def __init__(self):
        self.first = None

    def elapsed(self, ns):
        if ns is None:
            return None
        if self.first is None:
            self.first = ns
        return ns - self.first


def epoch(value):
    try:
        n = Decimal(value.strip()) * 10**9
        if n.is_finite() and -(2**63) <= n < 2**63 and int(n) == n:
            return int(n)
    except (InvalidOperation, ValueError, OverflowError):
        pass
    return None


def rows_csv(stream, width):
    """Compartilhado com a auditoria. Nunca inferir uma coluna que não existe."""
    rows = csv.reader(stream, strict=True)
    header = [v.lower().strip() for v in next(rows)]
    expected = ("frame.number", "frame.time_epoch", "arp.opcode", "dns.flags.response", "label")
    if len(header) != width or any(header.count(k) != 1 for k in expected):
        raise Invalid("perfil_csv_incompativel")
    indexes = [header.index(k) for k in expected]
    for n, row in enumerate(rows, 1):
        if len(row) != width:
            yield n, None
        else:
            yield n, tuple(row[i].strip() for i in indexes)


def exported(stream, width, clock, counts):
    for n, row in rows_csv(stream, width):
        if row is None:
            yield n, "csv_largura", []
            continue
        frame, time, op, qr, _ = row
        tick = epoch(time)
        t = clock.elapsed(tick)
        if t is None:
            counts["sem_tempo"] += 1
        if tick is not None and tick % 10**9:
            counts["subsegundo"] += 1
        if frame.isdecimal() and len(frame) <= 12:
            frame = int(frame)
        else:
            frame = None
            counts["sem_frame"] += 1
        events = []
        for protocol, value, domain in (("arp", op, ("1", "2")), ("dns", qr, ("0", "1"))):
            if value:
                code = int(value) if value in domain else None
                if code is None:
                    counts["valor_indeterminado"] += 1
                events.append((protocol, "exportado", t, (n,), frame, code, None, None))
        yield n, "indicador_csv" if events else "sem_indicador", events


def from_packets(stream):
    decoder = Decoder()
    clocks = {}
    for packet in packets(stream):
        interface = packet.interface
        if interface not in clocks:
            clocks[interface] = Timeline()
        rel = clocks[interface].elapsed(packet.time_ns)
        result = decoder.read(packet)
        n = packet.number
        quality = result.errors[0] if result.errors else result.status
        retry = None
        if interface.link in (105, 127) and "fio.wlan.dados" in result.fields:
            offset = 0 if interface.link == 105 else int.from_bytes(packet.data[2:4], "little")
            retry = (packet.data[offset + 1] >> 3) & 1
        events = []
        if result.arp:
            events.append(("arp", "quadro", rel, (n,), n, result.arp.opcode, None, retry))
        for msg in result.dns:
            mode = "tcp_remontado" if len(msg.origins) > 1 else result.transport
            events.append(("dns", mode, rel, msg.origins, n, msg.flags >> 15,
                           len(msg.answers), retry))
        if retry:
            quality += "_retry"
        yield n, quality, events
    if decoder.finish():
        raise Invalid("remontagem_pendente")


def reconcile(source, records, trace, events):
    """Ordinais consecutivos por fonte. A reimportação não repete as mensagens."""
    last = 0
    first = 1
    prior = None
    count = Counter()
    for n, status, messages in records:
        if n <= last:
            count["reimportados"] += 1
            continue
        if n != last + 1:
            raise Invalid("ordinal_ausente")
        if prior != status:
            if prior is not None:
                trace.writerow((source, first, last, prior))
            prior, first = status, n
        last = n
        count["com_evento" if messages else "sem_evento"] += 1
        if status.endswith("_retry"):
            count["retry"] += 1
        for j, (protocol, mode, t, origins, frame, code, answers, retry) in enumerate(messages, 1):
            events.writerow((source, n, j, protocol, mode, t, "|".join(map(str, origins)),
                             frame, code, answers, retry))
            count[protocol] += 1
    if last:
        trace.writerow((source, first, last, prior))
    if count["com_evento"] + count["sem_evento"] != last:
        raise Invalid("reconciliacao")
    return count


def run(directory, matrix_dir):
    directory.mkdir(parents=True, exist_ok=False)
    registry = Registry()
    summary = []
    awid_clock = Timeline()
    with gzip.open(directory / "destinos.csv.gz", "xt", encoding="utf8", newline="") as f, \
         gzip.open(directory / "eventos.csv.gz", "xt", encoding="utf8", newline="") as g:
        trace, events = csv.writer(f), csv.writer(g)
        trace.writerow(("fonte", "inicio", "fim", "destino"))
        events.writerow(("fonte", "ordinal", "mensagem", "alvo", "qualidade", "disponivel_ns_rel",
                         "origens", "frame_declarado", "op_ou_qr", "n_respostas", "retry"))
        for entry in manifest():
            sid = entry["id"]
            matrix = json.loads((matrix_dir / (sid + ".json")).read_text(encoding="utf8"))
            if matrix["erro_estrutural"] or len(matrix["interfaces"]) != 1:
                raise Invalid("perfil_real_exige_uma_vista")
            row = matrix["interfaces"][0]
            extra = Counter()
            with verified(entry) as stream:
                canonical = registry.register(sid, entry["sha256"])
                if canonical != sid:
                    summary.append(dict(fonte=sid, copia_de=canonical, n=row["n"]))
                    continue
                if "colunas" in matrix:
                    clock = awid_clock if entry["perfil"] == "AC" else Timeline()
                    with TextIOWrapper(stream, encoding="latin-1", newline="") as text:
                        records = exported(text, matrix["colunas"], clock, extra)
                        count = reconcile(sid, records, trace, events)
                else:
                    count = reconcile(sid, from_packets(stream), trace, events)
            expected_dns = row["contagens"].get("dns_mensagens", row["dns"]["registros"])
            if (count["arp"] != row["arp"]["registros"] or count["dns"] != expected_dns
                    or count["com_evento"] + count["sem_evento"] != row["n"]):
                raise Invalid("divergencia_c02")
            summary.append(dict(fonte=sid, perfil=entry["perfil"], copia_de="", n=row["n"],
                                rejeicoes=row["rejeitados"], com_evento=count["com_evento"],
                                sem_evento=count["sem_evento"], arp=count["arp"], dns=count["dns"],
                                retry=count["retry"], reimportados=count["reimportados"],
                                sem_tempo=extra["sem_tempo"], sem_frame=extra["sem_frame"],
                                subsegundo_csv=extra["subsegundo"] if "colunas" in matrix else "NA",
                                indeterminados=extra["valor_indeterminado"]))
            print(sid, row["n"], count["arp"], count["dns"], flush=True)
    write_csv(directory / "reconciliacao.csv", summary)


if __name__ == "__main__":
    run(Path("results/C03-001"), Path("results/C02-001"))
