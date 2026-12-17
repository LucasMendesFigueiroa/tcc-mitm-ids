"""Resumos sem endereços, rótulos, nomes consultados, relógios brutos ou cargas."""
import csv
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .capture import Invalid, packets
from .decode import Decoder

# Nome da coluna -> significado no protocolo ou no sensor após exportação.
# Lista positiva. Não publicar cabeçalhos arbitrários.
CSV_FIELDS = {
    "arp.opcode", "arp.src.hw_mac", "arp.src.proto_ipv4",
    "arp.dst.hw_mac", "arp.dst.proto_ipv4", "dns.id", "dns.flags.response",
    "dns.flags.truncated", "dns.qry.name", "dns.qry.type", "dns.qry.class",
    "dns.count.answers", "dns.a", "dns.aaaa", "dns.resp.ttl",
    "frame.time_epoch", "frame.number", "frame.len", "frame.cap_len",
    "wlan.fc.protected", "radiotap.dbm_antsignal", "wlan_radio.signal_dbm",
}


@dataclass
class Row:
    dispositions: Counter = field(default_factory=Counter)
    errors: Counter = field(default_factory=Counter)
    fields: Counter = field(default_factory=Counter)
    counts: Counter = field(default_factory=Counter)

    def summary(self, csv_mode=False):
        total = self.counts["registros"]
        rejected = self.dispositions["rejeitado"]
        if total != self.dispositions.total() or rejected > total:
            raise Invalid("divergencia_registros")
        result = {
            "n": total, "validos": total - rejected, "rejeitados": rejected,
            "disposicoes": dict(self.dispositions), "erros": dict(self.errors),
            "campos": dict(self.fields), "contagens": dict(self.counts),
            "perda_antes_da_captura": None,
            "metrica": "indicador_exportado" if csv_mode else "mensagem_estrutural",
        }
        for protocol, col in (("arp", "arp.opcode"), ("dns", "dns.flags.response")):
            measurable = not csv_mode or "exportado." + col in self.fields
            hits = self.counts[protocol + "_registros"] if measurable else None
            result[protocol] = {
                "registros": hits,
                "fracao": hits / total if total and hits is not None else None,
            }
        return result


def capture_matrix(stream, source_id):
    """Uma fonte por chamada. Erro de contêiner invalida o aceite da varredura."""
    rows = defaultdict(Row)
    decoder = Decoder()
    fatal = None
    try:
        for p in packets(stream):
            row = rows[p.interface]
            row.counts["registros"] += 1
            r = decoder.read(p)
            row.dispositions[r.status] += 1
            row.errors.update(r.errors)
            row.fields.update(r.fields)
            if p.time_ns is not None:
                row.fields["sensor.timestamp"] += 1
            if r.arp:
                row.counts["arp_registros"] += 1
            if r.dns:
                row.counts["dns_registros"] += 1
                row.counts["dns_mensagens"] += len(r.dns)
                row.counts["dns_" + r.transport] += len(r.dns)
                for msg in r.dns:
                    row.counts["dns_tc"] += int(msg.truncated)
                    row.counts["dns_perguntas"] += len(msg.questions)
                    row.counts["dns_rr_resposta"] += len(msg.answers)
                    row.counts["dns_rr_autoridade"] += len(msg.authority)
                    row.counts["dns_rr_adicional"] += len(msg.additional)
                    if len(msg.origins) > 1:
                        row.counts["dns_remontadas"] += 1
    except Invalid as error:
        fatal = str(error)
    for interface, count in decoder.finish().items():
        rows[interface].errors["tcp_incompleto"] += count
    return {
        "fonte": source_id,
        "erro_estrutural": fatal,
        "interfaces": [
            dict(row.summary(), secao=i.section, interface=i.number, enlace=i.link,
                 ticks_por_segundo=i.hz, snaplen=i.snap)
            for i, row in rows.items()
        ],
    }


def csv_matrix(stream, source_id, width):
    """Recebe texto com newline='' e largura previamente acordada, inclusive Label."""
    reader = csv.reader(stream, strict=True)
    row = Row()
    try:
        header = [s.strip().lstrip("\ufeff").lower() for s in next(reader)]
    except (StopIteration, csv.Error, UnicodeError):
        raise Invalid("csv_cabecalho_ilegivel") from None
    if len(header) != width or not width:
        raise Invalid("csv_largura_cabecalho")
    cols = [(i, col) for i, col in enumerate(header) if col in CSV_FIELDS]
    if len(set(c for _, c in cols)) != len(cols):
        raise Invalid("csv_coluna_ambigua")
    if not any(c in ("arp.opcode", "dns.flags.response") for _, c in cols):
        raise Invalid("csv_perfil_desconhecido")
    for _, col in cols:
        row.fields["exportado." + col] = 0
    fatal = None
    try:
        for cells in reader:
            row.counts["registros"] += 1
            if len(cells) != width:
                row.dispositions["rejeitado"] += 1
                row.errors["csv_largura"] += 1
                continue
            multiple = False
            for i, col in cols:
                value = cells[i].strip()
                if not value:
                    continue
                row.fields["exportado." + col] += 1
                if col == "arp.opcode":
                    row.counts["arp_registros"] += 1
                if col == "dns.flags.response":
                    row.counts["dns_registros"] += 1
                if "," in value or ";" in value:
                    multiple = True
            row.dispositions["possivel_lista" if multiple else "largura_valida"] += 1
    except (csv.Error, UnicodeError):
        # Sem fronteira lógica confiável não retomar na próxima linha física.
        fatal = "csv_limite_logico_indeterminado"
        row.counts["registros"] += 1
        row.dispositions["rejeitado"] += 1
        row.errors[fatal] += 1
    return {
        "fonte": source_id, "erro_estrutural": fatal, "colunas": width,
        "colunas_ausentes": sorted(CSV_FIELDS.difference(header)),
        "associacao_rr": "indeterminada",
        "interfaces": [dict(row.summary(True), interface=None, enlace=None)],
    }
