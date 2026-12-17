"""Dissecção DNS com limites da mensagem e da RDATA. Sem resolução de nomes."""
from dataclasses import dataclass, field
from struct import unpack_from
from .capture import Invalid


@dataclass(frozen=True, repr=False)
class RR:
    owner: tuple
    kind: int
    cls: int
    ttl: int
    value: bytes | tuple


@dataclass(frozen=True)
class DNS:
    ident: int = field(repr=False)
    flags: int
    questions: tuple = field(repr=False)
    answers: tuple = field(repr=False)
    authority: tuple = field(repr=False)
    additional: tuple = field(repr=False)
    origins: tuple[int, ...]

    @property
    def truncated(self):
        return bool(self.flags & 0x0200)


def decode_dns(data: bytes, origins: tuple[int, ...]) -> DNS:
    if len(data) < 12:
        raise Invalid("dns_cabecalho_curto")
    ident, flags, qd, an, ns, ar = unpack_from("!6H", data)
    if (flags >> 11) & 15 == 0 and qd > 1:
        raise Invalid("dns_perguntas_multiplas")
    # Somente sufixos de nomes já lidos são destinos de compressão válidos.
    suffixes = {}

    def name(pos, limit):
        labels, indexes = [], []
        while True:
            if pos >= limit:
                raise Invalid("dns_nome_curto")
            length = data[pos]
            indexes.append(pos)
            if length & 192 == 192:
                if pos + 2 > limit:
                    raise Invalid("dns_ponteiro_curto")
                target = (length & 63) << 8 | data[pos + 1]
                if target >= pos or target not in suffixes:
                    raise Invalid("dns_compressao_invalida")
                labels.extend(suffixes[target])
                pos += 2
                break
            pos += 1
            if length == 0:
                break
            if length > 63 or pos + length > limit or len(labels) >= 127:
                raise Invalid("dns_rotulo_invalido")
            labels.append(data[pos:pos + length])
            pos += length
        if 1 + sum(1 + len(x) for x in labels) > 255:
            raise Invalid("dns_nome_longo")
        result = tuple(labels)
        for i, index in enumerate(indexes):
            if index < 16384:
                suffixes[index] = result[i:]
        return result, pos

    pos = 12
    questions = []
    for _ in range(qd):
        qname, pos = name(pos, len(data))
        if pos + 4 > len(data):
            raise Invalid("dns_pergunta_curta")
        questions.append((qname, *unpack_from("!HH", data, pos)))
        pos += 4
    sections = []
    for count in (an, ns, ar):
        section = []
        for _ in range(count):
            owner, pos = name(pos, len(data))
            if pos + 10 > len(data):
                raise Invalid("dns_rr_curto")
            kind, cls, ttl, length = unpack_from("!HHIH", data, pos)
            pos += 10
            end = pos + length
            if end > len(data):
                raise Invalid("dns_rdata_curta")
            if cls == 1 and kind in (1, 28) and length != (4 if kind == 1 else 16):
                raise Invalid("dns_tamanho_endereco")
            if kind in (2, 5, 12):
                value, consumed = name(pos, end)
                if consumed != end:
                    raise Invalid("dns_nome_rdata")
            else:
                value = data[pos:end]
            section.append(RR(owner, kind, cls, ttl, value))
            pos = end
        sections.append(tuple(section))
    if pos != len(data):
        raise Invalid("dns_sobra")
    return DNS(ident, flags, tuple(questions), *sections, origins)
