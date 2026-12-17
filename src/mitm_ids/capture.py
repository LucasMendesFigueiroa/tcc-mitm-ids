"""PCAP clássico e PCAPNG. Falha estrutural interrompe sem tentar ressincronizar."""
from dataclasses import dataclass, field
from struct import unpack_from
from typing import BinaryIO, Iterator

MAX_BLOCK = 16 * 1024 * 1024
SHB = b"\x0a\x0d\x0d\x0a"
MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 10**6),
    b"\xa1\xb2\xc3\xd4": (">", 10**6),
    b"\x4d\x3c\xb2\xa1": ("<", 10**9),
    b"\xa1\xb2\x3c\x4d": (">", 10**9),
}


class Invalid(ValueError):
    """Somente códigos estáticos, sem eco dos dados de entrada."""


@dataclass(frozen=True)
class Interface:
    section: int
    number: int
    link: int
    snap: int
    hz: int
    offset: int = 0


@dataclass(frozen=True)
class Packet:
    number: int
    interface: Interface
    time_ns: int | None
    original: int
    data: bytes = field(repr=False)
    error: str | None = None


def exact(f: BinaryIO, size: int) -> bytes:
    if not 0 <= size <= MAX_BLOCK:
        raise Invalid("limite_bloco")
    raw = f.read(size)
    if len(raw) != size:
        raise Invalid("arquivo_truncado")
    return raw


def padded(n):
    return (n + 3) & ~3


def options(data, endian):
    pos = 0
    while pos < len(data):
        if pos + 4 > len(data):
            raise Invalid("opcao_curta")
        code, size = unpack_from(endian + "HH", data, pos)
        pos += 4
        if pos + padded(size) > len(data):
            raise Invalid("opcao_excede_bloco")
        if code == 0:
            if size or pos != len(data):
                raise Invalid("fim_opcoes_invalido")
            break
        yield code, data[pos:pos + size]
        pos += padded(size)


def packet(n, interface, ticks, length, data, error=None):
    if len(data) > length or (interface.snap and len(data) > interface.snap):
        error = "comprimento_captura_invalido"
    elif len(data) < length:
        error = "captura_truncada"
    ns = None
    if ticks is not None:
        ns = interface.offset * 10**9 + ticks * 10**9 // interface.hz
        if not -(2**63) <= ns < 2**63:
            error = "tempo_fora_int64"
            ns = None
    return Packet(n, interface, ns, length, data, error)


def packets(f: BinaryIO) -> Iterator[Packet]:
    magic = exact(f, 4)
    if magic == SHB:
        yield from pcapng(f, magic)
        return
    if magic not in MAGIC:
        raise Invalid("formato_desconhecido")
    endian, hz = MAGIC[magic]
    major, minor, snap, link = unpack_from(endian + "HH8xII", exact(f, 20))
    if (major, minor) != (2, 4) or not snap:
        raise Invalid("cabecalho_pcap")
    interface = Interface(0, 0, link & 0xffff, snap, hz)
    n = 0
    while head := f.read(16):
        if len(head) != 16:
            raise Invalid("registro_pcap_truncado")
        sec, fract, cap, length = unpack_from(endian + "IIII", head)
        n += 1
        error = "fracao_invalida" if fract >= hz else None
        yield packet(n, interface, sec * hz + fract, length, exact(f, cap), error)


def pcapng(f, tag):
    interfaces = []
    section = -1
    n = 0
    while tag:
        if len(tag) != 4:
            raise Invalid("tipo_bloco_truncado")
        size_bytes = exact(f, 4)
        if tag == SHB:
            bom = exact(f, 4)
            endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(bom)
            if not endian:
                raise Invalid("ordem_bytes")
        size, = unpack_from(endian + "I", size_bytes)
        minimum = 28 if tag == SHB else 12
        if size < minimum or size % 4 or size > MAX_BLOCK:
            raise Invalid("tamanho_bloco")
        kind, = unpack_from(endian + "I", tag)
        if tag != SHB and kind not in (1, 2, 3, 6):
            # Saltar inclusive blocos de segredos, sem ler o corpo.
            if not f.seekable():
                raise Invalid("bloco_requer_seek")
            f.seek(size - 12, 1)
            if exact(f, 4) != size_bytes:
                raise Invalid("rodape_bloco")
            tag = f.read(4)
            continue
        body = exact(f, size - (16 if tag == SHB else 12))
        if exact(f, 4) != size_bytes:
            raise Invalid("rodape_bloco")
        if tag == SHB:
            if unpack_from(endian + "HH", body) != (1, 0):
                raise Invalid("versao_pcapng")
            section += 1
            interfaces.clear()
        elif kind == 1:
            if len(body) < 8:
                raise Invalid("idb_curto")
            link, snap = unpack_from(endian + "H2xI", body)
            hz, offset = 10**6, 0
            for code, value in options(body[8:], endian):
                if code == 9:
                    if len(value) != 1:
                        raise Invalid("resolucao_invalida")
                    power = value[0]
                    hz = (2 if power & 128 else 10) ** (power & 127)
                elif code == 14:
                    if len(value) != 8:
                        raise Invalid("offset_invalido")
                    offset, = unpack_from(endian + "q", value)
            interfaces.append(Interface(section, len(interfaces), link, snap, hz, offset))
        elif kind in (2, 3, 6):
            if kind == 3:
                if len(body) < 4 or not interfaces:
                    raise Invalid("spb_invalido")
                length, = unpack_from(endian + "I", body)
                cap = min(length, interfaces[0].snap or length)
                start, idx, ticks = 4, 0, None
                if 4 + padded(cap) != len(body):
                    raise Invalid("spb_comprimento")
            else:
                if len(body) < 20:
                    raise Invalid("pacote_curto")
                fmt = "IIIII" if kind == 6 else "H2xIIII"
                idx, high, low, cap, length = unpack_from(endian + fmt, body)
                ticks, start = high << 32 | low, 20
            if idx >= len(interfaces):
                raise Invalid("interface_inexistente")
            end = start + padded(cap)
            if end > len(body):
                raise Invalid("dados_excedem_bloco")
            for _ in options(body[end:], endian):
                pass
            n += 1
            yield packet(n, interfaces[idx], ticks, length, body[start:start + cap])
        # Blocos que não são pacotes nunca fornecem mensagens ou credenciais.
        tag = f.read(4)
