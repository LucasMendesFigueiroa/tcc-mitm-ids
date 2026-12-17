"""Decodificador de quadros. Usar uma instância por fonte, nunca entre vistas."""
from collections import Counter, deque
from dataclasses import dataclass, field
from struct import unpack_from

from .capture import Invalid, Packet
from .dns import DNS, decode_dns


def require(data, n, reason):
    if len(data) < n:
        raise Invalid(reason)


def u16(data, i):
    return unpack_from("!H", data, i)[0]


@dataclass(frozen=True, repr=False)
class ARP:
    opcode: int
    sha: bytes
    spa: bytes
    tha: bytes
    tpa: bytes


@dataclass
class Reading:
    number: int
    status: str = "outro"
    vlans: list[int] = field(default_factory=list)
    arp: ARP | None = field(default=None, repr=False)
    dns: list[DNS] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    fields: set[str] = field(default_factory=set)
    l3_offset: int | None = None
    source_mac: bytes | None = field(default=None, repr=False)
    transport: str | None = None

    def reject(self, reason):
        self.status = "rejeitado"
        self.errors.append(reason)


def wifi(data, radio, result):
    if radio:
        require(data, 8, "radiotap_curto")
        length = unpack_from("<H", data, 2)[0]
        if data[0] or not 8 <= length <= len(data):
            raise Invalid("radiotap_invalido")
        result.fields.add("sensor.radiotap")
        data = data[length:]
    require(data, 2, "wifi_curto")
    fc = int.from_bytes(data[:2], "little")
    if fc & 3:
        raise Invalid("wifi_versao")
    result.fields.add("fio.wlan.fc")
    if (fc >> 2) & 3 != 2:
        result.status = "wifi_nao_dados"
        return None
    result.fields.add("fio.wlan.dados")
    ds = (fc >> 8) & 3
    offset = 30 if ds == 3 else 24
    require(data, offset, "wifi_cabecalho_curto")
    sa = (10, 10, 16, 24)[ds]
    result.source_mac = data[sa:sa + 6]
    if fc & 0x4000:
        result.status = "protegido"
        return None
    if fc & 0x40:
        result.status = "wifi_sem_dados"
        return None
    if fc & 0x400 or data[22] & 15:
        raise Invalid("wifi_fragmentado")
    if fc & 0x80:
        require(data, offset + 2, "wifi_qos_curto")
        if data[offset] & 0x80:
            raise Invalid("wifi_amsdu_nao_suportado")
        offset += 2 + (4 if fc & 0x8000 else 0)
    require(data, offset + 8, "llc_curto")
    if data[offset:offset + 6] not in (b"\xaa\xaa\x03\0\0\0", b"\xaa\xaa\x03\0\0\xf8"):
        result.status = "llc_fora_perfil"
        return None
    return data[offset + 6:]


class Direction:
    """DNS/TCP contíguo. Lacunas não são preenchidas por suposição."""
    def __init__(self, seq):
        self.expected = seq
        self.buffer = bytearray()
        self.parts = deque()
        self.invalid = False

    def feed(self, seq, payload, result):
        if self.invalid:
            raise Invalid("tcp_sem_sincronia")
        if not payload:
            result.status = "tcp_sem_carga"
            return
        delta = ((seq - self.expected + 2**31) % 2**32) - 2**31
        if delta > 0 or -len(payload) < delta < 0:
            self.invalid = True
            raise Invalid("tcp_lacuna" if delta > 0 else "tcp_sobreposicao")
        if delta < 0:
            result.status = "tcp_intervalo_repetido"
            return
        self.expected = (seq + len(payload)) % 2**32
        self.parts.append((result.number, len(payload)))
        self.buffer.extend(payload)
        result.status = "tcp_pendente"
        pos = 0
        while len(self.buffer) - pos >= 2:
            size = u16(self.buffer, pos) + 2
            if pos + size > len(self.buffer):
                break
            remaining, origins = size, []
            while remaining:
                ordinal, used = self.parts.popleft()
                origins.append(ordinal)
                if used > remaining:
                    self.parts.appendleft((ordinal, used - remaining))
                remaining -= min(remaining, used)
            try:
                msg = decode_dns(bytes(self.buffer[pos + 2:pos + size]), tuple(origins))
                result.dns.append(msg)
                if not result.errors:
                    result.status = "dns"
            except Invalid as error:
                result.reject(str(error))
            pos += size
        del self.buffer[:pos]


class Decoder:
    def __init__(self, max_directions=256):
        self.directions = {}
        self.max_directions = max_directions
        self.incomplete = Counter()

    def finish(self):
        """Sinalizar resíduos no fim da fonte, sem inventar quadros adicionais."""
        for key, stream in self.directions.items():
            if stream.buffer:
                self.incomplete[key[0]] += 1
        self.directions.clear()
        return self.incomplete.copy()

    def read(self, packet: Packet):
        result = Reading(packet.number)
        if packet.error:
            result.reject(packet.error)
            return result
        try:
            self._read(packet, result)
        except Invalid as error:
            result.reject(str(error))
        if result.arp:
            result.fields.update(("fio.arp.opcode", "fio.arp.sha", "fio.arp.spa",
                                  "fio.arp.tha", "fio.arp.tpa"))
        if result.dns:
            result.fields.update(("fio.dns.id", "fio.dns.qr", "fio.dns.tc", "fio.dns.contagens"))
            if any(msg.questions for msg in result.dns):
                result.fields.add("fio.dns.pergunta")
            if any(msg.answers for msg in result.dns):
                result.fields.add("fio.dns.resposta_rr")
        return result

    def _read(self, packet, result):
        raw, link = packet.data, packet.interface.link
        if link == 1:
            require(raw, 14, "ethernet_curto")
            result.source_mac = raw[6:12]
            result.fields.add("fio.eth.tipo")
            body = raw[12:]
        elif link in (105, 127):
            body = wifi(raw, link == 127, result)
            if body is None:
                return
        else:
            raise Invalid("enlace_nao_suportado")
        kind = u16(body, 0)
        body = body[2:]
        while kind in (0x8100, 0x88a8):
            require(body, 4, "vlan_curta")
            result.vlans.append(u16(body, 0) & 4095)
            result.fields.add("fio.vlan.vid")
            kind = u16(body, 2)
            body = body[4:]
        result.l3_offset = len(raw) - len(body)
        if kind == 0x0806:
            require(body, 8, "arp_cabecalho_curto")
            ht, pt, hl, pl, op = unpack_from("!HHBBH", body)
            if (ht, pt, hl, pl) != (1, 0x800, 6, 4):
                raise Invalid("arp_perfil_invalido")
            require(body, 28, "arp_curto")
            result.arp = ARP(op, body[8:14], body[14:18], body[18:24], body[24:28])
            result.status = "arp"
            return
        if kind != 0x800:
            if kind < 1536:
                raise Invalid("ethernet_tipo_fora_perfil")
            return
        require(body, 20, "ipv4_curto")
        ihl, end = (body[0] & 15) * 4, u16(body, 2)
        if body[0] >> 4 != 4 or not 20 <= ihl <= end <= len(body):
            raise Invalid("ipv4_comprimento")
        result.fields.add("fio.ipv4")
        if u16(body, 6) & 0x3fff:
            raise Invalid("ipv4_fragmentado")
        proto = body[9]
        if proto not in (6, 17):
            return
        segment = body[ihl:end]
        require(segment, 8 if proto == 17 else 20, "transporte_curto")
        ports = unpack_from("!HH", segment)
        if 53 not in ports:
            return
        if proto == 17:
            result.transport = "udp"
            length = u16(segment, 4)
            if length < 8 or length > len(segment):
                raise Invalid("udp_comprimento")
            result.dns.append(decode_dns(segment[8:length], (packet.number,)))
            result.status = "dns"
            return
        result.transport = "tcp"
        start = (segment[12] >> 4) * 4
        if not 20 <= start <= len(segment):
            raise Invalid("tcp_cabecalho")
        seq = unpack_from("!I", segment, 4)[0]
        flags = segment[13]
        key = (packet.interface, tuple(result.vlans), body[12:20], ports)
        if flags & 2:
            self._close(key)
            seq = (seq + 1) % 2**32
        if key not in self.directions and (start < len(segment) or flags & 2):
            if len(self.directions) >= self.max_directions:
                raise Invalid("tcp_limite_direcoes")
            self.directions[key] = Direction(seq)
        result.status = "tcp_sem_carga"
        if key in self.directions:
            self.directions[key].feed(seq, segment[start:], result)
        if flags & 5:
            self._close(key)

    def _close(self, key):
        old = self.directions.pop(key, None)
        if old and old.buffer:
            self.incomplete[key[0]] += 1
