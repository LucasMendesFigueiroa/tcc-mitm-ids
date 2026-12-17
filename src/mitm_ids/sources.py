"""C01: lista positiva fechada e validação do mesmo descritor antes do uso."""
import hashlib
import json
import os
import re
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCOPE = "TCC-local-ARP-DNS-001-004"
BASE = ROOT / "inventario_TCC"
A = "tcc-mitm-ids/data/AWID3/"
W = "tcc-mitm-ids/data/WPA3 Attacks Dataset/Higher-layer attacks/"
ALLOWED = {"A-PC": (A + "AWID3_Dataset/pcaps/13. Website_spoofing.pcap", "AP")}
for i in range(54):
    ALLOWED[f"A-{i:02}"] = (
        A + f"AWID3_Dataset_CSV/CSV/13.Website_spoofing/Website_spoofing_{i}.csv", "AC")
for protocol in ("ARP", "DNS"):
    path = W + f"{protocol} Spoofing attack/{protocol}"
    for suffix, ending in (("0", "1_wlan0.pcap"), ("1", "1_wlan1.pcap"), ("C", "_Spoof.csv")):
        ALLOWED[f"W-{protocol}-{suffix}"] = (path + ending, protocol[0] + "W" + suffix)


def policy(entry):
    if entry.get("permissao") != SCOPE:
        raise PermissionError("permissao_ausente")
    expected = ALLOWED.get(entry.get("id"))
    if not expected or expected != (entry.get("caminho"), entry.get("perfil")):
        raise PermissionError("fora_da_lista")
    origin = "AWID3" if entry["id"].startswith("A-") else "WPA3"
    if entry.get("origem") != origin or not re.fullmatch("[a-f0-9]{64}", entry.get("sha256", "")):
        raise PermissionError("identidade_incompleta")
    if type(entry.get("bytes")) is not int or entry["bytes"] <= 0:
        raise PermissionError("tamanho_invalido")


def manifest():
    doc = json.loads((BASE / "manifesto_TASK-001_v1.5.json").read_text(encoding="utf-8"))
    if doc.get("escopo") != SCOPE or doc.get("edicao") != "1.5":
        raise PermissionError("escopo_invalido")
    entries = doc["fontes"]
    if len(entries) != len(ALLOWED) or {s["id"] for s in entries} != set(ALLOWED):
        raise PermissionError("lista_inconsistente")
    rows = (BASE / "manifesto_TASK-001_v1.0.md").read_text(encoding="utf-8").splitlines()
    for item in entries:
        policy(item)
        if not all(doc["origens"][item["origem"]].get(k)
                   for k in ("origem", "licenca", "versao", "finalidade")):
            raise PermissionError("origem_incompleta")
        prefix = "| {id} | `{caminho}` | {perfil} | {bytes} | `{sha256}` |"
        if sum(line.startswith(prefix.format(**item)) for line in rows) != 1:
            raise PermissionError("referencia_divergente")
    return entries


@contextmanager
def verified(item):
    policy(item)
    path = ROOT
    for part in item["caminho"].split("/"):
        path /= part
        if path.is_symlink() or os.path.isjunction(path):
            raise PermissionError("redirecionamento")
    if not path.is_file() or path.resolve() != path:
        raise PermissionError("caminho_invalido")
    with path.open("rb") as f:
        if f.seek(0, 2) != item["bytes"]:
            raise ValueError("tamanho_divergente")
        f.seek(0)
        if hashlib.file_digest(f, "sha256").hexdigest() != item["sha256"]:
            raise ValueError("hash_divergente")
        f.seek(0)
        yield f


if __name__ == "__main__":
    import sys
    start, stop = map(int, sys.argv[1:])
    for item in manifest()[start:stop]:
        with verified(item):
            print(item["id"], item["bytes"], "ok", flush=True)
