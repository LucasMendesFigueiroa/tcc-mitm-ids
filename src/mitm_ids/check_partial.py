"""TEST-012 partial. Read only the named documents and sanitized outputs."""
import csv
import gzip
import hashlib
import re
from collections import Counter
from pathlib import Path
from urllib.parse import unquote

from .check_run import check, table

REPO = Path(__file__).resolve().parents[2]
ROOT = REPO.parent
TEX = ROOT / "DECSI-COSI-Modelo-Monografia-master"
DATA = REPO / "results"
C3, C4 = DATA / "C03-001", DATA / "C04-001"
MAIN = TEX / "tcc-arp-dns.tex"
BODY = TEX / "textuais/auditoria-arp-dns.tex"
BIB = TEX / "bib/auditoria-arp-dns.bib"
REPORTS = [REPO / "reports" / f"C0{i}-001.md" for i in (2, 3, 4)]
DOCS = [MAIN, BODY, TEX / "pos-textuais/protocolo-preparatorio.tex",
        TEX / "pos-textuais/verificacao-parcial.tex", BIB, *REPORTS]
EVIDENCE = [DATA / "C02-001/matriz.csv", C3 / "reconciliacao.csv", C3 / "eventos.csv.gz",
            C4 / "amostra.csv", C4 / "contingencias.csv", C4 / "referencia.csv",
            C4 / "conferencia.json"]


def examples():
    sample = list(table(C4 / "amostra.csv"))
    wanted = {}
    for row in sample:
        key = row["id"], row["linha"], row["alvo"]
        check(not row["referencia"] and row["motivo"] == "sem_ancora_independente"
              and row["classe_publicada"] in {"normal", "cenario"}, "status")
        wanted[key] = row["op_ou_qr"]
    check(len(wanted) == len(sample) == 16, "sample keys")
    found = Counter()
    with gzip.open(C3 / "eventos.csv.gz", "rt", encoding="utf8", newline="") as f:
        for e in csv.DictReader(f):
            key = e["fonte"], e["ordinal"], e["alvo"]
            if key in wanted:
                check((e["op_ou_qr"] or "ND") == wanted[key], "sample field")
                found[key] += 1
    check(found == Counter(wanted.keys()), "sample cardinality")
    check([(r["linha"], r["classe_publicada"]) for r in sample if r["id"] == "A-00"
           and r["alvo"] == "dns" and r["op_ou_qr"] == "1"] ==
          [("2684", "normal"), ("35317", "cenario")], "example in text")


def formatted(n):
    return format(int(n), ",").replace(",", ".")


def tables(body):
    mapping = list(table(C3 / "reconciliacao.csv"))
    check(len(mapping) == 61 and sum(int(r["sem_evento"]) for r in mapping) == 5253918,
          "input totals")
    visible = []
    for label, profiles in (("AWID3, captura", ("AP",)), ("AWID3, exportação", ("AC",)),
                            ("WPA3, capturas", ("AW0", "AW1", "DW0", "DW1")),
                            ("WPA3, exportações", ("AWC", "DWC"))):
        counts = [sum(int(r[p]) for r in mapping if r["perfil"] in profiles)
                  for p in ("arp", "dns")]
        visible.append([label, *counts, sum(counts)])
    visible.append(["Total", *(sum(r[i] for r in visible) for i in (1, 2, 3))])
    check(visible[-1][-1] == 333257, "visibility")
    cross = {r["id"]: r for r in table(C4 / "contingencias.csv")}
    criteria = [("W-ARP-C", "Operação ARP presente", "arp"),
                ("W-DNS-C", "Operação ARP presente", "arp"),
                ("W-DNS-C", "Consulta DNS", "qr_0"), ("W-DNS-C", "Resposta DNS", "qr_1"),
                ("AWID3", "Resposta ARP", "oper_2"), ("AWID3", "Resposta DNS", "qr_1")]
    for sid, label, field in criteria:
        row = cross["AC_total" if sid == "AWID3" else sid]
        visible.append([sid, label, int(row["normal_" + field]), int(row["cenario_" + field])])
    for row in visible:
        line = " & ".join(formatted(x) if isinstance(x, int) else x for x in row)
        check(body.splitlines().count(line + r"\\") == 1, "table: " + row[0])
    check(sum(int(cross["AC_total"][k + "_qr_incerto"]) for k in ("normal", "cenario"))
          == 98, "uncertain QR")
    check(all(int(row["referencia_0"]) == int(row["referencia_1"]) == 0
              for row in table(C4 / "referencia.csv")), "unknown truth")


def documents():
    sensitive = re.compile(
        r"(?i)(?:\b(?:[a-f0-9]{2}:){5}[a-f0-9]{2}\b|(?:\d{1,3}\.){3}\d{1,3}\b"
        r"|[\w.+-]+@[\w.-]+\.[a-z]+|-----BEGIN .*KEY|(?:token|secret|password|payload)"
        r"\s*[=:]\s*\S+|bearer\s+\S+|(?:[a-f0-9]{2} ){16,}|[A-Za-z0-9+/]{80,})")
    tex = ""
    for path in DOCS:
        text = path.read_text(encoding="utf8")
        # The C03 report formats elapsed nanoseconds with thousands separators.
        scan = re.sub(r"\+\d{1,3}(?:\.\d{3}){3} ns\b", "elapsed", text)
        check(not sensitive.search(scan), "review sensitive pattern: " + path.name)
        if path.suffix == ".md":
            for ref in re.findall(r"\]\(([^)]+)\)", text):
                name = unquote(ref.split("#")[0])
                if name and not name.startswith("https://"):
                    dest = (path.parent / name).resolve()
                    check(dest.is_relative_to(ROOT) and dest.is_file(), "link " + path.name)
            continue
        if path == BIB:
            continue
        stack = []
        depth = 0
        for line in text.splitlines():
            if line.startswith("%"):
                continue
            for token in re.findall(r"\\(?:begin|end)\{[^}]+\}|(?<!\\)[{}]", line):
                if token.startswith("\\begin"):
                    stack.append(token[6:])
                elif token.startswith("\\end"):
                    check(bool(stack) and stack.pop() == token[4:], "environment")
                else:
                    depth += 1 if token == "{" else -1
                    check(depth >= 0, "brace")
        check(not stack and depth == 0, "unclosed " + path.name)
        tex += text
    for ref in re.findall(r"\\input\{([^}]+)\}", tex):
        check((TEX / ref).is_file(), "input")
    check((TEX / "abntex2-decsi.cls").is_file() and (TEX / "img/UFOP.png").is_file(),
          "template")
    labels = re.findall(r"\\label\{([^}]+)\}", tex)
    check(len(labels) == len(set(labels)) and
          set(re.findall(r"\\ref\{([^}]+)\}", tex)) <= set(labels), "cross references")
    keys = set(re.findall(r"\\cite(?:online)?(?:\[[^]]+\])?\{([^}]+)\}", tex))
    check(keys == set(re.findall(r"@\w+\{(\w+),", BIB.read_text(encoding="utf8")))
          and len(keys) == 5, "bibliography")
    check(re.findall(r"\\bibliography\{([^}]+)\}", tex) == ["bib/auditoria-arp-dns"],
          "bibliography target")


def digests():
    for path in DOCS + EVIDENCE:
        with path.open("rb") as f:
            yield hashlib.file_digest(f, "sha256").hexdigest() + "  " + path.relative_to(ROOT).as_posix()


def verify():
    documents()
    tables(BODY.read_text(encoding="utf8"))
    examples()
    baseline = REPO / "reports/parecer-001.sha256"
    actual = list(digests())
    check(actual == baseline.read_text(encoding="utf8").splitlines(), "SHA-256 drift")
    print(len(actual), "SHA-256 conferidos")
    print("OK TEST-012 parcial: 16 exemplos, 11 linhas de tabelas, 5 referencias")


if __name__ == "__main__":
    verify()
