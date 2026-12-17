"""C02 por fonte e interface. Executar no repositório interno, sem parâmetros de rede."""
import csv
import json
import sys
from io import TextIOWrapper
from pathlib import Path
from .matrix import capture_matrix, csv_matrix
from .sources import manifest, verified

LABELS = {
    "AC": "exportacao_singular_nao_verificada",
    "AWC": "combinada_nao_alinhada",
    "DWC": "combinada_nao_alinhada",
    "AP": "desconhecida",
    "AW0": "wlan0", "AW1": "wlan1", "DW0": "wlan0", "DW1": "wlan1",
}


def measure(item):
    source, profile = item["id"], item["perfil"]
    with verified(item) as stream:
        if item["caminho"].endswith(".csv"):
            width = 254 if profile == "AC" else 154
            with TextIOWrapper(stream, encoding="latin-1", newline="") as text:
                result = csv_matrix(text, source, width)
        else:
            result = capture_matrix(stream, source)
    result.update(perfil=profile, vista=LABELS[profile], python=sys.version.split()[0])
    return result


def flat(result):
    for row in result["interfaces"]:
        line = {"id": result["fonte"], "perfil": result["perfil"], "vista": result["vista"],
                "erro_estrutural": result["erro_estrutural"] or "",
                "largura": result.get("colunas", "NA")}
        for key in ("secao", "interface", "enlace", "ticks_por_segundo",
                    "metrica", "n", "validos", "rejeitados"):
            line[key] = row.get(key) if row.get(key) is not None else "ND"
        for key in ("arp", "dns"):
            for attr, val in row[key].items():
                line[key + "_" + attr] = val if val is not None else "ND"
        for col in ("disposicoes", "erros", "contagens", "campos"):
            for k, v in row[col].items():
                line[col + "." + k] = v
        yield line


def write_csv(path, rows):
    columns = list(dict.fromkeys(k for r in rows for k in r))
    with path.open("x", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=columns, restval="ND")
        writer.writeheader()
        writer.writerows(rows)


def run(directory):
    directory.mkdir(parents=True, exist_ok=False)
    rows = []
    for item in manifest():
        result = measure(item)
        with (directory / (item["id"] + ".json")).open("x", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        if result["erro_estrutural"] or not result["interfaces"]:
            raise ValueError("varredura_incompleta_" + item["id"])
        rows.extend(flat(result))
        print(item["id"], rows[-1]["n"], rows[-1]["rejeitados"], flush=True)
    write_csv(directory / "matriz.csv", rows)


if __name__ == "__main__":
    run(Path("results") / "C02-001")
