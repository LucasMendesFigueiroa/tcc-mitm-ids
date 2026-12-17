# Auditoria de ARP e DNS em Wi-Fi

Projeto acadêmico de análise local, com foco na observabilidade por pacote e na viabilidade de comparar regras com aprendizado de máquina. O recorte de desenvolvimento do AWID3 contém uma família de origem. O WPA3 fica reservado. Não há treinamento validado nem divisão experimental liberada.

## Verificação local

Na raiz deste repositório, com Python 3.12 e a biblioteca padrão, execute os testes fictícios sem consultar capturas.

```powershell
python -X utf8 -S -B -m unittest discover -s tests
python -X utf8 -S -B -m unittest discover -s tests -p "test_c05*.py"
```

## Evidência de grupos

O [capítulo da TASK-005](docs/fronteiras-007.tex) é um fragmento da monografia. As chaves bibliográficas são awid3 (Chatzoglou et al., 2021), natkaniec2023 (Natkaniec e Bednarz, 2023), selecao2022 (Chatzoglou et al., 2022) e transferencia2025 (Khalid et al., 2025).

O comando abaixo requer as saídas sanitizadas da [auditoria local](docs/execucao-001.md), mantidas fora do Git. Ele confere os hashes registrados em reports/parecer-001.sha256 para results/C03-001/reconciliacao.csv, results/C03-001/eventos.csv.gz e results/C04-001/contingencias.csv. A análise usa somente os indicadores do AWID3. A saída JSON inclui suporte por classe, intervalos por parte e por fronteira e o impedimento para dividir os dados. O programa não grava arquivos nem abre originais.

```powershell
python -X utf8 -S -B -m src.mitm_ids.boundaries
```

Resultados esperados para a edição 007 incluem 54 partes, 53 fronteiras e 44 empates de segundo no conjunto dos indicadores. Valores nulos de intervalo representam falta de resposta em pelo menos um lado. O campo de interseção real fica nulo porque não há partições.

Os dados, relatórios locais, inventários externos e artefatos de modelo não acompanham este repositório. A disponibilidade do código não concede acesso às bases.
