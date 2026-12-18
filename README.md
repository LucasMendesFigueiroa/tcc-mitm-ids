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

## Diagnóstico temporal da sessão Att21

Em ambiente local com as evidências da execução 001, o verificador reproduz duas grades cronológicas, três trechos e cinco esperas por protocolo. O primeiro comando usa contagens marginais. O segundo também confere o hash de results/C04-001/amostra.csv e usa quatro respostas anotadas para estreitar os limites. Ambos escrevem apenas JSON agregado na saída padrão.

```powershell
python -X utf8 -S -B -m src.mitm_ids.temporal --marginals-only
python -X utf8 -S -B -m src.mitm_ids.temporal
```

Os intervalos de classe descrevem os menores e maiores totais possíveis em cada faixa. Não há rótulos inferidos por mensagem. No primeiro terço, a revisão 008b encontra 24 respostas DNS e 36 ARP, todas normais. O cenário alternativo de 60/20/20 não estabelece independência. Nenhum comando treina, separa arquivos ou grava previsões.

Na preparação fictícia de C09, forneça `origins_ms` por grupo para selecionar uma grade de cinco segundos por relógio. Com `common=True`, os modelos tabulares recebem os mesmos instantes finais das sequências. Em C11, `paired` compara decisões por chave com abstenções explícitas.

## Contagens observadas e ensaio artificial da edição 009

O primeiro comando usa os arquivos sanitizados das etapas C03 e C04 verificados pelo diagnóstico temporal. Ele calcula limites de concordância por classe em Att21 usando os cinco segundos completos anteriores a cada resposta. O segundo executa uma floresta aleatória didática com 16 pares de treino e seis pares de avaliação, todos inventados no próprio módulo. Cada comando imprime um JSON e a execução de um independe do outro.

```powershell
python -X utf8 -S -B -m src.mitm_ids.agreement
python -X utf8 -S -B -m src.mitm_ids.forest_fixture
```

A suíte da edição 009 possui 112 testes. O exemplo de floresta verifica a comparação pareada. A floresta não foi ajustada em AWID3 ou WPA3.

## Rótulos e componentes principais da edição 010

Com as saídas locais sanitizadas da execução 001, os comandos abaixo produzem JSON agregado. O primeiro contabiliza respostas de partes com classes únicas e mistas em Att21. O segundo estima a PCA por protocolo no primeiro trecho e mede erro de reconstrução nos três trechos. A série primária atribui peso por resposta e a análise de sensibilidade atribui peso por segundo ocupado.

```powershell
python -X utf8 -S -B -m src.mitm_ids.label_support
python -X utf8 -S -B -m src.mitm_ids.pca_audit
```

A suíte da edição 010 reuniu 120 testes. A projeção usa duas contagens, sem rótulos. O limite descritivo do erro de reconstrução é excedido no trecho final por 0 de 529 respostas DNS e todas as 111.543 respostas ARP. Esses extremos impedem usar o resíduo como substituto da classe anotada. Nenhum classificador supervisionado foi ajustado em dados reais.

## Recuperação local da anotação por resposta na edição 011

A extensão de C04 em [recover_labels.py](src/mitm_ids/recover_labels.py) leu apenas os 54 CSV autorizados de Att21. O diretório results/rotulos-011 contém classes.csv.gz e controle.json. A geração recusa sobrescrita. Use os comandos de conferência abaixo com as saídas locais 001, 010 e 011. O segundo exige o primeiro relatório agregado em reports/rotulos-011.json. Nenhum deles lê os CSV originais.

```powershell
python -X utf8 -S -B -m src.mitm_ids.check_labels
python -X utf8 -S -B -m src.mitm_ids.label_conflicts
```

O primeiro confere 318.884 chaves, marginais por parte e quatro exemplos. O segundo reproduz suporte, controle e PCAD por histogramas. Esperam-se 26 respostas DNS e seis ARP de cenário em vetores mistos no trecho inicial. A suíte completa reúne 134 testes. A classe publicada não confirma a autenticidade. Não usar os identificadores, o tempo ou a posição da linha como atributos.

## Atributos adicionais e comparação exploratória 012b

[awid_features.py](src/mitm_ids/awid_features.py) gerou results/atributos-012b com verificação C01 e conferência C03. A versão sem sufixo foi descartada da análise porque não reconhecia a representação de IPv4 com zeros à esquerda. O gerador recusa sobrescrita. Para repetir a análise com os arquivos locais de 001, 011 e 012b, execute no repositório interno, sem reabrir os CSVs originais.

```powershell
python -X utf8 -S -B -m src.mitm_ids.compare_features
python -X utf8 -S -B -m src.mitm_ids.feature_overlap
```

Os JSONs correspondem a reports/atributos-012b.json e reports/repeticao-012b.json. O segundo comando exige o primeiro relatório salvo. As tabelas compactadas contêm quatro colunas de vínculo (KEY), seguidas das variáveis em COLUMNS. Somente estas últimas são atributos candidatos. Campos em branco indicam indisponibilidade. A classe permanece em results/rotulos-011. Nenhum atributo novo foi habilitado para treino em C09. São 150 testes ao todo.

## Revisão de anotações

Aplique apenas à auditoria o filtro público do cenário. [annotation_review.py](src/mitm_ids/annotation_review.py) usa a lista pública em memória para gerar agregados e uma trilha por quadro declarado. A chave para revisão é o ordinal lógico em results/revisao-012/por-resposta.csv. A verificação abaixo resolve novamente as referências na mesma exportação, confere 287 classes intactas e reproduz os indícios ARP e DNS em reports/indicios-012.json. Ela dispensa leitura dos CSV originais. O filtro não é uma referência de autenticidade.

```powershell
python -X utf8 -S -B -m src.mitm_ids.check_review
```
