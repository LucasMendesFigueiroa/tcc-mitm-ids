# Leitura local e auditoria · execução 001

17/12/2026 · Python 3.12.16 de 64 bits, Windows, biblioteca padrão. Sem instalação, rede ou leitor externo. Executar a partir do repositório interno com Python 3.12 e módulos locais. Os comandos usam `-S` para dispensar pacotes do ambiente e `-B` para evitar cache de bytecode.

| Etapa | Programa ou teste | Resultado |
|---|---|---|
| C01 | [sources.py](../src/mitm_ids/sources.py) e [quatro testes](../tests/test_c01.py) | [Ata e política local](../../inventario_TCC/ata_TASK-001_v1.5.md) |
| C02 | [measure.py](../src/mitm_ids/measure.py), [amostragem](../src/mitm_ids/sample.py) e [23 testes](../tests/test_c02.py) | [Matriz, limites e revisão manual](../reports/C02-001.md) |
| C03 | [events.py](../src/mitm_ids/events.py) e [cinco testes](../tests/test_c03.py) | [Reconciliação](../reports/C03-001.md) |
| C04 | [audit.py](../src/mitm_ids/audit.py) e [sete testes](../tests/test_c04.py) | [Triagem G1](../reports/G1-triagem-001.md) e [parecer por alvo](../reports/C04-001.md) |

## Conferir sem abrir fontes de tráfego

```powershell
python -X utf8 -S -B -m unittest discover -s tests -v
python -X utf8 -S -B -m src.mitm_ids.check_run
```

O primeiro comando executa os exemplos fictícios. O segundo exige os manifestos locais, compara totais, ordinais, registros, mensagens, rejeições e tabelas contra a execução 001. Não registra endereços de rede ou valores de consultas. O executável utilizado foi o Python integrado do ambiente de trabalho. Os aliases Python do Windows não funcionaram nesta sessão.

## Repetição local com fontes autorizadas

Os módulos não procuram arquivos arbitrários na árvore de dados. A entrada passa pela lista positiva, escopo e verificação com SHA-256 de C01. O seletor de fontes aceita limites inicial inclusivo e final exclusivo. A invocação de amostra exibe campos sanitizados.

```powershell
python -X utf8 -S -B -m src.mitm_ids.sources 0 61
python -X utf8 -S -B -m src.mitm_ids.sample
```

Os módulos de medição criam um diretório novo por etapa e recusam sobrescrita. Exemplo de nova execução local com sufixo livre, somente em ambiente com acesso aprovado, mantendo a evidência 001.

```python
from pathlib import Path
from src.mitm_ids import measure, events, audit

c2, c3, c4 = (Path("results") / f"C0{i}-002" for i in (2, 3, 4))
measure.run(c2)
events.run(c3, c2)
audit.run(c4, c3)
```

Conferir a matriz e uma amostra antes de aceitar novo perfil. Os tempos são relativos dentro da vista. Não interpolar relógios nem converter linhas exportadas em mensagens completas. Os diretórios de resultados e relatórios permanecem locais e ignorados pelo Git. Uma cópia de código isolada não carrega os dados, os dois manifestos nem os relatórios.
