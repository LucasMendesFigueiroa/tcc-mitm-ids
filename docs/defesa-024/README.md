# Defesa de TCC em LaTeX

O [projeto Beamer](slides/main.tex) tem 12 slides para uma fala de 12 minutos e três slides de apoio. O tempo é uma sugestão de ensaio. Encerre a exposição no slide 12. Para a arguição, o slide 13 trata do ajuste das árvores, o 14 explica a acurácia balanceada de 50% e o 15 propõe como verificar falsificações individuais.

O [roteiro de fala](roteiro/main.tex) tem a mesma numeração. Abra cada pasta como um projeto independente no Overleaf e compile o respectivo `main.tex` com pdfLaTeX. Para obter miniaturas atualizadas no roteiro, coloque o PDF da apresentação com o nome `slides.pdf` ao lado do `main.tex` do roteiro. Sem esse arquivo, o roteiro pode ser compilado apenas com o texto.

## Referências para o ensaio

O [guia de defesa 023](../defesa-023/guia-de-defesa-023.tex) e a [monografia 023](../monografia-023/main.tex) fundamentam a exposição. As tabelas e o gráfico apresentam as contagens publicadas nos estudos do projeto.

| Slides | Onde conferir |
| --- | --- |
| 1 a 6 e 10 | [Discussão e comparação principal](../monografia-023/textuais/discussao-019.tex) |
| 7 a 9 e 11 | [WPA3 e ARP](../monografia-023/textuais/spoofing-021.tex) e [transferência e volumes](../monografia-023/textuais/transferencia-022.tex) |
| 12 e 15 | [Limites e novas coletas](../monografia-023/textuais/conclusao-023.tex) |
| 13 | [Ajuste de Random Forest e XGBoost](../monografia-023/textuais/ajuste-020.tex) |
| 14 | [Resultados de ARP em Att21](../monografia-023/textuais/spoofing-021.tex) |

Em DNS, o slide 5 usa o cabeçalho e um limiar de validação. O slide 10 compara volumes em 4.602 respostas de Evil Twin. O slide 11 recupera 132 respostas normais ao dispensar os campos locais, chegando a 4.734. Em ARP, o slide 7 exige o endereço completo da resposta e os slides 8 e 9 usam volumes. A diferença entre 556 e 562 decorre de seis respostas com MAC abreviado.
