"""Small reproducible random forest demonstration on invented counts only."""
import json
from random import Random

from .metrics import evaluate, paired


def impurity_cost(rows):
    """Size times binary Gini impurity."""
    n = len(rows)
    ones = sum(y for _, y in rows)
    return 2 * ones * (n - ones) / n


def build(rows, rng, depth):
    """One random candidate variable per node. Equal costs favor the lower cut."""
    fraction = sum(y for _, y in rows) / len(rows)
    if depth == 0 or fraction in (0, 1):
        return fraction
    col = rng.randrange(2)
    values = sorted({x[col] for x, _ in rows})
    best = impurity_cost(rows)
    split = None
    for a, b in zip(values, values[1:]):
        cut = (a + b) / 2
        left = [r for r in rows if r[0][col] <= cut]
        right = [r for r in rows if r[0][col] > cut]
        cost = impurity_cost(left) + impurity_cost(right)
        if cost < best:
            best = cost
            split = cut, left, right
    if split is None:
        return fraction
    cut, left, right = split
    return (col, cut, build(left, rng, depth-1), build(right, rng, depth-1))


def predict(tree, x):
    while isinstance(tree, tuple):
        col, cut, left, right = tree
        tree = left if x[col] <= cut else right
    return tree


def experiment(*, invert_reference=False):
    """No files, external libraries, tuning, or dataset inputs."""
    rng = Random(9)
    train = [((q, r), int(r >= 4 and q <= 4)) for q in range(0, 7, 2) for r in range(0, 7, 2)]
    points = [(1, 1), (1, 3), (1, 5), (3, 1), (3, 5), (5, 5)]
    trees = [build(rng.choices(train, k=len(train)), rng, 3) for _ in range(51)]
    scores = [sum(predict(t, x) for t in trees) / len(trees) for x in points]
    predictions = list(enumerate(int(p > .5) for p in scores))
    rules = list(enumerate(int(r > q) for q, r in points))
    truth = list(enumerate(int(r >= 4 and q <= 4) ^ int(invert_reference) for q, r in points))
    return dict(escopo="ficticio, sem AWID3 ou WPA3", edicao="009", semente=9,
                arvores=len(trees), profundidade=3, treino=len(train), pontos=points,
                escores=scores, regra=evaluate(truth, rules), floresta=evaluate(truth, predictions),
                pares=paired(truth, rules, predictions))


if __name__ == "__main__":
    print(json.dumps(experiment(), indent=2))
