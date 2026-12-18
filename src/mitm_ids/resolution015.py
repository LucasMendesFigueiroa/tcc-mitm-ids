"""Post-hoc resolution audit for 015. No fitting, threshold changes or row exports."""
import csv
from collections import Counter
import numpy as np
from .pilot_data import load, require
from .study015 import REPS, DEST, raw, check_ids, original, table


def resolution(x, y):
    """Upper bound on scenario recall for zero normal flags on this block."""
    groups = [Counter(map(tuple, x[y == c])) for c in (0, 1)]
    shared = groups[0].keys() & groups[1].keys()
    mixed = [sum(g[k] for k in shared) for g in groups]
    return [len(groups[0].keys() | groups[1].keys()), len(shared), *mixed,
            int(y.sum()) - mixed[1], int(y.sum())]


def audit():
    original()
    lines = [('alvo','trecho','representacao','vetores','mistos','normais_mistas',
              'cenario_misto','max_cenario_sem_fp','total_cenario')]
    with (DEST/'metrics.csv').open() as f:
        metrics = list(csv.DictReader(f))
    checks = 0
    for protocol, blocks in load().items():
        check_ids(protocol, blocks)
        for i, z in enumerate(blocks):
            t, y = z['time'], z['y']
            for rep in REPS:
                x = raw(z, rep).reshape(len(y), -1)
                lines.append((protocol, i, rep, *resolution(x, y)))
            if i == 0:
                continue
            keys, idx, counts = np.unique(t*2+y, return_inverse=True, return_counts=True)
            with np.load(DEST/f'{protocol}-{i}.npz', allow_pickle=False) as data:
                for row in metrics:
                    if row['alvo'] != protocol or int(row['trecho']) != i:
                        continue
                    pred = data[row['metodo']] > float(row['limiar'])
                    by_second = np.bincount(idx.ravel(), weights=pred == y) / counts
                    ba = sum(by_second[keys % 2 == c].mean() for c in (0, 1)) / 2
                    require(abs(ba - float(row['ba_segundo'])) < 1e-12, 'time metric')
                    checks += 1
    require(checks == 672, 'missing scores')
    path = DEST/'resolution.csv'
    buf = table(lines)
    if not path.exists():
        with path.open('xb') as f:
            f.write(buf)
    require(path.read_bytes() == buf, 'audit changed')
    print('Verified', checks, 'time metrics and', len(lines)-1, 'resolution profiles')


if __name__ == '__main__':
    audit()
