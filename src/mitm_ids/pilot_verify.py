"""Reconcile immutable score tables with labels and model-independent metrics."""
import csv
import gzip
import json
import sys
from collections import Counter
import numpy as np
from sklearn.metrics import confusion_matrix, balanced_accuracy_score, f1_score
from .pilot_data import DEST, ROOT, HASHES, digest, read, key, require, checked, TOTALS


def verify(path=DEST):
    archive=json.loads((path/'outputs.json').read_text())
    frozen=json.loads((path/'frozen.json').read_text())
    for name,h in archive['files'].items():
        require(digest((path/name).read_bytes())==h,'artifact changed')
    for name,h in frozen['files'].items():
        require(archive['files'][name]==h,'unfrozen artifact')
    require((path/'frozen.sha256').read_text().split()[0]==archive['files']['frozen.json'],'manifest hash')
    require(frozen['inputs']==HASHES,'inputs')
    require(frozen['protocol']==digest((ROOT/'reports/piloto-014/protocolo.md').read_bytes()),'plan')
    for name,h in frozen['source'].items():
        require(digest((ROOT/'src/mitm_ids'/name).read_bytes())==h,'source')
    for name in HASHES:
        checked(name)
    with (path/'metrics.csv').open() as f:
        report={(r['alvo'],int(r['trecho']),r['metodo']):r for r in csv.DictReader(f)}
    require(len(report)==306,'score table')
    queue={key(r) for r in read("reports/revisao-013/casos.csv")}
    y={key(r):int(r['classe_publicada']=='cenario') for r in read('results/rotulos-011/classes.csv.gz')}
    seen=set()
    checks={}
    for p in ('dns','arp'):
        checks[p]=[]
        src=iter(read(f'results/atributos-012b/{p}.csv.gz'))
        for i,n in enumerate(TOTALS[p]):
            with gzip.open(path/f'{p}-{i}.keys.gz','rt') as f:
                ids=[tuple(r) for r in csv.reader(f)]
            require(len(ids)==len(set(ids))==n and seen.isdisjoint(ids),'key overlap')
            seen.update(ids)
            target=np.array([y[k] for k in ids])
            flag=np.array([k in queue for k in ids])
            rule=[]
            for k in ids:
                row=next(src)
                require(key(row)==k,'key order')
                rule.append(int(row['respostas_5s'])>int(row['pedidos_5s']))
            rule=np.array(rule)
            details=dict(normal=int(sum(target==0)),cenario=int(sum(target)),review=int(sum(flag)))
            checks[p].append(details)
            with np.load(path/f'{p}-{i}.npz',allow_pickle=False) as scores:
                require(len(scores.files)==51 and np.array_equal(rule,scores['regra']),'rule')
                for name in scores.files:
                    r=report.pop((p,i,name))
                    pred=scores[name]>.5
                    tn,fp,fn,tp=map(int,confusion_matrix(target,pred,labels=[0,1]).ravel())
                    require([tn,fp,fn,tp]==[int(r[c]) for c in ('tn','fp','fn','tp')],'matrix')
                    for field,value in [('acc',(tn+tp)/n),('ba',balanced_accuracy_score(target,pred)),
                                        ('f1',f1_score(target,pred)),('tpr',tp/(tp+fn)),
                                        ('tnr',tn/(tn+fp)),('fpr',fp/(fp+tn))]:
                        require(abs(float(r[field])-value)<1e-12,'metric')
                    require((float(r['precision'])==tp/(tp+fp)) if tp+fp else r['precision']=='','precision')
                    correct=pred==target
                    same=rule==target
                    for col,index in [('so_regra_acerta',same & ~correct),('so_metodo_acerta',~same & correct)]:
                        require(int(r[col])==np.count_nonzero(index),'pairs')
            print(p,i,details,flush=True)
        require(next(src,None) is None, 'remaining vectors')
    require(not report and len(seen & queue)==280 and len(seen)==192534,'totals')
    print('OK',len(seen),'responses, 306 rows, 280 reviewed, frozen',archive['files']['frozen.json'])


if __name__=='__main__':
    verify()

