"""Independent count and operating-point checks, with no model deserialization."""
import csv
import json
import gzip
import numpy as np
from .pilot_data import ROOT, DEST as OLD, digest, read, key, require
from .study015 import DEST, PLAN_HASH, original


def verify():
    original()
    index=json.loads((DEST/'outputs.json').read_text())['files']
    for path,h in index.items():
        require(digest((DEST/path).read_bytes())==h,'file mismatch')
    frozen=json.loads((DEST/'frozen.json').read_text())
    require(frozen['plan']==PLAN_HASH and frozen['code']==digest(
        (ROOT/'src/mitm_ids/study015.py').read_bytes()),'version')
    require(all(index[k]==v for k,v in frozen['files'].items()),'frozen')
    labels={key(r):int(r['classe_publicada']=='cenario') for r in read('results/rotulos-011/classes.csv.gz')}
    with (DEST/'metrics.csv').open() as f:
        rows={(r['alvo'],int(r['trecho']),r['metodo'],r['corte']):r for r in csv.DictReader(f)}
    require(len(rows)==672,'row count')
    for p in ['arp','dns']:
        cuts={}
        for i in (1,2):
            with gzip.open(OLD/f'{p}-{i}.keys.gz','rt') as f:
                y=np.array([labels[tuple(r)] for r in csv.reader(f)])
            with np.load(OLD/f'{p}-{i}.npz',allow_pickle=False) as before:
                rule=before['regra'].astype(int)
                with np.load(DEST/f'{p}-{i}.npz',allow_pickle=False) as after:
                    require(len(after.files)==84,'model count')
                    for tag in after.files:
                        a=after[tag]
                        family,rep,w=tag.split('.')
                        if w=='classe' and rep in ('volume','ambos','local','seq'):
                            require(np.allclose(a,before[family+'.'+rep+'.42'],atol=1e-10,rtol=0),'baseline')
                        if i==1:
                            require(sum(y==0)<100,'different validation population')
                            limit=float(max(a[y==0]))
                            require(limit==frozen['cuts'][p][tag],'cut')
                            cuts[tag]=limit
                        for arm,c in (('fixo',.5),('validacao',cuts[tag])):
                            r=rows.pop((p,i,tag,arm))
                            require(float(r['limiar'])==c,'threshold')
                            pred=a>c
                            normal=pred[y==0]
                            scenario=pred[y==1]
                            fp,tp=int(normal.sum()),int(scenario.sum())
                            tn,fn=len(normal)-fp,len(scenario)-tp
                            require([int(r[k]) for k in ('tn','fp','fn','tp')]==[tn,fp,fn,tp],'confusion')
                            require(abs(float(r['ba'])-((~normal).mean()+scenario.mean())/2)<1e-12,'ba')
                            require(abs(float(r['fpr'])-normal.mean())<1e-12,'fpr')
                            if i==1:
                                require(int(r['ativo_validacao'])==int(tp>0),'activity')
                            require(int(r['so_regra_acerta'])==np.sum((rule==y)&(pred!=y))
                                    and int(r['so_metodo_acerta'])==np.sum((rule!=y)&(pred==y)),'pairs')
            print(p,i,len(y),'OK')
    require(not rows,'unverified')
    print('672 comparisons checked')


if __name__=='__main__':
    verify()

