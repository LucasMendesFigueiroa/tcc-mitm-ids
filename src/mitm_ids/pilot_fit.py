"""Frozen Att21 pilot. No fitting on validation or final periods."""
import csv
import gzip
import io
import json
import os
import platform
import pickle
import sys
import time
from datetime import datetime
from importlib.metadata import version
from pathlib import Path

import numpy as np
from sklearn.decomposition import PCA
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier
from lightgbm import LGBMClassifier
from xgboost import XGBClassifier

from . import pilot_nets as nets
from .pilot_data import ROOT, DEST, KEY, VOLUME, LOCAL, HASHES, checked, digest, load, require
from .pca_audit import project

PLAN = ROOT/'reports/piloto-014/protocolo.md'
SIGNATURE = 'b1d0f02e910f9f4a0a77d4338349488f2b270b633aa8accd49e8af2d6f7e6db8'
SEEDS = (42,7,17,73,101)
TABS = ('logit','tree','rf','xgb','lgbm')
REPS = ('volume','local','ambos','pca')
METRICS = ('tn','fp','fn','tp','acc','ba','tpr','tnr','fpr','precision','f1',
           'so_regra_acerta','so_metodo_acerta','regra_exclusiva_normal','metodo_exclusivo_normal')


def learner(name, seed):
    if name=='logit':
        return LogisticRegression(alpha=1., max_iter=1000, random_state=seed)
    if name=='tree':
        return DecisionTreeClassifier(max_depth=3,min_samples_leaf=3,random_state=seed)
    if name=='rf':
        return RandomForestClassifier(n_estimators=100,max_depth=4,min_samples_leaf=2,
                                      max_features="sqrt",random_state=seed,n_jobs=1)
    common=dict(n_estimators=50,max_depth=3,learning_rate=.05,reg_lambda=1.,
                random_state=seed,n_jobs=1)
    if name=='xgb':
        return XGBClassifier(objective='binary:logistic',**common)
    if name=='lgbm':
        return LGBMClassifier(num_leaves=8,min_child_samples=3,verbosity=-1,**common)
    raise ValueError(name)


def matrix(x, rep):
    if rep=='seq':
        return np.log1p(x).reshape(-1,2)
    subset={'local':slice(2,None),'volume':slice(2),'ambos':slice(None),'pca':slice(None)}
    return np.log1p(x[:,subset[rep]])


def transform(pre, x, rep):
    scale, reduction = pre
    z = scale.transform(matrix(x,rep))
    if rep=='seq':
        return z.reshape(len(x),10,2)
    return reduction.transform(z) if reduction is not None else z


def fit_block(p, z):
    y=z['y']
    require(set(y)=={0,1},'missing training class')
    require(z['x'].shape==(len(y),len(VOLUME+LOCAL[p])) and
            z['seq'].shape==(len(y),10,2),'invalid predictors')
    w = len(y)/(2*np.bincount(y)[y])
    preprocessing, models, loss, costs = {}, {}, {}, {}
    for rep in REPS+('seq',):
        raw=z['seq'] if rep=='seq' else z['x']
        a=matrix(raw,rep)
        scale=StandardScaler().fit(a)
        pc=PCA(n_components=.95,svd_solver='full').fit(scale.transform(a)) if rep=='pca' else None
        preprocessing[rep]=(scale,pc)
        x=transform((scale,pc),raw,rep)
        for name in (('logit','cnn','lstm') if rep=='seq' else TABS):
            for seed in (SEEDS if name in ('rf','cnn','lstm') else SEEDS[:1]):
                label=f'{name}.{rep}.{seed}'
                start=time.perf_counter()
                if name in ('lstm','cnn'):
                    models[label],loss[label]=nets.fit(name,seed,x,y,w)
                else:
                    model=learner(name,seed)
                    model.fit(x.reshape(len(y),-1),y,sample_weight=w)
                    models[label]=model
                costs[label]=time.perf_counter()-start
    return dict(pre=preprocessing,models=models,threshold=.5,columns=VOLUME+LOCAL[p]),loss,costs


def scores(pack,z,pcad):
    xs=z['x']
    rule=(xs[:,1]>xs[:,0]).astype(float)
    residual=np.array([project(pair,pcad)[1]**2 > pcad['q95'] for pair in xs],float)
    out={'regra':rule,'pcad':residual,'normal':np.zeros(len(xs)),'cenario':np.ones(len(xs))}
    for rep,pre in pack['pre'].items():
        raw=z['seq'] if rep=='seq' else xs
        x=transform(pre,raw,rep)
        # Repeated feature rows have identical scores. Preserve original multiplicities.
        distinct,inv=np.unique(x.reshape(len(x),-1),axis=0,return_inverse=True)
        for label,model in pack['models'].items():
            name,mode,seed=label.split('.')
            if rep!=mode:
                continue
            if name in ('cnn','lstm'):
                s=nets.predict(name,model,distinct.reshape(-1,10,2))
            elif name=='lgbm':
                s=model.booster_.predict(distinct,num_threads=1)
            else:
                s=model.predict_proba(distinct)[:,1]
            require(np.isfinite(s).all() and s.min()>=0 and s.max()<=1, 'bad score')
            out[label]=s[inv.ravel()]
    return out


def metrics(y,pred,rule):
    tn,fp,fn,tp=map(int,np.bincount(2*y+pred,minlength=4))
    tpr=tp/(tp+fn)
    fpr=fp/(tn+fp)
    a=(rule==y)&(pred!=y)
    b=(rule!=y)&(pred==y)
    return (tn,fp,fn,tp,(tn+tp)/len(y),(1-fpr+tpr)/2,tpr,1-fpr,fpr,
            tp/(tp+fp) if tp+fp else None,2*tp/(2*tp+fp+fn),
            int(a.sum()),int(b.sum()),int(a[y==0].sum()),int(b[y==0].sum()))


def encode(data):
    return json.dumps(data,ensure_ascii=False,indent=2,sort_keys=True,allow_nan=False).encode('utf8')


def key_bytes(z):
    return ('\n'.join(','.join(k) for k in z['keys'])+'\n').encode()


def run():
    require(digest(PLAN.read_bytes())==SIGNATURE,'changed protocol')
    require(not DEST.exists(), 'preserve prior run')
    started=datetime.now().astimezone().isoformat()
    data=load()
    params, costs, traces, bundles = {}, {}, {}, {}
    for p,blocks in data.items():
        print('fit',p,len(blocks[0]['y']),flush=True)
        bundle,traces[p],costs[p]=fit_block(p,blocks[0])
        bundles[p]=bundle
        params[p]={k:{n:('NaN' if isinstance(v,float) and np.isnan(v) else v) for n,v in m.get_params().items()} for k,m in bundle['models'].items() if hasattr(m,'get_params')}
        pc=bundle['pre']['pca'][1]
        print('PCA',p,pc.n_components_,sum(pc.explained_variance_ratio_),flush=True)
    # Serialize only locally generated objects. Never import arbitrary pickle files.
    DEST.mkdir(exist_ok=False)
    files={}
    def write(name,payload):
        with (DEST/name).open('xb') as f:
            f.write(payload)
        files[name]=digest(payload)
    for p,pack in bundles.items():
        write(p+'.pkl',pickle.dumps(pack,protocol=5))
        for i,b in enumerate(data[p]):
            write(f'{p}-{i}.keys.gz',gzip.compress(key_bytes(b),mtime=0))
    write('loss.json',encode(traces))
    write('fit_seconds.json',encode(costs))
    write('parameters.json',encode(params))
    code={f.name:digest(f.read_bytes()) for f in Path(__file__).parent.glob('pilot_*.py')}
    meta=dict(start=started,frozen=datetime.now().astimezone().isoformat(),inputs=HASHES,
        protocol=SIGNATURE,source=code,training_block=0,threshold=.5,seeds=SEEDS,
        packages={name:version(name) for name in ('scikit-learn','numpy','scipy','joblib',
                  'xgboost','lightgbm','threadpoolctl','cloudpickle','narwhals')},
        system=[platform.system(),platform.machine(),platform.processor(),os.cpu_count(),sys.version],
        dimensions={p:pack['pre']['pca'][1].explained_variance_ratio_.tolist() for p,pack in bundles.items()},
        files=dict(files))
    write('frozen.json',encode(meta))
    write('frozen.sha256',(files['frozen.json']+'  frozen.json\n').encode())
    print('frozen',files['frozen.json'],flush=True)
    pcad=json.loads(checked('reports/pca-010.json'))['results']
    rows=[]
    for p,blocks in data.items():
        for i,z in enumerate(blocks):
            # Predictions sealed before joining to the labels for this period.
            s=scores(bundles[p],z,pcad[p]['fit'])
            buff=io.BytesIO()
            np.savez_compressed(buff,**s)
            write(f'{p}-{i}.npz',buff.getvalue())
            y=z['y']
            require(set(y)=={0,1},'empty class in report')
            for name,prob in s.items():
                rows.append((p,i,name,*metrics(y,prob>.5,s['regra']>.5)))
            print(p,i,len(s),flush=True)
    buf=io.StringIO(newline='')
    w=csv.writer(buf,lineterminator='\n')
    w.writerow(('alvo','trecho','metodo',*METRICS))
    w.writerows(rows)
    write('metrics.csv',buf.getvalue().encode())
    write('outputs.json',encode(dict(files=files,end=datetime.now().astimezone().isoformat())))


if __name__=='__main__':
    run()
