"""015. Retrospective paired sensitivity analysis. Never writes pilot 014."""
import csv
import gzip
import io
import json
import pickle
from pathlib import Path
from datetime import datetime
import numpy as np
from sklearn.preprocessing import StandardScaler
from .pilot_data import ROOT, DEST as OLD, VOLUME, LOCAL, HASHES, load, digest, require
from .pilot_fit import TABS, learner, encode, key_bytes, metrics, METRICS
from . import pilot_nets as nets

DEST = ROOT/'results/estudo-015'
PLAN = ROOT/'reports/estudo-015/plano.md'
PLAN_HASH = '5b71373360ccea91a15ae35043f7267207ac8477c779e4c21ff72dc2b688faea'
OLD_HASH = 'b0e3c3ce389740d80b895ddde565b2e599cdad05684a832010d74460e38aa83a'
WEIGHTS = ('uniforme','classe','segundo')
REL = ('bal5','bal15','bal50','ocupP','ocupR','fracP5','fracR5','dif45')
REPS = ('volume','local','ambos','rel','rel_local','seq')


def original():
    require(digest(PLAN.read_bytes())==PLAN_HASH,'changed plan')
    require(digest((OLD/'outputs.json').read_bytes())==OLD_HASH,'changed archive')
    files=json.loads((OLD/'outputs.json').read_text())['files']
    for path,expected in files.items():
        require(digest((OLD/path).read_bytes())==expected, 'old file changed')
    frozen=json.loads((OLD/'frozen.json').read_text())
    require(frozen['inputs']==HASHES,'sources changed')
    for name,h in frozen['source'].items():
        require(digest(Path(__file__).with_name(name).read_bytes())==h,'pilot source changed')


def weights(y, t, method):
    require(set(y)=={0,1} and len(t)==len(y),'class or clock')
    require(method in WEIGHTS,'method')
    w=np.ones(len(y))
    if method!='uniforme':
        for c in (0,1):
            mask=y==c
            if method=='classe':
                w[mask]=len(y)/(2*mask.sum())
            else:
                _,idx,counts=np.unique(t[mask],return_inverse=True,return_counts=True)
                w[mask]=len(y)/(2*len(counts)*counts[idx.ravel()])
    require(np.isclose(w.sum(),len(y)),'weights')
    return w


def relative(seq):
    require(seq.shape[1:]==(10,2) and np.isfinite(seq).all() and seq.min()>=0, 'history')
    def balance(pair):
        return (pair[:,1]-pair[:,0])/(pair.sum(1)+1.)
    last=seq[:,-1]
    total=seq.sum(1)
    return np.column_stack((balance(last),balance(seq[:,-3:].sum(1)),balance(total),
                            (seq>0).mean(1),last/(1+total),balance(last)-balance(total-last)))


def raw(z,rep):
    if rep=='seq':
        return np.log1p(z['seq']).reshape(-1,2)
    if rep in ('rel','rel_local'):
        x=relative(z['seq'])
        return x if rep=='rel' else np.column_stack((x,np.log1p(z['x'][:,2:])))
    return np.log1p(z['x'][:,{'volume':slice(2),'local':slice(2,None),'ambos':slice(None)}[rep]])


def cutoff(y,s):
    require(set(y)=={0,1} and np.isfinite(s).all(),'validation')
    neg=np.sort(s[y==0])
    return float(neg[-1-len(neg)//100])


def check_ids(p,blocks):
    for i,z in enumerate(blocks):
        require(key_bytes(z)==gzip.decompress((OLD/f'{p}-{i}.keys.gz').read_bytes()),'mismatched sample')


def fit(z):
    y=z['y']
    pack={}
    for rep in REPS:
        x=raw(z,rep)
        scale=StandardScaler().fit(x)
        x=scale.transform(x)
        if rep=='seq':
            x=x.reshape(len(y),10,2)
        models={}
        for mode in WEIGHTS:
            w=weights(y,z['time'],mode)
            for name in (('logit','lstm','cnn') if rep=='seq' else TABS):
                if name in ('cnn','lstm'):
                    model=nets.fit(name,42,x,y,w)[0]
                else:
                    model=learner(name,42).fit(x.reshape(len(y),-1),y,sample_weight=w)
                models[f'{name}.{rep}.{mode}']=model
        pack[rep]=(scale,models)
    return pack


def predict(pack,z):
    scores={}
    for rep,(scale,models) in pack.items():
        x=scale.transform(raw(z,rep)).reshape(len(z['x']),-1)
        rows,inv=np.unique(x,axis=0,return_inverse=True)
        for tag,model in models.items():
            name=tag.split('.')[0]
            if name in ('cnn','lstm'):
                s=nets.predict(name,model,rows.reshape(-1,10,2))
            elif name=='lgbm':
                s=model.booster_.predict(rows,num_threads=1)
            else:
                s=model.predict_proba(rows)[:,1]
            require(np.isfinite(s).all() and s.min()>=0 and s.max()<=1,'invalid score')
            scores[tag]=s[inv.ravel()]
    return scores


def drift(p,blocks):
    arrays=[np.column_stack((z['x'],relative(z['seq']))) for z in blocks]
    rows=[]
    for i in (1,2):
        for c in (-1,0,1):
            a,b=[arrays[j][(blocks[j]['y']==c) | (c==-1)] for j in (0,i)]
            for k,col in enumerate(VOLUME+LOCAL[p]+REL):
                x,y=a[:,k],b[:,k]
                # Empirical CDF distance only. No p-values with repeated observations.
                grid=np.unique(np.concatenate((x,y)))
                def ecdf(values):
                    return np.searchsorted(np.sort(values),grid,side='right')/len(values)
                gap=np.max(np.abs(ecdf(x)-ecdf(y)))
                rows.append((p,i,c,col,len(x),len(y),float(np.median(x)),float(np.median(y)),
                             float(gap),int(((y<x.min())|(y>x.max())).sum())))
    return rows


def summary(z):
    y,t=z['y'],z['time']
    return dict(n=len(y),normal=int(sum(y==0)),cenario=int(sum(y)),prevalencia=float(y.mean()),
                segundos=len(set(t)),pico=int(np.unique(t,return_counts=True)[1].max()),
                segundos_por_classe=[len(set(t[y==k])) for k in (0,1)],
                kish={m:float(len(y)**2/(weights(y,t,m)**2).sum()) for m in WEIGHTS})


def table(rows):
    f=io.StringIO(newline='')
    csv.writer(f,lineterminator='\n').writerows(rows)
    return f.getvalue().encode()


def run():
    original()
    require(not DEST.exists(),'edition exists')
    start=datetime.now().astimezone().isoformat()
    data=load()
    pack={}
    for p,blocks in data.items():
        check_ids(p,blocks)
        print('fit',p,flush=True)
        pack[p]=fit(blocks[0])
    files={}
    DEST.mkdir(exist_ok=False)
    def write(name,b):
        with (DEST/name).open('xb') as f:
            f.write(b)
        files[name]=digest(b)
    cuts={}
    def estimates(p,i):
        s=predict(pack[p],data[p][i])
        # Compare every unchanged arm before interpreting any differences.
        with np.load(OLD/f'{p}-{i}.npz',allow_pickle=False) as prior:
            checks=[]
            for tag,score in s.items():
                name,rep,w=tag.split('.')
                if w=='classe' and rep in ('seq','ambos','volume','local'):
                    checks.append(np.max(np.abs(score-prior[f'{name}.{rep}.42'])))
            require(len(checks)==18 and max(checks)<1e-10,'baseline changed')
            print(p,i,'controls',len(checks),'max diff',float(max(checks)),flush=True)
        buffer=io.BytesIO()
        np.savez_compressed(buffer,**s)
        write(f'{p}-{i}.npz',buffer.getvalue())
        return s
    val={}
    for p,blocks in data.items():
        write(p+'.pkl',pickle.dumps(pack[p],protocol=5))
        val[p]=estimates(p,1)
        cuts[p]={k:cutoff(blocks[1]['y'],s) for k,s in val[p].items()}
    frozen=dict(plan=PLAN_HASH,archive=OLD_HASH,code=digest(Path(__file__).read_bytes()),
                start=start,freeze=datetime.now().astimezone().isoformat(),seed=42,
                cuts=cuts,files=dict(files))
    write('frozen.json',encode(frozen))
    print('frozen',files['frozen.json'],flush=True)
    rows=[('alvo','trecho','metodo','corte','limiar','ativo_validacao','ba_segundo',*METRICS)]
    shifts=[('alvo','trecho','classe','campo','n0','n','mediana0','mediana','KS','fora_faixa')]
    support={}
    for p,blocks in data.items():
        final=estimates(p,2)
        shifts.extend(drift(p,blocks))
        support[p]=[summary(z) for z in blocks]
        for i,scores in ((1,val[p]),(2,final)):
            z=blocks[i]
            y=z['y']
            w=weights(y,z['time'],'segundo')
            rule=z['x'][:,1]>z['x'][:,0]
            for name,s in scores.items():
                for mode,cut in [('fixo',.5),('validacao',cuts[p][name])]:
                    pred=s>cut
                    active=int(np.any(val[p][name][blocks[1]['y']==1]>cut))
                    rows.append((p,i,name,mode,cut,active,float(np.average(y==pred,weights=w)),
                                 *metrics(y,pred,rule)))
    write('metrics.csv',table(rows))
    write('drift.csv',table(shifts))
    write('support.json',encode(support))
    write('outputs.json',encode(dict(files=files,end=datetime.now().astimezone().isoformat())))


if __name__=='__main__':
    run()
