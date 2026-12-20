"""DQ2 on aligned C1 and F-tree margins, trained only on S-fit."""
import numpy as np
import lightgbm as lgb
from sklearn.linear_model import LogisticRegression
def check(ok,why):
    if not ok: raise ValueError(why)
SEED=20261213
NAMES=('linear','tree')
REF=('C1','F-tree','v6','v4')
TREE=dict(objective='binary',learning_rate=.07,num_leaves=5,max_depth=3,min_data_in_leaf=40,
          lambda_l2=3.,monotone_constraints=[1,1],seed=SEED,num_threads=2,
          deterministic=True,force_col_wise=True,verbosity=-1)
ROUNDS=60

def margins(values):
    a=np.asarray(values['C1'],dtype=float)
    b=np.asarray(values['F-tree'],dtype=float)
    check(a.ndim==1 and a.shape==b.shape,'margin alignment')
    return np.column_stack([a,b])

def scaled(x,center,scale):
    return np.clip((x-np.array(center))/np.array(scale),-8.,8.)

def train(name,x,y):
    check(name in NAMES and x.shape==(len(y),2) and np.isfinite(x).all(),'fit population')
    check(np.unique(y).tolist()==[0,1],'both labels')
    center=x.mean(0)
    scale=x.std(0)
    check(np.all(scale>0),'constant margin')
    z=scaled(x,center,scale)
    if name=='linear':
        model=LogisticRegression(C=1.,solver='lbfgs',max_iter=1000,tol=1e-8,random_state=SEED).fit(z,y)
        check(model.n_iter_[0]<1000,'convergence')
        data=dict(weights=model.coef_[0],bias=float(model.intercept_[0]))
    else:
        model=lgb.train(TREE.copy(),lgb.Dataset(z,label=y),num_boost_round=ROUNDS)
        data=dict(booster=model.model_to_string())
    return dict(name=name,center=center,scale=scale,**data)

def predict(model,x):
    check(x.ndim==2 and x.shape[1]==2,'shape')
    result=np.full(len(x),np.nan)
    ok=np.isfinite(x).all(axis=1)
    if not ok.any():return result
    z=scaled(x[ok],model['center'],model['scale'])
    if model['name']=='linear':
        result[ok]=z@model['weights']+model['bias']
    else:
        check(model['name']=='tree','family')
        result[ok]=lgb.Booster(model_str=model['booster']).predict(z,raw_score=True,num_threads=2)
    check(np.isfinite(result[ok]).all(),'numeric output')
    return result
