"""Phase 4A-DQ F-tree features and training on caller-supplied eligible arrays."""
import numpy as np
import lightgbm as lgb
SEED=20261213
def check(ok,why):
    if not ok: raise ValueError(why)
URL=['v6','v4']
FUSION=['F-tree','F-linear']
CONFIG=dict(objective='binary',num_iterations=240,learning_rate=.055,num_leaves=31,
        min_data_in_leaf=40,feature_fraction=.8,lambda_l2=2,seed=SEED,
        num_threads=4,deterministic=True,force_col_wise=True,verbosity=-1)
def joint(arr):
    scores=np.column_stack([arr[k] for k in URL]).astype('f8')
    check(np.isfinite(scores).all() and ((0<=scores)&(scores<=1)).all(),'URL missing')
    p=np.clip(scores,1e-7,1-1e-7)
    g=arr['gte']
    present=np.isfinite(g).all(axis=1)
    check((present|np.isnan(g).all(axis=1)).all(),'partial embedding')
    ctx=np.asarray(arr['context'])
    check(np.isfinite(ctx).all() and (ctx>=0).all(),'context')
    return np.column_stack([np.log(p/(1-p)),present,np.log1p(ctx),np.nan_to_num(g)]).astype('f4')


def fit_tree(arr,y):
    X=joint(arr)
    m=np.isfinite(X).all(axis=1)
    check(len(y)==len(m) and np.unique(y[m]).tolist()==[0,1],'eligible training labels')
    return lgb.train(CONFIG.copy(),lgb.Dataset(X[m],label=y[m]),num_boost_round=240)
