"""Offline raw-margin estimators. All learned transformations fit on T."""
import numpy as np
SEED = 20261210
COUNTS = {'T':[52436,28849]}
CONFIG = {'shortcut':1, 'A01':.1, 'A1':1, 'B15':15, 'B31':31, 'C01':.1, 'C1':1}
def require(ok,reason):
    if not ok:raise ValueError(reason)

import lightgbm as lgb
from scipy import sparse
from sklearn.feature_extraction.text import HashingVectorizer, TfidfTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.exceptions import ConvergenceWarning
import warnings

VECTOR = HashingVectorizer(analyzer='char', ngram_range=(3,5), n_features=262144,
                           alternate_sign=False, norm=None, dtype=np.float32)


def transform(model, data, fitting=False):
    family = model['name'][0]
    lex = data['lex']
    if family=='s':
        suffix = [[v.split('://',1)[1].split('/',1)[0].rsplit('.',1)[-1]] for v in data['text']]
        simple = lex[:,[0,15,21]]
        if fitting:
            model['scale'] = StandardScaler().fit(simple)
            model['suffix'] = OneHotEncoder(handle_unknown='ignore').fit(suffix)
        return sparse.hstack([model['scale'].transform(simple),model['suffix'].transform(suffix)],format='csr')
    if family=='B':
        return np.ascontiguousarray(lex[:,model['keep']])
    counts = VECTOR.transform(data['text'])
    if fitting:
        model['idf'] = TfidfTransformer(sublinear_tf=True,norm='l2').fit(counts)
    char = model['idf'].transform(counts,copy=False)
    if family=='A':
        return char
    block = lex[:,model['keep']]
    if fitting:
        model['scale'] = StandardScaler().fit(block)
    return sparse.hstack([char,model['scale'].transform(block)],format='csr')


def fit(name, data):
    require(list(np.bincount(data['y']))==COUNTS['T'],'non-T fit')
    model={'name':name,'keep':np.ptp(data['lex'],axis=0)>0}
    x=transform(model,data,True)
    if name.startswith('B'):
        params=dict(objective='binary',num_leaves=CONFIG[name],min_data_in_leaf=50,
                    learning_rate=.05,verbosity=-1,num_threads=4,seed=SEED,
                    device_type='cpu',deterministic=True,force_col_wise=True)
        model['estimator']=lgb.train(params,lgb.Dataset(x,label=data['y']),num_boost_round=150)
        iterations=model['estimator'].current_iteration()
        require(iterations==150,'incomplete boosting')
    else:
        estimator=LogisticRegression(solver='liblinear',penalty='l2',dual=False,C=CONFIG[name],
                                     random_state=SEED,max_iter=1000,tol=1e-4)
        with warnings.catch_warnings():
            warnings.simplefilter('error', ConvergenceWarning)
            model['estimator']=estimator.fit(x,data['y'])
        iterations=int(estimator.n_iter_[0])
        require(list(estimator.classes_)==[0,1],'score direction')
    return model,iterations,x.shape


def predict(model,x):
    estimator=model['estimator']
    if model['name'].startswith('B'):
        return estimator.predict(x,raw_score=True,num_threads=1)
    return estimator.decision_function(x)


def scores(model,data):
    return np.asarray(predict(model,transform(model,data)),dtype='f8')
