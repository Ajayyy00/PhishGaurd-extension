"""Statistics for exact public integer counts. Only equal-sized families enter the paired bootstrap."""
import os
for key in ('OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','OMP_NUM_THREADS'):
    os.environ[key]='1'
import csv,io,json,gzip
from pathlib import Path
import numpy as np
HERE=Path(__file__).resolve().parent
OUT=HERE/'results'
def require(ok,msg):
    if not ok:
        raise ValueError(msg)

def write(path,body):
    raw=body.encode()
    if path.exists():
        require(path.read_bytes()==raw,'changed output '+str(path))
    else:
        path.write_bytes(raw)

def table(path,rows):
    buf=io.StringIO()
    w=csv.DictWriter(buf,fieldnames=list(rows[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(rows)
    write(path,buf.getvalue())

def load(panel):
    meta=json.loads((OUT/(panel+'.json')).read_bytes())
    n=len(meta['rows'])
    old=panel=='original'
    require(n=={'original':840,'primary':840,'port':15,'timing':350}[panel] and meta['panel']==panel,'panel')
    require(meta['twins']==(0 if old else n*16384) and meta['controls']==n*16384*(1 if old else 2),'pairs')
    F=meta['fields']
    mat=np.frombuffer(gzip.decompress((OUT/(panel+'.i16.gz')).read_bytes()),dtype='<i2').reshape(n,2,-1,16,16,len(F))
    require(mat.shape[2]==(2 if old else 6),'arms')
    require(np.all(mat[...,0].sum(1)==(64 if old else 128)) and np.array_equal(mat[...,1],mat[...,0]),'control coverage')
    if not old:
        require(np.all(mat[...,0]==64),'balance')
    require(not mat[...,F.index('stale')].any(),'stale action')
    require(np.all(mat[...,F.index('dest')]<=mat[...,F.index('page')]),'endpoint')
    require(np.all(mat[...,F.index('prevention')]+mat[...,F.index('page')]<=32),'exposure')
    return meta['rows'],dict(zip(F,np.moveaxis(mat,-1,0)))

W=np.random.default_rng(5050622).multinomial(16,np.full(16,1/16),10000).T/16
def ci(x):
    require(x.shape[-1]==16,'family axis')
    flat=x.reshape(-1,16)
    return np.concatenate([np.quantile(chunk@W,[.025,.975],axis=1).T
                           for chunk in np.array_split(flat,(len(flat)+99)//100)]).reshape(*x.shape[:-1],2)

def gates(gain,lo,friction,completion,valid=True,stale=0):
    return (gain>0)&(lo>0)&(friction<=.05)&(completion>=-.05)&valid&(stale==0)

def absolute(p,c,d):
    return (p>=.9)&(c>=.98)&(d>=0)&(d<=320)

METRICS=['prevention','interruption','completion']
