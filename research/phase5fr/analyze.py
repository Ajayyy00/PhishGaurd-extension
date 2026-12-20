"""Prespecified paired family analysis. All rates are fractions of the stated role."""
from common import *
ARMS=['P0','P1','P2','P3','P4','P2-T']
SCHEMES=['http','https','pooled']
PAIRS=[(5,1),(2,1),(5,2)]
def analyze(panel):
    rows,m=load(panel)
    n=len(rows)
    scores=np.stack([m[k] for k in METRICS],axis=-1)
    per=scores.sum(axis=4,dtype='i4') # setting x scheme x arm x family x outcome
    duration=m['maxMs'].max((3,4))
    counts={k:v.sum((3,4),dtype='i4') for k,v in m.items() if k!='maxMs'}
    arms=[]
    for j,row in enumerate(rows):
        for h in range(2):
            for a,arm in enumerate(ARMS):
                arms.append(dict(row,scheme=SCHEMES[h],arm=arm,perRole=8192,maxMs=duration[j,h,a],
                   **{k:v[j,h,a] for k,v in counts.items()}))
    table(OUT/(panel+'-arms.csv'),arms)
    # Deduplicate exactly identical family vectors across contrasts before resampling.
    diff=np.stack([per[:,:,x]-per[:,:,y] for x,y in PAIRS],axis=1)
    # Work in units of half a count to retain the equal mixture exactly.
    diff=np.concatenate((2*diff,diff.sum(axis=2,keepdims=True)),axis=2)
    diff=np.moveaxis(diff,-1,-2)
    unique,idx=np.unique(diff.reshape(-1,16),axis=0,return_inverse=True)
    bounds=ci(unique/1024)[idx].reshape(*diff.shape[:-1],2)
    effects=[]
    for j in range(-1,n):
        if j<0 and panel!='primary':
            continue
        for i,(x,y) in enumerate(PAIRS):
            for h,name in enumerate(SCHEMES):
                z=diff[:,i,h].mean(0)/1024 if j<0 else diff[j,i,h]/1024
                interval=ci(z) if j<0 else bounds[j,i,h]
                p,f,c=z.mean(1)
                base=per[:,h,x] if h<2 else per[:,:,x].mean(1)
                limit=duration[:,h,x] if h<2 else duration[:,:,x].max(1)
                u=(base.mean((0,1)) if j<0 else base[j].mean(0))/512
                d=limit.max() if j<0 else limit[j]
                valid=gates(p,interval[0,0],f,c)
                absolute_ok=absolute(u[0],u[2],d)
                r=dict(id='macro' if j<0 else j,scheme=name,comparison=ARMS[x]+' vs '+ARMS[y],
                       perRole=8192*(1 if h<2 else 2)*(n if j<0 else 1),
                       preventionRate=u[0],completionRate=u[2],maxMs=d,relative=int(valid),absolute=int(absolute_ok),
                       both=int(valid and absolute_ok))
                for k,metric in enumerate(METRICS):
                    r.update({metric:z[k].mean(),metric+'Lo':interval[k,0],metric+'Hi':interval[k,1]})
                effects.append(r)
    table(OUT/(panel+'-effects.csv'),effects)
    print(panel,n,'cells',len(unique),'distinct family vectors')
    if panel!='primary':
        return
    # Descriptive HTTP weights with fixed population within transport.
    mixtures=[]
    for i,(x,y) in enumerate(PAIRS):
        for w in [0,.25,.5,.75,1]:
            fam=(w*diff[:,i,0]+(1-w)*diff[:,i,1])/1024
            lo,hi=ci(fam[:,0]).T
            av=fam.mean(2)
            positive=gates(av[:,0],lo,av[:,1],av[:,2])
            levels=(w*per[:,0,x]+(1-w)*per[:,1,x]).mean(1)/512
            maximum=duration[:,0,x] if w==1 else duration[:,1,x] if w==0 else duration[:,:,x].max(1)
            ab=absolute(levels[:,0],levels[:,2],maximum)
            mixtures.append(dict(comparison=ARMS[x]+' vs '+ARMS[y],http=w,
              relative=positive.sum(),absolute=ab.sum(),both=(positive&ab).sum(),**dict(zip(METRICS,av.mean(0)))))
    table(OUT/'mixtures.csv',mixtures)
    omit=[]
    for drop in range(16):
        a=(per-scores[:,:,:,: ,drop,:])/480
        for x,y in PAIRS:
            for h,name in enumerate(SCHEMES):
                b=a[:,h] if h<2 else a.mean(1)
                v=(b[:,x]-b[:,y]).mean(0).T
                limits=ci(v)
                r=dict(omit=drop,scheme=name,comparison=ARMS[x]+' vs '+ARMS[y],perRole=7680*n*(1 if h<2 else 2))
                for k,metric in enumerate(METRICS):
                    r.update({metric:v[k].mean(),metric+'Lo':limits[k,0],metric+'Hi':limits[k,1]})
                omit.append(r)
    table(OUT/'omit.csv',omit)
    slot=[]
    for h in range(2):
        for k in range(16):
            for a in (1,2,5):
                slot.append(dict(scheme=SCHEMES[h],slot=k,arm=ARMS[a],perRole=512*n,
                    **{key:v[:,h,a,:,k].sum() for key,v in m.items() if key!='maxMs'}))
    table(OUT/'slots.csv',slot)
    for r in effects[:3]:
        print(r)
if __name__=='__main__':
    for panel in ['primary','timing','port']:
        analyze(panel)
