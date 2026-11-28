# Hypothesis stated before running: turn-taking makes partners' per-window lateness alternate,
# so lag-1 (one window) cross-correlation of arrival residuals is HIGHER for partners.
import json, glob, collections, random, itertools, statistics as st, math
A='../research/fosdem-2027/experiment/runs'
clients=[f'C{i}' for i in range(8)]
key=lambda a,b:'-'.join(sorted([a,b]))
def matchings(lst):
    if not lst: return [[]]
    a=lst[0]; out=[]
    for i,b in enumerate(lst[1:]):
        rest=[x for j,x in enumerate(lst[1:]) if j!=i]
        for m in matchings(rest): out.append([(a,b)]+m)
    return out
M=matchings(clients)
def corr(x,y):
    if len(x)<3: return 0.0
    mx=sum(x)/len(x); my=sum(y)/len(y)
    sx=sum((a-mx)**2 for a in x); sy=sum((b-my)**2 for b in y)
    return sum((a-mx)*(b-my) for a,b in zip(x,y))/math.sqrt(sx*sy) if sx*sy else 0.0
batches=[]
for cohort in ['cohort-6OUVKN','cohort-urA4qS']:
    for d in sorted(glob.glob(f'{A}/{cohort}/batch-*')):
        cfg=json.load(open(d+'/observer/public-config.json')); gt=json.load(open(d+'/evaluator/groundtruth.json'))
        W=cfg['windowMs']; groups=collections.defaultdict(dict)
        for l in open(d+'/observer/http.jsonl'):
            r=json.loads(l)
            if r['kind']!='request' or r['client'] is None or r['method']=='OPTIONS': continue
            t=r['receivedMs']
            if t<cfg['startMs']+2*W or t>=cfg['stopMs']-W: continue
            w=int(t//W); rel=int((t-cfg['startMs'])//W)
            parts=[]
            for p in r['path'].split('/'):
                if p.isdigit() and abs(int(p)-w)<=4: parts.append('w%+d'%(int(p)-w))
                else: parts.append(p)
            route=r['method']+' '+'/'.join(parts)
            if r['path'].endswith('/append'):
                ph=(t%W)/W; offs=[0.325,0.375,0.425,0.475,0.525]; dd=[abs(ph-o) for o in offs]; route+=' slot%d'%dd.index(min(dd))
            g=(rel,route)
            if r['client'] not in groups[g]: groups[g][r['client']]=t-w*W
        res=collections.defaultdict(dict)  # client -> (route, rel) -> residual
        for (rel,route),grp in groups.items():
            if len(grp)<6: continue
            med=st.median(grp.values())
            for c,v in grp.items(): res[c][(route,rel)]=v-med
        batches.append(dict(cohort=cohort,d=d.split('/')[-1],cond=cfg['condition'],res=res,truth=set(key(a,b) for a,b in gt['pairs'])))
routes=collections.Counter(k[0] for b in batches[:1] for k in b['res']['C0']); print('normalised routes:', len(routes), list(routes.items())[:14])
def lagfeat(b,a,c,lag):
    xa=b['res'][a]; xc=b['res'][c]; X=[];Y=[]
    for (route,rel),v in xa.items():
        k=(route,rel+lag)
        if k in xc: X.append(v); Y.append(xc[k])
    if lag!=0:
        for (route,rel),v in xc.items():
            k=(route,rel+lag)
            if k in xa: X.append(v); Y.append(xa[k])
    return corr(X,Y)
def auc(sc,truth):
    pos=[v for k,v in sc.items() if k in truth]; neg=[v for k,v in sc.items() if k not in truth]
    return sum((1 if p>n else .5 if p==n else 0) for p in pos for n in neg)/(len(pos)*len(neg))
random.seed(5)
for lag in [0,1,2,3]:
    scs=[{key(a,c):lagfeat(b,a,c,lag) for a,c in itertools.combinations(clients,2)} for b in batches]
    obs=[auc(s,b['truth']) for s,b in zip(scs,batches)]; m=sum(obs)/len(obs)
    N=20000; two=0
    for _ in range(N):
        v=sum(auc(s,set(key(a,c) for a,c in random.choice(M))) for s in scs)/len(scs)
        if abs(v-.5)>=abs(m-.5)-1e-12: two+=1
    print(f'lag {lag} window(s): mean AUROC over 16 batches {m:.3f}; healthy {sum(o for o,b in zip(obs,batches) if b["cond"]=="healthy")/8:.3f}; delay {sum(o for o,b in zip(obs,batches) if b["cond"]=="delay")/8:.3f}; below 0.5 in {sum(1 for o in obs if o<.5)}/16; two-sided randomization p={(two+1)/(N+1):.4f}')
