import json, glob, collections, random, itertools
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
def rtype(r):
    p=r['path']
    for k in ['allocation-token','allocation','append','chunk','checkpoint','.well-known']:
        if p.endswith('/'+k) or ('/'+k+'/') in p or k in p.split('/')[-1:]: return r['method']+' '+k
    return r['method']+' other'
batches=[]
for cohort in ['cohort-6OUVKN','cohort-urA4qS']:
    for d in sorted(glob.glob(f'{A}/{cohort}/batch-*')):
        cfg=json.load(open(d+'/observer/public-config.json')); gt=json.load(open(d+'/evaluator/groundtruth.json'))
        counts=collections.defaultdict(lambda: collections.Counter())  # client -> (window, type) -> n
        for l in open(d+'/observer/http.jsonl'):
            r=json.loads(l)
            if r['kind']!='request' or r['client'] is None or r['method']=='OPTIONS': continue
            w=int((r['receivedMs']-cfg['startMs'])//cfg['windowMs'])
            counts[r['client']][(w,rtype(r))]+=1
        batches.append(dict(cohort=cohort,d=d.split('/')[-1],cond=cfg['condition'],target=cfg['target'],counts=counts,truth=set(key(a,b) for a,b in gt['pairs']),pairs=gt['pairs']))
# 1. describe deviations from the modal schedule
tot=collections.Counter()
for b in batches:
    keys=set(k for c in clients for k in b['counts'][c])
    dev={}
    for k in sorted(keys):
        vals=[b['counts'][c][k] for c in clients]
        mode=collections.Counter(vals).most_common(1)[0][0]
        for c,v in zip(clients,vals):
            if v!=mode: dev.setdefault(c,[]).append((k[0],k[1],v-mode)); tot[k[1]]+=1
    b['dev']=dev
print('deviation events by route type over 16 batches:', dict(tot))
for b in batches[:4]+batches[8:12]:
    print(b['cohort'][-6:],b['d'],b['cond'],'pairs',[''.join(p) for p in b['pairs']],'target',b['target'])
    for c in clients:
        if c in b['dev']: print('    ',c,b['dev'][c][:8])
# 2. similarity = number of shared deviation cells (same window, same type, same sign); AUROC + randomization test
def score(b,a,c,exclude_edge=True):
    da=set((w,t,s>0) for w,t,s in b['dev'].get(a,[]) if (not exclude_edge) or 2<=w<23)
    dc=set((w,t,s>0) for w,t,s in b['dev'].get(c,[]) if (not exclude_edge) or 2<=w<23)
    return len(da&dc)
def auc(sc,truth):
    pos=[v for k,v in sc.items() if k in truth]; neg=[v for k,v in sc.items() if k not in truth]
    return sum((1 if p>n else .5 if p==n else 0) for p in pos for n in neg)/(len(pos)*len(neg))
for excl in (True,False):
    scs=[{key(a,c):score(b,a,c,excl) for a,c in itertools.combinations(clients,2)} for b in batches]
    obs=[auc(s,b['truth']) for s,b in zip(scs,batches)]
    m=sum(obs)/len(obs)
    random.seed(3); N=20000; ge=0
    for _ in range(N):
        v=sum(auc(s,set(key(a,c) for a,c in random.choice(M))) for s in scs)/len(scs)
        if v>=m-1e-12: ge+=1
    top=sum(1 for s,b in zip(scs,batches) for k in b['truth'] if s[k]>0); 
    print('shared-schedule-deviation feature', 'windows 2..22 only' if excl else 'all windows', ': mean AUROC over 16 batches', round(m,3), 'per-batch', [round(x,2) for x in obs], 'one-sided randomization p', (ge+1)/(N+1), '| partner pairs with >=1 shared deviation:', top,'/64', '| non-partner pairs with >=1:', sum(1 for s,b in zip(scs,batches) for k,v in s.items() if k not in b['truth'] and v>0),'/384')
