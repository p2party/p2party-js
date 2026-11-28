import json, itertools, random, math, collections, sys
A='../research/fosdem-2027/experiment/runs'
fam=['arrivalNegativeMAD','arrivalCorrelation','durationNegativeMAD','durationCorrelation']
clients=[f'C{i}' for i in range(8)]
key=lambda a,b:'-'.join(sorted([a,b]))
def matchings(lst):
    if not lst: return [[]]
    a=lst[0]; out=[]
    for i,b in enumerate(lst[1:]):
        rest=[x for j,x in enumerate(lst[1:]) if j!=i]
        for m in matchings(rest): out.append([(a,b)]+m)
    return out
M=matchings(clients); assert len(M)==105
def auc(scores,truth,f,negfilter=None):
    pos=[v['scores'][f] for k,v in scores.items() if k in truth]
    neg=[v['scores'][f] for k,v in scores.items() if k not in truth and (negfilter is None or negfilter(k))]
    if not neg or not pos: return None
    return sum((1 if p>n else .5 if p==n else 0) for p in pos for n in neg)/(len(pos)*len(neg))
batches=[]
for cohort in ['cohort-6OUVKN','cohort-urA4qS']:
    rep=json.load(open(f'{A}/{cohort}/classifier-report.json'))
    for pf in rep['pairFeatures']:
        d=f"{A}/{cohort}/{pf['batch']}"
        gt=json.load(open(d+'/evaluator/groundtruth.json'))
        cfg=json.load(open(d+'/observer/public-config.json'))
        obs=json.load(open(d+'/evaluator/observations.json'))
        role={}
        for c in clients:
            for e in obs[c].get('events',[]):
                if e['kind']=='webrtc-role': role[c]=e.get('detail')
        truth=set(key(a,b) for a,b in gt['pairs'])
        batches.append(dict(cohort=cohort,batch=pf['batch'],cond=cfg['condition'],scores=pf['scores'],truth=truth,role=role,pairs=gt['pairs']))
# role sanity
for b in batches[:3]: print(b['cohort'],b['batch'],b['role'],b['pairs'])
print('pairs with opposite roles:', sum(1 for b in batches for a,c in b['pairs'] if b['role'].get(a)!=b['role'].get(c) and a in b['role'] and c in b['role']), 'of', sum(len(b['pairs']) for b in batches))
random.seed(1)
for f in fam:
    obsv=[auc(b['scores'],b['truth'],f) for b in batches]
    m=sum(obsv)/len(obsv)
    # randomization null: independent random perfect matching per batch
    N=40000; lo=hi=0
    for _ in range(N):
        s=0
        for b in batches:
            t=set(key(a,c) for a,c in random.choice(M)); s+=auc(b['scores'],t,f)
        s/=len(batches)
        if s<=m+1e-12: lo+=1
        if abs(s-.5)>=abs(m-.5)-1e-12: hi+=1
    def split(b,same):
        r=b['role']
        return auc(b['scores'],b['truth'],f,lambda k:(r.get(k.split('-')[0])==r.get(k.split('-')[1]))==same)
    opp=[split(b,False) for b in batches]; same=[split(b,True) for b in batches]
    # same-role vs opposite-role negatives: is there a role effect at all?
    def roleauc(b):
        r=b['role']
        neg=[(k,v['scores'][f]) for k,v in b['scores'].items() if k not in b['truth']]
        s=[v for k,v in neg if r.get(k.split('-')[0])==r.get(k.split('-')[1])]; o=[v for k,v in neg if r.get(k.split('-')[0])!=r.get(k.split('-')[1])]
        return sum((1 if x>y else .5 if x==y else 0) for x in s for y in o)/(len(s)*len(o))
    ra=[roleauc(b) for b in batches]
    mean=lambda xs: sum(xs)/len(xs)
    print(f"{f}: mean AUROC over 16 batches {m:.4f}; randomization p(lower)={(lo+1)/(N+1):.4f} two-sided p={(hi+1)/(N+1):.4f}; partners-vs-oppositeRoleNonPartners {mean(opp):.3f}; partners-vs-sameRoleNonPartners {mean(same):.3f}; sameRoleNeg-vs-oppRoleNeg {mean(ra):.3f}")
    for cond in ['healthy','delay']:
        sel=[i for i,b in enumerate(batches) if b['cond']==cond]
        print('    ',cond, 'all',round(mean([obsv[i] for i in sel]),3),'vsOpp',round(mean([opp[i] for i in sel]),3),'vsSame',round(mean([same[i] for i in sel]),3),'roleEffect',round(mean([ra[i] for i in sel]),3))
