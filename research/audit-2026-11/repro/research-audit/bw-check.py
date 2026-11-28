import json, collections, glob
A='../research/fosdem-2027/experiment/runs'
for cohort in ['cohort-6OUVKN','cohort-urA4qS']:
    meta=json.load(open(f'{A}/{cohort}/metadata.json'))
    tot_resp=tot_req=0; byroute=collections.Counter(); cnt=collections.Counter(); nb=0
    steady=collections.Counter()
    for d in sorted(glob.glob(f'{A}/{cohort}/batch-*')):
        nb+=1
        cfg=json.load(open(d+'/observer/public-config.json'))
        req={}
        for l in open(d+'/observer/http.jsonl'):
            r=json.loads(l)
            if r['kind']=='request':
                req[r['id']]=r
                if r['client'] is not None: tot_req+=r['bodyBytes']
            elif r['kind']=='response' and r['client'] is not None:
                tot_resp+=r['bodyBytes']
                q=req[r['id']]
                route=q['method']+' '+'/'.join(q['path'].split('/')[:4])
                byroute[route]+=r['bodyBytes']; cnt[route]+=1
    secs=nb*8*meta['lifetimeMs']/1000
    print(cohort,'batches',nb,'lifetimeMs',meta['lifetimeMs'],'windowMs',meta['windowMs'],'resp',tot_resp,'req',tot_req,'GB/client/hour',tot_resp/secs*3600/1e9, 'upload GB/client/hour', tot_req/secs*3600/1e9)
    for k,v in byroute.most_common(): print('   ',k,v,cnt[k],'avg',round(v/cnt[k],1), 'share',round(v/tot_resp,4))
    s=json.load(open(f'{A}/{cohort}/summary.json')); print('   summary.json:',s['totalClientResponseBodyBytes'],s['totalClientRequestBodyBytes'],s['approximateDownloadDecimalGBPerClientHour'],s['minimumSharedArrivalGroupsPerPair'],s['minimumSharedDurationGroupsPerPair'], {k:(v['successfulBatches'],v['successfulPairs'],v['completionMs'],v['missedEvents'],v['windowFinalizedMissedEvents']) for k,v in s['conditions'].items()})
