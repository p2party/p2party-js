import { readFileSync } from 'node:fs';
const file = process.argv[2];
const rows = JSON.parse(readFileSync(file));
const med = xs => { const x=[...xs].sort((a,b)=>a-b); return (x[Math.floor((x.length-1)/2)]+x[Math.floor(x.length/2)])/2; };
console.log('rows', rows.length, Object.keys(rows[0]), Object.keys(rows[0].metrics), Object.keys(rows[0].metrics.cold));
for (const n of [1024,16384,262144]) {
  const r = rows.filter(x=>x.n===n);
  const init = r.map(x=>x.metrics.cold.totalBeforeQueriesMs);
  const q = r.flatMap(x=>x.metrics.queries);
  const newq = r.flatMap(x=>x.metrics.queries.slice(1,3));
  const proto = newq.map(x=>x.queryGenerationMs+x.httpRoundTripMs+x.decodeAndRefreshMs);
  console.log(n, {trials:r.length, initMedian: med(init), initRange:[Math.min(...init),Math.max(...init)],
    payloadUp:[...new Set(q.map(x=>x.queryPayloadBytes))], payloadDown:[...new Set(q.map(x=>x.responsePayloadBytes))],
    onlineNewMedian: med(proto), serverMedianNew: med(newq.map(x=>x.serverComputeMs)), serverMedianAll: med(q.map(x=>x.serverComputeMs)),
    state:[...new Set(r.map(x=>x.metrics.cold.stateArrayPayloadBytes))], heap: med(r.map(x=>x.metrics.cold.clientHeapAllocAfterSetupGCBytes)),
    httpUpMed: med(q.map(x=>x.httpTcpUploadBytes)), httpDownMed: med(q.map(x=>x.httpTcpDownloadBytes)), coldDown: r.map(x=>x.metrics.cold.httpTcpDownloadBytes),
    dbBytes:[...new Set(r.map(x=>x.metrics.cold.databasePayloadDownloadBytes))], params: r[0].metrics.parameters, valid: r.flatMap(x=>x.validations.map(v=>v.valid)).filter(Boolean).length, corrupt: r.map(x=>x.corruptionRejected),
    targets: r.map(x=>x.metrics.queries.map(q=>q.target)), runtime: r[0].metrics.runtime, serverMeta: r[0].metrics.serverMetadata,
    hintMs: r.map(x=>x.metrics.cold.hintConstructionMs), dlMs: r.map(x=>x.metrics.cold.httpDownloadMs)});
}
