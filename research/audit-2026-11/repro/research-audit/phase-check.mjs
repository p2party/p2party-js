// Re-implementation of classify.mjs feature extraction with optional time/route filters (read-only on the archive).
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
const A = '../research/fosdem-2027/experiment/runs';
const clients = Array.from({ length: 8 }, (_, i) => `C${i}`);
const pairs = clients.flatMap((a, i) => clients.slice(i + 1).map(b => [a, b]));
const key = (a, b) => [a, b].sort().join('-');
const median = xs => { const x = [...xs].sort((a, b) => a - b); return (x[Math.floor((x.length - 1) / 2)] + x[Math.floor(x.length / 2)]) / 2; };
const mean = xs => xs.length ? xs.reduce((s, x) => s + x, 0) / xs.length : 0;
const correlation = (x, y) => { const mx = mean(x), my = mean(y); const dot = x.reduce((s, a, i) => s + (a - mx) * (y[i] - my), 0); const sx = x.reduce((s, a) => s + (a - mx) ** 2, 0), sy = y.reduce((s, b) => s + (b - my) ** 2, 0); return sx * sy ? dot / Math.sqrt(sx * sy) : 0; };
function load(dir) {
  const cfg = JSON.parse(readFileSync(path.join(dir, 'observer/public-config.json')));
  const rows = readFileSync(path.join(dir, 'observer/http.jsonl'), 'utf8').trim().split('\n').filter(Boolean).map(l => { const r = JSON.parse(l); return { kind: r.kind, id: r.id, client: r.client, receivedMs: r.receivedMs, releasedMs: r.releasedMs, method: r.method, path: r.path }; });
  const gt = JSON.parse(readFileSync(path.join(dir, 'evaluator/groundtruth.json')));
  return { cfg, rows, truth: new Set(gt.pairs.map(([a, b]) => key(a, b))) };
}
function scores({ cfg, rows }, filter) {
  const responses = new Map(rows.filter(r => r.kind === 'response').map(r => [r.id, r]));
  const groups = new Map();
  for (const req of rows.filter(r => r.kind === 'request' && clients.includes(r.client))) {
    if (req.receivedMs < cfg.startMs + 2 * cfg.windowMs || req.receivedMs >= cfg.stopMs - cfg.windowMs || req.method === 'OPTIONS') continue;
    if (!filter(req, cfg)) continue;
    const window = Math.floor(req.receivedMs / cfg.windowMs);
    let route = req.method + ' ' + req.path;
    if (req.path.endsWith('/append')) {
      const phase = req.receivedMs % cfg.windowMs / cfg.windowMs; const offsets = [0.325, 0.375, 0.425, 0.475, 0.525];
      const d = offsets.map(o => Math.abs(phase - o)); route += ` slot${d.indexOf(Math.min(...d))}`;
    }
    const g = `${window} ${route}`;
    if (!groups.has(g)) groups.set(g, new Map());
    if (!groups.get(g).has(req.client)) groups.get(g).set(req.client, { arrival: req.receivedMs - window * cfg.windowMs, duration: responses.has(req.id) ? responses.get(req.id).releasedMs - req.receivedMs : null });
  }
  const vectors = Object.fromEntries(clients.map(c => [c, new Map()]));
  for (const [g, group] of groups) {
    if (group.size < 6) continue;
    for (const metric of ['arrival', 'duration']) {
      const values = [...group.values()].map(v => v[metric]).filter(v => v !== null);
      if (values.length < 6) continue;
      const center = median(values);
      for (const [c, v] of group) if (v[metric] !== null) vectors[c].set(`${metric}:${g}`, v[metric] - center);
    }
  }
  return Object.fromEntries(pairs.map(([a, b]) => {
    const s = {}; let n = 0;
    for (const metric of ['arrival', 'duration']) {
      const shared = [...vectors[a].keys()].filter(k => k.startsWith(metric + ':') && vectors[b].has(k));
      const x = shared.map(k => vectors[a].get(k)), y = shared.map(k => vectors[b].get(k)); n = shared.length;
      s[metric + 'NegativeMAD'] = -mean(x.map((v, i) => Math.abs(v - y[i]))); s[metric + 'Correlation'] = correlation(x, y);
    }
    return [key(a, b), { ...s, n }];
  }));
}
const auc = (sc, truth, f) => { const pos = Object.entries(sc).filter(([k]) => truth.has(k)).map(([, v]) => v[f]); const neg = Object.entries(sc).filter(([k]) => !truth.has(k)).map(([, v]) => v[f]); return mean(pos.flatMap(p => neg.map(n => p > n ? 1 : p === n ? 0.5 : 0))); };
const filters = {
  'all (replicates classify.mjs)': () => true,
  'handshake phase 2-9 s': (r, c) => r.receivedMs < c.startMs + 9000,
  'steady phase 10-23 s': (r, c) => r.receivedMs >= c.startMs + 10000,
  'chunk GET only': r => r.path.includes('/chunk/'),
  'append POST only': r => r.path.endsWith('/append'),
  'allocation/token/checkpoint only': r => !r.path.includes('/chunk/') && !r.path.endsWith('/append'),
};
const fam = ['arrivalNegativeMAD', 'arrivalCorrelation', 'durationNegativeMAD', 'durationCorrelation'];
const batches = [];
for (const cohort of ['cohort-6OUVKN', 'cohort-urA4qS']) for (const b of readdirSync(path.join(A, cohort)).filter(n => /^batch-\d+$/.test(n)).sort()) batches.push({ cohort, b, ...load(path.join(A, cohort, b)) });
// sanity: reproduce frozen report for one batch
const rep = JSON.parse(readFileSync(path.join(A, 'cohort-6OUVKN/classifier-report.json')));
const mine = scores(batches[4], () => true); const theirs = rep.pairFeatures[4].scores;
console.log('replication max abs diff (cohort-6OUVKN batch-004):', Math.max(...Object.keys(mine).flatMap(k => fam.map(f => Math.abs(mine[k][f] - theirs[k].scores[f])))));
for (const [name, filter] of Object.entries(filters)) {
  const per = batches.map(bt => { const sc = scores(bt, filter); return { cond: bt.cfg.condition, n: Math.min(...Object.values(sc).map(v => v.n)), ...Object.fromEntries(fam.map(f => [f, auc(sc, bt.truth, f)])) }; });
  console.log(name, 'min shared groups', Math.min(...per.map(p => p.n)));
  for (const f of fam) { const v = per.map(p => p[f]); const m = mean(v); const sd = Math.sqrt(v.reduce((s, x) => s + (x - m) ** 2, 0) / (v.length - 1));
    console.log('   ', f.padEnd(20), 'mean16', m.toFixed(3), 't', ((m - 0.5) / (sd / 4)).toFixed(2), 'healthy8', mean(per.filter(p => p.cond === 'healthy').map(p => p[f])).toFixed(3), 'delay8', mean(per.filter(p => p.cond === 'delay').map(p => p[f])).toFixed(3), 'below', v.filter(x => x < 0.5).length + '/16'); }
}
