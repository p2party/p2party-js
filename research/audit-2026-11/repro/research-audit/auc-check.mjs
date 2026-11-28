import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
const A = '../research/fosdem-2027/experiment/runs';
const key = (a, b) => [a, b].sort().join('-');
const mean = xs => xs.reduce((s, x) => s + x, 0) / xs.length;
const family = ['arrivalNegativeMAD', 'arrivalCorrelation', 'durationNegativeMAD', 'durationCorrelation'];
const all = {};
for (const cohort of ['cohort-6OUVKN', 'cohort-urA4qS']) {
  const root = path.join(A, cohort);
  const report = JSON.parse(readFileSync(path.join(root, 'classifier-report.json')));
  console.log('==', cohort);
  for (const [cond, r] of Object.entries(report.conditionResults)) {
    console.log(cond, 'train', r.train, 'test', r.test, 'selected', r.selectedFeature, 'training', r.training.map(t => `${t.feature}:${t.meanAuc.toFixed(4)}`).join(' '),
      'heldout', r.evaluation.map(e => `${e.auc} (=${(e.auc*96).toFixed(3)}/96)`), 'mean', r.heldoutMeanAuc, '=', (r.heldoutMeanAuc*192).toFixed(3) + '/192', 'p', r.labelPermutationP, 'se', r.heldoutBatchStandardError);
  }
  for (const pf of report.pairFeatures) {
    const dir = path.join(root, pf.batch);
    const gt = JSON.parse(readFileSync(path.join(dir, 'evaluator/groundtruth.json')));
    const cfg = JSON.parse(readFileSync(path.join(dir, 'observer/public-config.json')));
    const truth = new Set(gt.pairs.map(([a, b]) => key(a, b)));
    const row = { cohort, batch: pf.batch, condition: cfg.condition, target: cfg.target, pairs: gt.pairs.map(p => p.join('')).join(' ') };
    for (const f of family) {
      const pos = Object.entries(pf.scores).filter(([k]) => truth.has(k)).map(([, v]) => v.scores[f]);
      const neg = Object.entries(pf.scores).filter(([k]) => !truth.has(k)).map(([, v]) => v.scores[f]);
      row[f] = mean(pos.flatMap(p => neg.map(n => p > n ? 1 : p === n ? 0.5 : 0)));
    }
    (all[cohort] ??= []).push(row);
    console.log(pf.batch, cfg.condition, 'target', cfg.target, family.map(f => `${f.replace('Negative','Neg').replace('Correlation','Corr')}=${(row[f]*96).toFixed(0)}/96=${row[f].toFixed(3)}`).join('  '));
  }
}
const rows = Object.values(all).flat();
for (const f of family) {
  const v = rows.map(r => r[f]);
  const m = mean(v); const sd = Math.sqrt(v.reduce((s, x) => s + (x - m) ** 2, 0) / (v.length - 1));
  console.log(f, 'all-16-batch mean AUROC', m.toFixed(4), 'sd', sd.toFixed(4), 'se', (sd / Math.sqrt(v.length)).toFixed(4), 't', ((m - 0.5) / (sd / Math.sqrt(v.length))).toFixed(2), 'below0.5:', v.filter(x => x < 0.5).length, '/', v.length);
  for (const cond of ['healthy', 'delay']) { const w = rows.filter(r => r.condition === cond).map(r => r[f]); console.log('   ', cond, mean(w).toFixed(4), 'below0.5:', w.filter(x => x < 0.5).length, '/', w.length); }
}
