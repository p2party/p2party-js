import { readFileSync } from 'node:fs';
const A = '../research/fosdem-2027/experiment/runs';
function gen(seed) {
  let rngState = seed >>> 0;
  const random = () => { rngState += 0x6D2B79F5; let t = rngState; t = Math.imul(t ^ t >>> 15, t | 1); t ^= t + Math.imul(t ^ t >>> 7, t | 61); return ((t ^ t >>> 14) >>> 0) / 4294967296; };
  const shuffle = list => { const result = [...list]; for (let i = result.length - 1; i; i--) { const j = Math.floor(random() * (i + 1)); [result[i], result[j]] = [result[j], result[i]]; } return result; };
  const publicClients = Array.from({ length: 8 }, (_, i) => `C${i}`);
  const conditions = shuffle(Array.from({ length: 8 }, (_, i) => i % 2 ? 'delay' : 'healthy'));
  const out = [];
  for (let batch = 0; batch < 8; batch++) {
    const order = shuffle(publicClients); const pairing = shuffle(publicClients);
    const pairs = Array.from({ length: 4 }, (_, i) => pairing.slice(i * 2, i * 2 + 2));
    const target = publicClients[Math.floor(random() * 8)]; const sendOrder = shuffle(publicClients);
    out.push({ batch, condition: conditions[batch], order: order.join(''), pairs: pairs.map(p => p.join('')).join(' '), target, sendOrder: sendOrder.join('') });
  }
  return out;
}
const a = gen(20270909), b = gen(20270910);
const firstRaw = seed => { let s = seed >>> 0; const o = []; for (let i = 0; i < 6; i++) { s += 0x6D2B79F5; let t = s; t = Math.imul(t ^ t >>> 15, t | 1); t ^= t + Math.imul(t ^ t >>> 7, t | 61); o.push((((t ^ t >>> 14) >>> 0) / 4294967296).toFixed(6)); } return o.join(' '); };
console.log('raw stream seed 20270909:', firstRaw(20270909)); console.log('raw stream seed 20270910:', firstRaw(20270910));
const norm = s => s.split(' ').map(p => p.match(/C\d/g).sort().join('')).sort().join(' ');
let same = 0, sharedPairs = 0;
for (let i = 0; i < 8; i++) {
  const ga = JSON.parse(readFileSync(`${A}/cohort-6OUVKN/batch-00${i}/evaluator/groundtruth.json`)); const gb = JSON.parse(readFileSync(`${A}/cohort-urA4qS/batch-00${i}/evaluator/groundtruth.json`));
  const pa = norm(ga.pairs.map(p => p.join('')).join(' ')), pb = norm(gb.pairs.map(p => p.join('')).join(' '));
  const sh = pa.split(' ').filter(p => pb.split(' ').includes(p)).length; sharedPairs += sh; if (pa === pb) same++;
  console.log(i, a[i].condition, b[i].condition, '| baseline pairs', pa, '| repair pairs', pb, '| shared', sh, '| creation', ga.creationOrder.join(''), gb.creationOrder.join(''), '| regenerated matches archive:', norm(a[i].pairs) === pa, norm(b[i].pairs) === pb);
}
console.log('identical pairings:', same, '/8; shared pairs', sharedPairs, '/32 (chance 32/7 = 4.57)');
