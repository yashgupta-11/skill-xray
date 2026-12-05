// MaliciousSkillBench evaluation (ProtectSkills/MaliciousSkillBench, CC BY 4.0, pinned revision
// d4b42ce5766a6e0359c987cf59c1007cb3795a90), the benchmark Cisco's skill-scanner publishes its
// figures on. Input: a JSONL of {id, label, text} for the source-disjoint test split (839
// malicious, 545 benign), written by bench/fetch_msb.py from primary.parquet and
// splits/source_disjoint.parquet. Each text is scanned in memory as a SKILL.md; nothing is
// written as a skill file and nothing is run. Do not tune rules against the test split.
//
// Usage: node dist/scripts/eval-msb.js <test.jsonl> [--json out.json]

import { readFileSync, writeFileSync } from 'node:fs';
import { scanTree } from '../src/scan.js';

const file = process.argv[2];
if (!file) {
  console.error('usage: eval-msb <test.jsonl> [--json out.json]');
  process.exit(2);
}
const rows = readFileSync(file, 'utf8').trim().split('\n').map((l) => JSON.parse(l) as { id: string; label: number; text: string });
const tally = { mal: 0, ben: 0, malBlock: 0, malReview: 0, benBlock: 0, benReview: 0 };
const ruleHits = new Map<string, number>();
const out: { id: string; label: number; verdict: string; rules: string[] }[] = [];
const t0 = Date.now();
for (const r of rows) {
  const res = scanTree({ label: r.id, files: [{ path: 'SKILL.md', data: Buffer.from(r.text) }], skipped: [] }, { target: r.id });
  const block = res.verdict === 'block';
  const flagged = block || res.verdict === 'review';
  if (r.label === 1) {
    tally.mal++;
    if (block) tally.malBlock++;
    if (flagged) tally.malReview++;
    if (flagged) for (const id of new Set(res.findings.filter((f) => f.severity !== 'info' && f.severity !== 'low').map((f) => f.ruleId))) ruleHits.set(id, (ruleHits.get(id) ?? 0) + 1);
  } else {
    tally.ben++;
    if (block) tally.benBlock++;
    if (flagged) tally.benReview++;
  }
  out.push({ id: r.id, label: r.label, verdict: res.verdict, rules: [...new Set(res.findings.map((f) => `${f.ruleId}:${f.severity}`))] });
}
const pct = (a: number, b: number) => ((100 * a) / Math.max(1, b)).toFixed(1) + '%';
const f1 = (tp: number, fp: number, fn: number) => ((200 * tp) / Math.max(1, 2 * tp + fp + fn)).toFixed(1) + '%';
console.log(`MaliciousSkillBench source-disjoint test: ${tally.mal} malicious, ${tally.ben} benign, ${((Date.now() - t0) / 1000).toFixed(1)} s`);
console.log(`HIGH+ (block):     recall ${pct(tally.malBlock, tally.mal)}, FPR ${pct(tally.benBlock, tally.ben)}, precision ${pct(tally.malBlock, tally.malBlock + tally.benBlock)}, F1 ${f1(tally.malBlock, tally.benBlock, tally.mal - tally.malBlock)}`);
console.log(`MEDIUM+ (review):  recall ${pct(tally.malReview, tally.mal)}, FPR ${pct(tally.benReview, tally.ben)}, precision ${pct(tally.malReview, tally.malReview + tally.benReview)}, F1 ${f1(tally.malReview, tally.benReview, tally.mal - tally.malReview)}`);
console.log('Rules on flagged malicious samples:', [...ruleHits.entries()].sort((a, b) => b[1] - a[1]).slice(0, 15).map(([k, v]) => `${k} ${v}`).join(', '));
const jsonAt = process.argv.indexOf('--json');
if (jsonAt > 0) writeFileSync(process.argv[jsonAt + 1], JSON.stringify(out, null, 2));
