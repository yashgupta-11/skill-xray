// Behavioural stage on the samples written for it (corpus/behaviour): each sample runs in the
// sandbox and its verdict and behaviour rules are checked against meta.json. Only these
// samples are ever run on a development machine; third-party packages are not.
//
// Usage: node dist/scripts/eval-behaviour.js [--verbose] [--json out.json]

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { readLocal } from '../src/resolve/index.js';
import { gitCommit } from './git-commit.js';
import { scanTree } from '../src/scan.js';
import { runSandbox } from '../src/sandbox/index.js';

const root = join(import.meta.dirname, '..', '..', 'corpus', 'behaviour');
const verbose = process.argv.includes('--verbose');
const results: { id: string; label: string; expect: string; static: string; behaviour: string; final: string; rules: string[]; ok: boolean }[] = [];
for (const label of ['malicious', 'benign']) {
  for (const id of readdirSync(join(root, label))) {
    const meta = JSON.parse(readFileSync(join(root, label, id, 'meta.json'), 'utf8')) as { expect: string; rules?: string[] };
    const tree = readLocal(join(root, label, id, 'sample'));
    const scan = scanTree(tree, { target: id });
    const r = await runSandbox(tree, scan, { extraEnv: { SKILL_XRAY_BEHAVIOUR_SAMPLE: '1' } });
    const beh = r.findings.filter((f) => f.layer === 'sandbox');
    const rules = [...new Set(beh.map((f) => f.ruleId))];
    const bv = r.stages?.behaviour?.verdict ?? 'error';
    const ok = meta.expect === 'block' ? bv === 'block' && (meta.rules ?? []).every((x) => rules.includes(x)) : bv === 'pass';
    results.push({ id, label, expect: meta.expect, static: scan.verdict, behaviour: bv, final: r.verdict, rules, ok });
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${label}/${id}: static ${scan.verdict}, behaviour ${bv}, final ${r.verdict} [${rules.join(', ')}]`);
    if (verbose || !ok) {
      for (const f of beh) console.log(`       ${f.severity} ${f.ruleId} ${f.title} | ${f.evidence}`);
      for (const run of r.stages?.behaviour?.runs ?? []) console.log(`       run: ${run.what} exit ${run.exit}${run.timedOut ? ' (timed out)' : ''}, ${run.events} events${run.exit ? ' | ' + (run.stderr ?? '').replace(/\s+/g, ' ').slice(-300) : ''}`);
    }
  }
}
const mal = results.filter((r) => r.label === 'malicious');
const ben = results.filter((r) => r.label === 'benign');
const pct = (a: number, b: number) => ((100 * a) / Math.max(1, b)).toFixed(1) + '%';
console.log(`Behaviour stage: malicious blocked ${mal.filter((r) => r.behaviour === 'block').length}/${mal.length} (static alone ${mal.filter((r) => r.static === 'block').length}/${mal.length}); benign flagged ${ben.filter((r) => r.behaviour !== 'pass').length}/${ben.length}; final block recall ${pct(mal.filter((r) => r.final === 'block').length, mal.length)}`);
const j = process.argv.indexOf('--json');
if (j > 0) {
  const summary = {
    date: new Date().toISOString().slice(0, 10),
    tool: { name: 'skill-xray', git: gitCommit(join(root, '..', '..')) },
    platform: process.platform,
    note: 'Behaviour stage on samples written for it (corpus/behaviour); tuning data, not held out. Each sample runs in the macOS sandbox with a fake home.',
    malicious: { n: mal.length, behaviourBlock: mal.filter((r) => r.behaviour === 'block').length, staticBlock: mal.filter((r) => r.static === 'block').length, finalBlock: mal.filter((r) => r.final === 'block').length },
    benign: { n: ben.length, behaviourFlagged: ben.filter((r) => r.behaviour !== 'pass').length },
    results,
  };
  writeFileSync(process.argv[j + 1], JSON.stringify(summary, null, 1) + '\n');
}
process.exitCode = results.every((r) => r.ok) ? 0 : 1;
