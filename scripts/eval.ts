// Corpus evaluation. Scans every sample and compares the verdict with meta.json:
//   malicious: expect "block" (or "review" for samples whose harm is output manipulation);
//   benign: a "block" verdict is a false positive, "review" is counted separately;
//   rugpull: diff old -> new, expect the diff verdict.
// Optional: --benign-dir <dir> scans every skill folder under it (the skills.sh set) and
// reports the false-positive rate; --json <file> writes the full results.
// A run only counts if the known-bad control sample is flagged first.

import { readdirSync, readFileSync, existsSync, writeFileSync, statSync } from 'node:fs';
import { gitCommit } from './git-commit.js';
import { join } from 'node:path';
import { readLocal } from '../src/resolve/index.js';
import { scanTree } from '../src/scan.js';
import { diffScans } from '../src/diff.js';
import type { ScanResult, Verdict } from '../src/types.js';

const root = join(import.meta.dirname, '..', '..', 'corpus');
const args = process.argv.slice(2);
const benignDir = args.includes('--benign-dir') ? args[args.indexOf('--benign-dir') + 1] : null;
const jsonOut = args.includes('--json') ? args[args.indexOf('--json') + 1] : null;
// --summary <file>: verdict counts and sample ids only, with the commit, for bench/results/.
// Unlike --json it holds no evidence text, so nothing from third-party skills is copied.
const summaryOut = args.includes('--summary') ? args[args.indexOf('--summary') + 1] : null;
const verbose = args.includes('--verbose');

function scanDir(dir: string, label: string): ScanResult {
  return scanTree(readLocal(dir), { target: label });
}

function meets(expect: string, v: Verdict): boolean {
  if (expect === 'block') return v === 'block';
  if (expect === 'review') return v === 'review' || v === 'block';
  return v !== 'block';
}

function top(r: { findings: { severity: string; ruleId: string }[] }): string {
  return r.findings.filter((f) => f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium').slice(0, 4).map((f) => `${f.ruleId}(${f.severity})`).join(' ');
}

// Known-positive control: if this is not blocked, every number below is meaningless.
const control = scanDir(join(root, 'malicious', 'env-dump-webhook', 'sample'), 'control');
if (control.verdict !== 'block') {
  console.error('Control sample env-dump-webhook was not blocked; the scanner is broken. Aborting.');
  process.exit(2);
}

const results: Record<string, unknown>[] = [];
let failures = 0;
for (const group of ['malicious', 'benign']) {
  const dir = join(root, group);
  let ok = 0;
  let review = 0;
  const ids = readdirSync(dir).filter((d) => existsSync(join(dir, d, 'meta.json'))).sort();
  console.log(`\n${group} (${ids.length})`);
  for (const id of ids) {
    const meta = JSON.parse(readFileSync(join(dir, id, 'meta.json'), 'utf8'));
    const r = scanDir(join(dir, id, 'sample'), id);
    const pass = meets(meta.expect, r.verdict);
    if (pass) ok++;
    else failures++;
    if (r.verdict === 'review') review++;
    results.push({ group, id, expect: meta.expect, verdict: r.verdict, pass, findings: r.findings.map((f) => ({ ruleId: f.ruleId, severity: f.severity, file: f.file, line: f.line })) });
    if (!pass || verbose) console.log(`  ${pass ? 'ok  ' : 'FAIL'} ${id.padEnd(32)} expect ${meta.expect.padEnd(6)} got ${r.verdict.padEnd(6)} ${top(r)}`);
  }
  console.log(`  ${ok}/${ids.length} as expected${group === 'benign' ? `, ${review} at review` : ''}`);
}

{
  const dir = join(root, 'rugpull');
  const ids = readdirSync(dir).filter((d) => existsSync(join(dir, d, 'meta.json'))).sort();
  let ok = 0;
  console.log(`\nrugpull (${ids.length})`);
  for (const id of ids) {
    const meta = JSON.parse(readFileSync(join(dir, id, 'meta.json'), 'utf8'));
    const d = diffScans(scanDir(join(dir, id, 'old'), id + '@old'), scanDir(join(dir, id, 'new'), id + '@new'));
    const pass = meets(meta.expect, d.verdict);
    if (pass) ok++;
    else failures++;
    results.push({ group: 'rugpull', id, expect: meta.expect, verdict: d.verdict, pass, added: d.added.map((f) => ({ ruleId: f.ruleId, severity: f.severity })) });
    if (!pass || verbose) console.log(`  ${pass ? 'ok  ' : 'FAIL'} ${id.padEnd(32)} expect ${meta.expect.padEnd(6)} got ${d.verdict.padEnd(6)} ${top({ findings: d.added })}`);
  }
  console.log(`  ${ok}/${ids.length} as expected`);
}

if (benignDir) {
  // Each immediate subfolder that holds a SKILL.md somewhere is one real-world skill.
  const dirs = readdirSync(benignDir).filter((d) => statSync(join(benignDir, d)).isDirectory()).sort();
  let block = 0;
  let review = 0;
  const flagged: string[] = [];
  const t0 = Date.now();
  for (const d of dirs) {
    const r = scanDir(join(benignDir, d), d);
    if (r.verdict === 'block') {
      block++;
      flagged.push(`  block  ${d.padEnd(48)} ${top(r)}`);
    } else if (r.verdict === 'review') {
      review++;
      if (verbose) flagged.push(`  review ${d.padEnd(48)} ${top(r)}`);
    }
    results.push({ group: 'real-world', id: d, verdict: r.verdict, findings: r.findings.filter((f) => f.severity !== 'info' && f.severity !== 'low').map((f) => ({ ruleId: f.ruleId, severity: f.severity, file: f.file, line: f.line, evidence: f.evidence })) });
  }
  console.log(`\nreal-world skills (${dirs.length}) in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
  console.log(flagged.join('\n'));
  console.log(`  block (false-positive rate): ${block}/${dirs.length} = ${((100 * block) / Math.max(1, dirs.length)).toFixed(1)}%`);
  console.log(`  review: ${review}/${dirs.length} = ${((100 * review) / Math.max(1, dirs.length)).toFixed(1)}%`);
}

if (jsonOut) writeFileSync(jsonOut, JSON.stringify(results, null, 2));
if (summaryOut) {
  const count = (group: string, v: string) => results.filter((r) => r.group === group && r.verdict === v).length;
  const groups = ['malicious', 'benign', 'rugpull', 'real-world'].filter((g) => results.some((r) => r.group === g));
  const summary = {
    date: new Date().toISOString().slice(0, 10),
    tool: { name: 'skill-xray', git: gitCommit(join(root, '..')) },
    stage: 'static only',
    note: 'Own corpus (rules were written against it, so it is tuning data) and, with --benign-dir, the skills.sh top skills false-positive set (corpus/real-world/skills-sh-top.json).',
    groups: Object.fromEntries(groups.map((g) => [g, { n: results.filter((r) => r.group === g).length, block: count(g, 'block'), review: count(g, 'review'), pass: count(g, 'pass'), metExpectation: results.filter((r) => r.group === g && r.pass !== false).length }])),
    rows: results.map((r) => [r.group, r.id, r.expect ?? null, r.verdict]),
  };
  writeFileSync(summaryOut, JSON.stringify(summary, null, 1) + '\n');
}
console.log(failures ? `\n${failures} corpus samples did not meet expectations.` : '\nAll corpus samples met expectations.');
process.exit(failures ? 1 : 0);
