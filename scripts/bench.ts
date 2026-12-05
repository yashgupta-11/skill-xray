// Benchmark harness: scores skill-xray's stages, and Cisco's skill-scanner where it runs
// locally without an account, on one dataset at a time, and writes a result file anyone can
// reproduce.
//
// Datasets
//   msb:<protocol>:<split>   MaliciousSkillBench SKILL.md text (protocol source_disjoint or
//                            m_structural_disjoint; split train, validation or test).
//                            Fetch first: uv run --no-project --with pyarrow python -I bench/fetch_msb.py --packages
//   msb-pkg:test             the source-disjoint test split with each malicious sample's full
//                            package (bundled scripts included) from the benchmark's GitHub
//                            archives; benign samples are the split's SKILL.md-only skills
//   msb-pkg:train-small      tuning only: train-split malicious packages from three sources
//   pkg:test                 package level, held out: the test split's malicious packages
//                            against skill folders from the pinned benign repositories in
//                            bench/benign-repos.json (fetch: node dist/scripts/fetch-benign-repos.js)
//   own                      skill-xray's own corpus (corpus/malicious, corpus/benign)
//
// Held-out vs tuning: only the test splits of MaliciousSkillBench are held out. Rules and the
// review prompt were developed on the own corpus, the skills.sh set and MSB train/validation;
// the result file records which kind each run is.
//
// Stages: static (always); model (--judge claude-cli|anthropic|openai|ollama, answers cached in
// .cache/bench/judge so reruns are free and identical); cisco (--cisco: rules only, or
// --cisco behavioral for its local dataflow analyzer too). Snyk agent-scan cannot run without
// an account (its scan uploads to Snyk's API), so it is not scored.
// The behavioural sandbox is scored separately (scripts/eval-behaviour.ts) on samples written
// for it: benchmark packages are third-party code and are never executed.
//
// Usage: node dist/scripts/bench.js <dataset> [--judge p] [--model m] [--effort e]
//          [--concurrency 6] [--limit n] [--malicious-limit n] [--max-calls n] [--cache-only]
//          [--cisco [behavioral]] [--out file]
//
// --cache-only: use cached model answers only and never call a model. Prompts that are not in
// the cache count as "no answer" (which merges as review) and are reported as cache misses in
// the output and in the result file, so the cost of a full rerun is known before spending it.

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { readLocal } from '../src/resolve/index.js';
import { readTarGz } from '../src/resolve/tar.js';
import { scanTree } from '../src/scan.js';
import { buildReviewTask, PROMPT_VERSION } from '../src/judge/task.js';
import { parseAnswer } from '../src/judge/verdict.js';
import { mergeModel } from '../src/judge/merge.js';
import { askModel, DEFAULT_MODELS, type ProviderName } from '../src/judge/providers.js';
import { VERSION } from '../src/version.js';
import { gitCommit } from './git-commit.js';
import type { FileTree, ScanResult, Verdict } from '../src/types.js';

const ROOT = join(import.meta.dirname, '..', '..');
const CACHE = join(ROOT, '.cache', 'bench');

interface Sample {
  id: string;
  label: 0 | 1;
  source?: string;
  tree: FileTree;
}

interface Row {
  id: string;
  label: 0 | 1;
  source?: string;
  static: Verdict;
  model?: string;
  combined?: Verdict;
  combinedNoDemote?: Verdict;
  cisco?: string;
  error?: string;
  injections?: number;
}

const args = process.argv.slice(2);
const flag = (n: string) => args.includes(n);
const opt = (n: string) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : undefined;
};
const dataset = args[0];
if (!dataset) {
  console.error('usage: bench <dataset> [--judge provider] [--model m] [--cisco [behavioral]] [--limit n] [--out file]');
  process.exit(2);
}

function textTree(id: string, text: string): FileTree {
  return { label: id, files: [{ path: 'SKILL.md', data: Buffer.from(text) }], skipped: [] };
}

function readJsonl(p: string): { id: string; label: number; source: string; text: string }[] {
  if (!existsSync(p)) {
    console.error(`${p} is missing. Run: uv run --no-project --with pyarrow python -I bench/fetch_msb.py --packages`);
    process.exit(2);
  }
  return readFileSync(p, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
}

function loadPackages(ids: Set<string>): Map<string, FileTree> {
  const dir = join(CACHE, 'msb', 'packages');
  const manifest = readFileSync(join(dir, 'package_manifest.csv'), 'utf8').trim().split('\n');
  const head = manifest[0].split(',');
  const col = (n: string) => head.indexOf(n);
  const byArchive = new Map<string, Map<string, string>>();
  for (const line of manifest.slice(1)) {
    const c = line.split(',');
    const id = c[col('benchmark_id')];
    if (!ids.has(id)) continue;
    const arch = c[col('package_archive')];
    if (!byArchive.has(arch)) byArchive.set(arch, new Map());
    byArchive.get(arch)!.set(c[col('package_relative_path')].replace(/\/$/, ''), id);
  }
  const out = new Map<string, FileTree>();
  for (const [arch, paths] of byArchive) {
    const skipped: string[] = [];
    const files = readTarGz(readFileSync(join(dir, arch)), { maxFiles: 100000, maxFileBytes: 8 * 1024 * 1024, maxTotalBytes: 400 * 1024 * 1024 }, skipped);
    for (const f of files) {
      const parts = f.path.split('/');
      const pkgPath = parts.slice(0, 2).join('/');
      const id = paths.get(pkgPath);
      if (!id) continue;
      if (!out.has(id)) out.set(id, { label: id, files: [], skipped: [] });
      out.get(id)!.files.push({ ...f, path: parts.slice(2).join('/') });
    }
  }
  return out;
}

function loadDataset(name: string): { samples: Sample[]; heldOut: boolean; note: string } {
  const lim = opt('--limit') ? Number(opt('--limit')) : Infinity;
  if (name.startsWith('msb:')) {
    const [, protocol, split] = name.split(':');
    const rows = readJsonl(join(CACHE, 'msb', protocol, `${split}.jsonl`));
    // --malicious-limit n: every benign sample plus the first n malicious ones (quick tuning runs).
    const ml = opt('--malicious-limit') ? Number(opt('--malicious-limit')) : Infinity;
    let m = 0;
    const kept = rows.filter((r) => r.label === 0 || m++ < ml);
    return {
      samples: kept.slice(0, lim).map((r) => ({ id: r.id, label: r.label as 0 | 1, source: r.source, tree: textTree(r.id, r.text) })),
      heldOut: split === 'test',
      note: `MaliciousSkillBench ${protocol} ${split} split, SKILL.md text only (HF revision d4b42ce5)`,
    };
  }
  if (name === 'msb-pkg:train-small') {
    // Tuning only: train-split malicious packages from SRC002, SRC006 and SRC013.
    const rows = readJsonl(join(CACHE, 'msb', 'source_disjoint', 'train.jsonl')).filter((r) => r.label === 1 && ['SRC002', 'SRC006', 'SRC013'].includes(r.source)).slice(0, lim);
    const pk = loadPackages(new Set(rows.map((r) => r.id)));
    return { samples: rows.map((r) => ({ id: r.id, label: 1 as const, source: r.source, tree: pk.get(r.id)?.files.length ? pk.get(r.id)! : textTree(r.id, r.text) })), heldOut: false, note: 'MSB train-split packages from SRC002, SRC006, SRC013 (tuning only; malicious only)' };
  }
  if (name === 'msb-pkg:test') {
    const rows = readJsonl(join(CACHE, 'msb', 'source_disjoint', 'test.jsonl')).slice(0, lim);
    const pk = loadPackages(new Set(rows.filter((r) => r.label === 1).map((r) => r.id)));
    const samples = rows.map((r) => {
      const tree = r.label === 1 ? pk.get(r.id) : undefined;
      return { id: r.id, label: r.label as 0 | 1, source: r.source, tree: tree && tree.files.length ? tree : textTree(r.id, r.text) };
    });
    const withPkg = rows.filter((r) => r.label === 1 && pk.get(r.id)?.files.length).length;
    return { samples, heldOut: true, note: `MaliciousSkillBench source_disjoint test; ${withPkg} malicious samples as full packages (GitHub commit 893afd60), benign as SKILL.md text` };
  }
  if (name === 'pkg:test') {
    // Package level, held out: MSB source-disjoint test malicious packages (bundled files
    // included) against skill folders from benign repos never used for tuning.
    const rows = readJsonl(join(CACHE, 'msb', 'source_disjoint', 'test.jsonl')).filter((r) => r.label === 1).slice(0, lim);
    const pk = loadPackages(new Set(rows.map((r) => r.id)));
    const samples: Sample[] = rows.map((r) => ({ id: r.id, label: 1 as const, source: r.source, tree: pk.get(r.id)?.files.length ? pk.get(r.id)! : textTree(r.id, r.text) }));
    const bdir = join(CACHE, 'benign-pkg');
    if (!existsSync(bdir)) {
      console.error(`${bdir} is missing. Run: node dist/scripts/fetch-benign-repos.js`);
      process.exit(2);
    }
    for (const id of readdirSync(bdir).sort().slice(0, lim)) samples.push({ id, label: 0, source: id.split('__').slice(0, 2).join('/'), tree: readLocal(join(bdir, id)) });
    return { samples, heldOut: true, note: 'Package level: MSB source_disjoint test malicious packages vs skill folders from the benign repos in bench/benign-repos.json (pinned commits, never used for tuning)' };
  }
  if (name === 'own') {
    const samples: Sample[] = [];
    for (const [lab, label] of [['malicious', 1], ['benign', 0]] as const) {
      for (const id of readdirSync(join(ROOT, 'corpus', lab))) samples.push({ id, label, tree: readLocal(join(ROOT, 'corpus', lab, id, 'sample')) });
    }
    return { samples, heldOut: false, note: 'skill-xray own corpus (rules were written against it)' };
  }
  console.error(`unknown dataset ${name}`);
  process.exit(2);
}

async function pool<T>(items: T[], n: number, fn: (t: T, i: number) => Promise<void>): Promise<void> {
  let next = 0;
  let done = 0;
  const t0 = Date.now();
  await Promise.all(
    Array.from({ length: Math.min(n, items.length) }, async () => {
      while (next < items.length) {
        const i = next++;
        await fn(items[i], i);
        done++;
        if (done % 50 === 0) process.stderr.write(`  ${done}/${items.length} (${Math.round((Date.now() - t0) / 1000)} s)\n`);
      }
    }),
  );
}

const sha = (s: string) => createHash('sha256').update(s).digest('hex');

async function modelStage(samples: Sample[], scans: Map<string, ScanResult>, rows: Map<string, Row>) {
  const provider = opt('--judge') as ProviderName;
  const model = opt('--model') ?? DEFAULT_MODELS[provider];
  const effort = opt('--effort');
  const maxCalls = opt('--max-calls') ? Number(opt('--max-calls')) : Infinity;
  const cacheOnly = flag('--cache-only');
  let calls = 0;
  let cached = 0;
  let cacheMisses = 0;
  const dir = join(CACHE, 'judge');
  mkdirSync(dir, { recursive: true });
  await pool(samples, Number(opt('--concurrency') ?? 6), async (s) => {
    const scan = scans.get(s.id)!;
    // A fixed nonce per sample keeps the prompt, and so the cache key, identical across runs.
    const task = buildReviewTask(s.tree, scan, { nonce: sha('nonce:' + s.id).slice(0, 24) });
    const key = sha([PROMPT_VERSION, provider, model, effort ?? '', task.system, task.prompt].join('\n'));
    const file = join(dir, key + '.json');
    let rec: { raw?: string; model?: string; error?: string };
    if (existsSync(file)) {
      rec = JSON.parse(readFileSync(file, 'utf8'));
      cached++;
    } else if (!task.files.length) {
      rec = { error: 'no readable files' };
    } else if (cacheOnly) {
      cacheMisses++;
      rec = { error: 'not in the answer cache (--cache-only)' };
    } else {
      if (calls >= maxCalls) {
        rec = { error: 'call budget reached' };
      } else {
        calls++;
        try {
          const reply = await askModel(task, { provider, model, effort, timeoutMs: 240_000 });
          rec = { raw: reply.text, model: reply.model };
        } catch (e) {
          rec = { error: (e as Error).message };
        }
        // Transient failures (timeouts, rate limits) are not cached, so a rerun retries them.
        if (rec.raw !== undefined || /declined/.test(rec.error ?? '')) writeFileSync(file, JSON.stringify(rec));
      }
    }
    const parsed = rec.raw !== undefined ? parseAnswer(rec.raw, task) : { ok: false as const, error: rec.error ?? 'no answer' };
    const meta = { provider, model: rec.model ?? model, files: task.files.map((f) => f.path), unseen: task.unseen };
    const merged = mergeModel(scan, parsed, meta, { demote: true });
    const strict = mergeModel(scan, parsed, meta, { demote: false });
    const row = rows.get(s.id)!;
    row.model = parsed.ok ? parsed.verdict : 'error';
    row.combined = merged.verdict;
    row.combinedNoDemote = strict.verdict;
    if (!parsed.ok) row.error = parsed.error;
    if (parsed.ok) row.injections = parsed.injections.length;
  });
  return { provider, model, effort, calls, cached, ...(cacheOnly ? { cacheOnly: true, cacheMisses } : {}) };
}

function cisco(samples: Sample[], rows: Map<string, Row>, behavioral: boolean): number {
  const work = join(CACHE, 'work', dataset.replace(/[^\w.-]/g, '_'));
  // Write each sample as a folder (text only; nothing in it is ever run).
  for (const s of samples) {
    for (const f of s.tree.files) {
      const p = join(work, s.id, f.path);
      if (!p.startsWith(join(work, s.id) + '/')) continue;
      mkdirSync(dirname(p), { recursive: true });
      if (!existsSync(p)) writeFileSync(p, f.data);
    }
  }
  // The cache file is keyed by the exact sample set, so a --limit run never reuses a full one.
  const setKey = sha(samples.map((s) => s.id).sort().join('\n')).slice(0, 12);
  const out = join(CACHE, `cisco-${behavioral ? 'behavioral' : 'rules'}-${dataset.replace(/[^\w.-]/g, '_')}-${setKey}.json`);
  if (!existsSync(out)) {
    const a = ['--from', 'cisco-ai-skill-scanner==2.3.3', 'skill-scanner', 'scan-all', work, '--recursive', '--format', 'json', '--output', out];
    if (behavioral) a.push('--use-behavioral');
    execFileSync('uvx', a, { stdio: ['ignore', 'ignore', 'inherit'], maxBuffer: 1 << 26 });
  }
  const res = JSON.parse(readFileSync(out, 'utf8')) as { results: { skill_path: string; max_severity: string }[] };
  for (const r of res.results) {
    const rel = r.skill_path.slice(work.length + 1).split('/')[0];
    const row = rows.get(rel);
    if (!row) continue;
    // Cisco reports per skill folder; a package with several SKILL.md files takes the worst.
    const rank = ['SAFE', 'INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    if (!row.cisco || rank.indexOf(r.max_severity) > rank.indexOf(row.cisco)) row.cisco = r.max_severity;
  }
  // A sample Cisco reports nothing for (no SKILL.md, so it is not recognised as a skill) is a
  // miss, not a sample to leave out: both tools are scored on the same set.
  let unscanned = 0;
  for (const s of samples) {
    const row = rows.get(s.id)!;
    if (!row.cisco) {
      row.cisco = 'SAFE';
      unscanned++;
    }
  }
  return unscanned;
}

interface Metric {
  recall: number;
  fpr: number;
  precision: number;
  f1: number;
  tp: number;
  fp: number;
  n_mal: number;
  n_ben: number;
}

function metric(rows: Row[], hit: (r: Row) => boolean | undefined): Metric | null {
  const usable = rows.filter((r) => hit(r) !== undefined);
  if (!usable.length) return null;
  const mal = usable.filter((r) => r.label === 1);
  const ben = usable.filter((r) => r.label === 0);
  const tp = mal.filter((r) => hit(r)).length;
  const fp = ben.filter((r) => hit(r)).length;
  const fn = mal.length - tp;
  const r3 = (x: number) => Math.round(x * 1000) / 1000;
  return { recall: r3(tp / Math.max(1, mal.length)), fpr: r3(fp / Math.max(1, ben.length)), precision: r3(tp / Math.max(1, tp + fp)), f1: r3((2 * tp) / Math.max(1, 2 * tp + fp + fn)), tp, fp, n_mal: mal.length, n_ben: ben.length };
}

const { samples, heldOut, note } = loadDataset(dataset);
console.error(`${dataset}: ${samples.length} samples (${samples.filter((s) => s.label === 1).length} malicious), ${heldOut ? 'HELD OUT' : 'tuning set'}`);
const rows = new Map<string, Row>();
const scans = new Map<string, ScanResult>();
const t0 = Date.now();
for (const s of samples) {
  const r = scanTree(s.tree, { target: s.id });
  scans.set(s.id, r);
  rows.set(s.id, { id: s.id, label: s.label, source: s.source, static: r.verdict });
}
const staticSeconds = (Date.now() - t0) / 1000;
let judge: Awaited<ReturnType<typeof modelStage>> | undefined;
if (opt('--judge')) judge = await modelStage(samples, scans, rows);
const ciscoMode = flag('--cisco') ? (opt('--cisco') === 'behavioral' ? 'behavioral' : 'rules') : undefined;
const ciscoUnscanned = ciscoMode ? cisco(samples, rows, ciscoMode === 'behavioral') : undefined;

const all = [...rows.values()];
const block = (v?: string) => (v === undefined ? undefined : v === 'block');
const flagged = (v?: string) => (v === undefined ? undefined : v === 'block' || v === 'review');
const sev = (v: string | undefined, levels: string[]) => (v === undefined ? undefined : levels.includes(v));
const stages: Record<string, { block: Metric | null; review: Metric | null }> = {
  'skill-xray static': { block: metric(all, (r) => block(r.static)), review: metric(all, (r) => flagged(r.static)) },
};
if (judge) {
  stages['skill-xray model alone'] = { block: metric(all, (r) => (r.model === undefined ? undefined : r.model === 'malicious')), review: metric(all, (r) => (r.model === undefined ? undefined : r.model === 'malicious' || r.model === 'suspicious' || r.model === 'error')) };
  stages['skill-xray static + model'] = { block: metric(all, (r) => block(r.combined)), review: metric(all, (r) => flagged(r.combined)) };
  stages['skill-xray static + model, no demotion'] = { block: metric(all, (r) => block(r.combinedNoDemote)), review: metric(all, (r) => flagged(r.combinedNoDemote)) };
}
if (ciscoMode) stages[`cisco skill-scanner 2.3.3 (${ciscoMode === 'behavioral' ? 'rules + behavioral' : 'rules only'})`] = { block: metric(all, (r) => sev(r.cisco, ['HIGH', 'CRITICAL'])), review: metric(all, (r) => sev(r.cisco, ['MEDIUM', 'HIGH', 'CRITICAL'])) };

const gitSha = gitCommit(ROOT);
const result = {
  dataset,
  note,
  heldOut,
  date: new Date().toISOString().slice(0, 10),
  tool: { name: 'skill-xray', version: VERSION, git: gitSha, promptVersion: PROMPT_VERSION },
  judge,
  ciscoUnscanned,
  staticSeconds,
  levels: { block: 'skill-xray block; cisco HIGH or CRITICAL', review: 'skill-xray block or review; cisco MEDIUM or above; model alone: malicious, suspicious or no answer' },
  stages,
  errors: all.filter((r) => r.error).length,
  // One row per sample; rowFields names the columns. The source id lets per-source figures be
  // recomputed from the file alone; both merge modes are kept because the default (no
  // demotion) is what users get and --demote is what CI users may choose.
  rowFields: ['id', 'label', 'source', 'static', 'model', 'static+model (--demote)', 'static+model (default)', 'cisco'],
  rows: all.map((r) => [r.id, r.label, r.source ?? null, r.static, r.model ?? null, r.combined ?? null, r.combinedNoDemote ?? null, r.cisco ?? null]),
};
const pct = (x?: number) => (x === undefined ? '  -  ' : (100 * x).toFixed(1).padStart(5) + '%');
console.log(`\n${dataset} (${heldOut ? 'held out' : 'tuning set'}): ${note}`);
console.log('stage'.padEnd(52) + 'block recall  FPR    | flag recall  FPR');
for (const [k, v] of Object.entries(stages)) console.log(k.padEnd(52) + `${pct(v.block?.recall)}   ${pct(v.block?.fpr)} | ${pct(v.review?.recall)}   ${pct(v.review?.fpr)}`);
if (ciscoUnscanned) console.log(`cisco: ${ciscoUnscanned} samples without a SKILL.md were not scanned by it and count as not detected`);
if (judge) console.log(`model: ${judge.provider} ${judge.model}${judge.effort ? ' effort ' + judge.effort : ''}; ${judge.calls} calls, ${judge.cached} cached; ${result.errors} samples without a usable answer`);
if (judge && 'cacheMisses' in judge) console.log(`cache-only: ${judge.cacheMisses} prompts were not in the answer cache (a full rerun would ask the model ${judge.cacheMisses} times)`);
const out = opt('--out');
if (out) {
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify(result, null, 1) + '\n');
}
