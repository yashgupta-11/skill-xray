// Registry crawler (first slice): records MCP packages on npm and skills listed on skills.sh
// with their version history, so a later version that turns malicious (rug pull) can be
// caught by diffing against the last version seen. Metadata only: no tarball is downloaded
// or run here.
//
//   node dist/scripts/crawl.js npm [--query keywords:mcp] [--limit 500]
//   node dist/scripts/crawl.js skills [--limit 200]
//
// Store (git-ignored): .cache/registry/
//   npm/<name>.json       latest record: versions with publish time, publisher, integrity,
//                         install scripts, dependency count
//   skills/<owner>__<repo>__<skill>.json   commits that touched the skill folder
//   events.jsonl          one line per change seen since the previous crawl: new version,
//                         publisher change, install script added, integrity of an existing
//                         version changed, skill folder changed
//   state.json            where the last crawl stopped
//
// Signals worth a rescan (next slice: rescan and diff automatically): a new version, a
// different publisher account than the previous version, an install script appearing, a
// sudden dependency jump.

import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';

const ROOT = join(import.meta.dirname, '..', '..');
const STORE = join(ROOT, '.cache', 'registry');
const UA = { 'user-agent': 'skill-xray-crawler (metadata only)' };
const args = process.argv.slice(2);
const opt = (n: string) => (args.indexOf(n) >= 0 ? args[args.indexOf(n) + 1] : undefined);
const limit = Number(opt('--limit') ?? 200);

interface VersionRec {
  version: string;
  time?: string;
  publisher?: string;
  integrity?: string;
  installScripts: string[];
  deps: number;
}

interface NpmRec {
  name: string;
  crawled: string;
  latest?: string;
  monthlyDownloads?: number;
  versions: VersionRec[];
}

function event(e: Record<string, unknown>) {
  appendFileSync(join(STORE, 'events.jsonl'), JSON.stringify({ at: new Date().toISOString(), ...e }) + '\n');
}

async function getJson(url: string, headers: Record<string, string> = {}): Promise<unknown> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const res = await fetch(url, { headers: { ...UA, ...headers }, signal: AbortSignal.timeout(30000) });
    if (res.status === 429 || res.status >= 500) {
      await new Promise((r) => setTimeout(r, 2000 * (attempt + 1)));
      continue;
    }
    if (!res.ok) throw new Error(`${url} answered ${res.status}`);
    return res.json();
  }
  throw new Error(`${url} kept failing`);
}

async function npmPackage(name: string, monthly?: number): Promise<void> {
  const doc = (await getJson(`https://registry.npmjs.org/${name.replace('/', '%2F')}`)) as {
    'dist-tags'?: Record<string, string>;
    time?: Record<string, string>;
    versions?: Record<string, { _npmUser?: { name?: string }; dist?: { integrity?: string }; scripts?: Record<string, string>; dependencies?: Record<string, string> }>;
  };
  const versions: VersionRec[] = Object.entries(doc.versions ?? {}).map(([v, m]) => ({
    version: v,
    time: doc.time?.[v],
    publisher: m._npmUser?.name,
    integrity: m.dist?.integrity,
    installScripts: Object.keys(m.scripts ?? {}).filter((k) => /^(pre|post)?install$|^prepare$/.test(k)),
    deps: Object.keys(m.dependencies ?? {}).length,
  }));
  versions.sort((a, b) => (a.time ?? '').localeCompare(b.time ?? ''));
  const file = join(STORE, 'npm', name.replace('/', '__') + '.json');
  const prev: NpmRec | null = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null;
  const rec: NpmRec = { name, crawled: new Date().toISOString(), latest: doc['dist-tags']?.latest, monthlyDownloads: monthly, versions };
  if (prev) {
    const old = new Map(prev.versions.map((v) => [v.version, v]));
    for (const v of versions) {
      const o = old.get(v.version);
      if (!o) event({ kind: 'npm-new-version', name, version: v.version, publisher: v.publisher });
      else if (o.integrity && v.integrity && o.integrity !== v.integrity) event({ kind: 'npm-integrity-changed', name, version: v.version });
    }
  }
  // Signals inside the history, recorded once per crawl of a package that is new to the store.
  for (let i = 1; i < versions.length; i++) {
    const a = versions[i - 1];
    const b = versions[i];
    if (prev && prev.versions.some((v) => v.version === b.version)) continue;
    if (a.publisher && b.publisher && a.publisher !== b.publisher) event({ kind: 'npm-publisher-changed', name, from: a.publisher, to: b.publisher, version: b.version });
    if (!a.installScripts.length && b.installScripts.length) event({ kind: 'npm-install-script-added', name, version: b.version, scripts: b.installScripts });
    if (b.deps >= a.deps + 5) event({ kind: 'npm-dependency-jump', name, version: b.version, from: a.deps, to: b.deps });
  }
  writeFileSync(file, JSON.stringify(rec));
}

async function crawlNpm() {
  const query = opt('--query') ?? 'keywords:mcp';
  mkdirSync(join(STORE, 'npm'), { recursive: true });
  const statePath = join(STORE, 'state.json');
  const state = existsSync(statePath) ? JSON.parse(readFileSync(statePath, 'utf8')) : {};
  let from = state[query]?.from ?? 0;
  let done = 0;
  while (done < limit) {
    const page = (await getJson(`https://registry.npmjs.org/-/v1/search?text=${encodeURIComponent(query)}&size=250&from=${from}`)) as { objects: { package: { name: string }; downloads?: { monthly?: number } }[]; total: number };
    if (!page.objects.length) {
      from = 0;
      break;
    }
    const batch = page.objects.slice(0, limit - done);
    for (let i = 0; i < batch.length; i += 6) {
      await Promise.all(
        batch.slice(i, i + 6).map((o) =>
          npmPackage(o.package.name, o.downloads?.monthly).catch((e) => event({ kind: 'crawl-error', name: o.package.name, error: (e as Error).message })),
        ),
      );
    }
    done += batch.length;
    from += batch.length;
    console.error(`npm ${query}: ${done} packages (offset ${from} of ${page.total})`);
  }
  state[query] = { from, at: new Date().toISOString() };
  writeFileSync(statePath, JSON.stringify(state, null, 1));
}

async function crawlSkills() {
  mkdirSync(join(STORE, 'skills'), { recursive: true });
  const html = await (await fetch('https://skills.sh/', { headers: UA })).text();
  const seen = new Map<string, { source: string; skillId: string; installs: number }>();
  for (const m of html.matchAll(/\\"source\\":\\"([^\\"]+)\\",\\"skillId\\":\\"([^\\"]+)\\",\\"name\\":\\"[^\\"]*\\",\\"installs\\":(\d+)/g)) {
    const k = `${m[1]}/${m[2]}`;
    if (!seen.has(k)) seen.set(k, { source: m[1], skillId: m[2], installs: Number(m[3]) });
  }
  const list = [...seen.values()].sort((a, b) => b.installs - a.installs).slice(0, limit);
  for (const s of list) {
    const [owner, repo] = s.source.split('/');
    const file = join(STORE, 'skills', `${owner}__${repo}__${s.skillId}`.replace(/[^\w.-]/g, '_') + '.json');
    const prev = existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as { commits: { sha: string }[] }) : null;
    let commits: { sha: string; date: string; author?: string }[] = [];
    try {
      // The GitHub API through the gh CLI (the user's own sign-in, higher rate limit). The skill
      // folder name usually matches skillId; when it does not, the repo-wide history is kept.
      const run = (path: string) =>
        JSON.parse(execFileSync('gh', ['api', `repos/${owner}/${repo}/commits?per_page=30${path ? '&path=' + encodeURIComponent(path) : ''}`, '--jq', '[.[] | {sha: .sha, date: .commit.committer.date, author: .author.login}]'], { encoding: 'utf8', timeout: 30000 }));
      commits = run(`skills/${s.skillId}`);
      if (!commits.length) commits = run(s.skillId);
      if (!commits.length) commits = run('');
    } catch (e) {
      event({ kind: 'crawl-error', skill: `${s.source}/${s.skillId}`, error: (e as Error).message.slice(0, 200) });
      continue;
    }
    if (prev && prev.commits[0]?.sha !== commits[0]?.sha) event({ kind: 'skill-changed', skill: `${s.source}/${s.skillId}`, from: prev.commits[0]?.sha, to: commits[0]?.sha });
    writeFileSync(file, JSON.stringify({ ...s, crawled: new Date().toISOString(), commits }));
  }
  console.error(`skills.sh: ${list.length} skills recorded`);
}

if (args[0] === 'npm') await crawlNpm();
else if (args[0] === 'skills') await crawlSkills();
else {
  console.error('usage: crawl npm|skills [--limit n] [--query q]');
  process.exit(2);
}
