// Fetches the most-installed skills listed on skills.sh into .cache/benign/<owner>__<repo>__<skill>/
// for the false-positive measurement. Read-only: public GitHub tarballs are read in memory
// by the same resolver the scanner uses and only the chosen skill folder is written out.
// Nothing fetched is executed. The list used is saved to corpus/real-world/skills-sh-top.json.
//
// Usage: node dist/scripts/fetch-benign.js [count=200]

import { mkdirSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { resolveTarget } from '../src/resolve/index.js';

const count = Number(process.argv[2] ?? 200);
const repoRoot = join(import.meta.dirname, '..', '..');
const cacheDir = join(repoRoot, '.cache', 'benign');

interface Entry {
  source: string;
  skillId: string;
  installs: number;
}

async function listSkills(): Promise<Entry[]> {
  const res = await fetch('https://skills.sh/', { headers: { 'user-agent': 'skill-xray-corpus-builder (one read of the public list)' } });
  const html = await res.text();
  const out = new Map<string, Entry>();
  for (const m of html.matchAll(/\\"source\\":\\"([^\\"]+)\\",\\"skillId\\":\\"([^\\"]+)\\",\\"name\\":\\"[^\\"]*\\",\\"installs\\":(\d+)/g)) {
    const key = `${m[1]}/${m[2]}`;
    if (!out.has(key)) out.set(key, { source: m[1], skillId: m[2], installs: Number(m[3]) });
  }
  return [...out.values()].sort((a, b) => b.installs - a.installs);
}

async function main() {
  const all = await listSkills();
  const chosen = all.slice(0, count);
  console.log(`skills.sh lists ${all.length} skills; taking the top ${chosen.length}`);
  const saved: (Entry & { folder: string | null; error?: string })[] = [];
  for (const e of chosen) {
    const folder = `${e.source.replace('/', '__')}__${e.skillId}`.replace(/[^\w.-]/g, '_');
    const dest = join(cacheDir, folder);
    if (existsSync(dest)) {
      saved.push({ ...e, folder });
      continue;
    }
    try {
      const skill = await resolveTarget(e.source, { skill: e.skillId });
      for (const f of skill.files) {
        const p = join(dest, f.path);
        mkdirSync(dirname(p), { recursive: true });
        writeFileSync(p, f.data);
      }
      saved.push({ ...e, folder });
      process.stdout.write('.');
    } catch (err) {
      saved.push({ ...e, folder: null, error: (err as Error).message });
      process.stdout.write('x');
    }
  }
  console.log('');
  mkdirSync(join(repoRoot, 'corpus', 'real-world'), { recursive: true });
  writeFileSync(join(repoRoot, 'corpus', 'real-world', 'skills-sh-top.json'), JSON.stringify({ fetched: new Date().toISOString().slice(0, 10), source: 'https://skills.sh/', skills: saved }, null, 2) + '\n');
  const failed = saved.filter((s) => !s.folder);
  console.log(`saved ${saved.length - failed.length}, failed ${failed.length}`);
  for (const f of failed) console.log(`  ${f.source} ${f.skillId}: ${f.error}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
