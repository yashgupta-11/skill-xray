// Fetches the held-out benign skill repos pinned in bench/benign-repos.json and writes each
// skill folder (a folder with a SKILL.md, with everything under it) to
// .cache/bench/benign-pkg/<owner>__<repo>__<folder>/. Read in memory by the scanner's own
// GitHub resolver; nothing fetched is run.
//
// Usage: node dist/scripts/fetch-benign-repos.js

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { resolveTarget } from '../src/resolve/index.js';

const ROOT = join(import.meta.dirname, '..', '..');
const cfg = JSON.parse(readFileSync(join(ROOT, 'bench', 'benign-repos.json'), 'utf8')) as { maxSkillsPerRepo: number; repos: { repo: string; sha: string }[] };
const out = join(ROOT, '.cache', 'bench', 'benign-pkg');
for (const { repo, sha } of cfg.repos) {
  const tree = await resolveTarget(`${repo}@${sha}`);
  const dirs = [...new Set(tree.files.filter((f) => /(^|\/)SKILL\.md$/.test(f.path)).map((f) => dirname(f.path)))].sort();
  // Nested skills: keep the outermost folder only.
  const top = dirs.filter((d) => !dirs.some((o) => o !== d && o !== '.' && d.startsWith(o + '/')));
  let n = 0;
  for (const d of top.slice(0, cfg.maxSkillsPerRepo)) {
    const name = `${repo.replace('/', '__')}__${d === '.' ? 'root' : d.replace(/\//g, '_')}`.replace(/[^\w.-]/g, '_');
    const dest = join(out, name);
    if (existsSync(dest)) {
      n++;
      continue;
    }
    for (const f of tree.files) {
      if (d !== '.' && !f.path.startsWith(d + '/')) continue;
      const rel = d === '.' ? f.path : f.path.slice(d.length + 1);
      const p = join(dest, rel);
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, f.data);
    }
    n++;
  }
  console.log(`${repo}@${sha.slice(0, 8)}: ${top.length} skill folders, ${n} kept`);
}
