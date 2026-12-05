// Review records: where `skill-xray review apply` keeps the merged verdict of an agent review,
// so the pre-install hook can let the retried install through. A record only applies to the
// same target and byte-identical content (a hash over every file), so a package that changes
// after its review is reviewed again.
//
// Stored under $XDG_CACHE_HOME/skill-xray/reviews (default ~/.cache/skill-xray/reviews).

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import type { FileTree, Verdict } from '../types.js';

export interface ReviewRecord {
  target: string;
  skill?: string;
  treeHash: string;
  verdict: Verdict;
  at: string;
}

export function treeHash(tree: FileTree): string {
  const h = createHash('sha256');
  for (const f of [...tree.files].sort((a, b) => (a.path < b.path ? -1 : 1))) {
    h.update(f.path + '\0' + createHash('sha256').update(f.data).digest('hex') + '\n');
  }
  return h.digest('hex');
}

function dir(): string {
  return join(process.env.XDG_CACHE_HOME ?? join(homedir(), '.cache'), 'skill-xray', 'reviews');
}

const keyOf = (target: string, skill?: string) => createHash('sha256').update(target + '\0' + (skill ?? '')).digest('hex').slice(0, 32);

export function saveRecord(r: ReviewRecord): void {
  mkdirSync(dir(), { recursive: true });
  writeFileSync(join(dir(), keyOf(r.target, r.skill) + '.json'), JSON.stringify(r), { mode: 0o600 });
}

export function findRecord(target: string, skill: string | undefined, hash: string): ReviewRecord | null {
  const p = join(dir(), keyOf(target, skill) + '.json');
  if (!existsSync(p)) return null;
  try {
    const r = JSON.parse(readFileSync(p, 'utf8')) as ReviewRecord;
    return r.treeHash === hash && r.target === target && (r.skill ?? '') === (skill ?? '') ? r : null;
  } catch {
    return null;
  }
}
