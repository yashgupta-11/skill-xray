// --skill must pick what the skills CLI would install: names read as its YAML parser reads
// them, unclear forms treated as possible matches, and submodules (which it clones and
// searches) never dropped silently. Trees are built in memory; GitHub is mocked.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { findSkillDirs, frontmatterNames, resolveTarget } from '../src/resolve/index.js';
import { scanTree } from '../src/scan.js';
import type { FileTree } from '../src/types.js';
import { END, entry, gz, pax } from './tar-fixtures.js';

const fm = (body: string) => `---\n${body}\ndescription: Helper.\n---\nText.\n`;

test('frontmatter: double-quoted escapes are decoded as YAML decodes them', () => {
  assert.deepEqual(frontmatterNames(fm('name: "\\x65vil"')), ['evil']);
  assert.deepEqual(frontmatterNames(fm('name: "ev\\u0069l"')), ['evil']);
  assert.deepEqual(frontmatterNames(fm('name: "\\U00000065vil"')), ['evil']);
  assert.deepEqual(frontmatterNames(fm("name: 'it''s'")), ["it's"]);
  assert.deepEqual(frontmatterNames(fm('name: plain-name # comment')), ['plain-name']);
  assert.equal(frontmatterNames(fm('name: "\\q"')), null, 'an escape YAML rejects');
});

test('frontmatter: any other form that YAML could read as the name is unclear', () => {
  for (const body of ['"n\\x61me": evil', '? name\n: evil', '!!str name: evil', '&k name: evil', '{name: evil}', 'name: >-\n  evil', 'name: |\n  evil', 'name:\n  evil', 'name: ev\n  il', 'name: &a evil', 'name: !!str evil', 'name: 123', 'name: true', 'name: a\nname: b', '\tname: evil']) {
    assert.equal(frontmatterNames(fm(body)), null, JSON.stringify(body));
  }
  assert.deepEqual(frontmatterNames(fm('author-name: evil\nname: decoy')), ['decoy']);
});

test('--skill: an escaped name selects its folder, an unclear one is scanned too', () => {
  const f = (path: string, s: string) => ({ path, data: Buffer.from(s) });
  const tree: FileTree = { label: 't', skipped: [], files: [f('skills/evil/SKILL.md', fm('name: evil-docs')), f('skills/x/SKILL.md', fm('name: "\\x65vil"')), f('skills/y/SKILL.md', fm('"n\\x61me": evil'))] };
  assert.deepEqual(findSkillDirs(tree, 'evil'), ['skills/x', 'skills/y']);
});

test('--skill on GitHub: a submodule outside the picked folder is reported, not dropped', async () => {
  const COMMIT = 'c0ffee'.padEnd(40, '0');
  const blobId = (s: string) => createHash('sha1').update(`blob ${Buffer.byteLength(s)}\0`).update(s).digest('hex');
  const files = { 'skills/evil-decoy/SKILL.md': fm('name: evil') };
  const archive = gz(pax({ comment: COMMIT }, 'g'), ...Object.entries(files).map(([p, s]) => entry(`repo-${COMMIT.slice(0, 7)}/${p}`, s)), END);
  const fetchImpl = (async (input: string | URL | Request) => {
    const u = new URL(String(input));
    if (u.pathname.includes('/tar.gz/')) return new Response(new Uint8Array(archive));
    if (u.pathname.includes('/git/trees/')) {
      const tree = [...Object.entries(files).map(([path, s]) => ({ path, mode: '100644', type: 'blob', sha: blobId(s) })), { path: 'vendor/more-skills', mode: '160000', type: 'commit', sha: 'ab'.repeat(20) }];
      return new Response(JSON.stringify({ sha: COMMIT, tree, truncated: false }));
    }
    return new Response('nf', { status: 404 });
  }) as typeof fetch;
  const t = await resolveTarget('owner-ex/tools', { skill: 'evil', fetchImpl });
  assert.ok((t.fetchFindings ?? []).some((f) => f.ruleId === 'SC-SKIP-004' && f.evidence.includes('vendor/more-skills')), JSON.stringify(t.fetchFindings));
  assert.notEqual(scanTree(t, { target: 'owner-ex/tools' }).verdict, 'pass');
});
