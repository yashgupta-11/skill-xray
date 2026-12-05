// The package as strangers receive it: one name and one pinned version everywhere a machine
// is told to run it, and the shipped files.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { NAME, NPX, VERSION } from '../src/version.js';
import { agentInstructions } from '../src/judge/index.js';

const root = join(import.meta.dirname, '..', '..');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

test('package name and version have one source: version.ts, presets, skill and agent text agree with package.json', () => {
  assert.equal(NAME, pkg.name);
  assert.equal(VERSION, pkg.version);
  assert.equal(NPX, `npx --yes ${pkg.name}@${pkg.version}`);
  const r = spawnSync(process.execPath, [join(root, 'scripts', 'sync-version.mjs'), '--check'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  for (const f of readdirSync(join(root, 'presets'))) {
    const text = readFileSync(join(root, 'presets', f), 'utf8');
    const cmds = [...text.matchAll(/"command": "([^"]+)"/g)].map((m) => m[1]);
    assert.ok(cmds.length > 0, f);
    for (const c of cmds) assert.ok(c.startsWith(NPX + ' '), `${f}: ${c}`);
  }
  const skill = readFileSync(join(root, 'skills', pkg.name, 'SKILL.md'), 'utf8');
  const runs = [...skill.matchAll(/npx [^\n`]*/g)].map((m) => m[0]).filter((c) => c.includes(pkg.name));
  assert.ok(runs.length >= 4);
  for (const c of runs) assert.ok(c.startsWith(NPX + ' '), c);
  assert.match(agentInstructions('/t/task.json', '/t/answer.json', 'x'), new RegExp(`Run: ${NPX.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')} review apply`));
});

test('the sync check fails on a drifted command', () => {
  // Proves the check can see drift at all: run it against a copy with a stale pin.
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', `
    import { readFileSync } from 'node:fs';
    const text = readFileSync(${JSON.stringify(join(root, 'presets', 'claude-code-hook.json'))}, 'utf8');
    const stale = text.replace(${JSON.stringify(NPX)}, 'npx --yes ${pkg.name}@0.0.1');
    const PINNED = /npx --yes [a-z0-9@/._-]+@\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?/g;
    process.exit(stale.replace(PINNED, ${JSON.stringify(NPX)}) === text && stale !== text ? 0 : 1);
  `], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
});

test('the skill does not tell agents about options that do not exist', () => {
  const skill = readFileSync(join(root, 'skills', pkg.name, 'SKILL.md'), 'utf8');
  const cli = readFileSync(join(root, 'src', 'cli.ts'), 'utf8');
  for (const m of skill.matchAll(/`(--[a-z-]+)/g)) assert.ok(cli.includes(`'${m[1]}'`), `${m[1]} is in SKILL.md but the CLI does not parse it`);
});

test('shipped source holds no literal invisible or bidi characters (they are written as escapes)', () => {
  // A literal bidi control or zero-width character in source makes GitHub show its hidden
  // Unicode warning and makes scanners (this one included) report Trojan Source in the
  // package. The regexes that look for them use \u escapes, which mean the same thing.
  const bad = /[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufe00-\ufe0f\ufeff]|[\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/u;
  const walk = (d: string): string[] => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)]));
  const files = [...walk(join(root, 'src')), ...walk(join(root, 'test')), join(root, 'scripts', 'build-corpus.py'), join(root, 'skills', pkg.name, 'SKILL.md')];
  for (const f of files) {
    const lines = readFileSync(f, 'utf8').split('\n');
    lines.forEach((l, i) => assert.ok(!bad.test(l), `${f.slice(root.length + 1)}:${i + 1} has a literal invisible character`));
  }
});
