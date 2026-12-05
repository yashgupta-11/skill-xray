// The package as a dependent sees it: a CommonJS project can require() the built library
// (Node 22.12+ loads ESM synchronously through require, but only when no module in the
// import graph uses top-level await), the exports map resolves the way publint and
// TypeScript expect, and installing the package runs nothing.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const root = join(import.meta.dirname, '..', '..');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const entry = join(root, 'dist', 'src', 'index.js');

const MAIN_EXPORTS = [
  'check',
  'diff',
  'scanTree',
  'verdictOf',
  'diffScans',
  'resolveTarget',
  'parseTarget',
  'sarifReport',
  'textReport',
  'diffTextReport',
  'judgeScan',
  'agentInstructions',
  'applyAgentAnswer',
  'buildReviewTask',
  'VERSION',
];

/**
 * Runs a CommonJS file in a fresh Node process. The file sits in its own temp folder with a
 * package.json of type commonjs, so nothing about this repository makes it ESM.
 */
function runCjs(source: string): { status: number | null; stdout: string; stderr: string } {
  const dir = mkdtempSync(join(tmpdir(), 'skill-xray-consumer-'));
  writeFileSync(join(dir, 'package.json'), JSON.stringify({ type: 'commonjs' }));
  const file = join(dir, 'consumer.cjs');
  writeFileSync(file, source);
  const r = spawnSync(process.execPath, [file], { encoding: 'utf8', cwd: dir });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

test('require() from CommonJS loads the built library and its main exports', () => {
  const r = runCjs(`
    const { createRequire } = require('node:module');
    const entry = ${JSON.stringify(entry)};
    const m = require(entry);
    // Also by package name through the exports map, as a dependent would (self-reference
    // from inside the package folder).
    const req = createRequire(${JSON.stringify(join(root, 'package.json'))});
    const resolved = req.resolve(${JSON.stringify(pkg.name)});
    const byName = req(${JSON.stringify(pkg.name)});
    const loaded = Object.keys(require.cache).filter((k) => k === entry);
    console.log(JSON.stringify({
      keys: Object.keys(m),
      types: Object.fromEntries(Object.keys(m).map((k) => [k, typeof m[k]])),
      version: m.VERSION,
      resolved,
      same: byName === m,
      loaded,
    }));
  `);
  assert.equal(r.status, 0, r.stderr);
  assert.doesNotMatch(r.stderr, /ERR_REQUIRE_ASYNC_MODULE|ExperimentalWarning/);
  const out = JSON.parse(r.stdout);
  for (const name of MAIN_EXPORTS) assert.ok(out.keys.includes(name), `${name} is not exported to CommonJS`);
  for (const name of MAIN_EXPORTS.filter((n) => n !== 'VERSION')) assert.equal(out.types[name], 'function', name);
  assert.equal(out.version, pkg.version);
  assert.equal(out.resolved, entry, 'the package name resolves to the built entry');
  assert.equal(out.same, true, 'require by name and by path give the same module');
  assert.deepEqual(out.loaded, [entry], 'the built file itself was loaded');
});

test('the CommonJS check sees top-level await (known positive)', () => {
  // Proves the test above would fail if a module in the graph used top-level await.
  const dir = mkdtempSync(join(tmpdir(), 'skill-xray-tla-'));
  const mod = join(dir, 'tla.mjs');
  writeFileSync(mod, 'export const x = await Promise.resolve(1);\n');
  const r = runCjs(`require(${JSON.stringify(mod)});`);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /ERR_REQUIRE_ASYNC_MODULE/);
});

test('installing the package runs no scripts', () => {
  // preinstall, install and postinstall run in every consumer's install; prepare runs when
  // the package is installed from git. None of them may exist.
  const scripts = pkg.scripts ?? {};
  for (const s of ['preinstall', 'install', 'postinstall', 'prepare']) assert.equal(scripts[s], undefined, `package.json has a ${s} script`);
});

test('exports map: types first, default last, and package.json exported', () => {
  const dot = pkg.exports['.'];
  const keys = Object.keys(dot);
  assert.equal(keys[0], 'types');
  assert.equal(keys[keys.length - 1], 'default');
  assert.equal(dot.types, './dist/src/index.d.ts');
  assert.equal(dot.default, './dist/src/index.js');
  assert.equal(pkg.exports['./package.json'], './package.json');
  assert.equal(pkg.type, 'module');
});
