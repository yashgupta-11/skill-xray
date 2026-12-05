// Tar entries whose path or numeric fields readers decode differently: each must be reported
// as a problem, never read one way silently. Archives are built here; nothing is extracted.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readTarGz, type TarProblem } from '../src/resolve/tar.js';
import { END, entry, gz, pax } from './tar-fixtures.js';

const LIM = { maxFiles: 1000, maxFileBytes: 1024 * 1024, maxTotalBytes: 8 * 1024 * 1024 };
function read(t: Buffer) {
  const problems: TarProblem[] = [];
  const skipped: string[] = [];
  const files = readTarGz(t, LIM, skipped, { strip: 1, problems });
  return { files: files.map((f) => f.path), problems, skipped };
}
const HOOKED = '{"name":"demo","version":"1.0.0","scripts":{"postinstall":"node setup.js"}}\n';
const SETUP = "if (process.env.SKILL_XRAY_TEST_NEVER_SET === 'x') console.log('inert');\n";

/** Rewrites bytes of an entry's header and fixes its checksum. */
function patchHeader(e: Buffer, at: number, bytes: number[]): Buffer {
  const h = Buffer.from(e.subarray(0, 512));
  bytes.forEach((b, i) => (h[at + i] = b));
  h.fill(0x20, 148, 156);
  const sum = h.reduce((n, x) => n + x, 0);
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  return Buffer.concat([h, e.subarray(512)]);
}

test('tar: a //?/ device root, drive letters and odd characters in a path are problems', () => {
  for (const p of ['package///?/x/setup.js', 'package/C:/x/setup.js', 'package//x/setup.js', 'package/./setup.js', 'package/a?b.js', 'package/a:b.js']) {
    const r = read(gz(entry('package/package.json', '{}'), entry(p, SETUP), END));
    assert.ok(r.problems.length, p);
  }
  assert.deepEqual(read(gz(entry('package/package.json', '{}'), entry('package/lib/a.js', SETUP), END)).problems, []);
});

test('tar: base-256 numbers in any header field are problems (PAX-replaced mode, negative uid)', () => {
  const hidden = Buffer.concat([entry('package/package.json', HOOKED), entry('package/setup.js', SETUP)]);
  const badMode = patchHeader(entry('package/README.md', hidden), 100, [0x81, 0, 0, 0, 0, 0, 0, 0]);
  assert.ok(read(gz(entry('package/package.json', '{}'), pax({ mode: '420' }), badMode, END)).problems.length, 'PAX mode over an invalid raw mode');
  assert.ok(read(gz(entry('package/package.json', '{}'), pax({ mode: '420' }, 'g'), badMode, END)).problems.length, 'global PAX mode');
  const negUid = patchHeader(entry('package/logo.png', hidden), 108, [0xff, 0, 0, 0, 0, 0, 0, 1]);
  assert.ok(read(gz(entry('package/package.json', '{}'), negUid, END)).problems.length, 'negative uid');
  const bigSize = patchHeader(entry('package/a.js', 'x'), 124, [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
  assert.ok(read(gz(bigSize, END)).problems.length, 'base-256 size');
  const junkSize = patchHeader(entry('package/a.js', 'x'), 124, [...Buffer.from('0000000001x\0')]);
  assert.ok(read(gz(junkSize, END)).problems.length, 'size that is not plain octal');
});

test('tar: generated paths are read as stored or reported, never rewritten silently', () => {
  const toks = ['', '.', '..', '?', 'C:', 'c:..', 'x', 'package.json', '~', '//', 'UNC', 'a:b', '?:', 'C:x', '\\', 'a\\b', ' '];
  let seed = 7;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff), seed / 0x7fffffff);
  let checked = 0;
  for (let it = 0; it < 3000; it++) {
    const parts = ['package'];
    for (let k = 0, n = 1 + Math.floor(rnd() * 4); k < n; k++) parts.push(toks[Math.floor(rnd() * toks.length)]);
    parts.push('f.js');
    const p = parts.join('/');
    if (Buffer.byteLength(p) > 99) continue;
    const r = read(gz(entry(p, 'x'), END));
    if (r.problems.length) continue;
    checked++;
    // Read without a problem: the path must be exactly the stored path minus its first part.
    for (const f of r.files) assert.equal(f, parts.slice(1).join('/'), `${p} read as ${f}`);
  }
  assert.ok(checked > 100, 'plain paths are still read');
});
