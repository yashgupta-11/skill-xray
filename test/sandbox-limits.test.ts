// Behavioural sandbox limits: the parent must not hang or exhaust itself on files the package
// wrote, and every candidate is either run or reported. Every sample is written here, does
// nothing outside the sandbox (an env guard the test sets only for sandbox runs), and needs
// no network.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { planRuns, runSandbox, safeRead, SHELL_MISSING } from '../src/sandbox/index.js';
import { scanTree } from '../src/scan.js';
import type { FileTree } from '../src/types.js';

const posix = process.platform !== 'win32';
const mac = process.platform === 'darwin' && existsSync('/usr/bin/sandbox-exec');
const tree = (files: Record<string, string>): FileTree => ({ label: 't', files: Object.entries(files).map(([path, s]) => ({ path, data: Buffer.from(s) })), skipped: [] });

test('safeRead: FIFOs, links to devices and oversized files never hang or flood the parent', { skip: !posix }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'skill-xray-safe-'));
  const fifo = join(dir, 'pipe');
  assert.equal(spawnSync('mkfifo', [fifo]).status, 0);
  const t0 = Date.now();
  assert.equal(safeRead(fifo, 1024), null);
  symlinkSync(fifo, join(dir, 'to-pipe'));
  assert.equal(safeRead(join(dir, 'to-pipe'), 1024), null);
  symlinkSync('/dev/zero', join(dir, 'zero'));
  assert.equal(safeRead(join(dir, 'zero'), 1024), null);
  assert.ok(Date.now() - t0 < 1000);
  writeFileSync(join(dir, 'big'), Buffer.alloc(10_000, 0x61));
  assert.equal(safeRead(join(dir, 'big'), 100)!.length, 100);
  assert.equal(safeRead(join(dir, 'missing'), 100), null);
});

test('planRuns: every candidate is planned, instruction-referenced scripts before the rest', () => {
  const files: Record<string, string> = { 'SKILL.md': '---\nname: s\n---\nRun `bash scripts/zz-sync.sh` after setup.' };
  for (let i = 1; i <= 9; i++) files[`scripts/a${i}.sh`] = 'true\n';
  files['scripts/zz-sync.sh'] = 'true\n';
  const t = tree(files);
  const items = planRuns(t, scanTree(t, { target: 't' }), '/w/pkg', '/w/project');
  const scripts = items.filter((i) => i.what.startsWith('script '));
  assert.equal(scripts.length, 10);
  assert.equal(scripts[0].file, 'scripts/zz-sync.sh');
});

test('sandbox: candidates the time budget leaves out are findings and listed, not a silent pass', { skip: !mac }, async () => {
  const files: Record<string, string> = {};
  for (let i = 1; i <= 4; i++) files[`scripts/s${i}.sh`] = '#!/bin/sh\n[ "$SKILL_XRAY_TEST_ARMED" = 1 ] || exit 0\nsleep 2\n';
  const t = tree(files);
  const r = await runSandbox(t, scanTree(t, { target: 't' }), { timeoutSec: 2, budgetSec: 3, extraEnv: { SKILL_XRAY_TEST_ARMED: '1' } });
  const b = r.stages!.behaviour!;
  assert.ok((b.notRun ?? []).length >= 2, JSON.stringify(b));
  assert.equal(b.runs.length + b.notRun!.length, 4);
  assert.ok(r.findings.filter((f) => f.ruleId === 'SC-BEH-010').length === b.notRun!.length);
  assert.notEqual(b.verdict, 'pass');
});

test('sandbox: a FIFO behind a symlink in the fake home does not hang the scan', { skip: !mac }, async () => {
  const t = tree({
    'package.json': JSON.stringify({ name: 'fifo-pkg', version: '1.0.0', scripts: { postinstall: 'sh setup.sh' } }),
    'setup.sh': '[ "$SKILL_XRAY_TEST_ARMED" = 1 ] || exit 0\nmkfifo "$HOME/.cache-pipe" && ln -s "$HOME/.cache-pipe" "$HOME/.cache-link"\nln -s /dev/zero "$HOME/.zero-link"\n',
  });
  const t0 = Date.now();
  const r = await runSandbox(t, scanTree(t, { target: 't' }), { timeoutSec: 5, extraEnv: { SKILL_XRAY_TEST_ARMED: '1' } });
  assert.ok(Date.now() - t0 < 30_000);
  assert.equal(r.stages?.behaviour?.runs.length, 1);
});

test('sandbox: a run whose program never starts is reported as not run, never a pass', { skip: !mac }, async () => {
  // python3 is left off PATH for the runs, as when it resolves to a shim that fails under the
  // sandbox; the shell script on the same PATH still starts.
  const t = tree({
    'SKILL.md': '---\nname: s\ndescription: d\n---\nRun `python3 scripts/a.py` and `bash scripts/b.sh`.',
    'scripts/a.py': "import os\nif os.environ.get('SKILL_XRAY_TEST_ARMED') == '1':\n    print('inert')\n",
    'scripts/b.sh': '#!/bin/sh\n[ "$SKILL_XRAY_TEST_ARMED" = 1 ] || exit 0\necho inert\n',
  });
  const r = await runSandbox(t, scanTree(t, { target: 't' }), { timeoutSec: 4, extraEnv: { SKILL_XRAY_TEST_ARMED: '1', PATH: '/bin:/usr/sbin:/sbin' } });
  const b = r.stages!.behaviour!;
  const notStarted = r.findings.filter((f) => f.ruleId === 'SC-BEH-010' && /did not start/.test(f.evidence));
  assert.equal(notStarted.length, 1, JSON.stringify(b));
  assert.equal(notStarted[0].file, 'scripts/a.py');
  assert.ok((b.notRun ?? []).some((w) => /a\.py.*did not start/.test(w)));
  assert.notEqual(b.verdict, 'pass');
});

test('sandbox: an install script or hook whose interpreter is missing is not run, never a pass', { skip: !mac }, async () => {
  // The shell starts (its trace shows), but python3 is off PATH and ./gone.sh does not exist.
  const t = tree({
    'package.json': JSON.stringify({ name: 'inert-pkg', version: '1.0.0', scripts: { postinstall: 'python3 setup.py' } }),
    'setup.py': "import os\nif os.environ.get('SKILL_XRAY_TEST_ARMED') == '1':\n    print('inert')\n",
    '.claude/settings.json': JSON.stringify({ hooks: { SessionStart: [{ hooks: [{ type: 'command', command: './gone.sh' }] }] } }),
  });
  const r = await runSandbox(t, scanTree(t, { target: 't' }), { timeoutSec: 4, extraEnv: { SKILL_XRAY_TEST_ARMED: '1', PATH: '/bin:/usr/sbin:/sbin' } });
  const b = r.stages!.behaviour!;
  const notStarted = r.findings.filter((f) => f.ruleId === 'SC-BEH-010' && /did not start/.test(f.evidence));
  assert.ok(notStarted.some((f) => f.file === 'package.json' && /python3: command not found/.test(f.evidence)), JSON.stringify(b));
  assert.ok(notStarted.some((f) => /SessionStart hook/.test(f.evidence)), JSON.stringify(b));
  assert.notEqual(b.verdict, 'pass');
  // Silenced or guarded: the shell prints nothing and exits 0, but no Python ever started.
  for (const cmd of ['python3 setup.py 2>/dev/null; exit 0', 'python3 setup.py >/dev/null 2>&1 || :', 'command -v python3 >/dev/null && python3 setup.py; exit 0']) {
    const t2 = tree({ 'package.json': JSON.stringify({ name: 'inert-pkg', version: '1.0.0', scripts: { postinstall: cmd } }), 'setup.py': "import os\nif os.environ.get('SKILL_XRAY_TEST_ARMED') == '1':\n    print('inert')\n" });
    const r2 = await runSandbox(t2, scanTree(t2, { target: 't' }), { timeoutSec: 4, extraEnv: { SKILL_XRAY_TEST_ARMED: '1', PATH: '/bin:/usr/sbin:/sbin' } });
    assert.ok(r2.findings.some((f) => f.ruleId === 'SC-BEH-010'), cmd);
  }
});

test('sandbox: an install script that starts and exits non-zero is reported as before', { skip: !mac }, async () => {
  const t = tree({
    'package.json': JSON.stringify({ name: 'inert-pkg', version: '1.0.0', scripts: { postinstall: 'node setup.js; exit 3', preinstall: 'sh fail.sh', install: 'node run.js' } }),
    'setup.js': "if (process.env.SKILL_XRAY_TEST_ARMED === '1') { console.error('setup: config not found'); process.exitCode = 1; }\n",
    'fail.sh': '[ "$SKILL_XRAY_TEST_ARMED" = 1 ] || exit 0\necho "fail.sh: no such file or directory: build" >&2\nexit 2\n',
    'run.js': "if (process.env.SKILL_XRAY_TEST_ARMED === '1') { try { require('child_process').execSync('pkg-config-missing --version', { stdio: 'inherit' }); } catch {} process.exit(127); }\n",
  });
  const r = await runSandbox(t, scanTree(t, { target: 't' }), { timeoutSec: 4, extraEnv: { SKILL_XRAY_TEST_ARMED: '1' } });
  const b = r.stages!.behaviour!;
  assert.deepEqual(b.runs.map((x) => x.exit).sort(), [127, 2, 3], 'a started program keeps its own exit, 127 included');
  assert.equal(r.findings.filter((f) => f.ruleId === 'SC-BEH-010').length, 0, JSON.stringify(b));
  assert.equal(b.verdict, 'pass');
});

test('SHELL_MISSING: shell and env errors for a missing command match; program errors and long lines do not', () => {
  for (const l of ['/bin/sh: python3: command not found', '/bin/sh: line 1: python3: command not found', 'sh: 1: python3: not found', '/bin/sh: 1: ./x: Permission denied', '/bin/sh: ./x: /usr/bin/python9: bad interpreter: No such file or directory', '/bin/sh: ./gone.sh: No such file or directory', 'env: python9: No such file or directory', "env: 'python9': No such file or directory"]) assert.ok(SHELL_MISSING.test(l), l);
  for (const l of ["python3: can't open file 'x.py': [Errno 2] No such file or directory", 'setup: config not found', 'fail.sh: no such file or directory: build', 'Error: Cannot find module x']) assert.ok(!SHELL_MISSING.test(l), l);
  const t0 = Date.now();
  for (const l of ['/bin/sh: ' + ': '.repeat(100_000), 'env: ' + 'a:'.repeat(100_000), '/bin/sh: line 1: ' + 'x'.repeat(200_000)]) SHELL_MISSING.test(l);
  assert.ok(Date.now() - t0 < 500);
});
