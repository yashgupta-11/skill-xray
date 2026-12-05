// Starting the Claude Code CLI on every system. On Windows, Node refuses to spawn a .cmd
// without a shell, and npm installs Claude Code as claude.cmd; the resolver reads the shim
// and runs its JS entry with Node. Fake files only, with the platform injected, so these
// run the same on macOS, Linux and Windows.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { askModel, resolveClaudeCommand } from '../src/judge/providers.js';
import { buildReviewTask } from '../src/judge/task.js';
import { scanTree } from '../src/scan.js';
import { fakeClaude } from './fake-claude.js';

const EXEC = '/fake/node';

test('windows: an npm claude.cmd shim runs its JS entry with Node, never through a shell', () => {
  const dir = mkdtempSync(join(tmpdir(), 'skill-xray-win-'));
  fakeClaude(dir, '');
  const r = resolveClaudeCommand(undefined, { platform: 'win32', env: { Path: dir, PATHEXT: '.COM;.EXE;.BAT;.CMD' }, execPath: EXEC });
  assert.deepEqual(r, { command: EXEC, prefix: [join(dir, 'node_modules', '@anthropic-ai', 'claude-code', 'cli.cjs')] });
});

test('windows: claude.exe anywhere on PATH wins over a claude.cmd earlier on PATH', () => {
  const cmdDir = mkdtempSync(join(tmpdir(), 'skill-xray-win-'));
  fakeClaude(cmdDir, '');
  const exeDir = mkdtempSync(join(tmpdir(), 'skill-xray-win-'));
  writeFileSync(join(exeDir, 'claude.exe'), '');
  const r = resolveClaudeCommand(undefined, { platform: 'win32', env: { PATH: `${cmdDir};${exeDir}` }, execPath: EXEC });
  assert.deepEqual(r, { command: join(exeDir, 'claude.exe'), prefix: [] });
});

test('windows: no claude found names SKILL_XRAY_CLAUDE_BIN; a shim whose entry is missing does too', () => {
  const empty = mkdtempSync(join(tmpdir(), 'skill-xray-win-'));
  assert.throws(() => resolveClaudeCommand(undefined, { platform: 'win32', env: { PATH: empty }, execPath: EXEC }), /SKILL_XRAY_CLAUDE_BIN/);
  const broken = mkdtempSync(join(tmpdir(), 'skill-xray-win-'));
  mkdirSync(join(broken, 'x'));
  writeFileSync(join(broken, 'claude.cmd'), '@ECHO off\r\n"%dp0%\\node_modules\\missing\\cli.js" %*\r\n');
  assert.throws(() => resolveClaudeCommand(undefined, { platform: 'win32', env: { PATH: broken }, execPath: EXEC }), /SKILL_XRAY_CLAUDE_BIN/);
});

test('SKILL_XRAY_CLAUDE_BIN may name claude, a .cmd shim or the JS entry; elsewhere claude runs directly', () => {
  assert.deepEqual(resolveClaudeCommand(undefined, { platform: 'linux', env: {}, execPath: EXEC }), { command: 'claude', prefix: [] });
  assert.deepEqual(resolveClaudeCommand(undefined, { platform: 'darwin', env: { SKILL_XRAY_CLAUDE_BIN: '/opt/claude' }, execPath: EXEC }), { command: '/opt/claude', prefix: [] });
  assert.deepEqual(resolveClaudeCommand(undefined, { platform: 'win32', env: { SKILL_XRAY_CLAUDE_BIN: 'C:\\tools\\cli.js' }, execPath: EXEC }), { command: EXEC, prefix: ['C:\\tools\\cli.js'] });
});

test('claude-cli provider runs through the shim on this system and gets the prompt on stdin', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'skill-xray-shim-'));
  const tree = { label: 't', files: [{ path: 'SKILL.md', data: Buffer.from('---\nname: t\n---\nSay "hello & goodbye" | tee x.\n') }], skipped: [] };
  const task = buildReviewTask(tree, scanTree(tree, { target: 't' }));
  // Echoes back the shell metacharacters of the system prompt argument: they must arrive intact.
  const bin = fakeClaude(
    dir,
    "const a = process.argv.slice(2); const sys = a[a.indexOf('--system-prompt') + 1];\nlet s = ''; process.stdin.on('data', (c) => (s += c)); process.stdin.on('end', () => process.stdout.write(JSON.stringify({ is_error: false, result: JSON.stringify({ sys: sys.length, gotPrompt: s.includes('hello & goodbye') }) })));\n",
  );
  const r = await askModel(task, { provider: 'claude-cli', claudeBin: bin, timeoutMs: 20000 });
  const j = JSON.parse(r.text) as { sys: number; gotPrompt: boolean };
  assert.equal(j.sys, task.system.length);
  assert.equal(j.gotPrompt, true);
});
