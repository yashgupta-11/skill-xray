// A stand-in for the Claude Code CLI, installed the way npm installs the real one on Windows:
// a claude.cmd shim next to node_modules/@anthropic-ai/claude-code/<entry>. skill-xray reads
// the shim and runs the entry with Node, so the same fake works on macOS, Linux and Windows,
// and tests exercise the Windows code path everywhere.

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

// npm's cmd-shim output (the form `npm install -g @anthropic-ai/claude-code` writes).
const SHIM = [
  '@ECHO off',
  'GOTO start',
  ':find_dp0',
  'SET dp0=%~dp0',
  'EXIT /b',
  ':start',
  'SETLOCAL',
  'CALL :find_dp0',
  '',
  'IF EXIST "%dp0%\\node.exe" (',
  '  SET "_prog=%dp0%\\node.exe"',
  ') ELSE (',
  '  SET "_prog=node"',
  '  SET PATHEXT=%PATHEXT:;.JS;=;%',
  ')',
  '',
  'endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  "%dp0%\\node_modules\\@anthropic-ai\\claude-code\\cli.cjs" %*',
  '',
].join('\r\n');

/** Writes the fake (CommonJS source of the entry) into `dir`; returns the claude.cmd path. */
export function fakeClaude(dir: string, entrySource: string): string {
  const entry = join(dir, 'node_modules', '@anthropic-ai', 'claude-code', 'cli.cjs');
  mkdirSync(dirname(entry), { recursive: true });
  writeFileSync(entry, entrySource);
  const cmd = join(dir, 'claude.cmd');
  writeFileSync(cmd, SHIM);
  return cmd;
}
