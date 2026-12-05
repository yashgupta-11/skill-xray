// The benchmark scripts' --cache-only mode must never start a model: it is how result files
// are regenerated without spending anyone's model usage.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fakeClaude } from './fake-claude.js';

test('bench --cache-only never calls the model and reports the cache misses', () => {
  const dir = mkdtempSync(join(tmpdir(), 'skill-xray-bench-'));
  const marker = join(dir, 'called');
  // Stands in for the Claude Code CLI (an npm-style claude.cmd shim, run through Node on every
  // system): if it ever runs, the marker file appears.
  const bin = fakeClaude(dir, `require('fs').writeFileSync(${JSON.stringify(marker)}, 'x');\nprocess.stdout.write('{"is_error":true,"result":"fake"}');\n`);
  const script = join(import.meta.dirname, '..', 'scripts', 'bench.js');
  const r = spawnSync(process.execPath, [script, 'own', '--judge', 'claude-cli', '--model', 'cache-only-test-model', '--cache-only'], { encoding: 'utf8', env: { ...process.env, SKILL_XRAY_CLAUDE_BIN: bin } });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /cache-only: \d+ prompts were not in the answer cache/);
  assert.ok(!existsSync(marker), 'the model CLI was started');
});
