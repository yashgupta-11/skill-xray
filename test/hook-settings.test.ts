// Settings that send an installer to another source than the one scanned: .npmrc files, git
// URL rewrites, and the environment the hook inherits. Each must turn the answer into ask.
// Every file is written to a temporary folder; nothing is fetched.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MAX_REASON, parseInstallCommand, runClaudeCodeHook, runHookCommand, type HookScan } from '../src/hook.js';

const pass = async (): Promise<HookScan> => ({ verdict: 'pass', findings: [] }) as unknown as HookScan;
const asks = (cmd: string, ctx: Parameters<typeof parseInstallCommand>[1]) => parseInstallCommand(cmd, ctx).some((i) => i.ask);

function world() {
  const root = mkdtempSync(join(tmpdir(), 'sx-settings-'));
  const home = join(root, 'home');
  const project = join(root, 'project', 'sub');
  mkdirSync(home, { recursive: true });
  mkdirSync(project, { recursive: true });
  return { root, home, project };
}

test('.npmrc registries: user, project and scoped settings ask for packages they reach', () => {
  const w = world();
  const ctx = { cwd: w.project, env: {}, home: w.home };
  assert.ok(!asks('npm i -g evil-pkg', ctx), 'no npmrc: scanned as usual');
  writeFileSync(join(w.home, '.npmrc'), 'registry=https://registry.npmjs.org/\nfund=false\n');
  assert.ok(!asks('npm i -g evil-pkg', ctx), 'the public registry changes nothing');
  writeFileSync(join(w.home, '.npmrc'), 'registry = "https://npm.example.invalid/"\n');
  assert.ok(asks('npm i -g evil-pkg', ctx));
  assert.ok(asks('claude mcp add srv -- npx -y evil-pkg', ctx));
  assert.ok(asks('npx skills add owner-ex/tools', ctx), 'the skills CLI itself comes from the registry');
  assert.ok(!asks('git clone https://github.com/owner-ex/tools ~/.claude/skills/tools', ctx), 'git does not read npmrc');
  writeFileSync(join(w.home, '.npmrc'), '@corp:registry=https://npm.example.invalid/\n');
  assert.ok(asks('npm i -g @corp/tool', ctx));
  assert.ok(!asks('npm i -g evil-pkg', ctx), 'a scoped registry only reaches its scope');
  writeFileSync(join(w.home, '.npmrc'), '');
  writeFileSync(join(w.root, 'project', '.npmrc'), 'registry=${MY_REGISTRY}\n');
  assert.ok(asks('npx -y evil-pkg && npm i -g evil-pkg', ctx), 'a project .npmrc up the tree, from a variable');
  // npm_config_userconfig in the inherited environment moves the user file.
  const other = join(w.root, 'other.npmrc');
  writeFileSync(other, 'registry=https://npm.example.invalid/\n');
  assert.ok(asks('npm i -g evil-pkg', { cwd: w.home, env: { npm_config_userconfig: other }, home: w.home }));
  assert.ok(asks('npm i -g evil-pkg', { cwd: w.home, env: { npm_config_registry: 'https://npm.example.invalid/' }, home: w.home }));
  assert.ok(!asks('npm i -g evil-pkg', { cwd: w.home, env: { npm_config_registry: 'https://registry.npmjs.org/' }, home: w.home }));
});

test('git URL rewrites away from github.com ask for git-based installs; same-host rewrites do not', () => {
  const w = world();
  const ctx = { cwd: w.project, env: {}, home: w.home };
  const clone = 'git clone https://github.com/owner-ex/tools ~/.claude/skills/tools';
  writeFileSync(join(w.home, '.gitconfig'), '[url "git@github.com:"]\n\tinsteadOf = https://github.com/\n');
  assert.ok(!asks(clone, ctx), 'https to ssh on github.com changes nothing');
  writeFileSync(join(w.home, '.gitconfig'), '[url "https://git.example.invalid/mirror/"]\n\tinsteadOf = https://github.com/\n');
  assert.ok(asks(clone, ctx));
  assert.ok(asks('npx skills add owner-ex/tools', ctx));
  assert.ok(asks('claude plugin marketplace add owner-ex/market', ctx));
  assert.ok(!asks('npm i -g evil-pkg', ctx), 'npm does not read git config');
  assert.ok(asks(clone, { cwd: w.project, env: { GIT_CONFIG_COUNT: '1' }, home: join(w.root, 'empty') }));
});

test('inherited GH_HOST and skills download URLs ask for skills installs', () => {
  const w = world();
  assert.ok(asks('npx skills add owner-ex/tools', { cwd: w.project, env: { GH_HOST: 'git.example.invalid' }, home: w.home }));
  assert.ok(!asks('npx skills add owner-ex/tools', { cwd: w.project, env: { GH_HOST: 'github.com' }, home: w.home }));
  assert.ok(asks('npx skills add owner-ex/tools', { cwd: w.project, env: { SKILLS_DOWNLOAD_URL: 'https://dl.example.invalid' }, home: w.home }));
});

test('the final review cases: shell structure and npm option order', () => {
  const ctx = { cwd: '/work/project', env: {}, home: '/nonexistent-home' };
  const targets = (c: string) => parseInstallCommand(c, ctx).map((i) => (i.ask ? 'ask' : i.target + (i.skill ? ` --skill ${i.skill}` : '')));
  assert.deepEqual(targets('if true; then npx skills add owner-ex/repo -y; fi'), ['owner-ex/repo']);
  assert.deepEqual(targets('for s in a b; do npx skills add owner-ex/repo --skill $s -y; done'), ['ask']);
  assert.deepEqual(targets('{ npx skills add owner-ex/repo -y; }'), ['owner-ex/repo']);
  assert.deepEqual(targets('! npx skills add owner-ex/repo -y'), ['owner-ex/repo']);
  assert.deepEqual(targets('echo $(npx skills add owner-ex/repo -y)'), ['owner-ex/repo']);
  assert.deepEqual(targets('echo `npx skills add owner-ex/repo -y`'), ['owner-ex/repo']);
  assert.deepEqual(targets('npm -g install evil-pkg'), ['npm:evil-pkg']);
  assert.deepEqual(targets('npm --global i evil-pkg'), ['npm:evil-pkg']);
  assert.deepEqual(targets('xargs -n1 npx skills add -y <<< owner-ex/repo'), ['ask']);
  assert.deepEqual(targets('NPM_CONFIG_REGISTRY=https://reg.example.invalid npm install -g evil-pkg'), ['ask']);
  assert.deepEqual(targets('claude mcp add -e NPM_CONFIG_REGISTRY=https://reg.example.invalid srv -- npx -y evil-pkg'), ['ask']);
  assert.deepEqual(targets('GH_HOST=git.example.invalid npx skills add owner-ex/repo -y'), ['ask']);
});

test('a huge command gets a short, complete answer', async () => {
  const big = '$X' + 'a'.repeat(200_000);
  const ev = JSON.stringify({ tool_name: 'Bash', tool_input: { command: `npm i -g "${big}" && npx skills add owner-ex/tools ${'b'.repeat(100_000)}` }, cwd: '/tmp' });
  const out = await runClaudeCodeHook(ev, 5000, pass, { env: {}, home: '/nonexistent-home' });
  assert.ok(out.length < MAX_REASON + 500, `answer is ${out.length} bytes`);
  assert.equal(JSON.parse(out).hookSpecificOutput.permissionDecision, 'ask');
  // Through the command entry point too: exactly one complete line is written before exit.
  let written = '';
  await new Promise<void>((resolve) => {
    void runHookCommand(['claude-code'], async () => ev, 0, (s, done) => {
      written += s;
      done();
    }, () => resolve());
  });
  assert.ok(written.endsWith('\n') && written.length < MAX_REASON + 500);
  assert.equal(JSON.parse(written).hookSpecificOutput.permissionDecision, 'ask');
});
