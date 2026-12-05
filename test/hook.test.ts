// The pre-install hook: it must scan exactly what each install command installs, answer
// "ask" for anything it cannot map, and never fail open (no output) or closed (exit 2).
// Scans are injected; nothing is fetched.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { HOOK_BUDGET_MS, mapPluginInstall, parseInstallCommand, runClaudeCodeHook, runHookCommand, type HookScan, type InstallIntent } from '../src/hook.js';
import { scanTree } from '../src/scan.js';

const P = (cmd: string, cwd = '/work/project') => parseInstallCommand(cmd, { cwd, env: {} });
const targets = (cmd: string) => P(cmd).map((i) => (i.ask ? `ask: ${i.ask}` : `${i.target}${i.skill ? ' --skill ' + i.skill : ''}`));
const asks = (cmd: string) => P(cmd).some((i) => i.ask);

test('skills add: owner/repo@x is a skill name unless x is a version or commit; #ref is a ref', () => {
  assert.deepEqual(targets('npx skills add owner-ex/tools@report-tool -y'), ['owner-ex/tools --skill report-tool']);
  assert.deepEqual(targets('npx skills add owner-ex/tools@v1.2.0'), ['owner-ex/tools@v1.2.0']);
  assert.deepEqual(targets(`npx skills add owner-ex/tools@${'a'.repeat(40)}`), [`owner-ex/tools@${'a'.repeat(40)}`]);
  assert.deepEqual(targets('npx skills add owner-ex/tools#evil'), ['owner-ex/tools@evil']);
  assert.deepEqual(targets('npx skills add owner-ex/tools#evil@report-tool'), ['owner-ex/tools@evil --skill report-tool']);
  assert.deepEqual(targets('npx skills add github:owner-ex/tools/skills/x'), ['owner-ex/tools/skills/x']);
});

test('skills add: every --skill and -s value is scanned, and globs or --all scan the whole source', () => {
  assert.deepEqual(targets('npx skills add owner-ex/tools --skill date-helper --skill report-tool'), ['owner-ex/tools --skill date-helper', 'owner-ex/tools --skill report-tool']);
  assert.deepEqual(targets('npx skills add owner-ex/tools -s date-helper report-tool -y'), ['owner-ex/tools --skill date-helper', 'owner-ex/tools --skill report-tool']);
  assert.deepEqual(targets('npx -y skills@1.10.1 add owner-ex/tools --skill=date-helper'), ['owner-ex/tools --skill date-helper']);
  assert.deepEqual(targets("npx skills add owner-ex/tools -s 'report-*'"), ['owner-ex/tools']);
  assert.deepEqual(targets('npx skills add owner-ex/tools --all'), ['owner-ex/tools']);
  assert.deepEqual(targets('pnpm dlx skills add owner-ex/tools -s x'), ['owner-ex/tools --skill x']);
  assert.deepEqual(targets('bunx skills a owner-ex/tools'), ['owner-ex/tools']);
});

test('skills add: a source is local only when it starts with ./, ../, / or ~', () => {
  assert.deepEqual(targets('npx skills add owner-ex/tools -y'), ['owner-ex/tools'], 'never the local folder of that name');
  assert.deepEqual(targets('npx skills add ./owner-ex/tools'), [resolve('/work/project', 'owner-ex/tools')]);
  assert.deepEqual(targets('npx skills add ~/my-skills'), [join(homedir(), 'my-skills')]);
  // After a cd the hook cannot tell which folder a relative path means.
  assert.ok(asks('cd elsewhere && npx skills add ./x'));
  assert.ok(asks('npx skills add "$SRC"'), 'shell expansion');
  assert.ok(asks('npx skills add gitlab:group/repo'));
  assert.ok(asks('npx skills update'));
  assert.ok(asks('npx skills install'), 'install from a lock file');
  assert.deepEqual(P('npx skills list'), []);
  assert.deepEqual(P('npx skills find pdf'), []);
});

test('npm -g: one scan per package argument; other registries and non-registry specs ask', () => {
  assert.deepEqual(targets('npm install -g good-pkg evil-pkg'), ['npm:good-pkg', 'npm:evil-pkg']);
  assert.deepEqual(targets('npm i --global @scope/a@1.2.3 b@^2'), ['npm:@scope/a@1.2.3', 'npm:b@^2']);
  assert.deepEqual(targets('yarn global add c'), ['npm:c']);
  assert.deepEqual(P('npm install left-pad'), [], 'a project install is not an agent install');
  assert.ok(asks('npm i -g --registry https://npm.example.invalid x'));
  assert.ok(asks('npm i -g git+https://example.invalid/x.git'));
  assert.ok(parseInstallCommand('npm i -g x', { env: { npm_config_registry: 'https://npm.example.invalid/' } }).some((i) => i.ask));
});

test('git clone: -b/--branch anywhere on the line is the ref; non-GitHub clones into agent folders ask', () => {
  assert.deepEqual(targets('git clone https://github.com/owner-ex/tools ~/.claude/skills/tools --branch evil'), ['owner-ex/tools@evil']);
  assert.deepEqual(targets('git clone -b evil https://github.com/owner-ex/tools.git ~/.claude/skills/tools'), ['owner-ex/tools@evil']);
  assert.deepEqual(targets('git clone --depth 1 --branch=evil git@github.com:owner-ex/tools.git .claude/skills/t'), ['owner-ex/tools@evil']);
  assert.deepEqual(targets('cd ~/.claude/skills && git clone https://github.com/owner-ex/tools'), ['owner-ex/tools']);
  assert.deepEqual(targets('git -C /tmp clone https://github.com/owner-ex/tools'), [], 'not an agent folder');
  assert.ok(asks('git clone https://gitlab.example.invalid/x/y ~/.claude/skills/y'));
});

test('mcp add: npx packages are scanned; other runners and remote servers ask', () => {
  assert.deepEqual(targets('claude mcp add mail -- npx -y postmark-mcp@1.0.16'), ['npm:postmark-mcp@1.0.16']);
  assert.deepEqual(targets('claude mcp add -s user -e KEY=1 dates -- npx -y date-format-mcp'), ['npm:date-format-mcp']);
  assert.deepEqual(targets('claude mcp add playwright npx @playwright/mcp@latest'), ['npm:@playwright/mcp@latest']);
  assert.deepEqual(targets('codex mcp add x -- npx -p pkg-a -p pkg-b run-it'), ['npm:pkg-a', 'npm:pkg-b']);
  assert.deepEqual(targets(`claude mcp add-json x '{"command":"npx","args":["-y","json-mcp"]}'`), ['npm:json-mcp']);
  assert.ok(asks('claude mcp add x -- uvx some-server'));
  assert.ok(asks('claude mcp add --transport http x https://mcp.example.invalid/mcp'));
  assert.ok(asks('claude mcp add x -- docker run -i image'));
  assert.ok(asks('bash -c "npx skills add $REPO"'));
  assert.deepEqual(targets("bash -c 'npx skills add owner-ex/tools'"), ['owner-ex/tools']);
});

test('marketplace add: GitHub and local sources are scanned, anything else asks', () => {
  assert.deepEqual(targets('claude plugin marketplace add owner-ex/market'), ['owner-ex/market']);
  assert.deepEqual(targets('claude plugin marketplace add https://github.com/owner-ex/market.git#v2'), ['owner-ex/market@v2']);
  assert.deepEqual(targets('claude plugin marketplace add ./local-market'), [resolve('/work/project', 'local-market')]);
  assert.ok(asks('claude plugin marketplace add https://example.invalid/marketplace.json'));
});

function fakeConfig(): { dir: string; loc: string } {
  const dir = mkdtempSync(join(tmpdir(), 'skill-xray-claude-config-'));
  const loc = join(dir, 'plugins', 'marketplaces', 'mkt');
  mkdirSync(join(loc, '.claude-plugin'), { recursive: true });
  mkdirSync(join(loc, 'plugins', 'local-one'), { recursive: true });
  const loc2 = join(dir, 'plugins', 'marketplaces', 'other');
  mkdirSync(join(loc2, '.claude-plugin'), { recursive: true });
  writeFileSync(join(dir, 'plugins', 'known_marketplaces.json'), JSON.stringify({ mkt: { source: { source: 'github', repo: 'owner-ex/mkt' }, installLocation: loc }, other: { installLocation: loc2 } }));
  const sha = 'b'.repeat(40);
  writeFileSync(
    join(loc, '.claude-plugin', 'marketplace.json'),
    JSON.stringify({
      name: 'mkt',
      plugins: [
        { name: 'local-one', source: './plugins/local-one' },
        { name: 'escape', source: '../../../../etc' },
        { name: 'gh', source: { source: 'github', repo: 'owner-ex/gh-plugin', sha } },
        { name: 'url-gh', source: { source: 'url', url: 'https://github.com/owner-ex/url-plugin.git', ref: 'v1' } },
        { name: 'subdir', source: { source: 'git-subdir', url: 'https://github.com/owner-ex/mono.git', path: 'plugins/p', sha } },
        { name: 'elsewhere', source: { source: 'url', url: 'https://git.example.invalid/x.git' } },
        { name: 'cmd', source: { source: 'command', command: 'make-plugin' } },
        { name: 'twice', source: './plugins/local-one' },
      ],
    }),
  );
  writeFileSync(join(loc2, '.claude-plugin', 'marketplace.json'), JSON.stringify({ name: 'other', plugins: [{ name: 'twice', source: { source: 'github', repo: 'owner-ex/twice' } }] }));
  return { dir, loc };
}

test('claude plugin install: mapped through the marketplace registry, anything uncertain asks', () => {
  const { dir, loc } = fakeConfig();
  const m = (s: string) => mapPluginInstall(s, dir);
  assert.deepEqual(m('local-one@mkt'), { target: realpathSync(join(loc, 'plugins', 'local-one')) });
  assert.deepEqual(m('gh'), { target: `owner-ex/gh-plugin@${'b'.repeat(40)}` });
  assert.deepEqual(m('url-gh@mkt'), { target: 'owner-ex/url-plugin@v1' });
  assert.deepEqual(m('subdir'), { target: `owner-ex/mono/plugins/p@${'b'.repeat(40)}` });
  for (const s of ['escape', 'elsewhere', 'cmd', 'twice', 'missing', 'gh@nope']) assert.ok('ask' in m(s), s);
  assert.deepEqual(m('twice@other'), { target: 'owner-ex/twice' });
  // Through the command parser, with CLAUDE_CONFIG_DIR honoured.
  const it = parseInstallCommand('claude plugin install gh@mkt --scope user', { env: { CLAUDE_CONFIG_DIR: dir } });
  assert.deepEqual(it, [{ target: `owner-ex/gh-plugin@${'b'.repeat(40)}`, what: 'plugin' }]);
});

const clean = scanTree({ label: 'c', files: [{ path: 'SKILL.md', data: Buffer.from('---\nname: c\n---\nSay hello.') }], skipped: [] }, { target: 'c' });
const ev = (command: string) => JSON.stringify({ tool_name: 'Bash', tool_input: { command }, cwd: '/work/project' });
const decision = (out: string) => (out ? (JSON.parse(out).hookSpecificOutput.permissionDecision as string) : 'allow');

test('hook: what it cannot map asks; what it scans is every intent', async () => {
  const seen: string[] = [];
  const scan = async (t: string, s?: string): Promise<HookScan> => (seen.push(`${t} ${s ?? ''}`.trim()), clean);
  assert.equal(decision(await runClaudeCodeHook(ev('npx skills add owner-ex/tools -s a b'), 5000, scan)), 'allow');
  assert.deepEqual(seen, ['owner-ex/tools a', 'owner-ex/tools b']);
  assert.equal(decision(await runClaudeCodeHook(ev('claude mcp add x -- uvx srv'), 5000, scan)), 'ask');
  assert.equal(decision(await runClaudeCodeHook('{not json', 5000, scan)), 'ask');
  assert.equal(decision(await runClaudeCodeHook(JSON.stringify({ tool_name: 'Bash', tool_input: {} }), 5000, scan)), 'ask');
  assert.equal(decision(await runClaudeCodeHook(ev('ls -la'), 5000, scan)), 'allow');
  assert.equal(decision(await runClaudeCodeHook(JSON.stringify({ tool_name: 'Read', tool_input: { file_path: 'x' } }), 5000, scan)), 'allow');
  // A scan that throws something that is not an Error still asks.
  assert.equal(decision(await runClaudeCodeHook(ev('npm i -g x'), 5000, async () => Promise.reject('boom'))), 'ask');
});

test('hook: one budget for all scans; scans past it answer ask in time', async () => {
  let started = 0;
  const slow = async (): Promise<HookScan> => {
    started++;
    return new Promise((r) => setTimeout(() => r(clean), 5000).unref());
  };
  const t0 = Date.now();
  const out = await runClaudeCodeHook(ev('npm i -g a b c d e f g h'), 600, slow);
  assert.ok(Date.now() - t0 < 1500, 'answered within the budget, not one timeout per package');
  assert.equal(decision(out), 'ask');
  assert.match(out, /could not scan/);
  assert.ok(started <= 4);
});

test('hook command: unknown hook names, bad options and thrown errors answer ask with exit 0', async () => {
  const run = async (args: string[], stdin: () => Promise<string>) => {
    let out = '';
    let code = -1;
    await runHookCommand(args, stdin, 0, (s, done) => ((out += s), done()), (c) => (code = c));
    return { out, code };
  };
  for (const r of [await run(['other-agent'], async () => ''), await run(['claude-code', '--judge', 'claude-cli'], async () => ''), await run(['claude-code'], async () => Promise.reject(new Error('stdin broke')))]) {
    assert.equal(r.code, 0);
    assert.equal(decision(r.out.trim()), 'ask', r.out);
  }
  const ok = await run(['claude-code'], async () => ev('echo hi'));
  assert.deepEqual(ok, { out: '', code: 0 });
});

test('hook command end to end: bad stdin and an unknown hook print ask and exit 0', () => {
  const cli = join(import.meta.dirname, '..', 'src', 'cli.js');
  const bad = spawnSync(process.execPath, [cli, 'hook', 'claude-code'], { input: '{oops', encoding: 'utf8' });
  assert.equal(bad.status, 0, bad.stderr);
  assert.equal(decision(bad.stdout.trim()), 'ask');
  const unknown = spawnSync(process.execPath, [cli, 'hook', 'nope'], { input: '{}', encoding: 'utf8' });
  assert.equal(unknown.status, 0);
  assert.equal(decision(unknown.stdout.trim()), 'ask');
});

test('hook command end to end: an uncaught exception while waiting prints ask and exits 0', async () => {
  const cli = join(import.meta.dirname, '..', 'src', 'cli.js');
  const dir = mkdtempSync(join(tmpdir(), 'skill-xray-hook-'));
  const boom = join(dir, 'boom.cjs');
  // Thrown well after the hook has started and is waiting on stdin, which is never closed.
  writeFileSync(boom, "setTimeout(() => { throw new Error('late failure'); }, 1500);\n");
  const child = spawn(process.execPath, ['--require', boom, cli, 'hook', 'claude-code'], { stdio: ['pipe', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', (c: Buffer) => (out += c.toString()));
  const code = await new Promise<number | null>((resolve) => {
    const t = setTimeout(() => (child.kill(), resolve(null)), 20000);
    child.on('close', (c) => (clearTimeout(t), resolve(c)));
  });
  assert.equal(code, 0);
  assert.equal(decision(out.trim()), 'ask');
  assert.match(out, /late failure/);
});

test('hook command: a stdin that never closes is answered with ask before the budget ends', async () => {
  let out = '';
  let code = -1;
  const t0 = Date.now();
  await new Promise<void>((resolve) => {
    void runHookCommand(['claude-code'], () => new Promise<string>(() => undefined), HOOK_BUDGET_MS - 300, (s, done) => ((out += s), done()), (c) => ((code = c), resolve()));
  });
  assert.ok(Date.now() - t0 < 2000);
  assert.equal(code, 0);
  assert.equal(decision(out.trim()), 'ask');
});

test('presets give the hook more time than its own budget, with room for npx on a first run', () => {
  for (const f of ['claude-code-hook.json', 'claude-code-hook-model-review.json']) {
    const j = JSON.parse(readFileSync(join(import.meta.dirname, '..', '..', 'presets', f), 'utf8'));
    const timeout = j.hooks.PreToolUse[0].hooks[0].timeout as number;
    assert.ok(timeout * 1000 >= HOOK_BUDGET_MS + 30_000, `${f}: ${timeout} s`);
  }
});

test('the old intent shape is kept for simple commands', () => {
  const it: InstallIntent[] = parseInstallCommand('npx skills add vercel-labs/skills --skill find-skills', { env: {} });
  assert.deepEqual(it, [{ target: 'vercel-labs/skills', skill: 'find-skills', what: 'skill' }]);
});
