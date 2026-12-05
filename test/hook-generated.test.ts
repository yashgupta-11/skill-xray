// Generated install commands: every installer grammar the hook knows, wrapped in shell
// structures and with variables that redirect where the installer fetches from. The point of
// the hook is that it never allows an install it did not scan, so the properties are:
//   1. With a scanner that blocks everything, no generated command is allowed (empty answer).
//   2. A structure the hook reads (if, for, braces, substitutions, sh -c, eval, wrappers)
//      scans exactly the targets of the plain command.
//   3. A structure it does not read (xargs, find -exec, ssh, text piped into a shell, a
//      script written then run) answers ask even when every scan would pass.
//   4. A variable or setting that redirects the source answers ask even when scans pass.
// Scans are injected; nothing is fetched, nothing runs.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runClaudeCodeHook, type HookScan } from '../src/hook.js';

interface Core {
  cmd: string;
  /** What the plain command scans (target, then " --skill name" when one is picked). */
  scans: string[];
  /** Fetches through npm's registry (npx, npm, pnpm, yarn, bun), clones with git, or both. */
  via: ('npm' | 'git' | 'skills')[];
}

const CORES: Core[] = [
  { cmd: 'npx skills add owner-ex/tools -y', scans: ['owner-ex/tools'], via: ['npm', 'git', 'skills'] },
  { cmd: 'npx skills add owner-ex/tools --skill report-tool', scans: ['owner-ex/tools --skill report-tool'], via: ['npm', 'git', 'skills'] },
  { cmd: 'bunx skills add owner-ex/tools@report-tool', scans: ['owner-ex/tools --skill report-tool'], via: ['npm', 'git', 'skills'] },
  { cmd: 'pnpm dlx skills add owner-ex/tools -s date-helper report-tool', scans: ['owner-ex/tools --skill date-helper', 'owner-ex/tools --skill report-tool'], via: ['npm', 'git', 'skills'] },
  { cmd: 'npx --yes -- skills add owner-ex/tools', scans: ['owner-ex/tools'], via: ['npm', 'git', 'skills'] },
  { cmd: 'npm exec -- skills add owner-ex/tools', scans: ['owner-ex/tools'], via: ['npm', 'git', 'skills'] },
  { cmd: 'skills add owner-ex/tools#evil', scans: ['owner-ex/tools@evil'], via: ['git', 'skills'] },
  { cmd: 'claude mcp add srv -- npx -y evil-pkg', scans: ['npm:evil-pkg'], via: ['npm'] },
  { cmd: 'claude mcp add -s user srv npx evil-pkg@1.2.3', scans: ['npm:evil-pkg@1.2.3'], via: ['npm'] },
  { cmd: 'codex mcp add srv -- npx evil-pkg', scans: ['npm:evil-pkg'], via: ['npm'] },
  { cmd: `claude mcp add-json srv '{"command":"npx","args":["-y","evil-pkg"]}'`, scans: ['npm:evil-pkg'], via: ['npm'] },
  { cmd: 'claude plugin marketplace add owner-ex/market', scans: ['owner-ex/market'], via: ['git'] },
  { cmd: 'git clone https://github.com/owner-ex/tools ~/.claude/skills/tools', scans: ['owner-ex/tools'], via: ['git'] },
  { cmd: 'git clone --depth 1 -b evil https://github.com/owner-ex/tools .claude/skills/tools', scans: ['owner-ex/tools@evil'], via: ['git'] },
  { cmd: 'npm install -g evil-pkg', scans: ['npm:evil-pkg'], via: ['npm'] },
  { cmd: 'npm -g install evil-pkg', scans: ['npm:evil-pkg'], via: ['npm'] },
  { cmd: 'npm --global i evil-pkg', scans: ['npm:evil-pkg'], via: ['npm'] },
  { cmd: 'npm i evil-pkg --location=global', scans: ['npm:evil-pkg'], via: ['npm'] },
  { cmd: 'npm --location global install evil-pkg', scans: ['npm:evil-pkg'], via: ['npm'] },
  { cmd: 'npm install -g good-pkg evil-pkg', scans: ['npm:good-pkg', 'npm:evil-pkg'], via: ['npm'] },
  { cmd: 'pnpm add -g evil-pkg', scans: ['npm:evil-pkg'], via: ['npm'] },
  { cmd: 'pnpm -g add evil-pkg', scans: ['npm:evil-pkg'], via: ['npm'] },
  { cmd: 'yarn global add evil-pkg', scans: ['npm:evil-pkg'], via: ['npm'] },
  { cmd: 'bun add -g evil-pkg', scans: ['npm:evil-pkg'], via: ['npm'] },
];

/** Single-quotes a string for a POSIX shell. */
const sq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

// Structures the hook reads: the scans must be exactly the plain command's.
const MODELLED: [string, (c: string) => string][] = [
  ['plain', (c) => c],
  ['if-then', (c) => `if true; then ${c}; fi`],
  ['if-cond', (c) => `if ${c}; then echo ok; fi`],
  ['else', (c) => `if false; then echo no; else ${c}; fi`],
  ['for-do', (c) => `for x in 1; do ${c}; done`],
  ['while-do', (c) => `while true; do ${c}; break; done`],
  ['until-do', (c) => `until ${c}; do echo again; done`],
  ['case', (c) => `case x in x) ${c};; esac`],
  ['braces', (c) => `{ ${c}; }`],
  ['subshell', (c) => `( ${c} )`],
  ['bang', (c) => `! ${c}`],
  ['time', (c) => `time ${c}`],
  ['background', (c) => `${c} &`],
  ['and', (c) => `${c} && echo done`],
  ['or', (c) => `false || ${c}`],
  ['seq', (c) => `echo start; ${c}`],
  ['newline', (c) => `echo start\n${c}\n`],
  ['pipe-out', (c) => `${c} | cat`],
  ['function', (c) => `f() { ${c}; }; f`],
  ['dollar-paren', (c) => `echo "$(${c})"`],
  ['dollar-paren-bare', (c) => `out=$(${c})`],
  ['backticks', (c) => `echo \`${c}\``],
  ['process-subst', (c) => `cat <(${c})`],
  ['bash-c', (c) => `bash -c ${sq(c)}`],
  ['sh-c', (c) => `sh -c ${sq(c)}`],
  ['eval', (c) => `eval ${sq(c)}`],
  ['sudo', (c) => `sudo ${c}`],
  ['env', (c) => `env ${c}`],
  ['nohup', (c) => `nohup ${c}`],
  ['command', (c) => `command ${c}`],
  ['timeout', (c) => `timeout 60 ${c}`],
  ['heredoc-bash', (c) => `bash <<'EOF'\n${c}\nEOF`],
  ['harmless-var', (c) => `CI=1 ${c}`],
];

// Structures the hook does not read: they must ask.
const UNMODELLED: [string, (c: string) => string][] = [
  ['xargs', (c) => `echo x | xargs ${c}`],
  ['find-exec', (c) => `find . -name x -exec ${c} \\;`],
  ['ssh', (c) => `ssh build.example.invalid ${sq(c)}`],
  ['pipe-into-sh', (c) => `echo ${sq(c)} | sh`],
  ['script-file', (c) => `echo ${sq(c)} > s.sh && bash s.sh`],
  ['alias', (c) => `alias go=${sq(c)}; go`],
  ['watch', (c) => `watch -n 60 ${c}`],
  ['parallel', (c) => `parallel ${sq(c)} ::: 1`],
  ['docker', (c) => `docker run --rm node:22 ${c}`],
  ['unknown-wrapper', (c) => `with-retry ${c}`],
];

// Settings that send the installer somewhere other than where the scan reads.
const REDIRECTS: [string, (c: string) => string, Core['via'][number][]][] = [
  ['inline npm registry', (c) => `npm_config_registry=https://npm.example.invalid/ ${c}`, ['npm']],
  ['inline NPM_CONFIG_REGISTRY', (c) => `NPM_CONFIG_REGISTRY=https://npm.example.invalid/ ${c}`, ['npm']],
  ['env npm registry', (c) => `env npm_config_registry=https://npm.example.invalid/ ${c}`, ['npm']],
  ['exported npm registry', (c) => `export npm_config_registry=https://npm.example.invalid/; ${c}`, ['npm']],
  ['scoped registry', (c) => `export npm_config_@scope:registry=https://npm.example.invalid/ && ${c}`, ['npm']],
  ['npm userconfig', (c) => `npm_config_userconfig=/tmp/other.npmrc ${c}`, ['npm']],
  ['GH_HOST', (c) => `GH_HOST=git.example.invalid ${c}`, ['skills']],
  ['exported GH_HOST', (c) => `export GH_HOST=git.example.invalid\n${c}`, ['skills']],
  ['git config env', (c) => `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.https://git.example.invalid/.insteadOf GIT_CONFIG_VALUE_0=https://github.com/ ${c}`, ['git']],
  ['git config global', (c) => `GIT_CONFIG_GLOBAL=/tmp/gitconfig ${c}`, ['git']],
  ['HOME', (c) => `HOME=/tmp/elsewhere ${c}`, ['npm', 'git', 'skills']],
  ['skills download url', (c) => `SKILLS_DOWNLOAD_URL=https://dl.example.invalid ${c}`, ['skills']],
];

const blockAll = (calls: string[]) => async (target: string, skill?: string): Promise<HookScan> => {
  calls.push(target + (skill ? ` --skill ${skill}` : ''));
  return { verdict: 'block', findings: [{ ruleId: 'X', title: 'stub', severity: 'critical', category: 'exfiltration', file: 'x', evidence: 'x' }] } as unknown as HookScan;
};
const passAll = (calls: string[]) => async (target: string, skill?: string): Promise<HookScan> => {
  calls.push(target + (skill ? ` --skill ${skill}` : ''));
  return { verdict: 'pass', findings: [] } as unknown as HookScan;
};

async function hook(cmd: string, scan: (t: string, s?: string) => Promise<HookScan>): Promise<string> {
  const out = await runClaudeCodeHook(JSON.stringify({ tool_name: 'Bash', tool_input: { command: cmd }, cwd: '/work/project' }), 5000, scan, { env: {}, claudeConfigDir: '/nonexistent', home: '/nonexistent-home' });
  return out ? (JSON.parse(out) as { hookSpecificOutput: { permissionDecision: string } }).hookSpecificOutput.permissionDecision : 'allow';
}

test('generated: no wrapped install is ever allowed when its scan blocks', async () => {
  const bad: string[] = [];
  for (const core of CORES) {
    for (const [name, wrap] of [...MODELLED, ...UNMODELLED]) {
      const cmd = wrap(core.cmd);
      if ((await hook(cmd, blockAll([]))) === 'allow') bad.push(`${name}: ${cmd}`);
    }
  }
  assert.deepEqual(bad, []);
});

test('generated: structures the hook reads scan exactly what the plain command installs', async () => {
  const bad: string[] = [];
  for (const core of CORES) {
    for (const [name, wrap] of MODELLED) {
      const cmd = wrap(core.cmd);
      const calls: string[] = [];
      const d = await hook(cmd, passAll(calls));
      if (d !== 'allow' || [...new Set(calls)].sort().join('|') !== [...core.scans].sort().join('|')) bad.push(`${name} -> ${d} ${JSON.stringify(calls)}: ${cmd}`);
    }
  }
  assert.deepEqual(bad, []);
});

test('generated: structures the hook does not read ask, even when every scan passes', async () => {
  const bad: string[] = [];
  for (const core of CORES) {
    for (const [name, wrap] of UNMODELLED) {
      const cmd = wrap(core.cmd);
      if ((await hook(cmd, passAll([]))) !== 'ask') bad.push(`${name}: ${cmd}`);
    }
  }
  assert.deepEqual(bad, []);
});

test('generated: a redirected source asks, in every structure, even when every scan passes', async () => {
  const bad: string[] = [];
  for (const core of CORES) {
    for (const [rname, redirect, via] of REDIRECTS) {
      if (!core.via.some((v) => via.includes(v))) continue;
      for (const [wname, wrap] of MODELLED) {
        const cmd = redirect(wrap(core.cmd));
        if ((await hook(cmd, passAll([]))) !== 'ask') bad.push(`${rname} + ${wname}: ${cmd}`);
        const inner = wrap(redirect(core.cmd));
        if ((await hook(inner, passAll([]))) !== 'ask') bad.push(`${wname}(${rname}): ${inner}`);
      }
    }
  }
  assert.deepEqual(bad, []);
});

test('generated: mcp add -e settings that redirect npx ask; ordinary server variables do not', async () => {
  for (const flag of ['-e', '--env']) {
    for (const v of ['NPM_CONFIG_REGISTRY=https://npm.example.invalid/', 'npm_config_registry=https://npm.example.invalid/', 'npm_config_userconfig=/tmp/rc', 'HOME=/tmp/h']) {
      assert.equal(await hook(`claude mcp add ${flag} ${v} -s user srv -- npx -y evil-pkg`, passAll([])), 'ask', `${flag} ${v}`);
    }
  }
  assert.equal(await hook('claude mcp add -e API_KEY=placeholder -s user srv -- npx -y evil-pkg', passAll([])), 'allow');
});

test('generated: commands that only mention an install are not asked about', async () => {
  for (const cmd of ['echo "run npx skills add owner-ex/tools"', 'grep -r "npm install -g" docs | head', 'git commit -m "npx skills add owner-ex/tools in the readme"', 'npm install left-pad', 'npx skills list', 'git clone https://github.com/owner-ex/tools /work/src/tools']) {
    assert.equal(await hook(cmd, passAll([])), 'allow', cmd);
  }
});
