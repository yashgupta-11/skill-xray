// Settings that change where an installer fetches from, for the pre-install hook.
//
// The hook scans GitHub repositories as github.com serves them and npm packages as
// registry.npmjs.org serves them. An installer can be pointed elsewhere without anything in
// the package name changing: npm reads its registry from environment variables and from
// .npmrc files (project, user, global), git rewrites URLs through `url.<x>.insteadOf` in its
// config files or GIT_CONFIG_* variables, the skills CLI honours GH_HOST and its own download
// URL, and HOME or PATH move every one of those files and programs. When any of these is in
// play the scan may read a different source than the command installs, so the hook asks.
//
// Two sources are checked differently:
// - Variables set on the command line itself (inline `X=1 cmd`, `env X=1`, `export X=1`,
//   `claude mcp add -e X=1`) are judged by name: any variable that can redirect an installer
//   asks, whatever its value, because the hook has no reason to trust a value the command
//   chose for itself.
// - The environment the hook inherits (Claude Code passes the user's environment to both the
//   hook and the command) and the config files on disk are judged by value: a registry that
//   is registry.npmjs.org, or a git rewrite between two github.com forms, changes nothing.

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, parse as parsePath } from 'node:path';

/** Variables that can change what an installer fetches or which installer runs. */
const REDIRECTING = /^(npm_config_.+|yarn_.+|pnpm_.+|bun_.+|bunfig_.+|corepack_.+|home|userprofile|xdg_config_home|appdata|localappdata|path|node_options|node_path|node_extra_ca_certs|node_tls_reject_unauthorized|ssl_cert_file|ssl_cert_dir|git_.+|gh_host|gh_repo|github_api_url|skills_.+|install_internal_skills|claude_config_dir|codex_home)$/i;
/** Of those, names that are known to change only output, prompts or safety in the safe direction. */
const HARMLESS = /^(npm_config_(yes|loglevel|fund|audit|update_notifier|progress|color|ignore_scripts|foreground_scripts)|git_terminal_prompt|git_trace.*|skills_(no_)?telemetry.*)$/i;

export function isRedirectingVar(name: string): boolean {
  return REDIRECTING.test(name) && !HARMLESS.test(name);
}

const NPMJS = /^https:\/\/registry\.npmjs\.org\/?$/;

export interface SettingsContext {
  env: Record<string, string | undefined>;
  cwd?: string;
  /** Home folder for ~/.npmrc and ~/.gitconfig. */
  home?: string;
  /** Global npmrc and gitconfig files to read; default: the usual places for this Node. */
  globalFiles?: { npmrc: string[]; gitconfig: string[] };
}

function read(path: string): string | null {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return null;
  }
}

/**
 * npm's ini reading, reduced to `key = value` lines: keys and values may be quoted, a key
 * may end in [] (an array entry), and npm expands ${VAR} in both. Section headers are skipped
 * and their keys read as if top-level, which can only over-report.
 */
function iniPairs(text: string): [string, string][] {
  const out: [string, string][] = [];
  const unq = (x: string) => {
    const t = x.trim();
    return /^(["']).*\1$/.test(t) && t.length >= 2 ? t.slice(1, -1) : t;
  };
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith(';') || line.startsWith('#') || /^\[[^\]]*\]$/.test(line)) continue;
    const eq = line.indexOf('=');
    const key = unq(eq < 0 ? line : line.slice(0, eq)).replace(/\[\]$/, '').trim();
    out.push([key, eq < 0 ? 'true' : unq(line.slice(eq + 1))]);
  }
  return out;
}

function defaultGlobals(): { npmrc: string[]; gitconfig: string[] } {
  // npm's global config is <prefix>/etc/npmrc; its prefix is the folder above Node's bin.
  const prefix = dirname(dirname(process.execPath));
  return {
    npmrc: [join(prefix, 'etc', 'npmrc'), '/opt/homebrew/etc/npmrc', '/usr/local/etc/npmrc', '/etc/npmrc'],
    gitconfig: [join(prefix, 'etc', 'gitconfig'), '/opt/homebrew/etc/gitconfig', '/usr/local/etc/gitconfig', '/etc/gitconfig'],
  };
}

/**
 * Registries npm would use, from the environment and every .npmrc that applies. Returns
 * reasons to ask, each with the package scope it applies to ('' for every package).
 */
export function npmRegistryOverrides(ctx: SettingsContext): { scope: string; why: string }[] {
  const out: { scope: string; why: string }[] = [];
  const check = (key: string, value: string, where: string) => {
    const m = key.match(/^(?:(@[^:]+):)?registry$/i);
    if (!m) return;
    const v = value.trim();
    if (NPMJS.test(v)) return;
    out.push({ scope: m[1] ?? '', why: `${where} sets ${key} to ${v.slice(0, 80)}; skill-xray reads registry.npmjs.org only` });
  };
  for (const [k, v] of Object.entries(ctx.env)) {
    if (v === undefined) continue;
    const m = k.match(/^npm_config_(.+)$/i);
    if (m) check(m[1].replace(/_/g, '-').replace(/^(@[^:]+):-?registry$/i, '$1:registry'), v, `the environment (${k})`);
  }
  const files: string[] = [];
  // Project: npm reads the .npmrc of the nearest folder up from the working folder that has
  // a package.json or node_modules; every .npmrc on the way up is read here, which covers it.
  if (ctx.cwd) {
    let d = ctx.cwd;
    for (let i = 0; i < 64; i++) {
      files.push(join(d, '.npmrc'));
      const up = dirname(d);
      if (up === d || d === parsePath(d).root) break;
      d = up;
    }
  }
  const home = ctx.home ?? homedir();
  files.push(ctx.env.npm_config_userconfig ?? ctx.env.NPM_CONFIG_USERCONFIG ?? join(home, '.npmrc'));
  const globals = ctx.globalFiles ?? defaultGlobals();
  files.push(...(ctx.env.npm_config_globalconfig ?? ctx.env.NPM_CONFIG_GLOBALCONFIG ? [String(ctx.env.npm_config_globalconfig ?? ctx.env.NPM_CONFIG_GLOBALCONFIG)] : globals.npmrc));
  for (const f of [...new Set(files)]) {
    const text = read(f);
    if (text === null) continue;
    for (const [k, v] of iniPairs(text)) {
      // npm expands ${VAR} in keys and values: one the hook cannot see is not trusted.
      if (k.includes('${')) {
        out.push({ scope: '', why: `${f} has a key built from a variable (${k.slice(0, 40)})` });
        continue;
      }
      const lk = k.toLowerCase();
      // Per-host settings (//host/:_authToken) and the tarball host switch are not a registry.
      if (!lk.includes('registry') || lk.startsWith('//') || lk === 'replace-registry-host') continue;
      if (/^(@[^:]+:)?registry$/.test(lk)) {
        if (v.includes('${')) out.push({ scope: (k.match(/^(@[^:]+):/) ?? [])[1] ?? '', why: `${f} sets ${k} from a variable` });
        else check(k, v, f);
      } else out.push({ scope: '', why: `${f} sets ${k.slice(0, 40)}` });
    }
  }
  return out;
}

const GITHUB_PREFIX = /^(https?:\/\/(www\.)?github\.com\/|git@github\.com:|ssh:\/\/git@github\.com\/|git:\/\/github\.com\/|github\.com|github:)/i;
/** The URL forms installers clone GitHub repositories with. */
const GITHUB_FORMS = ['https://github.com/', 'http://github.com/', 'git@github.com:', 'ssh://git@github.com/', 'git://github.com/', 'https://www.github.com/'];
const isGithubRoot = (u: string) => GITHUB_FORMS.includes(u.trim().toLowerCase());

/**
 * Whether `url.<base>.insteadOf = <value>` can change a GitHub clone URL. git rewrites any URL
 * that starts with the value, so a value that is a prefix of a GitHub form ("https://git")
 * counts as much as one inside it. Only a rewrite from one GitHub root form to another
 * (https to ssh on github.com) leaves the repository the same.
 */
function rewritesGithub(base: string, value: string): boolean {
  const v = value.trim().toLowerCase();
  if (!v) return false;
  const touches = GITHUB_FORMS.some((f) => f.startsWith(v) || v.startsWith(f)) || GITHUB_PREFIX.test(v);
  return touches && !(isGithubRoot(base) && isGithubRoot(v));
}

/** `git config --get-regexp` for insteadOf rules as git itself reads them (includes, quoting, continuations). */
function gitInsteadOf(ctx: SettingsContext): [string, string][] | null {
  try {
    const home = ctx.home ?? homedir();
    const env: Record<string, string> = { PATH: process.env.PATH ?? '', HOME: home, USERPROFILE: home };
    for (const k of ['GIT_CONFIG_GLOBAL', 'GIT_CONFIG_SYSTEM', 'GIT_CONFIG_NOSYSTEM', 'XDG_CONFIG_HOME', 'SystemRoot', 'PROGRAMDATA']) {
      const v = ctx.env[k] ?? (k === 'SystemRoot' || k === 'PROGRAMDATA' ? process.env[k] : undefined);
      if (v !== undefined) env[k] = v;
    }
    // Tests pass their own home and no global files: the machine's system config stays out.
    if (ctx.globalFiles && !ctx.globalFiles.gitconfig.length) env.GIT_CONFIG_NOSYSTEM = '1';
    const out = execFileSync('git', ['config', '--includes', '--get-regexp', '^url\\..*\\.insteadof$'], { cwd: tmpdir(), env, encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] });
    return out
      .split('\n')
      .filter(Boolean)
      .map((l) => {
        const sp = l.indexOf(' ');
        const key = sp < 0 ? l : l.slice(0, sp);
        return [key.slice(4, -'.insteadof'.length), sp < 0 ? '' : l.slice(sp + 1)] as [string, string];
      });
  } catch (e) {
    // Exit 1 is "no matching keys"; anything else (no git) falls back to reading the files.
    return (e as { status?: number }).status === 1 ? [] : null;
  }
}

/**
 * Git URL rewrites that send a github.com URL somewhere else: `url.<new>.insteadOf <old>`
 * in the user's or system git config, or set through GIT_CONFIG_* variables.
 */
export function gitRedirects(ctx: SettingsContext): string[] {
  const out: string[] = [];
  const env = ctx.env;
  if (env.GIT_CONFIG_PARAMETERS) out.push('GIT_CONFIG_PARAMETERS is set in the environment');
  if (env.GIT_CONFIG_COUNT) out.push('GIT_CONFIG_COUNT is set in the environment');
  const viaGit = gitInsteadOf(ctx);
  if (viaGit) {
    for (const [base, value] of viaGit) if (rewritesGithub(base, value)) out.push(`git config rewrites ${value.slice(0, 60)} to ${base.slice(0, 60)}`);
    return out;
  }
  const home = ctx.home ?? homedir();
  const globals = ctx.globalFiles ?? defaultGlobals();
  const files = [env.GIT_CONFIG_GLOBAL ?? join(home, '.gitconfig'), join(env.XDG_CONFIG_HOME ?? join(home, '.config'), 'git', 'config'), ...(env.GIT_CONFIG_SYSTEM ? [env.GIT_CONFIG_SYSTEM] : globals.gitconfig)];
  for (const f of files) {
    const text = read(f);
    if (text === null) continue;
    let section = '';
    for (const raw0 of text.replace(/\\\r?\n/g, '').split(/\r?\n/)) {
      let raw = raw0;
      const head = raw.match(/^\s*\[\s*url\s+"([^"]*)"\s*\]\s*(.*)$/i);
      if (head) {
        section = head[1];
        raw = head[2];
      }
      const line = raw.replace(/\s[#;].*$/, '').replace(/^[#;].*$/, '').trim();
      if (head && !line) continue;
      if (line.startsWith('[')) {
        section = '';
        if (/^\[\s*include/i.test(line)) out.push(`${f} includes other git config files`);
        continue;
      }
      if (!section) continue;
      const kv = line.match(/^(insteadof|pushinsteadof)\s*=\s*(.*)$/i);
      const value = kv ? kv[2].trim().replace(/^"(.*)"$/, '$1') : '';
      if (kv && kv[1].toLowerCase() === 'insteadof' && rewritesGithub(section, value)) out.push(`${f} rewrites ${value} to ${section}`);
    }
  }
  return out;
}

/** The skills CLI's own redirects: GH_HOST and its download URL. */
export function skillsRedirects(env: Record<string, string | undefined>): string[] {
  const out: string[] = [];
  const host = env.GH_HOST?.trim();
  if (host && host.toLowerCase() !== 'github.com') out.push(`GH_HOST sends GitHub sources to ${host}`);
  for (const [k, v] of Object.entries(env)) if (/^SKILLS_.*URL$/i.test(k) && v) out.push(`${k} is set`);
  return out;
}
