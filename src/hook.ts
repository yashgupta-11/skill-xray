// Pre-install hook for Claude Code (PreToolUse on Bash). When the agent is about to install
// a skill, plugin or MCP server, this scans exactly what the command would install and
// answers the permission check: deny on block, ask on review, nothing on pass. Install
// commands recognised, each read with its own tool's grammar:
//   npx|bunx|pnpx|pnpm dlx|yarn dlx|npm exec skills add <source> [--skill <name>...]
//   claude mcp add ... [--] npx [-y] <pkg>      codex mcp add ... -- npx <pkg>
//   claude mcp add-json <name> '<json>'
//   claude plugin marketplace add <source>
//   claude plugin install <plugin>[@<marketplace>]
//   git clone [-b <branch>] <github url> into a skills, plugins or agent folder
//   npm install -g <pkg>..., pnpm add -g, yarn global add, bun add -g
//
// The rule: a command the hook recognises as an install, but cannot map with certainty to
// what will be installed (shell expansions, globs, unknown sources, non-GitHub hosts, other
// registries, runners other than npm's), answers "ask". A silent allow is reserved for
// commands that install nothing or install what was scanned and passed.
//
// Time: Claude Code kills a hook that runs past its timeout, and a killed hook lets the
// command run. So the whole hook has one budget measured from process start, inside the
// preset's timeout; every scan still running when it ends is stopped and answered "ask".

import { Worker } from 'node:worker_threads';
import { existsSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve as resolvePath, sep } from 'node:path';
import type { ScanResult } from './types.js';
import type { ReviewTask } from './judge/task.js';
import { agentInstructions } from './judge/index.js';
import { gitRedirects, isRedirectingVar, npmRegistryOverrides, skillsRedirects } from './hook-settings.js';
import { findRecord } from './judge/record.js';

/** A scan, plus (agent review mode) the content hash and a review task for the agent. */
export type HookScan = ScanResult & { hash?: string; task?: ReviewTask };

export interface HookOptions {
  /** "agent": unless the static scan blocks, hand a model review to the agent first. */
  judge?: 'agent';
  /** Claude Code's config folder (default: $CLAUDE_CONFIG_DIR, then ~/.claude). */
  claudeConfigDir?: string;
  /** The environment the command runs with (default: this process's). */
  env?: Record<string, string | undefined>;
  /** The home folder whose npm and git settings apply (default: the OS's). */
  home?: string;
}

export interface InstallIntent {
  target: string;
  skill?: string;
  what: string;
  /** Set when the command installs something the hook cannot map to a scan target. */
  ask?: string;
  /** Internal: how the installer fetches (npm registry, git from GitHub, the skills CLI). Not returned. */
  via?: Via[];
}

export type Via = 'npm' | 'git' | 'skills';

export interface ParseContext {
  /** The folder the command runs in (the hook event's cwd). */
  cwd?: string;
  env?: Record<string, string | undefined>;
  claudeConfigDir?: string;
  /** The home folder whose npm and git settings apply (default: the OS's). */
  home?: string;
}

// ---------------------------------------------------------------------------------------
// Shell words

interface Word {
  text: string;
  /** Holds an expansion, substitution or glob: its value is not known before the shell runs. */
  uncertain: boolean;
  /** Started with an unquoted ~ (the shell expands it to the home folder). */
  tilde: boolean;
}

/**
 * Splits a shell command line into simple commands made of words, the way a POSIX shell
 * would before expansion: quotes, escapes, operators (; & && || | newlines, subshell
 * parentheses), comments and redirections. Words holding $, backticks or unquoted globs are
 * marked uncertain rather than guessed at.
 */
export function shellCommands(cmd: string): Word[][] {
  const out: Word[][] = [];
  let seg: Word[] = [];
  let cur: Word | null = null;
  let dropNext = false;
  const endWord = () => {
    if (cur) {
      if (dropNext) dropNext = false;
      else seg.push(cur);
    }
    cur = null;
  };
  const endSeg = () => {
    endWord();
    if (seg.length) out.push(seg);
    seg = [];
  };
  const word = (): Word => (cur ??= { text: '', uncertain: false, tilde: false });
  let i = 0;
  while (i < cmd.length) {
    const c = cmd[i];
    if (c === ' ' || c === '\t') {
      endWord();
      i++;
    } else if (c === '\n' || c === ';' || c === '&' || c === '|' || c === '(' || c === ')') {
      endSeg();
      i++;
    } else if (c === '#' && !cur) {
      while (i < cmd.length && cmd[i] !== '\n') i++;
    } else if ((c === '<' || c === '>') && cmd[i + 1] === '(') {
      // Process substitution <( ... ): its commands run, so it splits like a subshell.
      endSeg();
      i++;
    } else if (c === '<' || c === '>') {
      // A redirection: a lone fd number before it is not a word, the target after it is not one either.
      const fd = cur as Word | null;
      if (fd && /^\d+$/.test(fd.text) && !fd.uncertain) cur = null;
      endWord();
      i++;
      while (cmd[i] === '<' || cmd[i] === '>' || cmd[i] === '|') i++;
      if (cmd[i] === '&') {
        i++;
        while (/[\d-]/.test(cmd[i] ?? '')) i++;
        continue;
      }
      dropNext = true;
    } else if (c === "'") {
      const end = cmd.indexOf("'", i + 1);
      word().text += cmd.slice(i + 1, end === -1 ? cmd.length : end);
      i = end === -1 ? cmd.length : end + 1;
    } else if (c === '"') {
      const w = word();
      i++;
      while (i < cmd.length && cmd[i] !== '"') {
        if (cmd[i] === '\\' && i + 1 < cmd.length && '$`"\\\n'.includes(cmd[i + 1])) {
          if (cmd[i + 1] !== '\n') w.text += cmd[i + 1];
          i += 2;
          continue;
        }
        if (cmd[i] === '$' || cmd[i] === '`') w.uncertain = true;
        w.text += cmd[i++];
      }
      i++;
    } else if (c === '\\') {
      if (cmd[i + 1] !== '\n' && i + 1 < cmd.length) word().text += cmd[i + 1];
      i += 2;
    } else if (c === '$' || c === '`') {
      const w = word();
      w.uncertain = true;
      if (c === '$' && cmd[i + 1] === '(') {
        // Command substitution: skip to the matching parenthesis.
        let depth = 0;
        for (; i < cmd.length; i++) {
          if (cmd[i] === '(') depth++;
          else if (cmd[i] === ')' && --depth === 0) break;
          w.text += cmd[i];
        }
        i++;
      } else if (c === '`') {
        const end = cmd.indexOf('`', i + 1);
        w.text += cmd.slice(i, end === -1 ? cmd.length : end + 1);
        i = end === -1 ? cmd.length : end + 1;
      } else {
        w.text += c;
        i++;
      }
    } else {
      const w = word();
      if (c === '~' && w.text === '') w.tilde = true;
      if (c === '*' || c === '?' || c === '[') w.uncertain = true;
      w.text += c;
      i++;
    }
  }
  endSeg();
  return out;
}

const progName = (w: string) => basename(w.replace(/\\/g, '/')).replace(/\.(cmd|exe|bat|ps1)$/i, '').toLowerCase();

/** Drops leading environment assignments and wrappers (sudo, env, command, time, nohup...). */
function stripWrappers(words: Word[]): Word[] {
  let w = words;
  for (let guard = 0; guard < 10 && w.length; guard++) {
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0].text)) {
      w = w.slice(1);
      continue;
    }
    const p = progName(w[0].text);
    if (p === 'sudo' || p === 'doas') {
      let i = 1;
      while (i < w.length && w[i].text.startsWith('-')) i += /^-[ugCDhprTU]$/.test(w[i].text) ? 2 : 1;
      w = w.slice(i);
    } else if (p === 'env') {
      let i = 1;
      while (i < w.length && (w[i].text.startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(w[i].text))) i += /^-[uCS]$/.test(w[i].text) ? 2 : 1;
      w = w.slice(i);
    } else if (p === 'command' || p === 'exec' || p === 'nohup' || p === 'time' || p === 'builtin') {
      let i = 1;
      while (i < w.length && w[i].text.startsWith('-')) i++;
      w = w.slice(i);
    } else if (p === 'nice' || p === 'timeout') {
      let i = 1;
      while (i < w.length && w[i].text.startsWith('-')) i += /^-[nsk]$/.test(w[i].text) ? 2 : 1;
      if (p === 'timeout') i++;
      w = w.slice(i);
    } else break;
  }
  return w;
}

// ---------------------------------------------------------------------------------------
// Command grammars

const SKILL_WORDS = /\bskills?\b|add-skill/;

/** A minimal util.parseArgs (strict: false), as the skills CLI calls it. */
interface OptSpec {
  type: 'boolean' | 'string' | 'list';
  short?: string;
}

function parseOpts(args: Word[], spec: Record<string, OptSpec>): { values: Record<string, string[] | boolean>; positionals: Word[]; error?: string } {
  const values: Record<string, string[] | boolean> = {};
  const positionals: Word[] = [];
  const shortMap = new Map(Object.entries(spec).filter(([, s]) => s.short).map(([n, s]) => [s.short!, n]));
  // Tokens first, as parseArgs makes them; then the skills CLI's own pass over the tokens.
  type Tok = { kind: 'opt'; name: string; known: boolean; value?: Word; inline: boolean } | { kind: 'pos'; w: Word } | { kind: 'term' };
  const toks: Tok[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const t = a.text;
    if (t === '--') {
      toks.push({ kind: 'term' });
      for (const r of args.slice(i + 1)) toks.push({ kind: 'pos', w: r });
      break;
    }
    if (t.startsWith('--')) {
      const eq = t.indexOf('=');
      const name = eq === -1 ? t.slice(2) : t.slice(2, eq);
      const s = spec[name];
      if (eq !== -1) toks.push({ kind: 'opt', name, known: !!s, value: { ...a, text: t.slice(eq + 1) }, inline: true });
      else if (s && s.type !== 'boolean' && i + 1 < args.length) toks.push({ kind: 'opt', name, known: true, value: args[++i], inline: false });
      else toks.push({ kind: 'opt', name, known: !!s, inline: false });
      continue;
    }
    if (t.startsWith('-') && t.length > 1) {
      const chars = t.slice(1);
      for (let j = 0; j < chars.length; j++) {
        const name = shortMap.get(chars[j]);
        const s = name ? spec[name] : undefined;
        if (s && s.type !== 'boolean') {
          if (j < chars.length - 1) toks.push({ kind: 'opt', name: name!, known: true, value: { ...a, text: chars.slice(j + 1) }, inline: true });
          else if (i + 1 < args.length) toks.push({ kind: 'opt', name: name!, known: true, value: args[++i], inline: false });
          else toks.push({ kind: 'opt', name: name!, known: true, inline: false });
          break;
        }
        toks.push({ kind: 'opt', name: name ?? chars[j], known: !!s, inline: false });
      }
      continue;
    }
    toks.push({ kind: 'pos', w: a });
  }
  let error: string | undefined;
  for (let i = 0; i < toks.length; i++) {
    const tk = toks[i];
    if (tk.kind === 'term') continue;
    if (tk.kind === 'pos') {
      if (tk.w.text) positionals.push(tk.w);
      continue;
    }
    if (!tk.known) continue;
    const s = spec[tk.name];
    if (s.type === 'boolean') {
      values[tk.name] = true;
      continue;
    }
    const v = tk.value;
    if (!v || !v.text || (!tk.inline && v.text.startsWith('-'))) {
      error = `--${tk.name} needs a value`;
      continue;
    }
    if (v.uncertain) error = `--${tk.name} has a value the shell expands`;
    const list = (values[tk.name] as string[] | undefined) ?? [];
    values[tk.name] = list;
    list.push(v.text);
    if (s.type === 'list' && !tk.inline) {
      for (let nx = toks[i + 1]; nx?.kind === 'pos'; nx = toks[i + 1]) {
        if (nx.w.uncertain) error = `--${tk.name} has a value the shell expands`;
        if (nx.w.text) list.push(nx.w.text);
        i++;
      }
    }
  }
  return { values, positionals, error };
}

const SKILLS_ADD_SPEC: Record<string, OptSpec> = {
  global: { type: 'boolean', short: 'g' },
  yes: { type: 'boolean', short: 'y' },
  list: { type: 'boolean', short: 'l' },
  all: { type: 'boolean' },
  agent: { type: 'list', short: 'a' },
  skill: { type: 'list', short: 's' },
  metadata: { type: 'string' },
  'full-depth': { type: 'boolean' },
  json: { type: 'boolean' },
  quiet: { type: 'boolean', short: 'q' },
  copy: { type: 'boolean' },
  subagent: { type: 'list' },
  rename: { type: 'string' },
  'bypass-audit': { type: 'boolean' },
};

type Mapped = { target: string; skillFilter?: string } | { ask: string };

const isVersionPin = (v: string) => /^v?\d+(?:\.\d+)+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(v) || /^[0-9a-f]{40}$/i.test(v);
const SAFE_REF = /^[\w.\/-]+$/;
const SAFE_SUB = /^[\w.\/ -]+$/;

/** owner/repo[/sub][@ref] in skill-xray's own target grammar, or a reason to ask. */
function githubTarget(owner: string, repo: string, ref?: string, sub?: string): Mapped {
  if (!/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(repo)) return { ask: `unusual GitHub name ${owner}/${repo}` };
  if (ref && !SAFE_REF.test(ref)) return { ask: `unusual ref ${ref}` };
  const s = sub?.replace(/^\/+|\/+$/g, '');
  if (s && (!SAFE_SUB.test(s) || s.split('/').includes('..'))) return { ask: `unusual folder ${s}` };
  return { target: `${owner}/${repo.replace(/\.git$/, '')}${s ? '/' + s : ''}${ref ? '@' + ref : ''}` };
}

function decode(v: string): string {
  try {
    return decodeURIComponent(v);
  } catch {
    return v;
  }
}

/**
 * Maps a skills CLI source to a scan target, following its parseSource: a path is local only
 * when it starts with ./, ../ or / (or ~ expanded by the shell); owner/repo@x names a skill
 * unless x is a version or a commit; #ref sets the ref (and #ref@skill a skill); GitHub web
 * URLs take /tree/<ref>/<path>. Every other source (GitLab, other hosts, well-known URLs,
 * archives) is not mapped.
 */
function mapSkillsSource(w: Word, ctx: Required<Pick<ParseContext, 'env'>> & ParseContext, cdSeen: boolean): Mapped {
  let input = w.text;
  if (w.uncertain) return { ask: `source ${input} depends on shell expansion` };
  if (w.tilde && (input === '~' || input.startsWith('~/'))) input = join(homedir(), input.slice(1));
  if (isAbsolute(input) || input.startsWith('./') || input.startsWith('../') || input === '.' || input === '..' || /^[a-zA-Z]:[\\/]/.test(input)) {
    if (!isAbsolute(input) && (cdSeen || !ctx.cwd)) return { ask: `local source ${input} relative to a folder the hook cannot tell` };
    return { target: resolvePath(ctx.cwd ?? '.', input) };
  }
  let fragRef: string | undefined;
  let fragSkill: string | undefined;
  const hash = input.indexOf('#');
  if (hash >= 0) {
    const frag = input.slice(hash + 1);
    input = input.slice(0, hash);
    if (!frag) return { ask: `source with an empty #` };
    const at = frag.indexOf('@');
    fragRef = at === -1 ? decode(frag) : at > 0 ? decode(frag.slice(0, at)) : undefined;
    if (at !== -1 && at < frag.length - 1) fragSkill = decode(frag.slice(at + 1));
  }
  const aliases: Record<string, string> = { 'coinbase/agentWallet': 'coinbase/agentic-wallet-skills', 'vercel-labs/vercel-skills': 'vercel-labs/agent-skills' };
  input = aliases[input] ?? input;
  if (input.startsWith('github:')) input = input.slice(7);
  const withSkill = (m: Mapped, skill?: string): Mapped => ('target' in m && skill ? { ...m, skillFilter: skill } : m);
  const web = input.match(/^(?:https?:\/\/)?(?:www\.)?github\.com\/([^/#?]+)\/([^/#?]+)(?:\/([^?#]*))?$/i);
  if (web) {
    const rest = (web[3] ?? '').split('/').filter(Boolean);
    if (rest[0] === 'tree' && rest.length > 1) {
      // skill-xray reads a plain GitHub tree URL exactly as the skills CLI does (first part
      // after /tree/ is the ref, the rest the folder), so it is passed on unchanged.
      if (hash < 0 && /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+?(?:\.git)?\/tree\/[\w.-]+(?:\/[\w. \/-]+)?\/?$/.test(input)) return { target: input };
      return withSkill(githubTarget(web[1], web[2], decode(rest[1]), rest.slice(2).map(decode).join('/')), fragSkill);
    }
    if (rest[0] === 'archive' || rest[0] === 'raw' || rest[0] === 'releases') return { ask: `download source ${w.text}` };
    return withSkill(githubTarget(web[1], web[2], fragRef), fragSkill);
  }
  const ssh = input.match(/^git@github\.com:([^/]+)\/([^/]+?)(?:\.git)?(?:\/tree\/([^/]+)(?:\/(.+))?)?$/i);
  if (ssh) return withSkill(githubTarget(ssh[1], ssh[2], ssh[3] ?? fragRef, ssh[4]), fragSkill);
  if (/^[a-z][a-z0-9+.-]*:/i.test(input) || input.startsWith('.') || input.startsWith('/')) return { ask: `source ${w.text} is not a GitHub repository` };
  const host = ctx.env.GH_HOST?.trim();
  if (host && host.toLowerCase() !== 'github.com') return { ask: `GH_HOST sends ${w.text} to ${host}` };
  const atSkill = input.match(/^([^/]+)\/([^/@]+)@(.+)$/);
  if (atSkill) {
    if (!fragRef && !fragSkill && isVersionPin(atSkill[3])) return githubTarget(atSkill[1], atSkill[2], atSkill[3]);
    return withSkill(githubTarget(atSkill[1], atSkill[2], fragRef), fragSkill || atSkill[3]);
  }
  const short = input.match(/^([^/]+)\/([^/]+)(?:\/(.+?))?\/?$/);
  if (short) {
    if (short[3]?.includes('@')) return { ask: `folder ${short[3]} holds an @` };
    return withSkill(githubTarget(short[1], short[2], fragRef, short[3]), fragSkill);
  }
  return { ask: `source ${w.text} is not a GitHub repository` };
}

const isSkillGlob = (s: string) => /[*?[\]{}]/.test(s) || /[!+@]\(/.test(s);

function skillsCommand(args: Word[], ctx: Required<Pick<ParseContext, 'env'>> & ParseContext, cdSeen: boolean, bareAdd: boolean): InstallIntent[] {
  let sub = bareAdd ? 'add' : args[0]?.text;
  let rest = bareAdd ? args : args.slice(1);
  if (bareAdd && ['add', 'a', 'install', 'i', 'update', 'upgrade', 'sync', 'use', 'experimental_install', 'experimental_sync'].includes(args[0]?.text ?? '')) {
    sub = args[0].text;
    rest = args.slice(1);
  }
  if (!sub) return [];
  if (args[0]?.uncertain && !bareAdd) return [{ target: '', what: 'skill', ask: 'skills subcommand depends on shell expansion' }];
  if (['update', 'upgrade', 'sync', 'experimental_sync', 'experimental_install', 'use'].includes(sub)) return [{ target: '', what: 'skill', ask: `"skills ${sub}" installs content the hook cannot scan first` }];
  if (!['add', 'a', 'install', 'i'].includes(sub)) return [];
  const { values, positionals, error } = parseOpts(rest, SKILLS_ADD_SPEC);
  if (error) return [{ target: '', what: 'skill', ask: error }];
  if (!positionals.length) return sub === 'install' || sub === 'i' ? [{ target: '', what: 'skill', ask: '"skills install" without a source installs from a lock file' }] : [];
  const mapped = mapSkillsSource(positionals[0], ctx, cdSeen);
  if ('ask' in mapped) return [{ target: positionals[0].text, what: 'skill', ask: mapped.ask }];
  const selectors = [...((values.skill as string[] | undefined) ?? [])];
  if (mapped.skillFilter && !selectors.includes(mapped.skillFilter)) selectors.push(mapped.skillFilter);
  // No selector, --all, * or a glob: whatever is picked, it lies inside the whole source.
  if (values.all === true || !selectors.length || selectors.some((s) => s === '*' || isSkillGlob(s))) return [{ target: mapped.target, what: 'skill' }];
  return [...new Set(selectors)].map((s) => ({ target: mapped.target, skill: s, what: 'skill' }));
}

/**
 * Package-manager options known to leave the source and the version alone (output, prompts,
 * scripts off, which dependency groups install, where on disk is fixed by -g). Every other
 * option can redirect (registry, userconfig, prefix, cache, tag, before, workspace, pnpm's
 * --config.*, and npm's abbreviations such as --reg), so it asks. Values for the ones that
 * take one are listed in NPM_SAFE_VALUE.
 */
const NPM_SAFE = new Set(['-g', '--global', '-y', '--yes', '--no', '--no-install', '-D', '--save-dev', '-S', '--save', '-O', '--save-optional', '-E', '--save-exact', '-P', '--save-prod', '-B', '--save-bundle', '--no-save', '-f', '--force', '--ignore-scripts', '--no-audit', '--no-fund', '-s', '--silent', '-q', '--quiet', '-d', '--verbose', '-dd', '-ddd', '--no-progress', '--legacy-peer-deps', '--strict-peer-deps', '--prefer-online', '--prefer-offline', '--offline', '--dry-run', '--no-update-notifier', '--foreground-scripts', '--no-package-lock', '--ignore-existing', '--bun', '--no-bun', '--dev', '--exact', '--optional', '--no-color', '--color']);
const NPM_SAFE_VALUE = new Map<string, RegExp>([
  ['--loglevel', /^[a-z]+$/],
  ['--location', /^global$/],
  ['--omit', /^(dev|optional|peer)$/],
  ['--include', /^(prod|dev|optional|peer)$/],
  ['--audit', /^false$/],
  ['--fund', /^false$/],
  ['--progress', /^false$/],
  ['--update-notifier', /^false$/],
  ['--package-lock', /^false$/],
  ['--reporter', /^[a-z-]+$/],
  ['--color', /^(always|never|auto|true|false)$/],
]);

/**
 * Checks package-manager options (not package names). Returns the first option that may
 * redirect the install, or null. Values of safe value options are consumed; the index of
 * every word that is an option or an option's value is added to `used`.
 */
function unsafeOption(words: Word[], used?: Set<number>, extraSafe: Set<string> = new Set()): string | null {
  for (let i = 0; i < words.length; i++) {
    const t = words[i].text;
    if (t === '--') return null;
    if (!t.startsWith('-') || t === '-') continue;
    used?.add(i);
    if (words[i].uncertain) return t;
    const eq = t.indexOf('=');
    const name = eq === -1 ? t : t.slice(0, eq);
    if (NPM_SAFE.has(t) || extraSafe.has(t)) continue;
    const re = NPM_SAFE_VALUE.get(name);
    if (re) {
      const v = eq === -1 ? words[i + 1]?.text : t.slice(eq + 1);
      if (v === undefined || !re.test(v)) return t;
      if (eq === -1) used?.add(++i);
      continue;
    }
    // Bundled short flags (-gD) are safe when every letter is.
    if (/^-[a-zA-Z]{2,}$/.test(t) && [...t.slice(1)].every((c) => NPM_SAFE.has('-' + c))) continue;
    return t;
  }
  return null;
}

/** Package specs a runner (npx, bunx, pnpm dlx, yarn dlx, npm exec) fetches, and the command it then runs. */
function runnerPackages(prog: string, args: Word[]): { packages: Word[]; command?: Word; rest: Word[]; unknown?: string } {
  const withValue = new Set(['-p', '--package', '-c', '--call', '--registry', '--cache', '--userconfig', '-w', '--workspace', '--loglevel', '--node-options', '--shell']);
  const packages: Word[] = [];
  let i = 0;
  let unknown: string | undefined;
  for (; i < args.length; i++) {
    const t = args[i].text;
    if (t === '--') {
      i++;
      break;
    }
    if (!t.startsWith('-')) break;
    const name = t.split('=')[0];
    // Options that change where packages come from or which config applies, or that run a
    // command line of their own, are not followed: the run asks.
    if (!['-p', '--package', '--loglevel'].includes(name) && withValue.has(name)) unknown ??= `${prog} ${name}`;
    if (withValue.has(name)) {
      const v = t.includes('=') ? { ...args[i], text: t.slice(t.indexOf('=') + 1) } : args[++i];
      if ((name === '-p' || name === '--package') && v) packages.push(v);
      continue;
    }
    if (!/^(-y|--yes|--no|--no-install|-q|--quiet|--silent|-s|--ignore-existing|--prefer-online|--prefer-offline|--bun|--no-bun|-v|--verbose)$/.test(name)) unknown ??= `${prog} option ${name}`;
  }
  const command = args[i];
  if (!packages.length && command) packages.push(command);
  return { packages, command, rest: args.slice(i + 1), unknown };
}

const NPM_NAME = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;

/** An npm registry package spec to npm:<name>[@<version or tag>], or a reason to ask. */
function npmTarget(w: Word): Mapped {
  if (w.uncertain) return { ask: `package ${w.text} depends on shell expansion` };
  let t = w.text;
  const alias = t.match(/^(?:@[^/@]+\/)?[^@]+@npm:(.+)$/);
  if (alias) t = alias[1];
  const at = t.lastIndexOf('@');
  const name = at > 0 ? t.slice(0, at) : t;
  const ver = at > 0 ? t.slice(at + 1) : '';
  if (!NPM_NAME.test(name)) return { ask: `${w.text} is not a package from the npm registry` };
  if (ver && !/^[\w.^~<>=| *+-]+$/.test(ver)) return { ask: `unusual version ${ver}` };
  return { target: `npm:${name}${ver ? '@' + ver : ''}` };
}

function registryAsk(env: Record<string, string | undefined>): string | undefined {
  const r = env.npm_config_registry ?? env.NPM_CONFIG_REGISTRY;
  if (r && !/^https:\/\/registry\.npmjs\.org\/?$/.test(r.trim())) return `npm is set to use ${r}; skill-xray reads registry.npmjs.org only`;
  return undefined;
}

function mcpCommand(cmdWords: Word[], env: Record<string, string | undefined>, what: string): InstallIntent[] {
  if (!cmdWords.length) return [{ target: '', what, ask: 'could not tell which program the MCP server runs' }];
  const p = progName(cmdWords[0].text);
  let runnerArgs: Word[] | null = null;
  if (p === 'npx' || p === 'bunx' || p === 'pnpx') runnerArgs = cmdWords.slice(1);
  else if ((p === 'pnpm' || p === 'yarn') && cmdWords[1]?.text === 'dlx') runnerArgs = cmdWords.slice(2);
  else if (p === 'npm' && (cmdWords[1]?.text === 'exec' || cmdWords[1]?.text === 'x')) runnerArgs = cmdWords.slice(2);
  if (!runnerArgs) {
    if (/^https?:\/\//.test(cmdWords[0].text)) return [{ target: cmdWords[0].text, what: 'remote MCP server', ask: 'a remote MCP server has no package to scan' }];
    return [{ target: cmdWords[0].text, what, ask: `the MCP server runs ${p}; skill-xray scans npm packages, GitHub repositories and local folders only` }];
  }
  const r = runnerPackages(p, runnerArgs);
  if (r.unknown) return [{ target: '', what, ask: `${r.unknown} is not understood` }];
  const regAsk = registryAsk(env);
  if (regAsk) return [{ target: '', what, ask: regAsk }];
  if (!r.packages.length) return [{ target: '', what, ask: 'no package named' }];
  return r.packages.map((w) => {
    const m = npmTarget(w);
    return 'ask' in m ? { target: w.text, what, ask: m.ask } : { target: m.target, what };
  });
}

const RUNNERS = new Set(['npx', 'bunx', 'pnpx', 'pnpm', 'yarn', 'npm', 'uvx', 'uv', 'pipx', 'docker', 'podman', 'node', 'bun', 'deno', 'python', 'python3']);

function mcpAdd(words: Word[], env: Record<string, string | undefined>): InstallIntent[] {
  // words: after "mcp add". Everything after "--" is the server command; without "--", the
  // command starts at the first word naming a known program (as before), or a URL.
  if (words.some((w) => w.uncertain)) return [{ target: '', what: 'MCP server', ask: 'the command depends on shell expansion' }];
  const dd = words.findIndex((w) => w.text === '--');
  if (dd >= 0) return mcpCommand(words.slice(dd + 1), env, 'MCP server');
  const transport = words.findIndex((w) => /^(-t|--transport)(=|$)/.test(w.text));
  const tval = transport >= 0 ? (words[transport].text.includes('=') ? words[transport].text.split('=')[1] : words[transport + 1]?.text) : 'stdio';
  const start = words.findIndex((w) => RUNNERS.has(progName(w.text)) && !w.text.startsWith('-'));
  if (start >= 0 && tval === 'stdio') return mcpCommand(words.slice(start), env, 'MCP server');
  const url = words.find((w) => /^https?:\/\//.test(w.text));
  if (url) return [{ target: url.text, what: 'remote MCP server', ask: 'a remote MCP server has no package to scan' }];
  return [{ target: '', what: 'MCP server', ask: 'could not tell which program the MCP server runs' }];
}

function mcpAddJson(words: Word[], env: Record<string, string | undefined>): InstallIntent[] {
  const pos = words.filter((w) => !w.text.startsWith('-'));
  const json = pos[1];
  if (!json || json.uncertain) return [{ target: '', what: 'MCP server', ask: 'server JSON the hook cannot read' }];
  try {
    const j = JSON.parse(json.text) as { command?: string; args?: string[]; url?: string; type?: string };
    if (j.url) return [{ target: j.url, what: 'remote MCP server', ask: 'a remote MCP server has no package to scan' }];
    if (typeof j.command !== 'string') throw new Error('no command');
    const ws = [j.command, ...(j.args ?? [])].map((t) => ({ text: String(t), uncertain: false, tilde: false }));
    return mcpCommand(ws, env, 'MCP server');
  } catch {
    return [{ target: '', what: 'MCP server', ask: 'server JSON the hook cannot read' }];
  }
}

function marketplaceAdd(words: Word[], ctx: ParseContext, cdSeen: boolean): InstallIntent[] {
  const src = words.find((w) => !w.text.startsWith('-'));
  if (!src) return [];
  const what = 'plugin marketplace';
  if (src.uncertain) return [{ target: src.text, what, ask: 'source depends on shell expansion' }];
  let t = src.text;
  if (src.tilde && (t === '~' || t.startsWith('~/'))) t = join(homedir(), t.slice(1));
  if (isAbsolute(t) || t.startsWith('./') || t.startsWith('../') || t === '.') {
    if (!isAbsolute(t) && (cdSeen || !ctx.cwd)) return [{ target: t, what, ask: 'local source relative to a folder the hook cannot tell' }];
    return [{ target: resolvePath(ctx.cwd ?? '.', t), what }];
  }
  const hash = t.indexOf('#');
  const ref = hash >= 0 ? decode(t.slice(hash + 1)) : undefined;
  if (hash >= 0) t = t.slice(0, hash);
  const m = t.match(/^(?:https?:\/\/(?:www\.)?github\.com\/|git@github\.com:)([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/i) ?? t.match(/^([\w.-]+)\/([\w.-]+)$/);
  if (!m) return [{ target: t, what, ask: `marketplace source ${t} is not a GitHub repository or local folder` }];
  const g = githubTarget(m[1], m[2], ref);
  return 'ask' in g ? [{ target: t, what, ask: g.ask }] : [{ target: g.target, what }];
}

const GIT_VALUE_OPTS = new Set(['-b', '--branch', '-o', '--origin', '-c', '--config', '--depth', '--reference', '--reference-if-able', '--separate-git-dir', '-u', '--upload-pack', '--template', '--filter', '--shallow-since', '--shallow-exclude', '-j', '--jobs', '--server-option', '--bundle-uri', '--revision']);
const AGENT_DIR = /(^|[\\/])(skills|plugins|\.claude|\.codex|\.cursor|\.agents|\.gemini)([\\/]|$)/;

/**
 * Folders a command line may run its commands in: the hook event's folder and every folder a
 * cd, pushd or git -C on the line could reach. A cd inside a subshell, a substitution or a
 * branch that may not run still counts, so the list is a superset; a target the hook cannot
 * resolve (a variable, "cd -") makes the folder unknown.
 */
export interface Dirs {
  list: string[];
  unknown: boolean;
  changed: boolean;
}

function gitClone(words: Word[], ctx: ParseContext, dirs: Dirs, gitDir?: string): InstallIntent[] {
  let branch: string | undefined;
  let branchUncertain = false;
  let config: string | undefined;
  const pos: Word[] = [];
  for (let i = 0; i < words.length; i++) {
    const t = words[i].text;
    if (t === '--') {
      pos.push(...words.slice(i + 1));
      break;
    }
    if (t.startsWith('-')) {
      const name = t.startsWith('--') ? t.split('=')[0] : t.slice(0, 2);
      let val: Word | undefined;
      if (t.startsWith('--') && t.includes('=')) val = { ...words[i], text: t.slice(t.indexOf('=') + 1) };
      else if (!t.startsWith('--') && t.length > 2 && GIT_VALUE_OPTS.has(name)) val = { ...words[i], text: t.slice(2) };
      else if (GIT_VALUE_OPTS.has(name)) val = words[++i];
      // A -c url.<x>.insteadOf=... (or any config) can send the clone elsewhere.
      if (name === '-c' || name === '--config') config = t;
      if ((name === '-b' || name === '--branch' || name === '--revision') && val) {
        branch = val.text;
        branchUncertain = val.uncertain;
      }
      continue;
    }
    pos.push(words[i]);
  }
  const repo = pos[0];
  if (!repo) return [];
  const dest = pos[1];
  const repoName = repo.text.replace(/[/\\]+$/, '').split(/[/:\\]/).pop()?.replace(/\.git$/, '') ?? '';
  const destText = dest ? (dest.tilde ? join(homedir(), dest.text.slice(1)) : dest.text) : repoName;
  // Every folder the clone may land in; it counts as an agent install when any is one.
  const bases = (gitDir !== undefined ? (isAbsolute(gitDir) ? [gitDir] : dirs.list.map((d) => resolvePath(d, gitDir))) : dirs.list).filter(Boolean);
  const wheres = isAbsolute(destText) ? [destText] : bases.length ? bases.map((b) => join(b, destText)) : [destText];
  const what = 'repository';
  const relative = !isAbsolute(destText);
  if (!wheres.some((w) => AGENT_DIR.test(w)) && !(dest?.uncertain && SKILL_WORDS.test(dest.text))) {
    if (relative && dirs.unknown) return [{ target: repo.text, what, ask: 'the clone runs in a folder the hook cannot tell (it may be an agent folder)' }];
    return [];
  }
  if (config) return [{ target: repo.text, what, ask: `git option ${config.slice(0, 60)} can change where the clone fetches from` }];
  if (repo.uncertain || branchUncertain || dest?.uncertain) return [{ target: repo.text, what, ask: 'the clone depends on shell expansion' }];
  const m = repo.text.match(/^(?:https?:\/\/(?:www\.)?github\.com\/|git@github\.com:|ssh:\/\/git@github\.com\/)([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/i);
  if (!m) return [{ target: repo.text, what, ask: `${repo.text} is not a GitHub repository` }];
  const g = githubTarget(m[1], m[2], branch);
  return 'ask' in g ? [{ target: repo.text, what, ask: g.ask }] : [{ target: g.target, what }];
}

const NPM_INSTALL = new Set(['install', 'i', 'add', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isnta', 'isntal', 'isntall']);
const NPM_VALUE_OPTS = new Set(['--registry', '--prefix', '--cache', '--userconfig', '--globalconfig', '--tag', '--omit', '--include', '--install-strategy', '-w', '--workspace', '--loglevel', '--location', '--before', '--cpu', '--os', '--libc', '--script-shell', '-C', '--dir', '--filter']);

function globalInstall(prog: string, words: Word[], env: Record<string, string | undefined>): InstallIntent[] {
  // words: the options and arguments around the install subcommand. Global only: a project
  // install is not an agent install.
  let global = prog === 'yarn-global';
  const pkgs: Word[] = [];
  let registry: string | undefined;
  for (let i = 0; i < words.length; i++) {
    const t = words[i].text;
    if (t === '--') {
      pkgs.push(...words.slice(i + 1));
      break;
    }
    if (t.startsWith('-')) {
      const name = t.split('=')[0];
      if (name === '-g' || name === '--global' || t === '--location=global') global = true;
      if (NPM_VALUE_OPTS.has(name)) {
        const v = t.includes('=') ? t.slice(t.indexOf('=') + 1) : words[++i]?.text;
        if (name === '--location' && v === 'global') global = true;
        if (name === '--registry') registry = v;
      }
      continue;
    }
    pkgs.push(words[i]);
  }
  if (!global || !pkgs.length) return [];
  const what = 'global npm package';
  const bad = unsafeOption(words);
  if (bad) return [{ target: '', what, ask: `${prog === 'yarn-global' ? 'yarn' : prog} option ${bad.slice(0, 60)} can change where or what it installs` }];
  if (registry && !/^https:\/\/registry\.npmjs\.org\/?$/.test(registry)) return [{ target: '', what, ask: `installs from ${registry}; skill-xray reads registry.npmjs.org only` }];
  const regAsk = registryAsk(env);
  if (regAsk) return [{ target: '', what, ask: regAsk }];
  return pkgs.map((w) => {
    const m = npmTarget(w);
    return 'ask' in m ? { target: w.text, what, ask: m.ask } : { target: m.target, what };
  });
}

// ---------------------------------------------------------------------------------------
// claude plugin install

interface MarketplaceEntry {
  installLocation?: string;
}

interface PluginEntry {
  name?: string;
  source?: unknown;
}

function githubFromUrl(url: string): { owner: string; repo: string } | null {
  const m = url.match(/^(?:https?:\/\/(?:www\.)?github\.com\/|git@github\.com:|ssh:\/\/git@github\.com\/)([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/i) ?? url.match(/^([\w.-]+)\/([\w.-]+)$/);
  return m ? { owner: m[1], repo: m[2] } : null;
}

/**
 * Maps `claude plugin install <plugin>[@<marketplace>]` to what Claude Code would install,
 * through the user's marketplace registry: plugins/known_marketplaces.json in the Claude
 * config folder names each marketplace's local copy, whose .claude-plugin/marketplace.json
 * lists the plugins and their sources.
 */
export function mapPluginInstall(spec: string, configDir: string): Mapped {
  const at = spec.lastIndexOf('@');
  const plugin = at > 0 ? spec.slice(0, at) : spec;
  const market = at > 0 ? spec.slice(at + 1) : undefined;
  let known: Record<string, MarketplaceEntry>;
  try {
    known = JSON.parse(readFileSync(join(configDir, 'plugins', 'known_marketplaces.json'), 'utf8'));
  } catch {
    return { ask: 'the Claude Code marketplace list could not be read' };
  }
  const names = market ? [market] : Object.keys(known);
  const hits: { loc: string; root: string; entry: PluginEntry }[] = [];
  for (const n of names) {
    const loc = known[n]?.installLocation;
    if (typeof loc !== 'string') continue;
    let mj: { plugins?: PluginEntry[]; metadata?: { pluginRoot?: string } };
    try {
      mj = JSON.parse(readFileSync(join(loc, '.claude-plugin', 'marketplace.json'), 'utf8'));
    } catch {
      continue;
    }
    for (const p of mj.plugins ?? []) if (p?.name === plugin) hits.push({ loc, root: mj.metadata?.pluginRoot ?? '', entry: p });
  }
  if (!hits.length) return { ask: `plugin ${spec} was not found in the known marketplaces` };
  if (hits.length > 1) return { ask: `plugin ${plugin} is listed ${hits.length} times; name the marketplace (${plugin}@<marketplace>)` };
  const { loc, root, entry } = hits[0];
  const src = entry.source;
  if (typeof src === 'string') {
    // A folder inside the marketplace's own copy. With metadata.pluginRoot the path may be
    // relative to it; the source must name exactly one existing folder inside the copy.
    let base: string;
    try {
      base = realpathSync(loc);
    } catch {
      return { ask: `marketplace folder ${loc} is missing` };
    }
    const found = new Set<string>();
    for (const c of [join(loc, root, src), join(loc, src)]) {
      try {
        const real = realpathSync(c);
        if ((real === base || real.startsWith(base + sep)) && statSync(real).isDirectory()) found.add(real);
      } catch {
        // not there
      }
    }
    if (found.size !== 1) return { ask: `plugin source ${src} does not name one folder in the marketplace` };
    return { target: [...found][0] };
  }
  if (!src || typeof src !== 'object') return { ask: `plugin ${plugin} has no usable source` };
  const s = src as { source?: string; repo?: string; url?: string; path?: string; ref?: string; sha?: string };
  const pin = s.sha ?? s.ref;
  if (s.source === 'github' && typeof s.repo === 'string') {
    const g = githubFromUrl(s.repo);
    return g ? githubTarget(g.owner, g.repo, pin, s.path) : { ask: `unusual repository ${s.repo}` };
  }
  if ((s.source === 'url' || s.source === 'git-subdir') && typeof s.url === 'string') {
    const g = githubFromUrl(s.url);
    if (!g) return { ask: `plugin ${plugin} comes from ${s.url}, which is not on GitHub` };
    if (s.source === 'git-subdir' && !s.path) return { ask: `plugin ${plugin} names no folder` };
    return githubTarget(g.owner, g.repo, pin, s.path);
  }
  return { ask: `plugin ${plugin} has a ${String(s.source)} source, which skill-xray cannot fetch` };
}

function pluginInstall(words: Word[], configDir: string): InstallIntent[] {
  const what = 'plugin';
  const pos: Word[] = [];
  for (let i = 0; i < words.length; i++) {
    const t = words[i].text;
    if (t === '-s' || t === '--scope') i++;
    else if (!t.startsWith('-')) pos.push(words[i]);
  }
  if (!pos.length) return [];
  return pos.map((w) => {
    if (w.uncertain) return { target: w.text, what, ask: 'plugin name depends on shell expansion' };
    const m = mapPluginInstall(w.text, configDir);
    return 'ask' in m ? { target: w.text, what, ask: m.ask } : { target: m.target, what };
  });
}

// ---------------------------------------------------------------------------------------
// Shell structure

/** Reserved words that start or end a compound command; the command after them runs. */
const LEADING_RESERVED = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', '{', 'time', 'coproc']);
const TRAILING_RESERVED = new Set(['fi', 'done', 'esac', '}']);
/** Headers whose words are not a command (for x in ...; case x in ...; select ...). */
const HEADERS = new Set(['for', 'case', 'select', 'function']);

function stripReserved(words: Word[]): Word[] {
  let w = words;
  while (w.length && !w[0].uncertain && LEADING_RESERVED.has(w[0].text)) w = w.slice(1);
  while (w.length && !w[w.length - 1].uncertain && TRAILING_RESERVED.has(w[w.length - 1].text) && w.length === 1) w = [];
  return w;
}

/**
 * The bodies of command substitutions in a command line, $( ... ) and backticks, which
 * the shell runs before the command itself. Single quotes turn them off; double quotes do not.
 */
export function substitutionBodies(cmd: string): string[] {
  const out: string[] = [];
  let i = 0;
  let inDouble = false;
  while (i < cmd.length) {
    const c = cmd[i];
    if (c === '\\') {
      i += 2;
      continue;
    }
    if (c === "'" && !inDouble) {
      const end = cmd.indexOf("'", i + 1);
      i = end === -1 ? cmd.length : end + 1;
      continue;
    }
    if (c === '"') {
      inDouble = !inDouble;
      i++;
      continue;
    }
    if (c === '$' && cmd[i + 1] === '(') {
      let depth = 0;
      let j = i + 1;
      for (; j < cmd.length; j++) {
        if (cmd[j] === '\\') {
          j++;
          continue;
        }
        if (cmd[j] === '(') depth++;
        else if (cmd[j] === ')' && --depth === 0) break;
      }
      out.push(cmd.slice(i + 2, j).replace(/^\(/, '').replace(/\)$/, ''));
      i = j + 1;
      continue;
    }
    if (c === '`') {
      let j = i + 1;
      while (j < cmd.length && cmd[j] !== '`') j += cmd[j] === '\\' ? 2 : 1;
      out.push(cmd.slice(i + 1, j).replace(/\\`/g, '`'));
      i = j + 1;
      continue;
    }
    i++;
  }
  return out;
}

// An install, wherever it appears in a command's words. Used as a safety net: a simple
// command whose words read like an install that no grammar above mapped is not allowed
// silently. Each pattern is linear (no nested repeats).
const INSTALL_PHRASES: [string, RegExp][] = [
  ['the skills CLI', /(^|[\s/'"`(=;&|])(skills|add-skill)(@\S*)?\s+(add|a|install|i|update|upgrade|sync|use|experimental_install|experimental_sync)(\s|$)/],
  ['the skills CLI', /(^|[\s/'"`(=;&|])add-skill(\s|$)/],
  ['an MCP server install', /\b(claude|codex)(\.exe|\.cmd)?\s[^\n]*?\bmcp\s+(add|add-json|add-from-claude-desktop)\b/],
  ['a Claude Code plugin install', /\bclaude(\.exe|\.cmd)?\s[^\n]*?\bplugin\s+(install|i|marketplace\s+add)\b/],
  ['a global package install', /\b(npm|pnpm|bun)(\.cmd)?(\s[^\n]*?)?\s(-g|--global|-[A-Za-z]*g[A-Za-z]*|--location[= ]global)(\s|$)/],
  ['a global package install', /\byarn(\.cmd)?\s+global\s+add\b/],
  ['a git clone into an agent folder', /\bgit(\.exe)?\s[^\n]*?\bclone\b[^\n]*?(skills|plugins|\.claude|\.codex|\.cursor|\.agents|\.gemini)/],
];

const INSTALL_VERB = /\b(install|i|add|in|ins|inst|insta|instal|isnt|isnta|isntal|isntall)\b/;

/** Longer command text is not pattern-matched (the patterns are linear per start, not overall). */
const MAX_PHRASE_TEXT = 4096;
const INSTALLER_WORD = /\b(skills|add-skill|npm|pnpm|bun|yarn|claude|codex|git)\b/;

function installPhrase(text: string): string | null {
  if (text.length > MAX_PHRASE_TEXT) return INSTALLER_WORD.test(text) ? 'a command too long to read' : null;
  for (const [what, re] of INSTALL_PHRASES) {
    // A global flag alone (npm -g ls) is not an install: it needs an install verb too.
    if (re.test(text) && (what !== 'a global package install' || /yarn/.test(re.source) || INSTALL_VERB.test(text))) return what;
  }
  return null;
}

/** Programs that print or search their arguments and never run them. */
const INERT = new Set(['echo', 'printf', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack', 'cat', 'head', 'tail', 'less', 'more', 'wc', 'sort', 'uniq', 'cut', 'tr', 'diff', 'cmp', 'test', '[', '[[', 'true', 'false', ':', 'jq', 'yq', 'man', 'which', 'type', 'history', 'tee', 'column', 'fold', 'fmt', 'nl', 'od', 'hexdump', 'base64', 'sha256sum', 'shasum', 'md5', 'md5sum', 'stat', 'ls', 'dirname', 'basename', 'realpath', 'readlink', 'mkdir', 'touch', 'cp', 'mv', 'ln']);
const GIT_INERT = new Set(['commit', 'log', 'show', 'diff', 'grep', 'status', 'add', 'tag', 'notes', 'blame', 'rev-parse', 'branch', 'checkout', 'switch', 'stash', 'push', 'pull', 'fetch', 'restore', 'reset', 'rm', 'mv', 'merge', 'rebase', 'cherry-pick', 'shortlog', 'describe', 'ls-files', 'ls-tree', 'cat-file', 'worktree', 'init']);

/**
 * Text that the shell runs although no simple command names it: text piped into a shell
 * or interpreter, a script file run by a shell, sourced files, xargs. When an install is
 * only mentioned (echo, grep...) and one of these is present, the mention may run.
 */
const RUNS_DATA = /\|\s*(sudo\s+)?(sh|bash|zsh|dash|ksh|fish|source|eval|xargs|python3?|node|perl|ruby|env)\b|(^|[;&|\n(]\s*)(source|\.)\s|\b(sh|bash|zsh|dash|ksh|fish)(\s+-[a-z]+)*\s+[^\s<|;&-]|\bchmod\b|\bcrontab\b|\bat\s+now\b/;

function isAssignment(w: Word): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=/.test(w.text) || /^npm_config_[^=\s]+=/i.test(w.text);
}

/**
 * Variable names a simple command sets: inline assignments, env, export and declare
 * arguments, `claude mcp add -e NAME=...` and `--env=NAME=...`. Any assignment-shaped word
 * anywhere in the command counts, so wrappers (sudo env X=1 ...) cannot hide one; only
 * names that can redirect an installer matter later, so over-collecting costs nothing.
 */
function assignedNames(words: Word[]): string[] {
  const names: string[] = [];
  for (const w of words) {
    if (isAssignment(w)) names.push(w.text.split('=')[0]);
    const opt = w.text.match(/^(?:--env=|-e)([A-Za-z_][A-Za-z0-9_]*)=/);
    if (opt) names.push(opt[1]);
  }
  const p = words.length ? progName(words[0].text) : '';
  const args = words.slice(1);
  if (p === 'set' && args.some((w) => /^-[a-z]*a/.test(w.text))) names.push('(set -a: every later assignment is exported)');
  // Names set or exported without NAME=value: export NAME, declare -x NAME, printf -v NAME,
  // read NAME, mapfile NAME. A sourced file can set anything.
  if (['export', 'declare', 'typeset', 'readonly', 'local', 'read', 'mapfile', 'readarray'].includes(p)) {
    for (let k = 0; k < args.length; k++) {
      const a = args[k].text;
      if (a.startsWith('-')) {
        if (p === 'read' && /^-[^-]*[apdtnuN]$/.test(a)) {
          if (/a$/.test(a) && args[k + 1]) names.push(args[++k].text);
          else k++;
        }
        continue;
      }
      names.push(a.split('=')[0]);
    }
  }
  if (p === 'printf') for (let k = 0; k < args.length - 1; k++) if (args[k].text === '-v') names.push(args[k + 1].text);
  if (p === 'source' || p === '.') names.push(`(source ${args[0]?.text.slice(0, 40) ?? ''})`);
  return names;
}

/** A program of this name in node_modules/.bin of any folder the command may run in, or above it. */
function localBin(dirs: Dirs, name: string): boolean {
  if (dirs.unknown) return true;
  for (const start of dirs.list) {
    let d = start;
    for (let k = 0; k < 64; k++) {
      for (const n of [name, name + '.cmd', name + '.ps1']) if (existsSync(join(d, 'node_modules', '.bin', n))) return true;
      const up = dirname(d);
      if (up === d) break;
      d = up;
    }
  }
  return false;
}

/** Index of an npm-style subcommand after the program's own options. */
function subcommandAt(words: Word[], valueOpts: Set<string>): number {
  let i = 1;
  while (i < words.length && words[i].text.startsWith('-')) {
    const t = words[i].text;
    i += !t.includes('=') && valueOpts.has(t) ? 2 : 1;
  }
  return i;
}

// ---------------------------------------------------------------------------------------
// The command line

export function parseInstallCommand(cmd: string, ctx: ParseContext = {}): InstallIntent[] {
  const env = ctx.env ?? process.env;
  const full = { ...ctx, env };
  const configDir = ctx.claudeConfigDir ?? env.CLAUDE_CONFIG_DIR ?? join(ctx.home ?? homedir(), '.claude');
  const out: InstallIntent[] = [];
  const assigned: string[] = [];
  let mentioned = false;
  const dirs: Dirs = { list: ctx.cwd ? [ctx.cwd] : [], unknown: false, changed: false };
  const home = () => ctx.home ?? homedir();
  const visit = (line: string, depth: number) => {
    if (depth > 4) {
      if (installPhrase(line)) out.push({ target: '', what: 'command', ask: 'commands nested too deep to read' });
      return;
    }
    // Substitutions run first, wherever they sit (arguments, assignments, double quotes).
    for (const body of substitutionBodies(line)) visit(body, depth + 1);
    for (const raw0 of shellCommands(line)) {
      const raw = stripReserved(raw0);
      if (!raw.length || (!raw[0].uncertain && HEADERS.has(raw[0].text))) continue;
      assigned.push(...assignedNames(raw));
      const words = stripReserved(stripWrappers(raw));
      if (!words.length) continue;
      const before = out.length;
      const decided = command(words, depth);
      if (out.length > before) continue;
      // The safety net: an install in this command's words that no grammar mapped.
      const what = installPhrase(words.map((w) => w.text).join(' '));
      if (!what || decided) continue;
      const p = progName(words[0].text);
      if (INERT.has(p) || (p === 'git' && GIT_INERT.has(words[subcommandAt(words, new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace']))]?.text ?? ''))) mentioned = true;
      else out.push({ target: '', what: 'command', ask: `${p} runs ${what} in a form the hook cannot read` });
    }
  };
  // Reads one simple command with the grammar of the program it names. Returns true when
  // that grammar decided the command (an install mapped, or certainly not an install).
  const command = (words: Word[], depth: number): boolean => {
    const p = progName(words[0].text);
    const t = (i: number) => words[i]?.text;
    if (p === 'cd' || p === 'pushd' || p === 'popd') {
      dirs.changed = true;
      const w = words.slice(1).find((x) => !/^-[LPe@]+$/.test(x.text));
      if (p === 'popd' || (w && (w.uncertain || w.text === '-'))) dirs.unknown = true;
      else {
        const t = !w ? home() : w.tilde ? join(home(), w.text.slice(1)) : w.text;
        if (isAbsolute(t)) dirs.list.push(t);
        else if (dirs.list.length) dirs.list.push(...dirs.list.map((d) => resolvePath(d, t)));
        else dirs.unknown = true;
      }
      dirs.list = [...new Set(dirs.list)].slice(0, 64);
      return true;
    }
    if (p === 'sh' || p === 'bash' || p === 'zsh' || p === 'dash' || p === 'ksh') {
      const c = words.findIndex((w) => /^-\w*c\w*$/.test(w.text));
      if (c > 0 && words[c + 1]) {
        if (words[c + 1].uncertain && installPhrase(words[c + 1].text)) out.push({ target: '', what: 'command', ask: 'a shell runs a command the hook cannot read' });
        else visit(words[c + 1].text, depth + 1);
        return true;
      }
      return false;
    }
    if (p === 'eval') {
      const text = words.slice(1).map((w) => w.text).join(' ');
      if (words.slice(1).some((w) => w.uncertain) && installPhrase(text)) out.push({ target: '', what: 'command', ask: 'eval runs a command the hook cannot read' });
      else visit(text, depth + 1);
      return true;
    }
    // The skills CLI through a package runner, or installed globally.
    let skillsArgs: Word[] | null = null;
    let bare = false;
    let viaNpm = false;
    const npmAt = p === 'npm' ? subcommandAt(words, NPM_VALUE_OPTS) : 1;
    if (p === 'npx' || p === 'bunx' || p === 'pnpx' || ((p === 'pnpm' || p === 'yarn') && t(1) === 'dlx') || (p === 'npm' && (t(npmAt) === 'exec' || t(npmAt) === 'x'))) {
      const args = p === 'npx' || p === 'bunx' || p === 'pnpx' ? words.slice(1) : p === 'npm' ? words.slice(npmAt + 1) : words.slice(2);
      const r = runnerPackages(p, args);
      const specs = r.packages.map((w) => ({ w, m: w.text.match(/^((?:@[^/@]+\/)?[^@]+)(?:@(.*))?$/) }));
      const names = specs.map((x) => x.m?.[1] ?? x.w.text);
      const bin = r.command ? progName(r.command.text).replace(/@.*$/, '') : '';
      const isSkills = (n: string) => n === 'skills' || n === 'add-skill';
      if (names.some(isSkills) || isSkills(bin)) {
        const pre = p === 'npm' ? unsafeOption(words.slice(1, npmAt)) : null;
        const why =
          r.unknown ? `${r.unknown} is not understood`
          : pre ? `npm option ${pre.slice(0, 60)} can change where the skills CLI comes from`
          : specs.some((x) => x.w.uncertain) ? 'the package depends on shell expansion'
          : !names.every(isSkills) ? `"${bin || 'skills'}" would run from another package (${names.find((n) => !isSkills(n))?.slice(0, 60)})`
          : specs.some((x) => x.m?.[2] !== undefined && !/^[\w.^~<>=| *-]+$/.test(x.m[2])) ? 'the skills CLI comes from a source outside the npm registry'
          : localBin(dirs, bin || names[0]) ? `a local ${bin || names[0]} in node_modules/.bin would run instead of the registry's`
          : null;
        if (why) {
          out.push({ target: '', what: 'skill', ask: why });
          return true;
        }
        skillsArgs = r.rest;
        bare = bin === 'add-skill';
        viaNpm = true;
      } else return false;
    } else if (p === 'skills' || p === 'add-skill') {
      skillsArgs = words.slice(1);
      bare = p === 'add-skill';
    }
    if (skillsArgs) {
      for (const it of skillsCommand(skillsArgs, full, dirs.changed, bare)) out.push({ ...it, via: [...(viaNpm ? (['npm'] as Via[]) : []), 'skills', ...(it.target && isAbsolute(it.target) ? [] : (['git'] as Via[]))] });
      return true;
    }
    if ((p === 'claude' || p === 'codex') && t(1) === 'mcp') {
      if (t(2) === 'add') out.push(...mcpAdd(words.slice(3), env).map((it) => ({ ...it, via: ['npm'] as Via[] })));
      else if (t(2) === 'add-json') out.push(...mcpAddJson(words.slice(3), env).map((it) => ({ ...it, via: ['npm'] as Via[] })));
      else if (t(2) === 'add-from-claude-desktop') out.push({ target: '', what: 'MCP server', ask: 'imports servers the hook cannot scan first' });
      return true;
    }
    if (p === 'claude' && t(1) === 'plugin') {
      if (t(2) === 'marketplace' && t(3) === 'add') out.push(...marketplaceAdd(words.slice(4), ctx, dirs.changed).map((it) => ({ ...it, via: ['git'] as Via[] })));
      else if (t(2) === 'install' || t(2) === 'i') out.push(...pluginInstall(words.slice(3), configDir).map((it) => ({ ...it, via: ['git'] as Via[] })));
      return true;
    }
    if (p === 'git') {
      // git's own options may come before the subcommand (git -C dir clone ...).
      const i = subcommandAt(words, new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--config-env']));
      if (t(i) === 'clone') {
        let gitDir: string | undefined;
        let bad: string | undefined;
        for (let k = 1; k < i; k++) {
          const o = words[k].text;
          if (o === '-C' && words[k + 1]) gitDir = words[++k].text;
          else if (o !== '--no-pager' && o !== '-P') bad ??= o;
        }
        const its = gitClone(words.slice(i + 1), ctx, dirs, gitDir);
        out.push(...its.map((it) => ({ ...it, ...(bad && !it.ask ? { ask: `git option ${bad.slice(0, 60)} can change where the clone fetches from` } : {}), via: ['git'] as Via[] })));
        return true;
      }
      return GIT_INERT.has(t(i) ?? '');
    }
    if (p === 'npm' || p === 'pnpm' || p === 'bun') {
      // The package manager's own options may come before the subcommand (npm -g install x).
      const i = subcommandAt(words, NPM_VALUE_OPTS);
      const sub = t(i) ?? '';
      if ((p === 'npm' && NPM_INSTALL.has(sub)) || ((p === 'pnpm' || p === 'bun') && (sub === 'add' || sub === 'install' || sub === 'i'))) {
        out.push(...globalInstall(p, [...words.slice(1, i), ...words.slice(i + 1)], env).map((it) => ({ ...it, via: ['npm'] as Via[] })));
        return true;
      }
      return false;
    }
    if (p === 'yarn') {
      const i = subcommandAt(words, NPM_VALUE_OPTS);
      if (t(i) === 'global' && t(i + 1) === 'add') {
        out.push(...globalInstall('yarn-global', [...words.slice(1, i), ...words.slice(i + 2)], env).map((it) => ({ ...it, via: ['npm'] as Via[] })));
        return true;
      }
      return false;
    }
    return false;
  };
  visit(cmd, 0);
  // A mention of an install (echo, grep) next to something that runs text (a pipe into a
  // shell, a script run by a shell, source, xargs) may itself run.
  if (mentioned && !out.length && (cmd.length > 100_000 || RUNS_DATA.test(cmd))) out.push({ target: '', what: 'command', ask: 'the command builds text that reads like an install and runs it' });
  if (out.length) applySettings(out, assigned, full, dirs);
  // One scan per distinct target and skill.
  const seen = new Set<string>();
  return out
    .filter((it) => {
      const k = `${it.target}\0${it.skill ?? ''}\0${it.ask ?? ''}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    })
    .map(({ via: _via, ...it }) => it);
}

/**
 * Turns every intent into "ask" when something may send its installer to another source:
 * a redirecting variable set anywhere on the command line, or (judged by value) the
 * inherited environment, .npmrc files and git config. See hook-settings.ts.
 */
function applySettings(intents: InstallIntent[], assigned: string[], ctx: ParseContext & { env: Record<string, string | undefined> }, dirs: Dirs): void {
  const set = [...new Set(assigned.filter((n) => n.startsWith('(') || isRedirectingVar(n)))];
  const sctx = { env: ctx.env, cwd: ctx.cwd, home: ctx.home, globalFiles: ctx.home !== undefined ? { npmrc: [], gitconfig: [] } : undefined };
  let npmrc: { scope: string; why: string }[] | null = null;
  let git: string[] | null = null;
  for (const it of intents) {
    if (it.ask) continue;
    if (set.length) {
      it.ask = `the command sets ${set.slice(0, 3).join(', ')}, which can change where the installer fetches from`;
      continue;
    }
    const via = it.via ?? [];
    if (via.includes('npm')) {
      if (dirs.unknown) {
        it.ask = 'npm runs in a folder the hook cannot tell, whose .npmrc may set another registry';
        continue;
      }
      // The .npmrc chain of every folder the command may run in.
      npmrc ??= (dirs.list.length ? dirs.list : [undefined]).flatMap((d) => npmRegistryOverrides({ ...sctx, cwd: d }));
      const scope = it.target.match(/^npm:(@[^/]+)\//)?.[1];
      // Through a runner the skills CLI itself comes from the registry, so any registry counts.
      const hit = npmrc.find((r) => r.scope === '' || r.scope === scope || !it.target.startsWith('npm:'));
      if (hit) {
        it.ask = hit.why;
        continue;
      }
    }
    if (via.includes('git')) {
      git ??= gitRedirects(sctx);
      if (git.length) {
        it.ask = `git may fetch from elsewhere: ${git[0]}`;
        continue;
      }
    }
    if (via.includes('skills')) {
      const s = skillsRedirects(ctx.env);
      if (s.length) it.ask = s[0];
    }
  }
}

// ---------------------------------------------------------------------------------------
// Scanning and the answer

function summary(r: ScanResult): string {
  const top = r.findings.filter((f) => f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium').slice(0, 4);
  return top.map((f) => `${f.severity}: ${f.title} (${f.file}${f.line ? ':' + f.line : ''})`).join('; ');
}

/**
 * Scans in a worker thread so a timeout can stop it: the scan itself is synchronous and a
 * timer in the same thread cannot fire while it runs. Terminated on timeout.
 */
export function scanInWorker(target: string, skill: string | undefined, timeoutMs: number, agent = false): Promise<HookScan> {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL('./scan-worker.js', import.meta.url), { workerData: { target, skill, agent } });
    const timer = setTimeout(() => {
      void w.terminate();
      reject(new Error(`scan did not finish in ${Math.round(timeoutMs / 1000)} s`));
    }, Math.max(0, timeoutMs));
    w.once('message', (m: { ok: boolean; result?: ScanResult; error?: string; hash?: string; task?: ReviewTask }) => {
      clearTimeout(timer);
      void w.terminate();
      if (m.ok && m.result) resolve({ ...m.result, hash: m.hash, task: m.task });
      else reject(new Error(m.error ?? 'scan failed'));
    });
    w.once('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    w.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`scan stopped (exit ${code})`));
    });
  });
}

/**
 * Total time the hook may spend, measured from process start. The presets give the hook 60 s;
 * the rest covers npx fetching skill-xray on a first run and Node starting, so the hook
 * answers before Claude Code would kill it (a killed hook lets the command run).
 */
export const HOOK_BUDGET_MS = 25_000;
/** Kept back from the budget to print the answer. */
const ANSWER_MARGIN_MS = 750;

export type Decision = 'deny' | 'ask';

/**
 * Longest reason printed. Reasons quote the command, which can be any size; Claude Code shows
 * the reason to the model, and an answer larger than a pipe's buffer (64 KB) is the one a
 * process exit can cut short. Kept far below both.
 */
export const MAX_REASON = 8000;

export function hookAnswer(decision: Decision, reason: string): string {
  if (reason.length > MAX_REASON) reason = reason.slice(0, MAX_REASON - 40) + ' ... (reason shortened)';
  return JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: decision, permissionDecisionReason: reason } });
}

/**
 * Answers one PreToolUse event. Never throws: anything unexpected becomes "ask". `budgetMs`
 * is the time left for the whole answer, counted from now.
 */
export async function runClaudeCodeHook(stdin: string, budgetMs = HOOK_BUDGET_MS, scan?: (target: string, skill?: string, timeoutMs?: number) => Promise<HookScan>, opts: HookOptions = {}): Promise<string> {
  try {
    return await answer(stdin, budgetMs, scan, opts);
  } catch (e) {
    return hookAnswer('ask', `skill-xray could not check this command: ${(e as Error)?.message ?? String(e)}`);
  }
}

async function answer(stdin: string, budgetMs: number, scan: ((target: string, skill?: string, timeoutMs?: number) => Promise<HookScan>) | undefined, opts: HookOptions): Promise<string> {
  const deadline = Date.now() + budgetMs;
  let input: { tool_name?: string; tool_input?: { command?: unknown }; cwd?: string };
  try {
    input = JSON.parse(stdin);
  } catch {
    return hookAnswer('ask', 'skill-xray could not read the hook event');
  }
  if (!input || typeof input !== 'object') return hookAnswer('ask', 'skill-xray could not read the hook event');
  if (input.tool_name !== 'Bash') return '';
  if (typeof input.tool_input?.command !== 'string') return hookAnswer('ask', 'skill-xray could not read the command');
  const intents = parseInstallCommand(input.tool_input.command, { cwd: typeof input.cwd === 'string' ? input.cwd : undefined, claudeConfigDir: opts.claudeConfigDir, env: opts.env, home: opts.home });
  if (!intents.length) return '';
  const doScan = scan ?? ((t: string, s?: string, ms?: number) => scanInWorker(t, s, ms ?? 0, opts.judge === 'agent'));
  const reasons: string[] = [];
  let decision: Decision | null = null;
  const ask = (why: string) => {
    decision = decision ?? 'ask';
    reasons.push(why);
  };
  const deny = (why: string) => {
    decision = 'deny';
    reasons.push(why);
  };
  for (const it of intents) if (it.ask) ask(`skill-xray cannot check ${it.what}${it.target ? ' ' + it.target : ''}: ${it.ask}`);
  const todo = intents.filter((it) => !it.ask);
  // Up to four scans at once, all inside one deadline.
  const results: { it: InstallIntent; r?: HookScan; err?: string }[] = [];
  let next = 0;
  const lane = async () => {
    while (next < todo.length) {
      const it = todo[next++];
      const left = deadline - Date.now() - ANSWER_MARGIN_MS;
      if (left <= 0) {
        results.push({ it, err: 'time budget used up before this scan started' });
        continue;
      }
      try {
        let timer: NodeJS.Timeout | undefined;
        const r = await Promise.race([
          doScan(it.target, it.skill, left),
          new Promise<never>((_, rej) => {
            timer = setTimeout(() => rej(new Error(`scan did not finish in ${Math.round(left / 1000)} s`)), left);
          }),
        ]).finally(() => clearTimeout(timer));
        results.push({ it, r });
      } catch (e) {
        results.push({ it, err: (e as Error)?.message ?? String(e) });
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(4, todo.length) }, lane));
  for (const { it, r, err } of results) {
    if (err || !r) {
      // A scan that fails is not a clean result: ask instead of allowing silently.
      ask(`skill-xray could not scan ${it.target}: ${err}`);
      continue;
    }
    if (r.verdict === 'block') {
      deny(`skill-xray blocked ${it.what} ${it.target}: ${summary(r)}`);
      continue;
    }
    if (opts.judge === 'agent' && r.hash) {
      // A finished agent review of this exact content decides; otherwise hand one over.
      const rec = findRecord(it.target, it.skill, r.hash);
      if (rec) {
        if (rec.verdict === 'block') deny(`skill-xray blocked ${it.what} ${it.target} after model review`);
        else if (rec.verdict === 'review') ask(`skill-xray model review wants a person to look at ${it.what} ${it.target}`);
        continue;
      }
      if (r.task) {
        const taskPath = join(tmpdir(), `skill-xray-review-${r.task.id}.json`);
        writeFileSync(taskPath, JSON.stringify({ ...r.task, skill: it.skill, demote: false }, null, 2), { mode: 0o600 });
        deny(agentInstructions(taskPath, taskPath.replace(/\.json$/, '.answer.json'), it.target) + '\nThen run the install command again.');
        continue;
      }
    }
    if (r.verdict === 'review') ask(`skill-xray wants review of ${it.what} ${it.target}: ${summary(r)}`);
  }
  if (!decision) return '';
  return hookAnswer(decision, reasons.join(' | '));
}

/**
 * The `skill-xray hook <name>` command, self-contained. Exit code 2 from a PreToolUse hook
 * blocks the tool call and an empty answer allows it, so neither may come from a failure
 * here: every error (bad arguments, a thrown error, an unhandled rejection or uncaught
 * exception anywhere in the process, stdin that never closes, the budget running out) prints
 * one "ask" answer and exits 0. `startedMs` is the time already spent since process start.
 */
export async function runHookCommand(
  args: string[],
  readStdin: () => Promise<string>,
  startedMs: number,
  write: (s: string, done: () => void) => void = (s, done) => void process.stdout.write(s, () => done()),
  exit: (code: number) => void = (c) => process.exit(c),
): Promise<void> {
  let done = false;
  const t0 = Date.now();
  const budget = HOOK_BUDGET_MS - startedMs;
  // A backstop for anything that hangs (stdin left open, a stuck read): answer before the
  // preset's timeout would kill the hook and let the command run. It is not unref'd: if
  // every other handle closed before an answer was printed, Node would exit 0 with no
  // output, which Claude Code reads as allow.
  const backstop = setTimeout(() => finish(hookAnswer('ask', 'skill-xray ran out of time before it could check this command')), Math.max(0, budget));
  const fail = (e: unknown) => finish(hookAnswer('ask', `skill-xray could not check this command: ${e instanceof Error ? e.message : String(e)}`));
  function finish(out: string) {
    if (done) return;
    done = true;
    clearTimeout(backstop);
    process.off('uncaughtException', fail);
    process.off('unhandledRejection', fail);
    // Exit only once the answer is written: stdout to a pipe is asynchronous on macOS.
    write(out ? out + '\n' : '', () => exit(0));
  }
  process.on('uncaughtException', fail);
  process.on('unhandledRejection', fail);
  try {
    if (args[0] !== 'claude-code') return finish(hookAnswer('ask', `skill-xray has no hook named ${args[0] ?? '(none)'}; supported: claude-code`));
    const rest = args.slice(1);
    let judge: 'agent' | undefined;
    for (let i = 0; i < rest.length; i++) {
      if (rest[i] === '--judge' && rest[i + 1] === 'agent') {
        judge = 'agent';
        i++;
      } else return finish(hookAnswer('ask', `skill-xray hook: unsupported option ${rest[i]} (the hook takes --judge agent only)`));
    }
    const stdin = await readStdin();
    finish(await runClaudeCodeHook(stdin, budget - (Date.now() - t0), undefined, { judge }));
  } catch (e) {
    fail(e);
  }
}
