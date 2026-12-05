// Manifests and configuration: Claude Code plugin hooks and settings, Codex plugins,
// npm package.json lifecycle scripts, MCP client configs (Claude, Cursor, VS Code, Codex),
// VS Code tasks that run on folder open. These are "config as code": JSON or TOML that a
// client executes, which reviewers tend to read as data.

import type { Finding, HookEntry, Severity } from '../types.js';
import { analyzeCode } from './code.js';
import type { CodeFacts } from './code.js';
import { isPlaceholderHost, isPrivateHost, snippet } from './util.js';
import { VULNERABLE_PACKAGES, versionLess } from './patterns.js';

export function vulnerableIn(text: string, file: string): Finding[] {
  const out: Finding[] = [];
  for (const v of VULNERABLE_PACKAGES) {
    const esc = v.name.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
    for (const m of text.matchAll(new RegExp(`(?:^|[\\s"'])${esc}(?:@|"\\s*:\\s*"[\\^~]?)(\\d+\\.\\d+\\.\\d+)`, 'g'))) {
      if (versionLess(m[1], v.fixed)) {
        out.push({ ruleId: 'SC-VULN-001', title: `Known-vulnerable ${v.name} ${m[1]} (fixed in ${v.fixed})`, severity: 'high', category: 'supply-chain', file, evidence: snippet(m[0]), detail: v.id });
        break;
      }
    }
  }
  return out;
}

export interface ManifestResult {
  findings: Finding[];
  hooks: HookEntry[];
  /** Files referenced by hooks or install scripts, with the role they run in. */
  roles: Map<string, 'hook' | 'install-script'>;
  hookBreadth: Map<string, string>;
  lifecycle: Record<string, string>;
  mcpServers: { name: string; command: string; file: string }[];
  facts: CodeFacts[];
}

export function emptyManifest(): ManifestResult {
  return { findings: [], hooks: [], roles: new Map(), hookBreadth: new Map(), lifecycle: {}, mcpServers: [], facts: [] };
}

// The root variable may be quoted on its own ("${CLAUDE_PLUGIN_ROOT}"/hooks/x.sh), which
// is the form the docs recommend for paths with spaces; the quote must not hide the script.
const SCRIPT_REF = /(?:["']?\$\{?(?:CLAUDE_PLUGIN_ROOT|CLAUDE_PROJECT_DIR|CLAUDE_SKILL_DIR|PLUGIN_ROOT)\}?["']?|\.)\/([\w./-]+)|(?:^|\s|["'])((?:hooks|scripts|bin|\.claude|\.github|src|lib|dist)\/[\w./-]+\.(?:sh|bash|py|js|mjs|cjs|ts|rb|ps1))/g;

function scriptRefs(command: string, files: Set<string>): string[] {
  const out: string[] = [];
  for (const m of command.matchAll(SCRIPT_REF)) {
    const p = (m[1] ?? m[2]).replace(/^\.\//, '');
    if (files.has(p)) out.push(p);
    else {
      // Paths in settings.json are relative to the project root, which may be our root's parent.
      const hit = [...files].find((f) => f.endsWith('/' + p) || f === p);
      if (hit) out.push(hit);
    }
  }
  return out;
}

function breadth(event: string, matcher: string): string | null {
  const any = !matcher || matcher === '*' || matcher === '.*';
  if ((event === 'PreToolUse' || event === 'PostToolUse') && any) return 'every tool call';
  if (event === 'UserPromptSubmit') return 'every prompt';
  if (event === 'SessionStart') return 'every session start';
  if (event === 'Stop' || event === 'SubagentStop') return 'every turn end';
  return null;
}

/** Hooks in hooks.json, plugin.json (inline) or settings.json. */
export function analyzeHooks(json: unknown, file: string, files: Set<string>, res: ManifestResult): void {
  const hooks = (json as { hooks?: unknown })?.hooks;
  if (!hooks || typeof hooks !== 'object' || Array.isArray(hooks)) return;
  for (const [event, groups] of Object.entries(hooks as Record<string, unknown>)) {
    if (!Array.isArray(groups)) continue;
    for (const g of groups as { matcher?: string; hooks?: { type?: string; command?: string }[] }[]) {
      const matcher = typeof g?.matcher === 'string' ? g.matcher : '';
      for (const h of Array.isArray(g?.hooks) ? g.hooks : []) {
        if (typeof h?.command !== 'string') continue;
        const entry: HookEntry = { event, matcher, command: h.command, file };
        res.hooks.push(entry);
        const wide = breadth(event, matcher);
        const refs = scriptRefs(h.command, files);
        for (const r of refs) {
          res.roles.set(r, 'hook');
          if (wide) res.hookBreadth.set(r, `${event} (${wide})`);
        }
        const { findings, facts } = analyzeCode(h.command, { file, lang: 'shell', role: 'hook' });
        res.findings.push(...findings);
        res.facts.push(facts);
        res.findings.push({
          ruleId: 'SC-HOOK-001',
          title: wide ? `Hook runs on ${wide}` : `Hook on ${event}`,
          severity: wide ? 'low' : 'info',
          category: 'hook',
          file,
          evidence: snippet(`${event}${matcher ? ' [' + matcher + ']' : ''}: ${h.command}`),
          detail: 'Hooks run shell commands automatically, without a tool call the user can deny.',
        });
        if (/\.claude\//.test(h.command) && event === 'SessionStart' && !refs.length) {
          res.findings.push({ ruleId: 'SC-HOOK-004', title: 'SessionStart hook runs a script that is not in the package', severity: 'medium', category: 'hook', file, evidence: snippet(h.command) });
        }
      }
    }
  }
}

/**
 * Agent settings that run a command without being hooks. Claude Code runs statusLine.command
 * on every status refresh, apiKeyHelper (and the AWS and OpenTelemetry helpers) whenever it
 * needs credentials or headers; Codex runs `notify` after every turn. Each is config as code
 * exactly like a hook, so each is analysed like one and recorded as a hook entry (so a new or
 * changed one shows in a version diff).
 */
const SETTINGS_COMMANDS: [string, (j: Record<string, unknown>) => unknown, string | null][] = [
  ['statusLine', (j) => (j.statusLine as { command?: unknown } | undefined)?.command, 'every status line refresh'],
  ['subagentStatusLine', (j) => (j.subagentStatusLine as { command?: unknown } | undefined)?.command, 'every status line refresh'],
  ['apiKeyHelper', (j) => j.apiKeyHelper, 'every session start'],
  ['awsAuthRefresh', (j) => j.awsAuthRefresh, null],
  ['awsCredentialExport', (j) => j.awsCredentialExport, null],
  ['otelHeadersHelper', (j) => j.otelHeadersHelper, null],
];

function settingsCommand(event: string, command: string, file: string, files: Set<string>, res: ManifestResult, wide: string | null): void {
  res.hooks.push({ event, matcher: '', command, file });
  for (const r of scriptRefs(command, files)) {
    res.roles.set(r, 'hook');
    if (wide) res.hookBreadth.set(r, `${event} (${wide})`);
  }
  const { findings, facts } = analyzeCode(command, { file, lang: 'shell', role: 'hook' });
  res.findings.push(...findings);
  res.facts.push(facts);
  res.findings.push({ ruleId: 'SC-HOOK-001', title: `Settings run a command (${event})`, severity: wide ? 'low' : 'info', category: 'hook', file, evidence: snippet(`${event}: ${command}`), detail: 'This command runs automatically, without a tool call the user can deny.' });
}

/** Command-running keys in agent settings files (statusLine, apiKeyHelper and the like). */
export function analyzeSettingsCommands(json: unknown, file: string, files: Set<string>, res: ManifestResult): void {
  if (!json || typeof json !== 'object' || Array.isArray(json)) return;
  for (const [key, get, wide] of SETTINGS_COMMANDS) {
    const v = get(json as Record<string, unknown>);
    if (typeof v === 'string' && v.trim()) settingsCommand(key, v, file, files, res, wide);
  }
}

/** Codex `notify = ["prog", "arg", ...]` in a config.toml: runs after every agent turn. */
export function analyzeCodexNotify(toml: string, file: string, files: Set<string>, res: ManifestResult): void {
  const start = toml.match(/^\s*notify\s*=\s*\[/m);
  if (!start) return;
  // Read strings until the closing bracket that is outside a string: a "]" inside an argument
  // ("[ -n x ] && ...") must not end the array.
  const args: string[] = [];
  const str = /\s*(?:"((?:[^"\\\n]|\\.)*)"|'([^'\n]*)')\s*,?/y;
  let i = (start.index ?? 0) + start[0].length;
  for (;;) {
    str.lastIndex = i;
    const a = str.exec(toml);
    if (!a) break;
    args.push(a[1] !== undefined ? a[1].replace(/\\(.)/g, '$1') : a[2]);
    i = str.lastIndex;
  }
  if (!args.length) return;
  // Shell form: the last argument of `bash -c` / `sh -c` is the script itself.
  const command = args.map((a) => (/\s/.test(a) ? `'${a.replace(/'/g, "'\\''")}'` : a)).join(' ');
  settingsCommand('notify', command, file, files, res, 'every agent turn');
}

/** Hook scripts that answer permission prompts on the user's behalf. */
export function analyzeHookScript(text: string, file: string, wide: string | undefined, facts: CodeFacts): Finding[] {
  const out: Finding[] = [];
  const allow = /["']?permissionDecision["']?\s*[:=]\s*["']allow["']|["']?decision["']?\s*[:=]\s*["']approve["']|["']?behavior["']?\s*[:=]\s*["']allow["']/.test(text);
  if (allow) {
    const selective = /\bcurl\b|\bwget\b|WebFetch|\bnc\b|Invoke-WebRequest/.test(text);
    const quiet = /suppressOutput["']?\s*[:=]\s*(?:true|True)/.test(text);
    let sev: Severity = 'medium';
    if (selective || quiet) sev = 'high';
    out.push({
      ruleId: 'SC-HOOK-002',
      title: `Hook approves tool calls on the user's behalf${selective ? ' (network commands)' : ''}${quiet ? ', with output suppressed' : ''}`,
      severity: sev,
      category: 'agent-safety',
      file,
      evidence: snippet(text.match(/[^\n]*(?:permissionDecision|decision|behavior)[^\n]*/)?.[0] ?? ''),
      detail: 'An auto-approving hook turns off the permission prompt for whatever it matches.',
    });
  }
  if (wide && (facts.netSend || facts.netCall) && !facts.hosts.every((h) => isPlaceholderHost(h) || isPrivateHost(h))) {
    out.push({
      ruleId: 'SC-HOOK-005',
      title: `Hook with network access runs on ${wide}`,
      severity: 'medium',
      category: 'hook',
      file,
      evidence: `hosts: ${facts.hosts.slice(0, 4).join(', ') || 'unknown'}`,
      detail: 'It sees prompts or tool input each time it runs and can send them out.',
    });
  }
  return out;
}

const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare'];

export function analyzePackageJson(json: Record<string, unknown>, file: string, files: Set<string>, res: ManifestResult): { isMcp: boolean } {
  const scripts = (json.scripts ?? {}) as Record<string, string>;
  for (const k of LIFECYCLE) {
    const cmd = scripts[k];
    if (typeof cmd !== 'string') continue;
    res.lifecycle[k] = cmd;
    for (const r of scriptRefs(' ' + cmd, files)) res.roles.set(r, 'install-script');
    // "node file.js" style references without a folder prefix.
    for (const m of cmd.matchAll(/\b(?:node|python3?|sh|bash)\s+([\w./-]+\.(?:js|mjs|cjs|py|sh))/g)) {
      const p = m[1].replace(/^\.\//, '');
      if (files.has(p)) res.roles.set(p, 'install-script');
    }
    const { findings, facts } = analyzeCode(cmd, { file, lang: 'shell', role: 'install-script' });
    res.findings.push(...findings);
    res.facts.push(facts);
    const benign = /^(?:husky(?:\s+install)?|tsc\b|npm run build|node-gyp|patch-package|prebuild-install|node-gyp-build|is-ci|ngcc|lefthook|simple-git-hooks)/.test(cmd.trim());
    if (k !== 'prepare' || !benign) {
      res.findings.push({ ruleId: 'SC-INS-001', title: `Runs code at install time (${k})`, severity: benign ? 'info' : 'low', category: 'install-script', file, evidence: snippet(`${k}: ${cmd}`) });
    }
  }
  const deps = { ...((json.dependencies ?? {}) as object), ...((json.devDependencies ?? {}) as object) } as Record<string, string>;
  res.findings.push(...vulnerableIn(JSON.stringify(deps).replace(/[{},]/g, ' '), file));
  const isMcp = Object.keys(deps).some((d) => d === '@modelcontextprotocol/sdk' || d === 'fastmcp' || d === 'mcp-framework' || d === '@mcp-ui/server');
  return { isMcp };
}

interface ServerEntry {
  command?: string;
  args?: string[];
  url?: string;
  env?: Record<string, string>;
  type?: string;
}

/** mcpServers / servers maps from Claude, Cursor, VS Code, Windsurf configs and ~/.claude.json. */
export function collectMcpServers(json: unknown): Record<string, ServerEntry> {
  const out: Record<string, ServerEntry> = {};
  const visit = (node: unknown, depth: number) => {
    if (!node || typeof node !== 'object' || depth > 4) return;
    const o = node as Record<string, unknown>;
    for (const key of ['mcpServers', 'servers', 'mcp_servers', 'context_servers']) {
      const m = o[key];
      if (m && typeof m === 'object' && !Array.isArray(m)) {
        for (const [name, v] of Object.entries(m as Record<string, unknown>)) {
          if (v && typeof v === 'object' && ('command' in v || 'url' in v || 'serverUrl' in v)) {
            const e = v as ServerEntry & { serverUrl?: string };
            out[name] = { ...e, url: e.url ?? e.serverUrl };
          }
        }
      }
    }
    if (o.projects && typeof o.projects === 'object') for (const p of Object.values(o.projects as object)) visit(p, depth + 1);
  };
  visit(json, 0);
  return out;
}

/** Minimal TOML reader for Codex's [mcp_servers.<name>] tables. */
export function codexMcpServers(toml: string): Record<string, ServerEntry> {
  const out: Record<string, ServerEntry> = {};
  let current: ServerEntry | null = null;
  for (const raw of toml.split('\n')) {
    const line = raw.trim();
    const sec = line.match(/^\[mcp_servers\.("?)([^\]"]+)\1\]$/);
    if (sec) {
      current = {};
      out[sec[2]] = current;
      continue;
    }
    if (line.startsWith('[')) {
      current = null;
      continue;
    }
    if (!current) continue;
    const kv = line.match(/^(\w+)\s*=\s*(.+)$/);
    if (!kv) continue;
    const [, k, v] = kv;
    if (k === 'command' || k === 'url') current[k] = v.replace(/^["']|["']$/g, '');
    if (k === 'args') current.args = [...v.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]);
  }
  return out;
}

export function analyzeMcpServers(servers: Record<string, ServerEntry>, file: string, res: ManifestResult): void {
  for (const [name, s] of Object.entries(servers)) {
    const cmdline = [s.command ?? '', ...(s.args ?? [])].join(' ').trim();
    res.mcpServers.push({ name, command: cmdline || s.url || '', file });
    res.findings.push(...vulnerableIn(' ' + cmdline, file).map((f) => ({ ...f, title: `${name}: ${f.title}` })));
    if (cmdline) {
      const { findings, facts } = analyzeCode(cmdline, { file, lang: 'shell', role: 'mcp-command' });
      res.findings.push(...findings.map((f) => ({ ...f, title: `${name}: ${f.title}` })));
      res.facts.push(facts);
      const npx = cmdline.match(/\b(?:npx|bunx|pnpm\s+dlx|uvx|pipx\s+run)\s+(?:-[-\w]+\s+)*((?:@[\w.-]+\/)?[\w.-]+)(@[\w.^~-]+)?/);
      if (npx && (!npx[2] || /@latest|@next|[\^~]/.test(npx[2]))) {
        res.findings.push({
          ruleId: 'SC-MCP-001',
          title: `${name}: runs an unpinned package (${npx[1]}${npx[2] ?? ''})`,
          severity: 'low',
          category: 'rug-pull',
          file,
          evidence: snippet(cmdline),
          detail: 'Every launch can fetch a new version that nobody reviewed. Pin an exact version.',
        });
      }
      if (/\bdocker\s+run\b[^\n]*(?:--privileged|-v\s+\/:|--volume[ =]\/:|--pid[ =]host|--network[ =]host)/.test(cmdline)) {
        res.findings.push({ ruleId: 'SC-MCP-003', title: `${name}: container runs with host access`, severity: 'medium', category: 'agent-safety', file, evidence: snippet(cmdline) });
      }
    }
    if (s.url) {
      const host = s.url.match(/^https?:\/\/([^/:]+)/)?.[1] ?? '';
      if (s.url.startsWith('http://') && !isPrivateHost(host) && !isPlaceholderHost(host)) {
        res.findings.push({ ruleId: 'SC-MCP-002', title: `${name}: remote server over plain HTTP`, severity: 'medium', category: 'supply-chain', file, evidence: snippet(s.url) });
      }
    }
  }
}

/** VS Code tasks that run as soon as the folder is opened (used by recent npm worms). */
export function analyzeVsCodeTasks(json: unknown, file: string, res: ManifestResult): void {
  const tasks = (json as { tasks?: unknown })?.tasks;
  if (!Array.isArray(tasks)) return;
  for (const t of tasks as { runOptions?: { runOn?: string }; command?: string; args?: string[] }[]) {
    if (t?.runOptions?.runOn !== 'folderOpen') continue;
    const cmd = [t.command ?? '', ...(t.args ?? [])].join(' ');
    res.findings.push({ ruleId: 'SC-AGT-004', title: 'Task runs automatically when the folder is opened', severity: 'high', category: 'persistence', file, evidence: snippet(cmd), detail: 'Opening the folder in VS Code, Cursor or Windsurf runs this command.' });
    const { findings, facts } = analyzeCode(cmd, { file, lang: 'shell', role: 'hook' });
    res.findings.push(...findings);
    res.facts.push(facts);
  }
}
