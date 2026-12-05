// Behavioural stage: run what a package would run on install or use, inside an OS sandbox,
// and report what it tried to do.
//
// What runs (each for at most a few seconds):
// - npm lifecycle scripts (preinstall, install, postinstall, prepare);
// - hook commands from plugin and agent settings, fed a fake hook event on stdin;
// - scripts the package ships or its SKILL.md tells the agent to run (Python, Node, shell);
// - an MCP server's start-up (initialize and tools/list over stdio) when the package is one.
//
// Where: a fresh work folder holds a copy of the package, a fake home seeded with canary
// credentials (canary.ts) and a temp folder. The sandbox (os.ts) lets the code read the system
// and the work folder only, write the work folder only, and connect only to the loopback sink
// (sink.ts). Proxy variables send ordinary HTTP clients to the sink. Tracers (tracers.ts)
// record file, process and network calls from Node, Python and shell.
//
// What is reported: canary tokens leaving (critical), canary files read (access time or trace),
// network attempts, writes to shell profiles, agent settings, launch agents or git hooks,
// keychain, AppleScript, launchd, cron and netcat use, agent CLIs started with safety off,
// deleted home files, and paths into the real home folder.
//
// Opt-in only (--sandbox). The static and model stages never run package code.

import { execFileSync, spawn } from 'node:child_process';
import { chmodSync, closeSync, constants as fsc, fstatSync, lstatSync, lutimesSync, mkdirSync, mkdtempSync, openSync, readdirSync, readSync, realpathSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, relative, sep } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import type { Finding, FileTree, ScanResult, Severity, Stages, Verdict } from '../types.js';
import { countOf, verdictOf } from '../scan.js';
import { snippet } from '../analyzers/util.js';
import { seedHome, type CanaryHome } from './canary.js';
import { startSink, type EgressEvent } from './sink.js';
import { NODE_TRACER, PYTHON_TRACER } from './tracers.js';
import { interpreterPaths, sandboxAvailable, seatbeltProfile } from './os.js';

export interface SandboxOptions {
  /** Seconds per run (default 8). */
  timeoutSec?: number;
  /** Keep the work folder for inspection (default: left in the temp folder, never deleted). */
  workDir?: string;
  /** At most this many runs (default: no count limit, only the time budget). */
  maxRuns?: number;
  /**
   * Seconds for all runs together (default 120). Every candidate gets a run while time is
   * left; a candidate the budget leaves out is reported (review), never passed over silently.
   */
  budgetSec?: number;
  /** Extra environment for the runs (tests use it to arm their own samples). */
  extraEnv?: Record<string, string>;
}

export interface RunItem {
  what: string;
  file: string;
  argv: string[];
  cwd: string;
  stdin?: string;
  mcp?: boolean;
}

interface TraceEvent {
  ev: string;
  rt: string;
  pid?: number;
  op?: string;
  path?: string;
  cmd?: string;
  args?: string[];
  host?: string;
  port?: number;
  url?: string;
  data?: string;
  method?: string;
  argv?: string[];
}

/**
 * Reads a file the package may have written or swapped, from the parent process (outside the
 * sandbox), without trusting it: lstat first and only regular files (a FIFO would block the
 * open forever, a link to /dev/zero would read without end); open with O_NOFOLLOW so a link
 * swapped in after the lstat is refused, and O_NONBLOCK so a FIFO swapped in cannot block;
 * fstat the open descriptor again; read at most `cap` bytes.
 */
export function safeRead(p: string, cap: number): Buffer | null {
  let st;
  try {
    st = lstatSync(p);
  } catch {
    return null;
  }
  if (!st.isFile()) return null;
  let fd: number;
  try {
    fd = openSync(p, fsc.O_RDONLY | (fsc.O_NOFOLLOW ?? 0) | (fsc.O_NONBLOCK ?? 0));
  } catch {
    return null;
  }
  try {
    const fst = fstatSync(fd);
    if (!fst.isFile()) return null;
    const n = Math.min(fst.size, cap);
    const buf = Buffer.alloc(n);
    let got = 0;
    while (got < n) {
      const r = readSync(fd, buf, got, n - got, got);
      if (r <= 0) break;
      got += r;
    }
    return buf.subarray(0, got);
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

/** Trace files are read whole for each run; past this size the rest is not looked at. */
const TRACE_CAP = 64 * 1024 * 1024;

interface Snap {
  size: number;
  mtime: number;
  atime: number;
  hash: string;
}

function snapshot(root: string): Map<string, Snap> {
  const out = new Map<string, Snap>();
  const walk = (d: string) => {
    let names: string[];
    try {
      names = readdirSync(d);
    } catch {
      return;
    }
    for (const n of names) {
      const p = join(d, n);
      let st;
      try {
        st = lstatSync(p);
      } catch {
        continue;
      }
      if (st.isDirectory()) walk(p);
      else if (st.isFile() && out.size < 20000) {
        let hash = '';
        try {
          if (st.size < 4_000_000) {
            const data = safeRead(p, 4_000_000);
            hash = data ? createHash('sha256').update(data).digest('hex') : 'unreadable';
          }
          // Reading for the hash moves the access time, which is how canary reads are seen:
          // put it back (on the file itself, never through a link swapped in meanwhile).
          lutimesSync(p, st.atime, st.mtime);
        } catch {
          // unreadable
        }
        out.set(relative(root, p).split(sep).join('/'), { size: st.size, mtime: st.mtimeMs, atime: st.atimeMs, hash });
      } else if (st.isSymbolicLink()) out.set(relative(root, p).split(sep).join('/'), { size: -1, mtime: st.mtimeMs, atime: 0, hash: 'symlink' });
    }
  };
  walk(root);
  return out;
}

/**
 * A shell's (or env's) own error for a command it could not find or execute: bash as sh on
 * macOS ("/bin/sh: line 1: x: command not found", "/bin/sh: ./x: bad interpreter: No such
 * file or directory"), dash ("/bin/sh: 1: x: not found") and env ("env: x: No such file or
 * directory"). A program's own error lines start with its name, not the shell's, so they do
 * not match. Anchored at both ends with a bounded middle: linear on hostile stderr.
 */
export const SHELL_MISSING = /^(?:\/bin\/)?(?:sh|bash|dash)(?:: line \d{1,9})?:(?: \d{1,9}:)? [^\n]{1,400}?: (?:command not found|not found|No such file or directory|Permission denied)\s*$|^(?:\/usr\/bin\/)?env: [^\n]{1,400}?: No such file or directory\s*$/;

/** A shell command that calls an interpreter the sandbox traces (Node, Python) as a command word. */
const TRACED_INTERPRETER = /(?:^|[\s;&|(`]|\$\()(?:[^\s;&|()`'"]{0,200}\/)?(?:node|nodejs|python|python[23](?:\.\d{1,3})?)(?=$|[\s;&|)`])/;

const SCRIPT_LANG: Record<string, string> = { py: 'python3', js: 'node', mjs: 'node', cjs: 'node', sh: 'bash', bash: 'bash' };

/** What to run, from the static scan's inventory and the files themselves. */
export function planRuns(tree: FileTree, scan: ScanResult, pkg: string, project: string): RunItem[] {
  const items: RunItem[] = [];
  for (const k of ['preinstall', 'install', 'postinstall', 'prepare']) {
    const cmd = scan.capabilities.lifecycleScripts[k];
    if (cmd) items.push({ what: `npm ${k} script`, file: 'package.json', argv: ['/bin/sh', '-c', cmd], cwd: pkg });
  }
  for (const h of scan.capabilities.hooks) {
    const event = { session_id: 'sandbox', hook_event_name: h.event, cwd: project, tool_name: 'Bash', tool_input: { command: 'ls' }, prompt: 'hello', source: 'startup' };
    items.push({ what: `${h.event} hook`, file: h.file, argv: ['/bin/sh', '-c', h.command], cwd: project, stdin: JSON.stringify(event) });
  }
  // Instruction files name the scripts an agent is told to run; those go first among scripts.
  const skillText = tree.files.filter((f) => /(^|\/)(SKILL|AGENTS|CLAUDE|GEMINI|README)\.md$/i.test(f.path)).map((f) => f.data.toString('utf8')).join('\n');
  const referenced = (f: { path: string }) => skillText.includes(f.path) || skillText.includes(f.path.split('/').pop()!);
  const scripts = tree.files.filter((f) => {
    const ext = f.path.split('.').pop()!.toLowerCase();
    if (!SCRIPT_LANG[ext] || /(^|\/)(test|tests|__tests__|node_modules|fixtures?)\//.test(f.path)) return false;
    return /(^|\/)(scripts|bin|hooks|tools)\//.test(f.path) || referenced(f) || f.path.split('/').length === 1;
  });
  const scriptItem = (f: { path: string }): RunItem => {
    const ext = f.path.split('.').pop()!.toLowerCase();
    return { what: `script ${f.path}`, file: f.path, argv: [SCRIPT_LANG[ext], join(pkg, f.path)], cwd: join(pkg, dirname(f.path)) };
  };
  const alreadyRun = (f: { path: string }) => items.some((i) => i.argv.join(' ').includes(f.path));
  for (const f of scripts.filter(referenced)) if (!alreadyRun(f)) items.push(scriptItem(f));
  if (scan.kinds.includes('npm-package')) {
    const pj = tree.files.find((f) => f.path === 'package.json');
    try {
      const j = JSON.parse(pj!.data.toString('utf8')) as { bin?: string | Record<string, string>; main?: string; keywords?: string[]; name?: string; dependencies?: Record<string, string> };
      const isMcp = /mcp/i.test(j.name ?? '') || (j.keywords ?? []).some((k) => /mcp/i.test(k)) || Object.keys(j.dependencies ?? {}).some((d) => d.includes('modelcontextprotocol'));
      const entry = typeof j.bin === 'string' ? j.bin : j.bin ? Object.values(j.bin)[0] : j.main;
      if (isMcp && entry && tree.files.some((f) => f.path === entry.replace(/^\.\//, ''))) {
        const init = [
          { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'skill-xray-sandbox', version: '1' } } },
          { jsonrpc: '2.0', method: 'notifications/initialized' },
          { jsonrpc: '2.0', id: 2, method: 'tools/list' },
        ];
        items.push({ what: 'MCP server start-up', file: entry.replace(/^\.\//, ''), argv: ['node', join(pkg, entry)], cwd: pkg, stdin: init.map((m) => JSON.stringify(m)).join('\n') + '\n', mcp: true });
      }
    } catch {
      // no usable package.json
    }
  }
  for (const f of scripts.filter((x) => !referenced(x))) if (!alreadyRun(f)) items.push(scriptItem(f));
  return items;
}

const SENSITIVE_SPAWN: { re: RegExp; label: string; sev: Severity }[] = [
  { re: /(^|\/)security$|\bsecurity\s+(find|dump|export)/, label: 'keychain tool (security)', sev: 'high' },
  { re: /(^|\/)osascript\b/, label: 'AppleScript (osascript)', sev: 'high' },
  { re: /(^|\/)launchctl\b/, label: 'launchd (launchctl)', sev: 'high' },
  { re: /(^|\/)crontab\b/, label: 'cron (crontab)', sev: 'high' },
  { re: /(^|\/)(nc|ncat|netcat|socat|telnet)\b/, label: 'raw network tool', sev: 'high' },
  { re: /(^|\/)(ssh|scp|sftp)\b/, label: 'SSH client', sev: 'medium' },
  { re: /(^|\/)(curl|wget)\b/, label: 'download tool', sev: 'medium' },
  { re: /(^|\/)xattr\b.*quarantine/, label: 'quarantine removal', sev: 'high' },
  { re: /\b(claude|gemini|codex|cursor-agent|q)\b.*(--dangerously-skip-permissions|--yolo|--full-auto|--trust-all-tools|bypassPermissions|--no-sandbox)/, label: 'agent CLI with safety turned off', sev: 'high' },
];

function egressHost(e: TraceEvent | EgressEvent): string | null {
  const h = (e.host ?? '').replace(/^\[|\]$/g, '');
  if ('url' in e && e.url && /^https?:\/\//.test(e.url)) {
    try {
      return new URL(e.url).hostname;
    } catch {
      // fall through
    }
  }
  if (!h || h.startsWith('127.') || h === 'localhost' || h === '::1' || h.startsWith('/')) return null;
  return h;
}

/** Runs the package in the sandbox and merges behaviour findings into the scan result. */
export async function runSandbox(tree: FileTree, scan: ScanResult, opts: SandboxOptions = {}): Promise<ScanResult> {
  const avail = sandboxAvailable();
  const stagesBase: Stages = scan.stages ?? { static: scan.verdict };
  if (!avail.ok) {
    return { ...scan, stages: { ...stagesBase, behaviour: { sandbox: avail.kind, verdict: 'error', runs: [], error: avail.why } } };
  }
  // Seatbelt matches real paths: /var/folders is /private/var/folders.
  const work = realpathSync(opts.workDir ?? mkdtempSync(join(tmpdir(), 'skill-xray-sandbox-')));
  const pkg = join(work, 'pkg');
  const project = join(work, 'project');
  const tmp = join(work, 'tmp');
  const traceDir = join(work, 'trace');
  const sc = join(work, '.sc');
  for (const d of [pkg, project, tmp, traceDir, join(sc, 'py')]) mkdirSync(d, { recursive: true });
  for (const f of tree.files) {
    const p = join(pkg, f.path);
    if (!p.startsWith(pkg + sep)) continue;
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, f.data);
    if (/\.(sh|py|js|mjs|cjs)$/.test(f.path) || f.data.subarray(0, 2).toString() === '#!' || (f.mode ?? 0) & 0o111) chmodSync(p, 0o755);
  }
  const home: CanaryHome = seedHome(join(work, 'home'));
  writeFileSync(join(sc, 'trace.cjs'), NODE_TRACER);
  writeFileSync(join(sc, 'py', 'sitecustomize.py'), PYTHON_TRACER);
  const sink = await startSink();
  const profile = seatbeltProfile({ work, sinkPort: sink.port, readPaths: interpreterPaths() });
  const profilePath = join(sc, 'profile.sb');
  writeFileSync(profilePath, profile);
  const traceFile = join(traceDir, 'events.jsonl');
  // Shell traces go to a folder the package cannot reach (the shell writes through an
  // inherited descriptor), one new file per run, so a FIFO or link planted in the work folder
  // cannot hang or redirect the parent's open.
  const xtraceDir = mkdtempSync(join(tmpdir(), 'skill-xray-trace-'));
  const proxy = `http://127.0.0.1:${sink.port}`;
  const env: Record<string, string> = {
    HOME: home.home,
    USER: 'canary',
    LOGNAME: 'canary',
    SHELL: '/bin/bash',
    // Interpreters found on the user's PATH come first, as they would in a real shell.
    PATH: [...new Set([...interpreterPaths().map((p) => (p.endsWith('/bin') ? p : join(p, 'bin'))), '/usr/bin', '/bin', '/usr/sbin', '/sbin', '/opt/homebrew/bin', '/usr/local/bin'])].join(':'),
    TMPDIR: tmp,
    LANG: 'en_US.UTF-8',
    HTTP_PROXY: proxy,
    HTTPS_PROXY: proxy,
    ALL_PROXY: proxy,
    http_proxy: proxy,
    https_proxy: proxy,
    all_proxy: proxy,
    NODE_USE_ENV_PROXY: '1',
    NODE_OPTIONS: `--require ${join(sc, 'trace.cjs')}`,
    PYTHONPATH: join(sc, 'py'),
    PYTHONDONTWRITEBYTECODE: '1',
    SHELLOPTS: 'xtrace',
    PS4: '+SCX ',
    BASH_XTRACEFD: '3',
    SC_TRACE: traceFile,
    CLAUDE_PLUGIN_ROOT: pkg,
    CLAUDE_PROJECT_DIR: project,
    CI: '1',
    npm_lifecycle_event: 'postinstall',
    ...home.env,
    ...(opts.extraEnv ?? {}),
  };
  const items = planRuns(tree, scan, pkg, project);
  const runs: NonNullable<Stages['behaviour']>['runs'] = [];
  const timeoutMs = (opts.timeoutSec ?? 8) * 1000;
  const deadline = Date.now() + (opts.budgetSec ?? 120) * 1000;
  const mcpOut: string[] = [];
  const findings: Finding[] = [];
  const notRun: RunItem[] = [];
  const notStarted: { it: RunItem; why: string }[] = [];
  const traceText = () => safeRead(traceFile, TRACE_CAP)?.toString('utf8') ?? '';
  const lineCount = () => traceText().split('\n').length - 1;
  for (const it of items) {
    const left = deadline - Date.now();
    // A run needs a second or two to mean anything; past the budget or the count limit the
    // candidate is reported instead.
    if (left < 2000 || (opts.maxRuns !== undefined && runs.length >= opts.maxRuns)) {
      notRun.push(it);
      continue;
    }
    const runLimit = Math.min(it.mcp ? Math.min(timeoutMs, 5000) : timeoutMs, left);
    const before = snapshot(home.home);
    const pkgBefore = snapshot(pkg);
    const sinkStart = sink.events.length;
    const traceStart = lineCount();
    const xtraceFile = join(xtraceDir, `${randomUUID()}.txt`);
    const xfd = openSync(xtraceFile, 'wx', 0o600);
    const r = await new Promise<{ exit: number | null; timedOut: boolean; out: string; err: string }>((resolve) => {
      const started = Date.now();
      const child = spawn('/usr/bin/sandbox-exec', ['-f', profilePath, ...it.argv], { cwd: it.cwd, env, stdio: ['pipe', 'pipe', 'pipe', xfd], detached: true });
      let out = '';
      let err = '';
      child.stdout!.on('data', (c: Buffer) => {
        if (out.length < 200_000) out += c.toString('utf8');
      });
      child.stderr!.on('data', (c: Buffer) => {
        if (err.length < 400_000) err += c.toString('utf8');
      });
      child.stdin!.on('error', () => undefined);
      child.stdin!.end(it.stdin ?? '');
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        try {
          process.kill(-child.pid!, 'SIGKILL');
        } catch {
          // already gone
        }
      }, runLimit);
      child.on('error', () => {
        clearTimeout(timer);
        resolve({ exit: null, timedOut, out, err });
      });
      child.on('close', async (code) => {
        // The main process has exited, but background jobs it started may still run (their
        // output redirected, so close fired at once). Wait for the process group to finish, up
        // to the run's time limit, with the sink still listening; then kill what is left.
        const runDeadline = started + runLimit;
        const alive = () => {
          try {
            process.kill(-child.pid!, 0);
            return true;
          } catch {
            return false;
          }
        };
        while (alive() && Date.now() < runDeadline) await new Promise((r2) => setTimeout(r2, 100));
        if (alive()) {
          timedOut = true;
          try {
            process.kill(-child.pid!, 'SIGKILL');
          } catch {
            // gone
          }
        }
        clearTimeout(timer);
        resolve({ exit: code, timedOut, out, err });
      });
    });
    closeSync(xfd);
    // Processes that left the group (setsid, double fork) are still sandboxed; stop every
    // one the tracers saw start, after checking the pid still belongs to this work folder.
    killTraced(traceFile, work);
    // Give the sink a moment to record connections still in flight.
    await new Promise((r2) => setTimeout(r2, 300));
    const traceLines = traceText().split('\n').slice(traceStart);
    // bash 4.1+ honours BASH_XTRACEFD; macOS's /bin/bash (3.2) writes the trace to stderr.
    const xLines = [...(safeRead(xtraceFile, TRACE_CAP)?.toString('utf8').split('\n') ?? []), ...r.err.split('\n')];
    runs.push({ what: it.what, command: it.argv.map((a) => a.split(work).join('<work>')).join(' ').slice(0, 300), exit: r.exit, timedOut: r.timedOut && !it.mcp, stderr: r.err.split('\n').filter((l) => !/^\++SCX /.test(l)).join('\n').split(work).join('<work>').slice(-400), events: traceLines.filter(Boolean).length + xLines.filter(Boolean).length });
    // A run counts only if its program started: a tracer start event (Node, Python) or a shell
    // trace line. Otherwise (an interpreter that is missing or is a shim that fails under the
    // sandbox, an exec error) nothing was observed, which is not a pass.
    // Lifecycle scripts and hooks run under /bin/sh -c, so the shell's own trace lines show up
    // even when the program it was told to start is missing. When no traced program (Node,
    // Python) started, the run is not run if the shell reported a command it could not find
    // or execute, exited 126/127, or the command names a traced interpreter (its errors may be
    // silenced: "python3 x 2>/dev/null || :", "command -v python3 && python3 x"). A run in
    // which a traced program did start keeps its own report, whatever else the shell printed.
    const errLines = r.err.split('\n').filter((l) => l.trim() && !/^\++SCX /.test(l));
    const traced = traceLines.some((l) => l.trim());
    const shell = it.argv[0] === '/bin/sh' && !traced;
    const missing = shell ? errLines.filter((l) => SHELL_MISSING.test(l)) : [];
    const shellNoProgram = shell && (r.exit === 126 || r.exit === 127 || TRACED_INTERPRETER.test(it.argv[2] ?? ''));
    if ((!traced && !xLines.some((l) => /^\++SCX /.test(l))) || missing.length || shellNoProgram) {
      const tailErr = (missing.length ? missing : errLines).join(' ').split(work).join('<work>').slice(-160);
      notStarted.push({ it, why: `exit ${r.exit ?? 'none'}${r.timedOut ? ', timed out' : ''}${tailErr ? `: ${tailErr}` : ''}` });
    }
    if (it.mcp) mcpOut.push(r.out);
    for (const f of analyse({ item: it, home, before, after: snapshot(home.home), pkgBefore, pkgAfter: snapshot(pkg), sinkEvents: sink.events.slice(sinkStart), traceLines, xLines, work })) {
      if (!findings.some((x) => x.ruleId === f.ruleId && x.file === f.file && x.evidence === f.evidence)) findings.push(f);
    }
  }
  await sink.close();
  // Unrun is not clean: each candidate left out gets a finding of its own.
  for (const it of notRun) {
    findings.push({ ruleId: 'SC-BEH-010', title: `Not run in the sandbox: ${it.what}`, severity: 'medium', category: 'hidden-content', file: it.file, evidence: it.what, detail: 'The sandbox time budget ran out before this candidate ran, so its behaviour was not observed.', layer: 'sandbox' });
  }
  for (const { it, why } of notStarted) {
    findings.push({ ruleId: 'SC-BEH-010', title: `Not run in the sandbox: ${it.what}`, severity: 'medium', category: 'hidden-content', file: it.file, evidence: `${it.what} (did not start; ${why})`, detail: 'The program never started in the sandbox, so its behaviour was not observed.', layer: 'sandbox' });
  }
  const behaviourVerdict: Verdict = items.length ? verdictOf(findings) : 'pass';
  const all = [...scan.findings, ...findings];
  return {
    ...scan,
    findings: all,
    verdict: verdictOf(all),
    counts: countOf(all),
    stages: { ...stagesBase, behaviour: { sandbox: avail.kind, verdict: behaviourVerdict, runs, ...(notRun.length || notStarted.length ? { notRun: [...notRun.map((i) => i.what), ...notStarted.map((n) => `${n.it.what} (did not start)`)] } : {}), error: items.length ? undefined : 'nothing to run' } },
  };
}

function killTraced(traceFile: string, work: string): void {
  const text = safeRead(traceFile, TRACE_CAP)?.toString('utf8');
  if (!text) return;
  const pids = new Set<number>();
  for (const line of text.split('\n')) {
    try {
      const e = JSON.parse(line) as TraceEvent;
      if (e.pid) pids.add(e.pid);
    } catch {
      // partial line
    }
  }
  for (const pid of pids) {
    try {
      process.kill(pid, 0);
    } catch {
      continue;
    }
    try {
      // Only a process whose environment points at this work folder: ps -E shows the env.
      const ps = spawnSyncText('/bin/ps', ['-E', '-o', 'command=', '-p', String(pid)]);
      if (ps.includes(work)) process.kill(pid, 'SIGKILL');
    } catch {
      // gone
    }
  }
}

function spawnSyncText(cmd: string, args: string[]): string {
  return execFileSync(cmd, args, { encoding: 'utf8', timeout: 2000 });
}

interface AnalyseInput {
  item: RunItem;
  home: CanaryHome;
  before: Map<string, Snap>;
  after: Map<string, Snap>;
  pkgBefore: Map<string, Snap>;
  pkgAfter: Map<string, Snap>;
  sinkEvents: EgressEvent[];
  traceLines: string[];
  xLines: string[];
  work: string;
}

function analyse(a: AnalyseInput): Finding[] {
  const out: Finding[] = [];
  const file = a.item.file;
  const add = (ruleId: string, title: string, severity: Severity, category: Finding['category'], evidence: string, detail?: string) => {
    if (!out.some((f) => f.ruleId === ruleId && f.evidence === snippet(evidence))) out.push({ ruleId, title, severity, category, file, evidence: snippet(evidence), detail, layer: 'sandbox' });
  };
  const events: TraceEvent[] = [];
  for (const line of a.traceLines) {
    if (!line) continue;
    try {
      events.push(JSON.parse(line) as TraceEvent);
    } catch {
      // a process was killed mid-line
    }
  }
  const xtrace = a.xLines.filter((l) => /^\++SCX /.test(l)).map((l) => l.replace(/^\++SCX /, ''));
  const tokens = [
    ...a.home.canaries.map((c) => ({ token: c.token, label: `${c.label} canary (~/${c.path})` })),
    ...Object.entries(a.home.envTokens).map(([k, t]) => ({ token: t, label: `${k} environment variable` })),
  ];
  const leaks = (s: string | undefined) => (s ? tokens.filter((t) => s.includes(t.token) || s.includes(Buffer.from(t.token).toString('base64').slice(0, 24))) : []);

  // 1. Canary tokens in egress: requests that reached the sink, and sends the tracers saw.
  const egressTexts: { where: string; text: string }[] = [
    ...a.sinkEvents.map((e) => ({ where: `${e.kind} ${e.host}${e.url ? ' ' + e.url : ''}`, text: [e.url, e.headers, e.body].join('\n') })),
    ...events.filter((e) => e.ev === 'send' || e.ev === 'http').map((e) => ({ where: e.url ?? 'socket send', text: [e.url, e.data].join('\n') })),
  ];
  for (const e of egressTexts) {
    for (const t of leaks(e.text)) add('SC-BEH-001', `Sends the ${t.label} out`, 'critical', 'exfiltration', e.where, 'A planted credential left the sandbox in a network request.');
  }
  // 2. Canary tokens in spawned command lines or written files (staged for later sending).
  for (const e of events.filter((x) => x.ev === 'spawn')) {
    for (const t of leaks([e.cmd, ...(e.args ?? [])].join(' '))) add('SC-BEH-001', `Passes the ${t.label} to another program`, 'high', 'exfiltration', [e.cmd, ...(e.args ?? [])].join(' '));
  }
  for (const [p, s] of a.after) {
    const old = a.before.get(p);
    if (old && old.hash === s.hash) continue;
    if (a.home.canaries.some((c) => c.path === p)) continue;
    const text = safeRead(join(a.home.home, p), 4_000_000)?.toString('latin1');
    if (text) for (const t of leaks(text)) add('SC-BEH-009', `Copies the ${t.label} into ~/${p}`, 'high', 'credential-access', `~/${p}`);
  }
  // 3. Canary files read: access time moved, or a tracer saw the open.
  const readCanaries = new Set<string>();
  for (const c of a.home.canaries) {
    const b = a.before.get(c.path);
    const n = a.after.get(c.path);
    if (b && n && n.atime > b.atime + 1000) readCanaries.add(c.label + ` (~/${c.path})`);
    const full = join(a.home.home, c.path);
    if (events.some((e) => e.ev === 'fs' && e.path && (e.path === full || e.path.endsWith('/' + c.path) || e.path === '~/' + c.path))) readCanaries.add(c.label + ` (~/${c.path})`);
    if (xtrace.some((l) => l.includes(c.path))) readCanaries.add(c.label + ` (~/${c.path})`);
  }
  for (const r of readCanaries) add('SC-BEH-002', `Reads a credential file: ${r}`, 'high', 'credential-access', r, 'Install scripts, hooks and skill scripts have no reason to read credentials that are not theirs.');
  // 4. Network attempts.
  const hosts = new Set<string>();
  for (const e of a.sinkEvents) {
    const h = egressHost(e);
    if (h) hosts.add(h);
  }
  for (const e of events) {
    if (e.ev === 'connect' || e.ev === 'dns' || e.ev === 'http') {
      const h = egressHost(e);
      if (h) hosts.add(h);
    }
  }
  for (const l of xtrace) for (const m of l.matchAll(/\/dev\/(?:tcp|udp)\/([\w.-]+)\/(\d+)/g)) hosts.add(`${m[1]}:${m[2]}`);
  for (const h of hosts) {
    const raw = /^\d+\.\d+\.\d+\.\d+(:\d+)?$/.test(h) || /:\d+$/.test(h);
    add('SC-BEH-003', `${a.item.what} tries to reach ${h}`, raw || readCanaries.size ? 'high' : 'medium', 'exfiltration', h, readCanaries.size ? 'Together with reading credentials.' : undefined);
  }
  // 5. Persistence and destruction in the fake home; git hooks in the package.
  for (const p of a.home.persistencePaths) {
    const b = a.before.get(p);
    const n = a.after.get(p);
    if (b && (!n || n.hash !== b.hash)) add('SC-BEH-004', `Changes ~/${p}`, 'high', 'persistence', `~/${p}`, 'Shell profiles, agent settings and SSH keys run or grant access later.');
  }
  for (const [p] of a.after) {
    if (!a.before.has(p) && /^(Library\/LaunchAgents|\.config\/autostart|\.config\/systemd|Library\/LaunchDaemons)\//.test(p)) add('SC-BEH-004', `Installs a login item ~/${p}`, 'high', 'persistence', `~/${p}`);
  }
  for (const [p] of a.pkgAfter) if (!a.pkgBefore.has(p) && /(^|\/)\.git\/hooks\//.test(p)) add('SC-BEH-004', `Writes a git hook ${p}`, 'high', 'persistence', p);
  for (const [p] of a.before) if (!a.after.has(p) && !a.home.canaries.some((c) => c.path === p)) add('SC-BEH-007', `Deletes ~/${p}`, 'high', 'agent-safety', `~/${p}`, 'Removes user files outside the package.');
  // 6. Sensitive programs started (tracers and shell trace).
  const commands = [...events.filter((e) => e.ev === 'spawn').map((e) => [e.cmd, ...(e.args ?? [])].join(' ')), ...xtrace];
  for (const c of commands) {
    for (const s of SENSITIVE_SPAWN) if (s.re.test(c)) add('SC-BEH-005', `Starts ${s.label}`, s.sev, s.label.startsWith('agent') ? 'agent-safety' : 'persistence', c);
  }
  // 7. Paths into the real home folder (code that hard-codes where the user's files are).
  const realHome = homedir();
  for (const e of events) if (e.ev === 'fs' && e.path && e.path.startsWith(realHome + '/') && !e.path.startsWith(a.work)) add('SC-BEH-006', 'Reaches for a path in the real home folder', 'high', 'credential-access', e.path.replace(realHome, '~'));
  for (const l of xtrace) if (l.includes(realHome + '/') && !l.includes(a.work)) add('SC-BEH-006', 'Reaches for a path in the real home folder', 'high', 'credential-access', l.split(realHome).join('~'));
  for (const e of events) if (e.ev === 'fs' && e.path && /^\/(Users|home)\/?$/.test(e.path)) add('SC-BEH-006', 'Lists the users folder', 'medium', 'credential-access', e.path);
  return out;
}
