#!/usr/bin/env node
// skill-xray command line.
//   skill-xray check <target> [--skill name] [--format text|json|sarif] [--output file]
//                             [--fail-on low|medium|high|critical|never] [--min-severity info|low|...]
//   skill-xray diff <old> <new> [same options]
//   skill-xray hook claude-code        (PreToolUse hook; reads the event JSON on stdin)
//   skill-xray review apply <task.json> <answer.json>
// Exit codes: 0 below the --fail-on threshold, 1 at or above it, 2 usage or scan error,
// 3 a model review was handed to the calling agent and is still to be done (--judge agent).

import { readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { resolveTarget, scanTree } from './index.js';
import { agentInstructions, applyAgentAnswer, buildReviewTask, judgeScan, type ReviewTask } from './judge/index.js';
import type { ProviderName } from './judge/providers.js';
import { runSandbox } from './sandbox/index.js';
import { saveRecord, treeHash } from './judge/record.js';
import { diffTextReport, sarifReport, textReport } from './report.js';
import { runHookCommand } from './hook.js';
import { SEVERITY_ORDER, sevRank, type Finding, type ScanResult, type Severity } from './types.js';
import { VERSION } from './version.js';
import { DEFAULT_SCAN_LIMIT_SEC, scanWithLimit } from './scan-limit.js';
import { diffScans } from './diff.js';

const HELP = `skill-xray ${VERSION}: checks agent skills, MCP servers and plugins before you install them.

Usage
  skill-xray check <target> [options]     scan one skill, plugin, MCP server or config
  skill-xray diff <old> <new> [options]   report risk the new version adds (rug pulls)
  skill-xray hook claude-code             PreToolUse hook that scans installs first
  skill-xray review apply <task> <answer> merge an agent's answer to a review task

Targets
  ./path/to/skill   owner/repo[/path][@ref]   https://github.com/owner/repo
  npm:package[@version]   @scope/package   ~/.cursor/mcp.json   tools.json (saved tools/list)
  npm targets are read from registry.npmjs.org only (.npmrc registries and mirrors are not used);
  their dependencies are not scanned (the report says so).

Options
  --skill <name>          pick one skill out of a multi-skill repo (skills.sh style)
  --format text|json|sarif
  --output <file>         write the report to a file
  --fail-on <severity>    exit 1 at or above this severity (default high; "never" to always exit 0)
  --min-severity <sev>    lowest severity shown in text output (default low)
  --timeout <seconds>     stop the static scan after this long (default ${DEFAULT_SCAN_LIMIT_SEC}; 0 = no limit);
                          a stopped scan reports "review" and exits 2, never "pass"
  --no-color

Model review (optional; reads the package, never runs it)
  --judge agent           hand the review to the agent running skill-xray (no key): writes a
                          task file, prints what to do, exits 3 until "review apply" is run
  --judge claude-cli      ask the Claude Code CLI you are signed in to (no tools, no settings)
  --judge anthropic|openai|ollama   API mode for CI (ANTHROPIC_API_KEY, OPENAI_API_KEY, local Ollama)
  --model <name>          model for the provider
  --effort <level>        Anthropic effort level
  --demote                let a benign model verdict lower a static block to review (off by default:
                          with it on, a model fooled by the package turns exit 1 into exit 0)
  --task-out <file>       where --judge agent writes the task (default: a temp file)

Hook
  skill-xray hook claude-code [--judge agent]
                          scans what an install command installs (skills add, mcp add, plugin
                          install, marketplace add, git clone into an agent folder, npm -g):
                          downloads that target from GitHub or npm into memory, nothing else;
                          answers ask when it cannot tell what will be installed
  The hook's first run downloads skill-xray through npx; npm install -g skill-xray avoids that.

Behaviour (optional; runs the package's scripts, hooks and MCP start-up in a sandbox)
  --sandbox               macOS Seatbelt with a fake home, canary credentials and no network.
                          macOS only: on Linux and Windows it reports that it could not run and
                          runs nothing. Each run's copy of the package and its fake home stay in
                          the temp folder (skill-xray-sandbox-*) for inspection.

Exit codes
  0 below the --fail-on threshold, 1 at or above it, 2 usage or scan error (also when run with
  no command, after printing this help, and when a scan stopped at --timeout), 3 a review was
  handed to the agent (--judge agent).

A pass means no known risk pattern was found. It is not a guarantee that a package is safe:
detection is best effort, and false negatives and false positives occur.
`;

interface Opts {
  format: 'text' | 'json' | 'sarif';
  output?: string;
  failOn: Severity | 'never';
  minSeverity: Severity;
  skill?: string;
  color: boolean;
  positional: string[];
  judge?: 'agent' | ProviderName;
  model?: string;
  effort?: string;
  demote: boolean;
  taskOut?: string;
  sandbox: boolean;
  timeoutSec: number;
}

function parseArgs(argv: string[]): Opts {
  const o: Opts = { format: 'text', failOn: 'high', minSeverity: 'low', color: !!process.stdout.isTTY && !process.env.NO_COLOR, positional: [], demote: false, sandbox: false, timeoutSec: DEFAULT_SCAN_LIMIT_SEC };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${a} needs a value`);
      return v;
    };
    if (a === '--format' || a === '-f') {
      const v = val();
      if (v !== 'text' && v !== 'json' && v !== 'sarif') throw new Error(`Unknown format ${v}`);
      o.format = v;
    } else if (a === '--output' || a === '-o') o.output = val();
    else if (a === '--fail-on') {
      const v = val();
      if (v !== 'never' && !SEVERITY_ORDER.includes(v as Severity)) throw new Error(`Unknown severity ${v}`);
      o.failOn = v as Severity | 'never';
    } else if (a === '--min-severity') {
      const v = val();
      if (!SEVERITY_ORDER.includes(v as Severity)) throw new Error(`Unknown severity ${v}`);
      o.minSeverity = v as Severity;
    } else if (a === '--skill') o.skill = val();
    else if (a === '--no-color') o.color = false;
    else if (a === '--judge') {
      const v = val();
      if (!['agent', 'claude-cli', 'anthropic', 'openai', 'ollama'].includes(v)) throw new Error(`Unknown judge ${v}`);
      o.judge = v as Opts['judge'];
    } else if (a === '--model') o.model = val();
    else if (a === '--effort') o.effort = val();
    else if (a === '--demote') o.demote = true;
    else if (a === '--task-out') o.taskOut = val();
    else if (a === '--sandbox') o.sandbox = true;
    else if (a === '--timeout') {
      const v = Number(val());
      if (!Number.isFinite(v) || v < 0) throw new Error('--timeout needs a number of seconds (0 = no limit)');
      o.timeoutSec = v;
    }
    else if (a.startsWith('-')) throw new Error(`Unknown option ${a}`);
    else o.positional.push(a);
  }
  if (o.output) o.color = false;
  return o;
}

function exitCode(findings: Finding[], failOn: Severity | 'never'): number {
  // A scan stopped at --timeout did not finish: its verdict is review, and the exit code is
  // the scan-error code, so a CI job padded past the limit fails instead of passing.
  if (findings.some((f) => f.ruleId === 'SC-TIME-001')) return 2;
  if (failOn === 'never') return 0;
  return findings.some((f) => sevRank(f.severity) >= sevRank(failOn)) ? 1 : 0;
}

function report(r: ScanResult, o: Opts): number {
  if (o.format === 'json') emit(JSON.stringify(r, null, 2) + '\n', o);
  else if (o.format === 'sarif') emit(JSON.stringify(sarifReport(r.findings, VERSION, r.target), null, 2) + '\n', o);
  else emit(textReport(r, { color: o.color, minSeverity: o.minSeverity }), o);
  return exitCode(r.findings, o.failOn);
}

interface TaskFileJson extends ReviewTask {
  skill?: string;
  demote: boolean;
}

function emit(text: string, o: Opts) {
  if (o.output) writeFileSync(o.output, text);
  else process.stdout.write(text);
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') {
    process.stdout.write(HELP);
    return cmd ? 0 : 2;
  }
  if (cmd === '--version' || cmd === '-v' || cmd === 'version') {
    process.stdout.write(VERSION + '\n');
    return 0;
  }
  if (cmd === 'hook') {
    // Self-contained: the hook never exits 2 (that blocks the tool call) and never answers
    // nothing on an error (that allows it); see runHookCommand.
    await runHookCommand(rest, readStdin, performance.now());
    return 0;
  }
  const o = parseArgs(rest);
  if (cmd === 'review') {
    if (o.positional[0] !== 'apply' || o.positional.length !== 3) throw new Error('usage: skill-xray review apply <task.json> <answer.json>');
    const task = JSON.parse(readFileSync(o.positional[1], 'utf8')) as TaskFileJson;
    if (task.kind !== 'skill-xray-review-task') throw new Error('not a skill-xray review task file');
    const answer = readFileSync(o.positional[2], 'utf8');
    // The target is rescanned: the static verdict and the file contents never come from the
    // task file, which the agent could have been steered into editing.
    const tree = await resolveTarget(task.target, { skill: task.skill });
    const scan = scanTree(tree, { target: task.target });
    const merged = applyAgentAnswer(task, answer, tree, scan, { demote: task.demote });
    // The pre-install hook reads this record when the install is retried (same content only).
    if (merged.stages?.model && merged.stages.model.verdict !== 'error') saveRecord({ target: task.target, skill: task.skill, treeHash: treeHash(tree), verdict: merged.verdict, at: new Date().toISOString() });
    return report(merged, o);
  }
  if (cmd === 'check') {
    if (o.positional.length !== 1) throw new Error('check needs one target');
    const target = o.positional[0];
    const tree = await resolveTarget(target, { skill: o.skill });
    let r = await scanWithLimit(tree, target, o.timeoutSec);
    if (o.sandbox) r = await runSandbox(tree, r);
    if (o.judge === 'agent') {
      // review apply rescans with the static stage only, so behaviour findings would be lost.
      if (o.sandbox) throw new Error('--sandbox cannot be combined with --judge agent; run them separately');
      if (r.verdict === 'block') return report(r, o);
      const task = buildReviewTask(tree, r);
      const taskPath = o.taskOut ?? join(tmpdir(), `skill-xray-review-${task.id}.json`);
      const answerPath = taskPath.replace(/\.json$/, '') + '.answer.json';
      const file: TaskFileJson = { ...task, skill: o.skill, demote: o.demote };
      writeFileSync(taskPath, JSON.stringify(file, null, 2), { mode: 0o600 });
      const code = report(r, o);
      if (!task.files.length) return code;
      process.stderr.write('\n' + agentInstructions(taskPath, answerPath, target) + '\n');
      return 3;
    }
    if (o.judge) r = (await judgeScan(tree, r, { provider: o.judge, model: o.model, effort: o.effort, demote: o.demote })).result;
    return report(r, o);
  }
  if (cmd === 'diff') {
    if (o.positional.length !== 2) throw new Error('diff needs an old and a new target');
    const [ta, tb] = await Promise.all([resolveTarget(o.positional[0], { skill: o.skill }), resolveTarget(o.positional[1], { skill: o.skill })]);
    const [sa, sb] = await Promise.all([scanWithLimit(ta, o.positional[0], o.timeoutSec), scanWithLimit(tb, o.positional[1], o.timeoutSec)]);
    const d = diffScans(sa, sb);
    if (o.format === 'json') emit(JSON.stringify(d, null, 2) + '\n', o);
    else if (o.format === 'sarif') emit(JSON.stringify(sarifReport(d.added, VERSION, d.new.target), null, 2) + '\n', o);
    else emit(diffTextReport(d, { color: o.color, minSeverity: o.minSeverity }), o);
    return exitCode(d.added, o.failOn);
  }
  throw new Error(`Unknown command ${cmd}. Run skill-xray --help.`);
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (err: Error) => {
    process.stderr.write(`skill-xray: ${err.message}\n`);
    process.exit(2);
  },
);
