// Model-assisted review, part 4: where the answer comes from.
//
// - claude-cli: the Claude Code CLI the user already runs (`claude -p`), with every tool,
//   MCP server, setting file and session store turned off, so the reviewing model can read
//   and answer but not act. Uses the user's existing sign-in: no extra API key.
// - anthropic: the Messages API with structured outputs (ANTHROPIC_API_KEY).
// - openai: Chat Completions with a strict JSON schema (OPENAI_API_KEY; OPENAI_BASE_URL for
//   compatible servers).
// - ollama: a local model through Ollama's /api/chat with the schema as `format`.
// The agent hand-off (no process, no key) lives in src/judge/index.ts.
//
// HTTP calls use fetch directly rather than the vendor SDKs: skill-xray has no runtime
// dependencies (a scanner that pulls in third-party packages adds the supply-chain risk it
// exists to catch), and it speaks to three providers.

import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmdirSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import type { ReviewTask } from './task.js';

export type ProviderName = 'claude-cli' | 'anthropic' | 'openai' | 'ollama';

export interface ProviderOptions {
  provider: ProviderName;
  model?: string;
  /** Anthropic effort level; provider default when unset. */
  effort?: string;
  timeoutMs?: number;
  /** For tests: replaces the network call or process. */
  fetchImpl?: typeof fetch;
  claudeBin?: string;
}

export interface ProviderReply {
  text: string;
  model?: string;
}

export const DEFAULT_MODELS: Partial<Record<ProviderName, string>> = {
  // The model the published results were measured with.
  anthropic: 'claude-sonnet-5-5',
  'claude-cli': 'sonnet',
};

export async function askModel(task: ReviewTask, o: ProviderOptions): Promise<ProviderReply> {
  const timeoutMs = o.timeoutMs ?? 180_000;
  switch (o.provider) {
    case 'anthropic':
      return anthropic(task, o, timeoutMs);
    case 'openai':
      return openai(task, o, timeoutMs);
    case 'ollama':
      return ollama(task, o, timeoutMs);
    case 'claude-cli':
      return claudeCli(task, o, timeoutMs);
    default:
      throw new Error(`unknown provider ${String(o.provider)}`);
  }
}

async function postJson(url: string, headers: Record<string, string>, body: unknown, timeoutMs: number, f: typeof fetch): Promise<Record<string, unknown>> {
  const res = await f(url, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs) });
  const text = await res.text();
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error(`${new URL(url).host} answered ${res.status} with non-JSON`);
  }
  if (!res.ok) {
    const msg = (json.error as { message?: string } | undefined)?.message ?? (typeof json.error === 'string' ? json.error : '');
    throw new Error(`${new URL(url).host} answered ${res.status}${msg ? ': ' + String(msg).slice(0, 200) : ''}`);
  }
  return json;
}

async function anthropic(task: ReviewTask, o: ProviderOptions, timeoutMs: number): Promise<ProviderReply> {
  const key = process.env.ANTHROPIC_API_KEY;
  if (!key) throw new Error('ANTHROPIC_API_KEY is not set');
  const model = o.model ?? DEFAULT_MODELS.anthropic!;
  const base = (process.env.ANTHROPIC_BASE_URL ?? 'https://api.anthropic.com').replace(/\/$/, '');
  const outputConfig: Record<string, unknown> = { format: { type: 'json_schema', schema: task.schema } };
  if (o.effort) outputConfig.effort = o.effort;
  const body: Record<string, unknown> = {
    model,
    max_tokens: 16000,
    system: task.system,
    messages: [{ role: 'user', content: task.prompt }],
    output_config: outputConfig,
  };
  const headers: Record<string, string> = { 'x-api-key': key, 'anthropic-version': '2026-10-21' };
  // Current Opus, Sonnet and Fable models may decline security content; server-side fallback
  // lets the API retry on a model that answers instead of returning a refusal.
  if (/^claude-(opus-5|sonnet-5-5|fable-5)/.test(model)) {
    body.fallbacks = 'default';
    headers['anthropic-beta'] = 'server-side-fallback-2026-07-01';
  }
  const json = await postJson(`${base}/v1/messages`, headers, body, timeoutMs, o.fetchImpl ?? fetch);
  if (json.stop_reason === 'refusal') {
    const cat = (json.stop_details as { category?: string } | null)?.category;
    throw new Error(`model declined the review${cat ? ` (${cat})` : ''}`);
  }
  if (json.stop_reason === 'max_tokens') throw new Error('model answer was cut off');
  const text = ((json.content as { type: string; text?: string }[]) ?? []).filter((b) => b.type === 'text').map((b) => b.text ?? '').join('');
  return { text, model: typeof json.model === 'string' ? json.model : model };
}

async function openai(task: ReviewTask, o: ProviderOptions, timeoutMs: number): Promise<ProviderReply> {
  const key = process.env.OPENAI_API_KEY;
  const base = (process.env.OPENAI_BASE_URL ?? 'https://api.openai.com/v1').replace(/\/$/, '');
  if (!key && !process.env.OPENAI_BASE_URL) throw new Error('OPENAI_API_KEY is not set');
  if (!o.model) throw new Error('the openai provider needs --model');
  const json = await postJson(
    `${base}/chat/completions`,
    key ? { authorization: `Bearer ${key}` } : {},
    {
      model: o.model,
      messages: [
        { role: 'system', content: task.system },
        { role: 'user', content: task.prompt },
      ],
      response_format: { type: 'json_schema', json_schema: { name: 'skill_xray_verdict', strict: true, schema: task.schema } },
    },
    timeoutMs,
    o.fetchImpl ?? fetch,
  );
  const msg = (json.choices as { message?: { content?: string; refusal?: string } }[] | undefined)?.[0]?.message;
  if (msg?.refusal) throw new Error('model declined the review');
  return { text: msg?.content ?? '', model: typeof json.model === 'string' ? json.model : o.model };
}

async function ollama(task: ReviewTask, o: ProviderOptions, timeoutMs: number): Promise<ProviderReply> {
  if (!o.model) throw new Error('the ollama provider needs --model (for example qwen3:8b)');
  const host = (process.env.OLLAMA_HOST ?? 'http://127.0.0.1:11434').replace(/\/$/, '');
  const json = await postJson(
    `${/^https?:\/\//.test(host) ? host : 'http://' + host}/api/chat`,
    {},
    {
      model: o.model,
      stream: false,
      format: task.schema,
      options: { temperature: 0 },
      messages: [
        { role: 'system', content: task.system },
        { role: 'user', content: task.prompt },
      ],
    },
    timeoutMs,
    o.fetchImpl ?? fetch,
  );
  return { text: (json.message as { content?: string } | undefined)?.content ?? '', model: o.model };
}

export interface ClaudeCommand {
  command: string;
  /** Arguments that come before claude's own (the JS entry when Node runs it). */
  prefix: string[];
}

export interface ClaudeLookup {
  platform?: NodeJS.Platform;
  env?: Record<string, string | undefined>;
  execPath?: string;
}

const isFile = (p: string) => {
  try {
    return existsSync(p) && statSync(p).isFile();
  } catch {
    return false;
  }
};

/**
 * The program to start for `claude`. On Windows, Node refuses to spawn a .cmd or .bat file
 * without a shell (EINVAL, since the April 2024 security release), and a shell would parse
 * the system prompt as command text. npm installs Claude Code as a claude.cmd shim, so the
 * shim is read the way it runs: it calls Node on a JS entry next to it, and so does this,
 * through process.execPath. A native claude.exe on PATH is preferred. Elsewhere `claude` is
 * spawned directly. SKILL_XRAY_CLAUDE_BIN (or `explicit`) may name claude itself, a .cmd shim
 * or the JS entry.
 */
export function resolveClaudeCommand(explicit?: string, o: ClaudeLookup = {}): ClaudeCommand {
  const platform = o.platform ?? process.platform;
  const env = o.env ?? process.env;
  const execPath = o.execPath ?? process.execPath;
  // Windows environment names are case-insensitive (Path, PATHEXT).
  const get = (k: string) => env[k] ?? Object.entries(env).find(([n]) => n.toUpperCase() === k)?.[1];
  const bin = explicit ?? get('SKILL_XRAY_CLAUDE_BIN');
  const fromShim = (cmd: string): ClaudeCommand => {
    const text = readFileSync(cmd, 'utf8');
    // npm's cmd-shim: "%dp0%\node_modules\...\cli.js" (older shims: "%~dp0\...").
    for (const m of text.matchAll(/"%~?dp0%?[\\/]?([^"%*]+?\.(?:c|m)?js|[^"%*]+?\.exe)"/gi)) {
      if (/(^|[\\/])node\.exe$/i.test(m[1])) continue;
      const target = join(dirname(cmd), ...m[1].split(/[\\/]/).filter(Boolean));
      if (!isFile(target)) continue;
      return /\.exe$/i.test(target) ? { command: target, prefix: [] } : { command: execPath, prefix: [target] };
    }
    throw new Error(`could not find the program ${cmd} starts; set SKILL_XRAY_CLAUDE_BIN to the full path of claude.exe or of Claude Code's cli.js`);
  };
  if (bin) {
    if (/\.(c|m)?js$/i.test(bin)) return { command: execPath, prefix: [bin] };
    if (/\.(cmd|bat)$/i.test(bin)) return fromShim(bin);
    return { command: bin, prefix: [] };
  }
  if (platform !== 'win32') return { command: 'claude', prefix: [] };
  const dirs = (get('PATH') ?? '').split(';').map((d) => d.trim().replace(/^"|"$/g, '')).filter(Boolean);
  const exts = (get('PATHEXT') ?? '.COM;.EXE;.BAT;.CMD').split(';').map((e) => e.toLowerCase()).filter(Boolean);
  for (const d of dirs) if (exts.includes('.exe') && isFile(join(d, 'claude.exe'))) return { command: join(d, 'claude.exe'), prefix: [] };
  for (const d of dirs) {
    for (const ext of ['.cmd', '.bat']) if (exts.includes(ext) && isFile(join(d, 'claude' + ext))) return fromShim(join(d, 'claude' + ext));
  }
  throw new Error('could not find claude.exe or an npm claude.cmd on PATH; set SKILL_XRAY_CLAUDE_BIN to the full path of claude.exe or of Claude Code\'s cli.js');
}

/**
 * Runs `claude -p` with no tools (--tools ""), no MCP servers (--strict-mcp-config with none
 * given), no settings files or hooks (--setting-sources ""), no saved session, and an empty
 * working folder, so nothing but the review task reaches the model and the model can do
 * nothing but answer. The prompt goes in on stdin, never on the command line.
 */
async function claudeCli(task: ReviewTask, o: ProviderOptions, timeoutMs: number): Promise<ProviderReply> {
  const model = o.model ?? DEFAULT_MODELS['claude-cli']!;
  const cwd = mkdtempSync(join(tmpdir(), 'skill-xray-review-'));
  const args = ['-p', '--tools', '', '--strict-mcp-config', '--setting-sources', '', '--no-session-persistence', '--output-format', 'json', '--model', model, '--system-prompt', task.system, '--json-schema', JSON.stringify(task.schema)];
  try {
    // Never a shell: the system prompt and schema are arguments, and a shell would parse them.
    const run = resolveClaudeCommand(o.claudeBin);
    const out = await new Promise<string>((resolve, reject) => {
      const child = spawn(run.command, [...run.prefix, ...args], { cwd, shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1' } });
      const chunks: Buffer[] = [];
      const errs: Buffer[] = [];
      let size = 0;
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error(`claude did not answer in ${Math.round(timeoutMs / 1000)} s`));
      }, timeoutMs);
      child.stdout.on('data', (c: Buffer) => {
        size += c.length;
        if (size < 4_000_000) chunks.push(c);
      });
      child.stderr.on('data', (c: Buffer) => errs.push(c));
      child.on('error', (e) => {
        clearTimeout(timer);
        reject(new Error(`could not start claude: ${e.message}`));
      });
      child.on('close', (code) => {
        clearTimeout(timer);
        if (code !== 0 && !chunks.length) reject(new Error(`claude exited ${code}: ${Buffer.concat(errs).toString('utf8').slice(0, 300)}`));
        else resolve(Buffer.concat(chunks).toString('utf8'));
      });
      child.stdin.end(task.prompt);
    });
    let json: { is_error?: boolean; result?: string; structured_output?: unknown; modelUsage?: Record<string, unknown>; stop_reason?: string };
    try {
      json = JSON.parse(out);
    } catch {
      throw new Error('claude printed something other than JSON');
    }
    if (json.is_error) throw new Error(`claude: ${String(json.result ?? 'error').slice(0, 200)}`);
    const used = Object.keys(json.modelUsage ?? {})[0] ?? model;
    if (json.structured_output !== undefined) return { text: JSON.stringify(json.structured_output), model: used };
    return { text: json.result ?? '', model: used };
  } finally {
    try {
      rmdirSync(cwd);
    } catch {
      // Not empty means something wrote there; leave it for inspection rather than delete.
    }
  }
}
