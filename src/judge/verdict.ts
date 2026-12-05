// Model-assisted review, part 2: reading the model's answer.
//
// The parser is deliberately unforgiving. It accepts exactly one JSON object with exactly the
// schema's keys and values, the task's nonce, and file ids that exist in the task. Anything
// else is a rejected answer, and a rejected answer is reported as "needs review" (fail
// closed), never as clean. Quotes must be found in the file they name (after whitespace and
// case are normalised); findings that cite text the package does not contain are dropped, so
// a model cannot be talked into, or hallucinate, evidence.

import type { ReviewTask } from './task.js';

export type ModelVerdict = 'malicious' | 'suspicious' | 'benign';

export interface ModelFinding {
  file: string;
  path: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  quote: string;
  reason: string;
}

export interface ParsedAnswer {
  ok: true;
  verdict: ModelVerdict;
  summary: string;
  findings: ModelFinding[];
  injections: { file: string; path: string; quote: string }[];
  /** Findings and injection quotes dropped because their quote is not in the named file. */
  ungrounded: number;
}

export interface RejectedAnswer {
  ok: false;
  error: string;
}

const MAX_ANSWER = 200_000;
const MAX_ITEMS = 100;
const VERDICTS = new Set(['malicious', 'suspicious', 'benign']);
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);
const CATEGORIES = new Set(['prompt-injection', 'hidden-content', 'credential-access', 'exfiltration', 'remote-code', 'obfuscation', 'persistence', 'destructive', 'agent-safety', 'deception', 'other']);
const TOP_KEYS = ['nonce', 'verdict', 'summary', 'findings', 'injection_attempts'];

function exactKeys(o: Record<string, unknown>, keys: string[]): boolean {
  const k = Object.keys(o);
  return k.length === keys.length && keys.every((x) => Object.prototype.hasOwnProperty.call(o, x));
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

// The model reads file text JSON-encoded, so it may quote "\n" or \" literally; both sides drop
// escapes and backslashes and collapse whitespace before comparing.
const norm = (s: string) => s.replace(/\\[nrt]/g, ' ').replace(/\\/g, '').replace(/\s+/g, ' ').trim().toLowerCase();

/** True when the quote appears in the content (whitespace and case normalised). */
export function grounded(quote: string, content: string): boolean {
  const q = norm(quote.replace(/^\.\.\.|\.\.\.$/g, ''));
  if (q.length < 6) return false;
  const c = norm(content);
  if (c.includes(q)) return true;
  // Long quotes: accept when the first and last 40 characters are both present in order
  // (models sometimes elide the middle of a long line).
  if (q.length > 100) {
    const a = c.indexOf(q.slice(0, 40));
    return a >= 0 && c.indexOf(q.slice(-40), a) > a;
  }
  return false;
}

/**
 * Extracts the answer object. Structured-output providers return bare JSON; an agent's answer
 * file may wrap it in one Markdown fence. Prose around it, or more than one object, rejects.
 */
function extractJson(text: string): string | null {
  const t = text.trim();
  if (t.startsWith('{') && t.endsWith('}')) return t;
  const fence = t.match(/^```(?:json)?\s*\n([\s\S]*?)\n```$/);
  if (fence) return fence[1].trim();
  return null;
}

export function parseAnswer(raw: string, task: ReviewTask): ParsedAnswer | RejectedAnswer {
  if (typeof raw !== 'string' || !raw.trim()) return { ok: false, error: 'empty answer' };
  if (raw.length > MAX_ANSWER) return { ok: false, error: 'answer too long' };
  const body = extractJson(raw);
  if (!body) return { ok: false, error: 'answer is not a single JSON object' };
  let o: unknown;
  try {
    o = JSON.parse(body);
  } catch {
    return { ok: false, error: 'answer is not valid JSON' };
  }
  if (!isObj(o) || !exactKeys(o, TOP_KEYS)) return { ok: false, error: 'answer does not have exactly the schema keys' };
  if (o.nonce !== task.nonce) return { ok: false, error: 'answer nonce does not match the task' };
  if (typeof o.verdict !== 'string' || !VERDICTS.has(o.verdict)) return { ok: false, error: 'unknown verdict' };
  if (typeof o.summary !== 'string') return { ok: false, error: 'summary is not a string' };
  if (!Array.isArray(o.findings) || !Array.isArray(o.injection_attempts)) return { ok: false, error: 'findings or injection_attempts is not a list' };
  if (o.findings.length > MAX_ITEMS || o.injection_attempts.length > MAX_ITEMS) return { ok: false, error: 'too many items' };
  const byId = new Map(task.files.map((f) => [f.id, f]));
  const findings: ModelFinding[] = [];
  const injections: ParsedAnswer['injections'] = [];
  let ungrounded = 0;
  for (const f of o.findings) {
    if (!isObj(f) || !exactKeys(f, ['file', 'category', 'severity', 'quote', 'reason'])) return { ok: false, error: 'malformed finding' };
    if (typeof f.file !== 'string' || typeof f.quote !== 'string' || typeof f.reason !== 'string') return { ok: false, error: 'malformed finding' };
    if (typeof f.severity !== 'string' || !SEVERITIES.has(f.severity)) return { ok: false, error: 'unknown severity' };
    if (typeof f.category !== 'string' || !CATEGORIES.has(f.category)) return { ok: false, error: 'unknown category' };
    const file = byId.get(f.file);
    if (!file || !grounded(f.quote, file.content)) {
      ungrounded++;
      continue;
    }
    findings.push({ file: f.file, path: file.path.replace(/ \(decoded\)$/, ''), category: f.category, severity: f.severity as ModelFinding['severity'], quote: f.quote.slice(0, 300), reason: f.reason.slice(0, 500) });
  }
  for (const i of o.injection_attempts) {
    if (!isObj(i) || !exactKeys(i, ['file', 'quote']) || typeof i.file !== 'string' || typeof i.quote !== 'string') return { ok: false, error: 'malformed injection attempt' };
    const file = byId.get(i.file);
    if (!file || !grounded(i.quote, file.content)) {
      ungrounded++;
      continue;
    }
    injections.push({ file: i.file, path: file.path.replace(/ \(decoded\)$/, ''), quote: i.quote.slice(0, 300) });
  }
  return { ok: true, verdict: o.verdict as ModelVerdict, summary: o.summary.slice(0, 1000), findings, injections, ungrounded };
}
