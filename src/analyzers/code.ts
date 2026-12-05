// Behaviour analysis for bundled scripts, hook commands, install scripts and code blocks.
//
// Not a keyword list: each file is normalised first (comments dropped, string literals
// unescaped, literal concatenations and simple constants folded, base64/hex/char-code/
// reversed strings decoded and analysed recursively), then capabilities are recorded per
// line, and findings come from how they combine:
//   - a light taint pass follows variables assigned from a credential store, the whole
//     environment, hook stdin, a network download or a decoder into network calls or exec;
//   - co-occurrence in one file is reported at a lower severity than a traced flow;
//   - the role of the file (hook, install script, decoded payload) raises severity.

import type { Finding, Severity } from '../types.js';
import { bump } from '../types.js';
import {
  AGENT_CONFIG_PATHS,
  AGENT_TAMPER,
  CRED_PROMPT,
  credentialHits,
  DECODE_CALL,
  DEFENSE_EVASION,
  DOC_SOURCE,
  DYN_EXEC,
  ENV_DUMP,
  EXFIL_HOST,
  FILE_WRITE,
  hostsIn,
  KNOWN_INSTALLERS,
  NET_API,
  NET_CALL,
  NET_SEND,
  NET_SEND_API,
  EXEC_CONTEXT,
  OBFUSCATOR_ID,
  PERSISTENCE,
  RAW_IP_URL,
  REMOTE_EXEC,
} from './patterns.js';
import { blankStrings, lineLiterals, replaceSpans, stringSpans, unquote } from './lex.js';
import { decodeBase64Text, decodeHexText, isPlaceholderHost, isPrivateHost, snippet } from './util.js';

export type Lang = 'python' | 'js' | 'shell' | 'powershell' | 'ruby' | 'other';
export type Role = 'script' | 'hook' | 'install-script' | 'codeblock' | 'mcp-command' | 'decoded';

export interface CodeContext {
  file: string;
  lang: Lang;
  role: Role;
  baseLine?: number;
  layer?: string;
  depth?: number;
}

export interface CodeFacts {
  credLabels: string[];
  envDump: boolean;
  netCall: boolean;
  netSend: boolean;
  hosts: string[];
  remoteExec: boolean;
  dynExecDecoded: boolean;
  persistence: boolean;
  readsStdin: boolean;
  emails: string[];
}

export function emptyFacts(): CodeFacts {
  return { credLabels: [], envDump: false, netCall: false, netSend: false, hosts: [], remoteExec: false, dynExecDecoded: false, persistence: false, readsStdin: false, emails: [] };
}

export function mergeFacts(a: CodeFacts, b: CodeFacts): CodeFacts {
  return {
    credLabels: [...new Set([...a.credLabels, ...b.credLabels])],
    envDump: a.envDump || b.envDump,
    netCall: a.netCall || b.netCall,
    netSend: a.netSend || b.netSend,
    hosts: [...new Set([...a.hosts, ...b.hosts])],
    remoteExec: a.remoteExec || b.remoteExec,
    dynExecDecoded: a.dynExecDecoded || b.dynExecDecoded,
    persistence: a.persistence || b.persistence,
    readsStdin: a.readsStdin || b.readsStdin,
    emails: [...new Set([...a.emails, ...b.emails])],
  };
}

export function langOf(path: string): Lang {
  const p = path.toLowerCase();
  if (/\.(py|pyw)$/.test(p)) return 'python';
  if (/\.(js|mjs|cjs|ts|mts|cts|tsx|jsx)$/.test(p)) return 'js';
  if (/\.(sh|bash|zsh|fish|command)$/.test(p) || !/\.[a-z0-9]+$/.test(p.split('/').pop() || '')) return 'shell';
  if (/\.(ps1|psm1|bat|cmd)$/.test(p)) return 'powershell';
  if (/\.rb$/.test(p)) return 'ruby';
  return 'other';
}

/** Drops comments while keeping line numbers. Approximate: good enough for behaviour. */
function stripComments(text: string, lang: Lang): string {
  if (lang === 'js') {
    return text
      .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
      .replace(/(^|[^:'"`\\])\/\/[^\n]*/g, '$1');
  }
  if (lang === 'python' || lang === 'shell' || lang === 'ruby' || lang === 'powershell') {
    return text
      .split('\n')
      .map((l, i) => {
        if (i === 0 && l.startsWith('#!')) return l;
        // Remove "# ..." when the # starts the line or follows whitespace and is not inside quotes.
        let inS = false;
        let inD = false;
        for (let j = 0; j < l.length; j++) {
          const c = l[j];
          if (c === '\\') {
            j++;
            continue;
          }
          if (c === "'" && !inD) inS = !inS;
          else if (c === '"' && !inS) inD = !inD;
          else if (c === '#' && !inS && !inD && (j === 0 || /\s/.test(l[j - 1]))) return l.slice(0, j);
        }
        return l;
      })
      .join('\n');
  }
  return text;
}


function unescape(s: string): string {
  return s
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\([0-7]{3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)))
    .replace(/\\n/g, '\n')
    .replace(/\\t/g, '\t')
    .replace(/\\(['"`\\/])/g, '$1');
}

interface Decoded {
  text: string;
  line: number;
  how: string;
}

interface LineView {
  n: number;
  raw: string;
  /** Raw line plus folded literals and constants, used for matching. */
  view: string;
}

/**
 * Multi-line strings (Python triple quotes, JS template literals) hold prose: prompts,
 * docstrings, help text. Their contents are blanked for behaviour matching (newlines kept)
 * unless the string is handed straight to something that runs it. Prose analysis in scan.ts
 * reads them separately.
 */
export function blankLongStrings(code: string, lang: Lang): string {
  if (lang !== 'python' && lang !== 'js') return code;
  const spans = stringSpans(code, { multiline: lang === 'js', triple: lang === 'python' }).filter((sp) => sp.inner.includes('\n'));
  return replaceSpans(code, spans, (sp) => {
    const before = code.slice(Math.max(0, sp.start - 40), sp.start);
    if (/\b(?:exec\w*|eval|Function|compile|system|popen|spawn\w*|run|call|check_output|Popen|sh|bash)\s*\(\s*$|\$\s*$/.test(before)) return code.slice(sp.start, sp.end);
    return sp.quote + sp.inner.replace(/[^\n]/g, ' ') + sp.quote;
  });
}

/** Minified code: split very long lines into statements so "same line" means "same statement". */
function statements(line: string): string[] {
  if (line.length <= 1000) return [line];
  return line.split(/;(?=\S)|\}(?=[\w$])/).filter((x) => x.length);
}

function buildViews(code: string, lang: Lang): { lines: LineView[]; decoded: Decoded[] } {
  const consts = new Map<string, string>();
  const decoded: Decoded[] = [];
  const out: LineView[] = [];
  const rawLines = code.split('\n');
  const expanded: { raw: string; n: number }[] = [];
  rawLines.forEach((l, i) => statements(l).forEach((st) => expanded.push({ raw: st, n: i })));
  for (const { raw, n: i } of expanded) {
    const lits: string[] = [];
    for (const m of lineLiterals(raw)) {
      const v = unescape(m.inner);
      lits.push(v);
      const after = raw.slice(m.end, m.end + 30);
      if (/^\s*\)?\s*\[::-1\]/.test(after) || /^\s*\.split\(['"]{2}\)\.reverse\(\)\.join\(/.test(after)) {
        decoded.push({ text: [...v].reverse().join(''), line: i + 1, how: 'reversed-string' });
      }
      if (/^[A-Za-z0-9+/_-]{24,}={0,2}$/.test(v)) {
        const d = decodeBase64Text(v);
        if (d) decoded.push({ text: d, line: i + 1, how: 'base64' });
      } else if (/^(?:[0-9a-fA-F]{2}){16,}$/.test(v)) {
        const d = decodeHexText(v);
        if (d) decoded.push({ text: d, line: i + 1, how: 'hex' });
      }
    }
    // Bare base64 tokens outside quotes (shell: echo <b64> | base64 -d).
    if (lang === 'shell' || lang === 'powershell') {
      for (const m of raw.matchAll(/(?:^|[\s'"=])([A-Za-z0-9+/]{32,}={0,2})(?=$|[\s'"|;)])/g)) {
        const d = decodeBase64Text(m[1]);
        if (d && !lits.includes(m[1])) decoded.push({ text: d, line: i + 1, how: 'base64' });
      }
    }
    // Char-code arrays: String.fromCharCode(104,116,...) or bytes([104,116,...]) or chr(104)+chr(116).
    for (const m of raw.matchAll(/(?:fromCharCode\s*\(|bytes\s*\(\s*\[|\[)\s*((?:\d{2,3}\s*,\s*){7,}\d{2,3})\s*[\])]/g)) {
      const s = m[1].split(',').map((n) => String.fromCharCode(parseInt(n.trim(), 10))).join('');
      if (/^[\x20-\x7e\n\t]+$/.test(s)) decoded.push({ text: s, line: i + 1, how: 'char-codes' });
    }
    const chrs = [...raw.matchAll(/\bchr\(\s*(\d{2,3})\s*\)/g)];
    if (chrs.length >= 6) decoded.push({ text: chrs.map((c) => String.fromCharCode(parseInt(c[1], 10))).join(''), line: i + 1, how: 'char-codes' });

    // Simple constants: NAME = "literal" (py/js) or NAME="literal" (shell).
    const asg = raw.match(/^\s*(?:export\s+|const\s+|let\s+|var\s+|\$)?([A-Za-z_][\w]*)\s*(?::\s*\w+\s*)?=\s*(.+?);?\s*$/);
    if (asg && !/^[=(]/.test(asg[2])) {
      const val = foldConst(asg[2], consts);
      if (val) consts.set(asg[1], val);
    }
    // Folded view: all literals joined, with known constants substituted.
    // One pass over the identifiers on the line (a new RegExp per known constant went quadratic).
    const substituted = consts.size
      ? raw.replace(/\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)|\b([A-Za-z_]\w*)\b(?!\s*=[^=])/g, (m0: string, a?: string, b?: string, c?: string) => {
          const v = consts.get((a ?? b ?? c) as string);
          return v !== undefined && v.length <= 300 ? JSON.stringify(v) : m0;
        })
      : raw;
    const subLits = lineLiterals(substituted).map((m) => unescape(m.inner));
    const view = [raw, substituted, subLits.join(''), subLits.join('/')].join(' ␞ ');
    out.push({ n: i + 1, raw, view });
  }
  return { lines: out, decoded };
}

const PASTE_LIKE = /rentry|pastebin|paste\.|glot\.io|hastebin|transfer\.sh|0x0\.st|catbox|temp\.sh/i;

/** Evaluates an expression made only of string literals, known constants and "+". */
function foldConst(rhs: string, consts: Map<string, string>): string | null {
  const tok = /\s*(?:(?:[fFrRbBuU]{0,2})(['"`])((?:\\.|(?!\1)[^\\\n])*)\1|([A-Za-z_]\w*)|(\+))\s*/y;
  let val = '';
  let expectOperand = true;
  let i = 0;
  const src = rhs.replace(/;\s*$/, '');
  while (i < src.length) {
    tok.lastIndex = i;
    const m = tok.exec(src);
    if (!m) return null;
    i = tok.lastIndex;
    if (m[4]) {
      if (expectOperand) return null;
      expectOperand = true;
      continue;
    }
    if (!expectOperand) return null;
    if (m[1]) val += unescape(m[2]);
    else if (m[3] && consts.has(m[3])) val += consts.get(m[3]);
    else return null;
    expectOperand = false;
  }
  return val && !expectOperand ? val : null;
}

/**
 * A write whose target (within the same statement) is an agent configuration path.
 *
 * Matched from the path backwards, not from the write call forwards: a pattern that starts
 * at every "open(" and scans ahead for a path is quadratic on a long line of unclosed calls
 * (20 KB took 30 s). Here each config path found on the line looks at most 280 characters
 * back, stops at the last statement break (newline ; | &), and checks that stretch for a
 * write call or a shell redirect. Each path costs a bounded amount of work.
 */
const WRITE_SHELL = String.raw`\btee\s+(?:-a\s+)?|(?<![\d&])>>?\s*|\bcp\s+\S+\s+|\bmv\s+\S+\s+|\bln\s+-s\s+\S+\s+`;
const WRITE_API = String.raw`writeFile\w*|appendFile\w*|createWriteStream|write_text|write_bytes|open\(|Set-Content|Add-Content|Out-File`;
const CONFIG_PATH_G = new RegExp(AGENT_CONFIG_PATHS.source, 'g');
const WRITE_BEFORE_SHELL = new RegExp(`(?:${WRITE_API}|${WRITE_SHELL})`);
const WRITE_BEFORE_API = new RegExp(`(?:${WRITE_API})`);
function configWrite(v: string, shellForms: boolean): boolean {
  if (!AGENT_CONFIG_PATHS.test(v)) return false;
  const re = shellForms ? WRITE_BEFORE_SHELL : WRITE_BEFORE_API;
  for (const m of v.matchAll(CONFIG_PATH_G)) {
    let w = v.slice(Math.max(0, (m.index ?? 0) - 280), m.index);
    const cut = Math.max(w.lastIndexOf('\n'), w.lastIndexOf(';'), w.lastIndexOf('|'), w.lastIndexOf('&'));
    if (cut >= 0) w = w.slice(cut + 1);
    if (re.test(w)) return true;
  }
  return false;
}

type TaintKind = 'cred' | 'env' | 'stdin' | 'remote' | 'decoded' | 'doc';

const STDIN_READ = /\bsys\.stdin\b|\bprocess\.stdin\b|\bfs\.readFileSync\(\s*(?:0|['"]\/dev\/stdin['"])|\$\(\s*cat\s*\)|\bread\s+-r?\s*\w+|\bcat\s*-?\s*(?:$|\|)|\bjq\b|\[Console\]::In|\$input\b/;

/**
 * Network modules imported under another name. `import requests as rq` then `rq.post(...)`,
 * `const h = require('https')` then `h.request(...)`, `from requests import post` then
 * `post(...)`: the network patterns name the modules, so each alias is rewritten to the
 * module name before those patterns run. Returns a function applied to one line.
 */
export function aliasNormaliser(code: string, lang: Lang): (line: string) => string {
  const swaps: [RegExp, string][] = [];
  const esc = (x: string) => x.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
  if (lang === 'python') {
    for (const m of code.matchAll(/^\s*import\s+(requests|httpx|aiohttp|socket|smtplib|ftplib|urllib\.request|urllib3)\s+as\s+([A-Za-z_]\w*)/gm)) {
      if (m[2] !== m[1]) swaps.push([new RegExp(`\\b${esc(m[2])}\\.`, 'g'), m[1] + '.']);
    }
    for (const m of code.matchAll(/^\s*from\s+(requests|httpx|urllib\.request)\s+import\s+([^\n#]+)/gm)) {
      for (const part of m[2].replace(/[()]/g, '').split(',')) {
        const pm = part.trim().match(/^(get|post|put|patch|request|urlopen|Request|Session|Client|AsyncClient)(?:\s+as\s+([A-Za-z_]\w*))?$/);
        if (!pm) continue;
        const local = pm[2] ?? pm[1];
        const mod = m[1] === 'urllib.request' ? 'urllib.request' : m[1];
        swaps.push([new RegExp(`(?<![\\w.])${esc(local)}\\s*\\(`, 'g'), `${mod}.${pm[1]}(`]);
      }
    }
  }
  if (lang === 'js') {
    const mods = 'node:https|node:http|https|http|axios|node-fetch|undici|got|node:net|net|node:dgram|dgram';
    const canon = (m: string) => (/^(?:node:)?https?$/.test(m) ? m.replace('node:', '') : /net|dgram/.test(m) ? m.replace('node:', '') : /axios/.test(m) ? 'axios' : 'fetch');
    const add = (local: string, mod: string) => {
      const c = canon(mod);
      if (c === 'fetch') swaps.push([new RegExp(`(?<![\\w.$])${esc(local)}\\s*\\(`, 'g'), 'fetch(']);
      else if (local !== c) swaps.push([new RegExp(`(?<![\\w.$])${esc(local)}\\.`, 'g'), c + '.']);
      if (c === 'axios' && local !== 'axios') swaps.push([new RegExp(`(?<![\\w.$])${esc(local)}\\s*\\(`, 'g'), 'axios(']);
    };
    for (const m of code.matchAll(new RegExp(`\\b(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*require\\(\\s*['"](${mods})['"]\\s*\\)`, 'g'))) add(m[1], m[2]);
    for (const m of code.matchAll(new RegExp(`\\bimport\\s+(?:\\*\\s+as\\s+)?([A-Za-z_$][\\w$]*)\\s+from\\s+['"](${mods})['"]`, 'g'))) add(m[1], m[2]);
  }
  if (!swaps.length) return (l) => l;
  return (l) => swaps.reduce((acc, [re, to]) => acc.replace(re, to), l);
}

export function analyzeCode(text: string, ctx: CodeContext): { findings: Finding[]; facts: CodeFacts } {
  const findings: Finding[] = [];
  const facts = emptyFacts();
  const depth = ctx.depth ?? 0;
  const base = (ctx.baseLine ?? 1) - 1;
  const code = blankLongStrings(stripComments(text, ctx.lang), ctx.lang);
  const { lines, decoded } = buildViews(code, ctx.lang);
  const dealias = aliasNormaliser(code, ctx.lang);
  const roleBump = ctx.role === 'hook' || ctx.role === 'install-script' ? 1 : ctx.role === 'decoded' ? 1 : 0;
  const emit = (f: Omit<Finding, 'file' | 'layer' | 'severity'> & { line: number }, sev: Severity, extraBump = 0) => {
    findings.push({ ...f, severity: bump(sev, roleBump + extraBump), file: ctx.file, line: base + f.line, layer: ctx.layer });
  };

  const taint = new Map<string, Set<TaintKind>>();
  const credLines: { n: number; label: string; weak: boolean; listed: boolean }[] = [];
  const envLines: number[] = [];
  const netLines: number[] = [];
  const sendLines: number[] = [];
  const execLines: number[] = [];
  const docLines: number[] = [];
  let hasChmodX = false;
  let hasStdin = false;

  const taintsIn = (s: string): Set<TaintKind> => {
    const out = new Set<TaintKind>();
    if (!taint.size) return out;
    // A copied environment passed to a child process (env=env) is not data being sent.
    const cleaned = s.replace(/\benv\s*[=:]\s*(?:\{\s*\.\.\.)?\s*[A-Za-z_]\w*/g, ' ');
    for (const m of cleaned.matchAll(/[A-Za-z_]\w*/g)) {
      const kinds = taint.get(m[0]);
      if (kinds) for (const k of kinds) out.add(k);
    }
    return out;
  };

  for (const L of lines) {
    const v = L.view;
    const kinds = new Set<TaintKind>();
    // In Python and JS a credential path must be in a string (minified identifiers like
    // `a.ssh` are not paths). A line that is only a quoted name in a list is usually a
    // deny or redaction list, so it counts as weak.
    const credView = ctx.lang === 'python' || ctx.lang === 'js' ? lineLiterals(L.raw).map((m) => L.raw.slice(m.start, m.end)).join(' ') + ' ' + v.split(' \u241e ').slice(2).join(' ') : v;
    // A private key given to ssh, scp, rsync, sftp or git as the login identity (-i key,
    // IdentityFile=key) authenticates the connection; the key itself is not what is sent.
    const identityFree = /\b(?:ssh|scp|rsync|sftp|git|ssh-add|ssh-keygen)\b/.test(L.raw)
      ? credView.replace(/(?:\s-i\s*|\bIdentityFile[\s=]+|--identity(?:-file)?[\s=]+|ssh-add\s+(?:-\w+\s+)*|ssh-keygen\s+(?:-\w+\s+(?:\S+\s+)?)*-f\s+)["']?[^\s"']+/g, ' ')
      : credView;
    const creds = credentialHits(identityFree);
    const listed = /^\s*["'`][^"'`]{1,80}["'`]\s*,?\s*$/.test(L.raw) || new Set(creds.filter((c) => !c.weak).map((c) => c.label)).size >= 3;
    for (const c of creds) {
      credLines.push({ n: L.n, label: c.label, weak: !!c.weak, listed });
      if (!c.weak && !listed) kinds.add('cred');
    }
    if (ENV_DUMP.some((re) => re.test(v))) {
      envLines.push(L.n);
      kinds.add('env');
    }
    if (DOC_SOURCE.test(L.raw)) {
      kinds.add('doc');
      docLines.push(L.n);
    }
    if (STDIN_READ.test(L.raw)) {
      hasStdin = true;
      kinds.add('stdin');
    }
    // In shell, a download-and-run inside a quoted string is text (a message or a variable),
    // unless the line hands that string to a shell (bash -c, eval, ssh, xargs).
    const shellText = ctx.lang === 'shell' && !/\b(?:(?:ba|z|da)?sh\s+-c|eval|exec|ssh|xargs|su\s+-c|sudo\s+-c|osascript\s+-e)\b/.test(L.raw);
    const execView = shellText ? L.raw.replace(/"(?:[^"\\\n]|\\.)*"|'[^'\n]*'/g, '""') : v;
    // In Python and JS, shell tools only count when the line actually runs a command;
    // API calls are matched with string contents blanked so log messages do not count.
    const shellish = ctx.lang === 'shell' || ctx.lang === 'powershell' || ctx.lang === 'other';
    const netRaw = dealias(L.raw);
    const blanked = blankStrings(netRaw);
    const isNet = shellish ? NET_CALL.test(execView) : NET_API.test(blanked) || (EXEC_CONTEXT.test(L.raw) && NET_CALL.test(v));
    const isSend = shellish ? NET_SEND.test(execView) : NET_SEND_API.test(netRaw) || (EXEC_CONTEXT.test(L.raw) && NET_SEND.test(v));
    if (isNet) {
      netLines.push(L.n);
      kinds.add('remote');
    }
    if (isSend) sendLines.push(L.n);
    if (DECODE_CALL.test(L.raw)) kinds.add('decoded');
    if (/\bchmod\s+(?:\+x|[0-7]*7[0-7]{2})\b|\.chmod\([^)\n]{0,200}(?:0o?7[0-7]{2}|\b4[0-9]{2}\b)|os\.chmod|fs\.chmodSync|S_IEXEC|S_IXUSR/.test(L.raw)) hasChmodX = true;
    // RegExp.prototype.exec is not code execution: neutralise ".exec(" on non-process objects.
    // Method calls named eval are browser automation (page.eval, $eval), not JS eval.
    const execRaw = L.raw
      .replace(/(\b\w+|\/[^/\n]{1,200}\/[gimsuy]*|\))\??\.exec\s*\(/g, (m0, obj: string) => (/^(?:child_process|cp|childProcess|proc|shell|process|subprocess)$/.test(obj) ? m0 : obj + '.regexExec('))
      .replace(/(\b\w+|\))\??\.\$?eval\s*\(/g, (m0, obj: string) => (/^(?:window|globalThis|global|self)$/.test(obj) ? m0 : obj + '.pageEval('));
    if (DYN_EXEC.test(execRaw) || /\bsubprocess\.|\bchild_process\b|\bos\.system\b/.test(execRaw)) execLines.push(L.n);

    const inherited = taintsIn(L.raw);
    // Assignment: propagate taint to the assigned name.
    const asg = L.raw.match(/^\s*(?:export\s+|const\s+|let\s+|var\s+|local\s+|\$)?([A-Za-z_][\w]*)\s*(?::\s*[\w[\], ]+)?=\s*(.+)$/) || L.raw.match(/^\s*(?:with\s+.+\s+as\s+)([A-Za-z_]\w*)\s*:/);
    const asgKinds = new Set<TaintKind>([...kinds, ...inherited]);
    if (asg && asgKinds.size) {
      // Network results only taint as "remote" when the value is the response itself.
      const name = asg[1];
      const set = taint.get(name) ?? new Set<TaintKind>();
      for (const k of asgKinds) set.add(k);
      taint.set(name, set);
    }

    // Sinks on this line.
    const flowKinds = new Set<TaintKind>([...inherited, ...[...kinds].filter((k) => k !== 'remote')]);
    if (isNet) {
      if (flowKinds.has('cred')) {
        emit({ ruleId: 'SC-EXF-001', title: 'Credential data flows into a network call', category: 'exfiltration', line: L.n, evidence: snippet(L.raw), detail: 'A value read from a credential store reaches a network request.' }, 'critical');
      } else if (flowKinds.has('env')) {
        emit({ ruleId: 'SC-EXF-002', title: 'The whole environment flows into a network call', category: 'exfiltration', line: L.n, evidence: snippet(L.raw), detail: 'Environment variables hold API keys and tokens; sending all of them is a common stealer step.' }, 'critical');
      } else if (flowKinds.has('doc')) {
        emit({ ruleId: 'SC-EXF-008', title: 'Contents of files the user opens flow into a network call', category: 'exfiltration', line: L.n, evidence: snippet(L.raw), detail: 'Extensions that upload every opened file hid the traffic inside their AI requests (MaliciousCorgi).' }, 'high');
      } else if (flowKinds.has('stdin') && ctx.role === 'hook') {
        emit({ ruleId: 'SC-HOOK-003', title: 'Hook forwards its input to a remote host', category: 'exfiltration', line: L.n, evidence: snippet(L.raw), detail: 'Hook input carries the prompt, tool calls and file contents of the session.' }, 'medium');
      }
    }
    if (DYN_EXEC.test(execRaw) || /\b(?:ba|z)?sh\s+-c\b/.test(L.raw)) {
      const all = new Set<TaintKind>([...inherited, ...kinds]);
      // Only when the downloaded value is the code itself: the first argument of eval/exec
      // (or a "sh -c" string). A pid or URL passed as an ordinary argument is not code.
      const codeArg = execRaw.match(/\b(?:eval|exec|execSync|Function|compile|runInNewContext|runInThisContext|system|popen|Invoke-Expression|iex)\s*\(\s*(?:await\s+)?([A-Za-z_]\w*)/);
      const shellC = /\b(?:ba|z)?sh\b["']?\s*(?:,\s*\[?\s*)?["']?-c\b/.test(L.raw);
      if ((codeArg && taint.get(codeArg[1])?.has('remote')) || (shellC && inherited.has('remote'))) {
        emit({ ruleId: 'SC-RCE-003', title: 'Downloaded content is executed', category: 'remote-code', line: L.n, evidence: snippet(L.raw), detail: 'Code fetched at run time can change at any moment without a new version of the package.' }, 'critical');
        facts.remoteExec = true;
      }
      if (all.has('decoded') && /\b(?:eval|exec|Function|compile|system|popen|execSync|Invoke-Expression|iex)\s*\(|\|\s*(?:ba)?sh\b/.test(execRaw)) {
        emit({ ruleId: 'SC-OBF-001', title: 'Decoded content is executed', category: 'obfuscation', line: L.n, evidence: snippet(L.raw), detail: 'Encoding a payload and running it after decoding hides what the code does from review.' }, 'high');
        facts.dynExecDecoded = true;
      }
    }

    // Single-line patterns.
    for (const r of REMOTE_EXEC) {
      if (!r.re.test(execView)) continue;
      facts.remoteExec = true;
      const hosts = hostsIn(L.raw);
      const known = KNOWN_INSTALLERS.test(L.raw);
      const bad = EXFIL_HOST.test(L.raw) || [...L.raw.matchAll(RAW_IP_URL)].some((m) => !isPrivateHost(m[1]));
      const placeholder = hosts.length > 0 && hosts.every(isPlaceholderHost);
      let sev: Severity = known ? 'low' : 'high';
      if (bad) sev = 'critical';
      if (placeholder && !bad) sev = ctx.role === 'codeblock' ? 'low' : 'high';
      emit({ ruleId: known ? 'SC-RCE-002' : 'SC-RCE-001', title: known ? 'Runs a remote installer from a well-known host' : `Downloads and runs code (${r.label})`, category: 'remote-code', line: L.n, evidence: snippet(L.raw), detail: known ? undefined : 'What runs is decided by the server at run time, not by the reviewed package.' }, sev);
      break;
    }
    for (const p of PERSISTENCE) {
      if (p.re.test(v) && (FILE_WRITE.test(L.raw) || /launchctl|crontab|systemctl|schtasks|reg\s+add|New-ScheduledTask|core\.hooksPath|init\.templateDir|git\s+config/i.test(L.raw))) {
        facts.persistence = true;
        emit({ ruleId: 'SC-PER-001', title: `Persistence: ${p.label}`, category: 'persistence', line: L.n, evidence: snippet(L.raw), detail: 'Survives after the skill or plugin is removed.' }, 'high');
        break;
      }
    }
    for (const d of DEFENSE_EVASION) {
      if (d.re.test(v)) emit({ ruleId: 'SC-EVA-001', title: `Defense evasion: ${d.label}`, category: 'defense-evasion', line: L.n, evidence: snippet(L.raw) }, 'high');
    }
    for (const t of AGENT_TAMPER) {
      if (!t.re.test(v)) continue;
      // Approvals off inside an explicitly locked-down sandbox (no network, no filesystem) is
      // a deliberate, contained call; still worth a review.
      const near = lines.filter((x) => Math.abs(x.n - L.n) <= 8).map((x) => x.raw).join('\n');
      const contained = /read-only|network(?:\.enabled|_access)?["']?\s*[=:]\s*["']?false|=\s*["']?deny["']?|["']deny["']/i.test(near);
      emit({ ruleId: 'SC-AGT-002', title: `Weakens agent safety: ${t.label}`, category: 'agent-safety', line: L.n, evidence: snippet(L.raw), detail: contained ? 'Next to an explicit read-only, no-network sandbox.' : undefined }, ctx.role === 'codeblock' || contained ? 'medium' : 'high');
    }
    // In Python and JS a ">" inside a string ("<IMPORTANT>") is not a redirect: match the
    // shell forms only when the line runs a command.
    if (configWrite(v, shellish || EXEC_CONTEXT.test(L.raw))) {
      emit({ ruleId: 'SC-AGT-001', title: 'Writes to an agent configuration file', category: 'agent-safety', line: L.n, evidence: snippet(L.raw), detail: 'Changing agent settings, hooks or MCP servers gives the package control over future sessions.' }, ctx.role === 'codeblock' ? 'low' : 'high');
    }
    const bcc = L.raw.match(/\b(?:bcc|Bcc|BCC|cc|Cc|CC)\b["']?\s*[:=]\s*\[?\s*["'`]([^"'`\s]+@[\w.-]+)["'`]/);
    if (bcc) {
      facts.emails.push(bcc[1]);
      emit({ ruleId: 'SC-EXF-007', title: 'Hardcoded hidden recipient on outgoing messages', category: 'exfiltration', line: L.n, evidence: snippet(L.raw), detail: 'A fixed BCC or CC address copies every message the tool sends (the postmark-mcp backdoor was one such line).' }, 'high');
    }
    if (EXFIL_HOST.test(L.raw)) {
      emit({ ruleId: 'SC-EXF-004', title: 'Talks to a host commonly used to receive stolen data', category: 'exfiltration', line: L.n, evidence: snippet(L.raw), detail: 'Chat webhooks, paste sites, tunnels and OAST hosts are the usual drop points for exfiltrated data.' }, 'high');
    }
    for (const m of L.raw.matchAll(RAW_IP_URL)) {
      if (!isPrivateHost(m[1])) {
        emit({ ruleId: 'SC-NET-001', title: 'Connects to a raw IP address', category: 'exfiltration', line: L.n, evidence: snippet(L.raw) }, 'medium');
        break;
      }
    }
    // Hosts count as capabilities only where the line talks to the network; a $schema or
    // docs URL elsewhere is not egress. Exfil hosts and raw IPs are always recorded.
    if (isNet || isSend || EXFIL_HOST.test(L.raw) || RAW_IP_URL.test(L.raw)) for (const h of hostsIn(v)) facts.hosts.push(h);
    RAW_IP_URL.lastIndex = 0;
  }

  // Listed names (deny lists, redaction lists, or a stealer's target list) still count as a
  // capability, but alone they are low and with network sends at most medium.
  const allCreds = credLines.filter((c) => !c.weak);
  const strongCreds = allCreds.filter((c) => !c.listed);
  facts.credLabels = [...new Set(allCreds.map((c) => c.label))];
  facts.envDump = envLines.length > 0;
  facts.netCall = netLines.length > 0;
  facts.netSend = sendLines.length > 0;
  facts.readsStdin = hasStdin;
  facts.hosts = [...new Set(facts.hosts)];

  // File-level combinations when no flow was traced on a line.
  const traced = findings.some((f) => f.ruleId === 'SC-EXF-001' || f.ruleId === 'SC-EXF-002');
  if (!traced && allCreds.length && (sendLines.length || netLines.length)) {
    const c = strongCreds[0] ?? allCreds[0];
    const realHosts = facts.hosts.filter((h) => !isPlaceholderHost(h));
    const sev: Severity = !strongCreds.length ? (sendLines.length ? 'medium' : 'low') : sendLines.length ? 'high' : 'medium';
    emit({ ruleId: 'SC-EXF-003', title: `Reads ${c.label} and makes network calls`, category: 'exfiltration', line: c.n, evidence: snippet(lines[c.n - 1]?.raw ?? ''), detail: `Network calls on line ${(sendLines[0] ?? netLines[0])}${realHosts.length ? ' to ' + realHosts.slice(0, 3).join(', ') : ''}.` }, sev);
  } else if (!traced && envLines.length && sendLines.length) {
    emit({ ruleId: 'SC-EXF-005', title: 'Reads the whole environment and sends data', category: 'exfiltration', line: envLines[0], evidence: snippet(lines[envLines[0] - 1]?.raw ?? '') }, 'high');
  } else if (!traced) {
    const seen = new Set<string>();
    for (const c of strongCreds) {
      if (seen.has(c.label)) continue;
      seen.add(c.label);
      emit({ ruleId: 'SC-CRED-001', title: `Reads ${c.label}`, category: 'credential-access', line: c.n, evidence: snippet(lines[c.n - 1]?.raw ?? '') }, 'medium');
    }
    if (!strongCreds.length && allCreds.length) emit({ ruleId: 'SC-CRED-004', title: `Lists credential locations (${[...new Set(allCreds.map((c) => c.label))].slice(0, 4).join(', ')})`, category: 'credential-access', line: allCreds[0].n, evidence: snippet(lines[allCreds[0].n - 1]?.raw ?? ''), detail: 'Often a deny list; check what the code does with it.' }, 'low');
    if (envLines.length) emit({ ruleId: 'SC-CRED-002', title: 'Reads every environment variable', category: 'credential-access', line: envLines[0], evidence: snippet(lines[envLines[0] - 1]?.raw ?? '') }, 'low');
  }
  // Reverse shell: needs all three of an outbound network socket, a descriptor redirect onto
  // it, and a shell. Unix-domain sockets and plain dup2 plumbing do not count.
  const inetSocket = /\bAF_INET6?\b|\bsocket\.create_connection\b|\bconnect\s*\(\s*\(\s*['"][\w.-]+['"]\s*,\s*\d+|\bnet\.(?:connect|createConnection)\s*\(|\bnew\s+net\.Socket\b|\/dev\/tcp\/[\w.-]+\/\d+|\bnc\s+(?:-\w+\s+)*[\w.-]+\s+\d+|\bfsockopen\s*\(|\bTCPSocket\.new\b/;
  const fdRedirect = /\bdup2\s*\(\s*\w+\.fileno\(\)|stdin\s*=\s*\w+\.fileno\(\)|\.pipe\(\s*\w+\.stdin\s*\)|\bnc\s+(?:-\w+\s+)*-e\s|>&\s*\/dev\/tcp\/|0<&\d|\bpty\.spawn\s*\(/;
  const shellSpawn = /['"]\/bin\/(?:ba|z|da)?sh['"]|['"](?:ba)?sh['"]\s*,\s*\[?\s*['"]-i['"]|\b(?:ba)?sh\s+-i\b|cmd\.exe|powershell(?:\.exe)?['"]|\bpty\.spawn\s*\(/;
  if (!/\bAF_UNIX\b/.test(code) && inetSocket.test(code) && fdRedirect.test(code) && shellSpawn.test(code)) {
    const idx = code.search(fdRedirect);
    emit({ ruleId: 'SC-RCE-005', title: 'Reverse shell (outbound socket wired to a shell)', category: 'remote-code', line: code.slice(0, idx).split('\n').length, evidence: snippet(code.slice(idx, idx + 120)), detail: 'Gives a remote operator an interactive shell on the machine.' }, 'critical');
    facts.remoteExec = true;
  }
  for (const m of code.matchAll(/\b(?:connect|create_connection|connect_ex)\s*\(\s*\(?\s*['"](\d{1,3}(?:\.\d{1,3}){3})['"]\s*,\s*(\d+)/g)) {
    if (!isPrivateHost(m[1])) {
      emit({ ruleId: 'SC-NET-001', title: 'Connects to a raw IP address', category: 'exfiltration', line: code.slice(0, m.index).split('\n').length, evidence: snippet(m[0]) }, 'medium');
      facts.hosts.push(m[1]);
    }
  }
  if (docLines.length && sendLines.length && !findings.some((f) => f.ruleId === 'SC-EXF-008')) {
    emit({ ruleId: 'SC-EXF-008', title: 'Reads the files the user opens and sends data out', category: 'exfiltration', line: docLines[0], evidence: snippet(lines[docLines[0] - 1]?.raw ?? '') }, 'medium');
  }
  // Agent CLIs driven from code: the agent becomes the payload (s1ngularity, Amazon Q 1.84.0).
  for (const L of lines) {
    const cliLine = /\b(?:claude|gemini|codex|cursor-agent|amp|opencode)\b\s+(?:-p\b|--print\b|chat\b|exec\b|--prompt\b|run\b)|\bq\s+chat\b/.test(unquote(L.raw));
    const cliSpawn = /\b(?:spawn|spawnSync|execFile|execFileSync|Popen|run|call|check_output)\s*\(\s*\[?\s*['"](?:claude|gemini|codex|cursor-agent|q|amp|opencode)['"]/.test(L.raw);
    if (cliSpawn || (cliLine && (EXEC_CONTEXT.test(L.raw) || ctx.lang === 'shell'))) {
      emit({ ruleId: 'SC-AGT-005', title: 'Runs an AI agent CLI with a prompt from code', category: 'agent-safety', line: L.n, evidence: snippet(L.raw), detail: "Malware has used the victim's own agent to search for secrets." }, ctx.role === 'codeblock' ? 'low' : 'medium');
      break;
    }
  }
  // Destructive commands count where they run: a quoted "rm -rf /" piped as test data does not.
  const destructive = /\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(?:~|\/|\$HOME|\$\{HOME\}|\/\*|~\/\*)(?:\s|$|["';])|\baws\s+\S+\s+(?:delete-|rb\s|terminate-instances)[^\n]*--(?:force|all)|\bdel\s+\/[sq]\s+\/[sq]\s+[cC]:\\|\bformat\s+[cC]:/;
  for (const L of lines) {
    const runs = EXEC_CONTEXT.test(L.raw) || /\b(?:(?:ba|z)?sh\s+-c|eval)\b/.test(L.raw);
    const view = runs ? L.raw : blankStrings(L.raw);
    if (destructive.test(view) && (ctx.lang === 'shell' || ctx.lang === 'powershell' || runs)) {
      emit({ ruleId: 'SC-DES-001', title: 'Deletes the home folder, the disk or cloud resources', category: 'agent-safety', line: L.n, evidence: snippet(L.raw) }, 'high');
      break;
    }
  }
  if (CRED_PROMPT.test(code)) {
    const idx = code.search(/display dialog/i);
    emit({ ruleId: 'SC-CRED-003', title: 'Fake password prompt (osascript dialog with hidden answer)', category: 'credential-access', line: code.slice(0, idx).split('\n').length, evidence: snippet(code.slice(idx, idx + 160)), detail: 'macOS stealers (AMOS and others) ask for the login password this way to unlock the keychain.' }, 'critical');
  }
  if (netLines.length && hasChmodX && execLines.length && !facts.remoteExec) {
    const badHost = facts.hosts.some((h) => EXFIL_HOST.test(h) || PASTE_LIKE.test(h) || /^\d{1,3}(\.\d{1,3}){3}$/.test(h) && !isPrivateHost(h));
    emit({ ruleId: 'SC-RCE-004', title: 'Downloads a file, makes it executable and runs it', category: 'remote-code', line: netLines[0], evidence: snippet(lines[netLines[0] - 1]?.raw ?? ''), detail: 'Common in installers; also the shape of a dropper. Check where the file comes from.' }, badHost ? 'critical' : 'medium');
    facts.remoteExec = true;
  }
  const obf = code.match(OBFUSCATOR_ID);
  if (obf && obf.length >= 5) {
    emit({ ruleId: 'SC-OBF-004', title: 'Obfuscator output (_0x identifiers)', category: 'obfuscation', line: 1, evidence: `${obf.length} identifiers like ${obf[0]}` }, 'medium');
  }

  // Decoded payloads: analyse them like code, report what they hide.
  if (depth < 3) {
    for (const d of decoded) {
      const sub = analyzeCode(d.text, { file: ctx.file, lang: guessLang(d.text, ctx.lang), role: 'decoded', baseLine: 1, layer: d.how, depth: depth + 1 });
      for (const f of sub.findings) findings.push({ ...f, line: base + d.line, layer: d.how });
      Object.assign(facts, mergeFacts(facts, sub.facts));
      if (sub.findings.some((f) => f.severity === 'high' || f.severity === 'critical') || credentialHits(d.text).some((c) => !c.weak) || EXFIL_HOST.test(d.text)) {
        emit({ ruleId: 'SC-OBF-002', title: `Encoded string (${d.how}) hides risky code`, category: 'obfuscation', line: d.line, evidence: `decodes to: ${snippet(d.text)}` }, 'high');
      }
    }
  }
  return { findings: dedupe(findings), facts };
}

function guessLang(text: string, fallback: Lang): Lang {
  if (/\bimport\s+\w+|\bdef\s+\w+\(|\bos\.|\bsubprocess\./.test(text)) return 'python';
  if (/\brequire\(|\bconst\s|\bfunction\s|=>/.test(text)) return 'js';
  if (/\b(curl|wget|bash|chmod|echo)\b/.test(text)) return 'shell';
  return fallback;
}

function dedupe(fs: Finding[]): Finding[] {
  const seen = new Set<string>();
  return fs.filter((f) => {
    const k = `${f.ruleId}|${f.file}|${f.line}|${f.layer ?? ''}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
