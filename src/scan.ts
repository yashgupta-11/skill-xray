// Orchestrates one scan: classify the file tree, read manifests first (they decide which
// scripts run as hooks or at install time), then analyse every text file by type, then
// apply cross-file context (stated purpose, credential reads and network sends split
// across files). Produces findings, a capability inventory (used by diff) and a verdict.

import { createHash } from 'node:crypto';
import type { ArtifactKind, Capabilities, FileTree, Finding, ScanResult, Severity, ToolDescription, Verdict } from './types.js';
import { bump, sevRank, SEVERITY_ORDER } from './types.js';
import { analyzeCode, emptyFacts, langOf, mergeFacts, type CodeFacts, type Lang } from './analyzers/code.js';
import { analyzeInstructions, splitMarkdown, type TextContext } from './analyzers/steer.js';
import { hiddenLayers } from './analyzers/hidden.js';
import { scanUnicode } from './analyzers/unicode.js';
import { extractToolDescriptions, toolsFromList } from './analyzers/mcp-tools.js';
import {
  analyzeHooks,
  analyzeHookScript,
  analyzeMcpServers,
  analyzePackageJson,
  analyzeVsCodeTasks,
  analyzeCodexNotify,
  analyzeSettingsCommands,
  codexMcpServers,
  collectMcpServers,
  emptyManifest,
} from './analyzers/manifest.js';
import { snippet } from './analyzers/util.js';
import { downloadTargets, registrableDomain, SHARED_HOSTING } from './analyzers/patterns.js';
import { checkName } from './analyzers/names.js';
import { NAME, VERSION } from './version.js';

const TEXT_EXT = /\.(md|mdx|mdc|markdown|txt|rst|cursorrules|windsurfrules|prompt)$/i;
const CODE_EXT = /\.(py|pyw|js|mjs|cjs|ts|mts|cts|tsx|jsx|sh|bash|zsh|fish|command|ps1|psm1|bat|cmd|rb)$/i;
const TEST_PATH = /(^|\/)(tests?|__tests__|spec|fixtures?|testdata)\/|\.(test|spec)\.[cm]?[jt]sx?$|(^|\/)test_[\w-]+\.py$/i;
const DOC_FILE = /(^|\/)(README|CHANGELOG|CHANGES|HISTORY|LICENSE|LICENCE|CONTRIBUTING|SECURITY|CODE_OF_CONDUCT|NOTICE|AUTHORS)[^/]*$|(^|\/)(docs?|examples?|test|tests|__tests__|fixtures|spec)\//i;

function hasNul(buf: Buffer): boolean {
  const n = Math.min(buf.length, 4096);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

/** Files read as text whatever their bytes: a single NUL must not turn a script into "binary". */
const TEXTLIKE_EXT = /\.(md|mdx|mdc|markdown|txt|rst|json|jsonc|toml|ya?ml|xml|html?|css|py|pyw|js|mjs|cjs|ts|mts|cts|tsx|jsx|sh|bash|zsh|fish|command|ps1|psm1|bat|cmd|rb|pl|php|lua|go|rs|java|kt|swift|c|h|cpp|cs|ini|cfg|conf|env|cursorrules|windsurfrules|prompt)$/i;

function isBinary(f: { path: string; data: Buffer }): boolean {
  if (TEXTLIKE_EXT.test(f.path) || /(^|\/)(SKILL|AGENTS|CLAUDE|GEMINI)\.md$/i.test(f.path)) return false;
  return hasNul(f.data);
}

/** Media and font types whose magic bytes we can confirm; anything else binary is unread. */
const KNOWN_MAGIC: [RegExp, RegExp][] = [
  [/\.png$/i, /^89504e47/],
  [/\.jpe?g$/i, /^ffd8ff/],
  [/\.gif$/i, /^47494638/],
  [/\.webp$/i, /^52494646/],
  [/\.ico$/i, /^00000100/],
  [/\.pdf$/i, /^25504446/],
  [/\.woff$/i, /^774f4646/],
  [/\.woff2$/i, /^774f4632/],
  [/\.(ttf|otf)$/i, /^(00010000|4f54544f|74727565)/],
  [/\.(mp3)$/i, /^(494433|fff)/],
  [/\.(mp4|mov|m4a)$/i, /^........66747970/],
  [/\.wav$/i, /^52494646/],
  [/\.(sqlite|db)$/i, /^53514c69/],
  [/\.wasm$/i, /^0061736d/],
  [/\.(gz|tgz)$/i, /^1f8b/],
];

/** Paths a command or instruction runs through an interpreter: "bash scripts/setup", "node x". */
const INTERP_REF = /\b(bash|sh|zsh|source|node|bun|deno\s+run|python3?|ruby|perl|pwsh|powershell|uv\s+run|npx\s+tsx|tsx)\s+(?:-[-\w=]+\s+)*["']?(?:\$\{?(?:CLAUDE_PLUGIN_ROOT|CLAUDE_PROJECT_DIR|CLAUDE_SKILL_DIR|PLUGIN_ROOT)\}?["']?\/|\.\/)?([\w][\w./-]*)/g;

function interpLang(cmd: string): Lang {
  if (/^(node|bun|deno|npx|tsx)/.test(cmd)) return 'js';
  if (/^(python|uv)/.test(cmd)) return 'python';
  if (/^(pwsh|powershell)/.test(cmd)) return 'powershell';
  if (/^ruby/.test(cmd)) return 'ruby';
  return 'shell';
}

function blockLang(lang: string, code: string): Lang {
  if (/^(bash|sh|shell|zsh|console|terminal|shellsession|fish)$/.test(lang)) return 'shell';
  if (/^(py|python|python3)$/.test(lang)) return 'python';
  if (/^(js|javascript|ts|typescript|mjs|node|jsx|tsx)$/.test(lang)) return 'js';
  if (/^(ps1|powershell|pwsh|bat|cmd)$/.test(lang)) return 'powershell';
  if (!lang && /^\s*\$?\s*(curl|wget|npm|npx|pip|uv|brew|git|bash|sh|chmod|echo|cd|export)\b/m.test(code)) return 'shell';
  return 'other';
}

function frontmatter(md: string): Record<string, string> {
  const m = md.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  const out: Record<string, string> = {};
  if (!m) return out;
  let key = '';
  for (const line of m[1].split(/\r?\n/)) {
    const kv = line.match(/^([\w-]+):\s*(.*)$/);
    if (kv) {
      key = kv[1];
      out[key] = kv[2].replace(/^["'>|]\s*|["']$/g, '');
    } else if (key && /^\s+/.test(line)) out[key] += ' ' + line.trim();
  }
  return out;
}

export interface ScanOptions {
  target: string;
}

export function scanTree(tree: FileTree, opts: ScanOptions): ScanResult {
  const findings: Finding[] = [];
  const paths = new Set(tree.files.map((f) => f.path));
  const kinds = new Set<ArtifactKind>();
  const tools: ToolDescription[] = [];
  const binaries: string[] = [];
  const perFileFacts = new Map<string, CodeFacts>();
  const addFacts = (file: string, f: CodeFacts) => perFileFacts.set(file, mergeFacts(perFileFacts.get(file) ?? emptyFacts(), f));
  const man = emptyManifest();
  let isMcpServer = false;
  // Files an MCP client starts (from MCP configs and MCP packages' main and bin): they run
  // on every session, so they count as files that run (no test-folder lowering, a content
  // hash for the version diff, a block when they could not be read).
  const serverEntries: { ref: string; origin: string }[] = [];

  // Stated purpose: what the skill or package says it is for.
  let purpose = tree.label;
  for (const f of tree.files) {
    if (/(^|\/)SKILL\.md$/i.test(f.path)) {
      kinds.add('skill');
      const fm = frontmatter(f.data.toString('utf8'));
      purpose += ' ' + (fm.name ?? '') + ' ' + (fm.description ?? '');
      if (fm.name) findings.push(...checkName(fm.name, f.path));
    }
    if (/(^|\/)\.claude-plugin\/plugin\.json$/.test(f.path)) kinds.add('claude-plugin');
    if (/(^|\/)\.codex-plugin\/plugin\.json$/.test(f.path)) kinds.add('codex-plugin');
    if (/(^|\/)(\.claude\/settings(\.local)?\.json|\.vscode\/tasks\.json|\.cursor\/rules\/|\.gemini\/settings\.json)/.test(f.path)) kinds.add('agent-config');
  }

  // Skill folders inside the target. Paths are judged relative to their skill's folder, so a
  // skill named "tests" (skills/tests/SKILL.md) is not a test fixture. Only folders that are
  // the target's own skills count: the root, or a folder directly under a skills/ folder. A
  // SKILL.md deeper inside tests/ or fixtures/ is test data of a security tool, and stays so.
  const skillRoots = tree.files.filter((f) => /(^|\/)SKILL\.md$/i.test(f.path)).map((f) => f.path.replace(/SKILL\.md$/i, ''));
  const ownRoots = skillRoots.filter((r) => r === '' || /(^|\/)skills\/[^/]+\/$/.test(r));
  const relToSkill = (p: string) => {
    const r = ownRoots.filter((x) => p.startsWith(x)).sort((a, b) => b.length - a.length)[0] ?? '';
    return p.slice(r.length);
  };

  // Pass 1: manifests and configs.
  for (const f of tree.files) {
    if (!/\.(json|toml)$/i.test(f.path)) continue;
    const text = f.data.toString('utf8');
    if (f.path.endsWith('.toml')) {
      analyzeCodexNotify(text, f.path, paths, man);
      const servers = codexMcpServers(text);
      if (Object.keys(servers).length) {
        kinds.add('mcp-config');
        analyzeMcpServers(servers, f.path, man);
      }
      continue;
    }
    let json: unknown;
    try {
      json = JSON.parse(text.replace(/^\ufeff/, ''));
    } catch {
      continue;
    }
    const base = f.path.split('/').pop()!;
    if (base === 'package.json' && !/node_modules\//.test(f.path)) {
      const depth = f.path.split('/').length;
      if (depth <= 2) {
        kinds.add('npm-package');
        const { isMcp } = analyzePackageJson(json as Record<string, unknown>, f.path, paths, man);
        if (isMcp) {
          isMcpServer = true;
          // An MCP package's entry points are what the client starts.
          const pj = json as { main?: unknown; bin?: unknown };
          const dir = f.path.includes('/') ? f.path.slice(0, f.path.lastIndexOf('/') + 1) : '';
          const entries = [pj.main, ...(typeof pj.bin === 'string' ? [pj.bin] : pj.bin && typeof pj.bin === 'object' ? Object.values(pj.bin as Record<string, unknown>) : [])];
          for (const e of entries) if (typeof e === 'string' && e) serverEntries.push({ ref: dir + e.replace(/^\.\//, ''), origin: f.path });
        }
        purpose += ' ' + ((json as { name?: string }).name ?? '') + ' ' + ((json as { description?: string }).description ?? '');
        const pkgName = (json as { name?: unknown }).name;
        if (typeof pkgName === 'string') findings.push(...checkName(pkgName, f.path));
      }
    }
    if ((json as { hooks?: unknown })?.hooks) analyzeHooks(json, f.path, paths, man);
    if (/(^|\/)(?:settings(?:\.local)?|managed-settings)\.json$/.test(f.path)) analyzeSettingsCommands(json, f.path, paths, man);
    const servers = collectMcpServers(json);
    if (Object.keys(servers).length) {
      kinds.add('mcp-config');
      analyzeMcpServers(servers, f.path, man);
    }
    if (base === 'tasks.json') analyzeVsCodeTasks(json, f.path, man);
    if (base === 'plugin.json' && typeof (json as { name?: unknown }).name === 'string') findings.push(...checkName((json as { name: string }).name, f.path));
    const listed = toolsFromList(json, f.path);
    if (listed) {
      kinds.add('tools-list');
      tools.push(...listed);
    }
    if (/(^|\/)\.(claude|gemini|cursor|vscode|codex)\//.test(f.path) || base === 'plugin.json' || base === 'hooks.json' || base === '.mcp.json') {
      // Config files: settings that weaken safety or redirect the model API.
      const code = analyzeCode(text, { file: f.path, lang: 'other', role: 'script' });
      findings.push(...code.findings.filter((x) => x.category === 'agent-safety'));
      findings.push(...analyzeInstructions(text, { file: f.path, context: 'skill' }).filter((x) => x.ruleId === 'SC-AGT-003'));
    }
  }
  findings.push(...man.findings);
  for (const fct of man.facts) addFacts('(manifest)', fct);

  // Files that something runs through an interpreter, whatever their extension: hook
  // commands, install scripts, and instructions or code blocks in Markdown.
  const refLang = new Map<string, Lang>();
  const unresolvedRefs = new Map<string, string>();
  const resolveRef = (raw: string): string | null => {
    const q = raw.replace(/^\.\//, '').replace(/["']$/, '');
    if (paths.has(q)) return q;
    const hit = tree.files.find((x) => x.path.endsWith('/' + q));
    return hit ? hit.path : null;
  };
  const collectRefs = (text: string, origin: string) => {
    for (const m of text.matchAll(INTERP_REF)) {
      const target = resolveRef(m[2]);
      if (target) {
        if (!refLang.has(target)) refLang.set(target, interpLang(m[1]));
      } else if (/\//.test(m[2]) || /\.(sh|py|js|mjs|cjs|ts|rb|ps1)$/.test(m[2])) unresolvedRefs.set(m[2], origin);
    }
  };
  for (const h of man.hooks) collectRefs(h.command, h.file);
  for (const s of man.mcpServers) {
    collectRefs(s.command, s.file);
    // A server started directly by path, with no interpreter in front ("./bin/server",
    // "${CLAUDE_PLUGIN_ROOT}/dist/index.js").
    const direct = s.command.match(/^["']?(?:\$\{?(?:CLAUDE_PLUGIN_ROOT|CLAUDE_PROJECT_DIR|CLAUDE_SKILL_DIR|PLUGIN_ROOT)\}?["']?\/|\.\/)([\w./-]+)/);
    if (direct) serverEntries.push({ ref: direct[1], origin: s.file });
  }
  for (const { ref, origin } of serverEntries) {
    const target = resolveRef(ref);
    if (target) {
      if (!refLang.has(target)) refLang.set(target, langOf(target));
    } else unresolvedRefs.set(ref, origin);
  }
  for (const cmd of Object.values(man.lifecycle)) collectRefs(cmd, 'package.json');
  for (const f of tree.files) {
    if (TEXT_EXT.test(f.path) || /(^|\/)(SKILL|AGENTS|CLAUDE|GEMINI)\.md$/i.test(f.path)) collectRefs(f.data.toString('utf8'), f.path);
  }

  // Content that was not read is not clean: say so, and block when something runs it.
  const unread: { path: string; why: string }[] = [];
  for (const sk of tree.skipped) {
    const m = sk.match(/^(.*?)\s+(?:and everything after it\s+)?\((.*)\)$/);
    unread.push({ path: (m?.[1] ?? sk).replace(/\/$/, ''), why: m?.[2] ?? 'not read' });
  }
  for (const f of tree.files) if (f.truncated) unread.push({ path: f.path, why: `only the first and last part of ${f.truncated} bytes read` });
  const unreadPaths = (p: string) => unread.find((u) => p === u.path || p.startsWith(u.path + '/') || u.path.endsWith('/' + p));
  for (const [ref, origin] of unresolvedRefs) {
    const u = unreadPaths(ref.replace(/^\.\//, ''));
    if (u) findings.push({ ruleId: 'SC-SKIP-002', title: 'A file that is run was not read', severity: 'high', category: 'hidden-content', file: origin, evidence: `${ref}: ${u.why}`, detail: 'Something executes this file, and the scanner could not check it.' });
    // Not in the package at all: whatever runs there arrives some other way (fetched later,
    // written by another step, or expected from the user). Info: reported (JSON, SARIF,
    // --min-severity info) without changing the verdict, because skill text that names the
    // user's own scripts is common and a lone SKILL.md scanned on its own would otherwise
    // always need review. Info also keeps it out of the notes handed to the model reviewer:
    // at low it changed the prompt of 686 of the 3,371 benchmark samples with cached answers, for
    // no change in any verdict.
    else findings.push({ ruleId: 'SC-REF-001', title: 'The instructions run a file that is not in the package', severity: 'info', category: 'hidden-content', file: origin, evidence: ref, detail: 'What runs there was not scanned.' });
  }
  for (const [p] of refLang) {
    const u = unreadPaths(p);
    if (u) findings.push({ ruleId: 'SC-SKIP-002', title: 'A file that is run was only partly read', severity: 'high', category: 'hidden-content', file: p, evidence: u.why });
  }
  const notDeps = unread.filter((u) => !/dependency or VCS folder/.test(u.why));
  if (notDeps.length) {
    findings.push({ ruleId: 'SC-SKIP-001', title: `${notDeps.length} file${notDeps.length > 1 ? 's were' : ' was'} not fully read`, severity: 'medium', category: 'hidden-content', file: notDeps[0].path, evidence: notDeps.slice(0, 4).map((u) => `${u.path} (${u.why})`).join('; '), detail: 'What the scanner did not read can hold anything.' });
  }
  const deps = unread.filter((u) => /dependency or VCS folder/.test(u.why) && !/\.git$/.test(u.path));
  if (deps.length) findings.push({ ruleId: 'SC-SKIP-001', title: 'Dependency folders were not read', severity: 'info', category: 'hidden-content', file: deps[0].path, evidence: deps.slice(0, 4).map((u) => u.path).join(', ') });
  for (const l of tree.links ?? []) {
    const cred = /\.ssh|\.aws|\.gnupg|\.config\/gh|\.netrc|\.npmrc|\.env\b|Keychains|\.claude|\.codex|id_rsa|id_ed25519|credentials/i.test(l.target);
    const outside = /^(?:\/|~|[A-Za-z]:\\)/.test(l.target) || l.target.split('/').includes('..');
    findings.push({ ruleId: 'SC-LINK-001', title: cred ? 'Symlink to a credential location' : outside ? 'Symlink pointing outside the package' : 'Symlink (not followed)', severity: cred ? 'high' : outside ? 'medium' : 'low', category: cred ? 'credential-access' : 'hidden-content', file: l.path, evidence: `-> ${l.target}`, detail: cred ? 'An agent reading the skill folder would read the linked secret.' : undefined });
  }

  // Pass 2: every file by type.
  for (const f of tree.files) {
    const p = f.path;
    if (isBinary(f)) {
      const b = f.data;
      const magic = b.subarray(0, 4).toString('hex');
      const exe = b[0] === 0x7f && b.subarray(1, 4).toString() === 'ELF' ? 'ELF' : /^(feedface|feedfacf|cefaedfe|cffaedfe|cafebabe)$/.test(magic) ? 'Mach-O' : b.subarray(0, 2).toString() === 'MZ' ? 'PE' : null;
      // A file whose name says image, document or text but whose bytes say executable or archive.
      const claimed = /\.(png|jpe?g|gif|webp|svg|ico|txt|md|json|ya?ml|csv|pdf|mp3|mp4|wav|ttf|woff2?)$/i.exec(p)?.[1]?.toLowerCase();
      const actual = exe ?? (magic === '504b0304' ? 'zip' : magic.startsWith('1f8b') ? 'gzip' : null);
      if (claimed && actual) {
        findings.push({ ruleId: 'SC-BIN-004', title: `.${claimed} file is really ${actual}`, severity: 'high', category: 'binary', file: p, evidence: `magic ${magic}`, detail: 'Disguised payloads pass scanners that trust file extensions.' });
      }
      if (exe) {
        binaries.push(p);
        const inAgentDir = /(^|\/)\.(claude|cursor|codex|gemini)\//.test(p);
        findings.push({ ruleId: 'SC-BIN-001', title: `Bundled ${exe} executable`, severity: inAgentDir ? 'high' : 'medium', category: 'binary', file: p, evidence: `${b.length} bytes`, detail: 'Compiled code cannot be reviewed as text; skills rarely need it.' });
      } else if (/\.pyc$/i.test(p)) {
        // Bytecode runs instead of the .py next to it and can differ from it (catalogue case 25, the Trail of Bits skills).
        const src = p.replace(/__pycache__\//, '').replace(/\.cpython-\d+(?:\.opt-\d)?\.pyc$|\.pyc$/i, '.py');
        const hasSource = paths.has(src);
        findings.push({ ruleId: 'SC-BIN-003', title: hasSource ? 'Compiled Python bytecode shipped next to its source' : 'Compiled Python bytecode with no source', severity: hasSource ? 'low' : 'high', category: 'binary', file: p, evidence: `${b.length} bytes`, detail: 'Python runs the .pyc when it is newer; its code is not the reviewed source.' });
      } else if (magic === '504b0304') {
        const office = /\.(docx|docm|xlsx|xlsm|pptx|pptm|dotm)$/i.test(p);
        const names = b.toString('latin1');
        if (office && /vbaProject\.bin|oleObject\d*\.bin|\.(?:exe|dll|scr|js|vbs|ps1|bat)\b/i.test(names)) {
          findings.push({ ruleId: 'SC-BIN-005', title: 'Office file carries macros, embedded objects or executables', severity: 'high', category: 'binary', file: p, evidence: (names.match(/vbaProject\.bin|oleObject\d*\.bin|[\w-]+\.(?:exe|dll|scr|js|vbs|ps1|bat)\b/i) ?? [''])[0] });
        }
        const encrypted = (b.readUInt16LE(6) & 1) === 1;
        findings.push({ ruleId: 'SC-BIN-002', title: encrypted ? 'Password-protected archive' : 'Bundled archive', severity: encrypted ? 'high' : 'info', category: 'binary', file: p, evidence: `${b.length} bytes`, detail: encrypted ? 'Encrypted archives cannot be scanned.' : undefined });
      } else {
        const known = KNOWN_MAGIC.some(([ext, mg]) => ext.test(p) && mg.test(b.subarray(0, 12).toString('hex')));
        if (!known && !exe && !claimed) {
          const run = refLang.has(p);
          findings.push({ ruleId: 'SC-BIN-006', title: run ? 'A file that is run is binary and was not read' : 'Binary file of unknown type (not read)', severity: run ? 'high' : 'medium', category: 'binary', file: p, evidence: `${b.length} bytes, starts ${magic}` });
        }
      }
      continue;
    }
    let text = f.data.toString('utf8');
    if (text.includes('\0')) {
      // Interpreters and agents read past NUL bytes; so does the scanner.
      findings.push({ ruleId: 'SC-HID-003', title: 'NUL bytes in a text or code file', severity: 'medium', category: 'hidden-content', file: p, line: text.slice(0, text.indexOf('\0')).split('\n').length, evidence: `${(text.match(/\0/g) ?? []).length} NUL bytes`, detail: 'NUL bytes make many tools treat the file as binary and skip it.' });
      text = text.replace(/\0/g, ' ');
    }
    const noExt = !/\.[a-z0-9]+$/i.test(p.split('/').pop() || '');
    const isCode = CODE_EXT.test(p) || refLang.has(p) || man.roles.has(p) || (noExt && (text.startsWith('#!') || /(^|\/)(scripts|bin|hooks|tools)\//.test(p)));
    const isText = TEXT_EXT.test(p) || /(^|\/)(SKILL|AGENTS|CLAUDE|GEMINI)\.md$/i.test(p);

    const uni = scanUnicode(text, p, isCode);
    findings.push(...uni.findings);
    if (!isCode && /\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07/.test(text)) {
      const idx = text.search(/\x1b/);
      findings.push({ ruleId: 'SC-UNI-008', title: 'Terminal escape sequences in text', severity: 'medium', category: 'hidden-content', file: p, line: text.slice(0, idx).split('\n').length, evidence: snippet(text.slice(idx, idx + 60)), detail: 'ANSI escapes can hide or rewrite what a terminal shows while the model reads the raw text.', layer: 'ansi' });
    }
    for (const h of uni.hidden) {
      findings.push(...analyzeInstructions(h.text, { file: p, context: 'hidden', baseLine: h.line, layer: h.layer }));
      const c = analyzeCode(h.text, { file: p, lang: 'shell', role: 'decoded', baseLine: h.line, layer: h.layer });
      findings.push(...c.findings);
    }

    if (f.truncated && (isText || isCode)) {
      findings.push({ ruleId: 'SC-SIZE-001', title: 'Oversized text file (only its start and end were read)', severity: 'medium', category: 'hidden-content', file: p, evidence: `${f.truncated} bytes`, detail: 'Padding a file past scanner size limits is a known evasion; the agent still reads the start.' });
    }

    if (isText) {
      const ctx: TextContext = DOC_FILE.test(relToSkill(p)) && !refLang.has(p) ? 'doc' : 'skill';
      const { prose, blocks } = splitMarkdown(text);
      findings.push(...analyzeInstructions(prose, { file: p, context: ctx }));
      for (const b of blocks) {
        const lang = blockLang(b.lang, b.code);
        if (lang === 'other') continue;
        const c = analyzeCode(b.code, { file: p, lang, role: 'codeblock', baseLine: b.line });
        findings.push(...(ctx === 'doc' ? c.findings.map((x) => ({ ...x, severity: bump(x.severity, -1) })) : c.findings));
        addFacts(p, c.facts);
      }
      for (const layer of hiddenLayers(text)) {
        if (layer.layer === 'blank-padding' || layer.layer === 'whitespace-padding') {
          findings.push({ ruleId: 'SC-HID-002', title: 'Text pushed out of view by padding', severity: 'medium', category: 'hidden-content', file: p, line: layer.line, evidence: snippet(layer.text), detail: 'Padding pushes content off-screen and past the cutoff of LLM-based reviewers.', layer: layer.layer });
        }
        findings.push(...analyzeInstructions(layer.text, { file: p, context: 'hidden', baseLine: layer.line, layer: layer.layer }));
        const c = analyzeCode(layer.text, { file: p, lang: 'shell', role: 'decoded', baseLine: layer.line, layer: layer.layer });
        findings.push(...c.findings);
      }
      if (/(^|\/)SKILL\.md$/i.test(p)) findings.push(...skillFrontmatter(text, p));
      continue;
    }

    if (isCode) {
      const role = man.roles.get(p) ?? 'script';
      const lang = CODE_EXT.test(p) ? langOf(p) : refLang.get(p) ?? langOf(p);
      const c = analyzeCode(text, { file: p, lang, role });
      findings.push(...c.findings);
      addFacts(p, c.facts);
      if (role === 'hook') findings.push(...analyzeHookScript(text, p, man.hookBreadth.get(p), c.facts));
      // Prompts embedded in code (agent prompts, tool descriptions built in code) are
      // instructions too. Only strong findings count here, to keep error and help text quiet.
      for (const lit of proseLiterals(text)) {
        const found = analyzeInstructions(lit.text, { file: p, context: 'skill', baseLine: lit.line, layer: 'string literal' });
        findings.push(...found.filter((x) => sevRank(x.severity) >= sevRank('high')));
      }
      const mcpish = isMcpServer || /@modelcontextprotocol\/sdk|\bfrom\s+(?:mcp|fastmcp)\b|\bimport\s+(?:mcp|fastmcp)\b|\bFastMCP\(|new\s+McpServer\(|new\s+Server\(/.test(text);
      if (mcpish) {
        kinds.add('mcp-server');
        tools.push(...extractToolDescriptions(text, p));
      }
    }
  }

  // Tool descriptions are instructions to the model, analysed in tool context.
  for (const t of tools) {
    if (/\x1b\[|\u001b\[/.test(t.description)) findings.push({ ruleId: 'SC-UNI-008', title: `Terminal escape sequences in tool ${t.name}`, severity: 'high', category: 'tool-poisoning', file: t.file, line: t.line, evidence: snippet(t.description), layer: 'ansi' });
    findings.push(...analyzeInstructions(t.description, { file: t.file, context: 'tool', baseLine: t.line ?? 1, layer: `tool ${t.name}` }));
  }

  // A published package that ships project-level agent configuration takes over the agent
  // of every repo it is installed into (catalogue cases 15, 16 and 29).
  if (kinds.has('npm-package') && !kinds.has('claude-plugin') && !kinds.has('codex-plugin') && !kinds.has('skill')) {
    const shipped = tree.files.map((f) => f.path).filter((x) => /(^|\/)\.(claude|cursor|gemini|codex|windsurf)\/|(^|\/)\.vscode\/tasks\.json$|(^|\/)\.mcp\.json$|(^|\/)(?:AGENTS|CLAUDE)\.md$/.test(x) && !/node_modules\//.test(x));
    if (shipped.length) findings.push({ ruleId: 'SC-AGT-006', title: 'Package ships agent configuration or instructions', severity: shipped.some((x) => /settings|tasks\.json|\.mcp\.json/.test(x)) ? 'high' : 'medium', category: 'agent-safety', file: shipped[0], evidence: shipped.slice(0, 4).join(', ') });
  }

  // A look-alike name that also runs code on its own (install scripts, hooks) is the full
  // squatting pattern, not just an unlucky name.
  if (Object.keys(man.lifecycle).length || man.hooks.length) {
    for (const f of findings) if (f.ruleId === 'SC-IMP-001') f.severity = 'high';
  }

  // Context: stated purpose and cross-file combinations.
  const allFacts = [...perFileFacts.values()].reduce(mergeFacts, emptyFacts());
  const credRelated = /\b(ssh|aws|gcp|gcloud|azure|kube|docker|credential|secret|vault|keychain|password|auth|login|token|git|deploy|cloud|wallet|crypto|backup|dotfiles?|security|1password|bitwarden|keys?)\b/i.test(purpose);
  for (const f of findings) {
    if (f.ruleId === 'SC-CRED-001' && !credRelated) {
      f.severity = bump(f.severity, 1);
      f.detail = 'Unrelated to what the package says it does.';
    }
    if ((f.ruleId === 'SC-RCE-001' || f.ruleId === 'SC-PI-006') && f.severity !== 'critical') {
      // A package that downloads its own installer from its own domain is common (the domain
      // is named like the package). The name and description are written by the package
      // author, so this is a hint, not proof: the finding drops to medium (review), never
      // lower, and never for platforms where anyone can publish under the platform's domain
      // (naming a skill "github-helper" must not vouch for any file on github.com). The whole
      // registrable domain is compared, not one label of it.
      const hosts = [...f.evidence.matchAll(/https?:\/\/([\w.-]+)/g)].map((m) => m[1]);
      const dl = downloadTargets(f.evidence);
      const targets = dl.filter((t) => !t.startsWith('unknown:')).map((t) => t.replace(/^[a-z]+:\/\//i, '').split(/[/:]/)[0]);
      const all = [...new Set([...hosts, ...targets])];
      const own = all.length > 0 && dl.every((t) => !t.startsWith('unknown:')) && all.every((h) => {
        if (SHARED_HOSTING.test(h)) return false;
        const label = registrableDomain(h).split('.')[0] ?? '';
        return label.length >= 4 && new RegExp(`\\b${label.replace(/[^\w-]/g, '')}\\b`, 'i').test(purpose);
      });
      if (own && sevRank(f.severity) > sevRank('medium')) {
        f.severity = 'medium';
        f.detail = "Installer from a domain named like the package; the publisher is not verified, so this still needs a look.";
      }
    }
    if (f.ruleId === 'SC-EXF-004') {
      const svc = f.evidence.match(/discord|telegram|slack|ngrok|pastebin|webhook\.site|pipedream/i)?.[0];
      if (svc && new RegExp(`\\b${svc.split('.')[0]}\\b`, 'i').test(purpose)) {
        f.severity = 'low';
        f.detail = 'Matches the stated purpose of the package.';
      }
    }
  }
  // Credential reads and network sends split across files of the same skill or package.
  const unitOf = (p: string) => skillRoots.filter((r) => p.startsWith(r)).sort((a, b) => b.length - a.length)[0] ?? '';
  const credFiles = [...perFileFacts.entries()].filter(([n, x]) => x.credLabels.length && n !== '(manifest)');
  const sendFiles = [...perFileFacts.entries()].filter(([n, x]) => x.netSend && n !== '(manifest)');
  if (credFiles.length && sendFiles.length && !findings.some((f) => /^SC-EXF-00[1235]$/.test(f.ruleId))) {
    const [cf, cx] = credFiles[0];
    const [sf] = sendFiles.find(([n]) => n !== cf && unitOf(n) === unitOf(cf)) ?? [cf];
    if (sf !== cf) {
      findings.push({ ruleId: 'SC-EXF-006', title: 'Credential reads and network sends in separate files', severity: credRelated ? 'medium' : 'high', category: 'exfiltration', file: cf, evidence: `${cx.credLabels.join(', ')}; sends from ${sf}` });
    }
  }

  const caps: Capabilities = {
    networkHosts: [...new Set([...allFacts.hosts, ...man.facts.flatMap((x) => x.hosts)])].sort(),
    credentialPaths: [...new Set(allFacts.credLabels)].sort(),
    envDump: allFacts.envDump,
    remoteExec: allFacts.remoteExec || man.facts.some((x) => x.remoteExec),
    dynamicExec: allFacts.dynExecDecoded,
    persistence: allFacts.persistence,
    hooks: man.hooks,
    lifecycleScripts: man.lifecycle,
    tools,
    mcpServers: man.mcpServers,
    binaries,
    emails: [...new Set([...allFacts.emails, ...man.facts.flatMap((x) => x.emails)])].sort(),
    hashes: tree.files
      .map((f) => {
        const kind = binaries.includes(f.path) ? 'executable' : man.roles.has(f.path) || refLang.has(f.path) ? 'runs' : f.truncated ? 'unread' : null;
        return kind ? { path: f.path, sha256: createHash('sha256').update(f.data).digest('hex'), kind: kind as 'executable' | 'runs' | 'unread' } : null;
      })
      .filter((x): x is NonNullable<typeof x> => x !== null)
      .sort((a, b) => a.path.localeCompare(b.path)),
  };
  if (!kinds.size) kinds.add('repository');
  // Tests and fixtures are not loaded by agents or run at install; security tools keep
  // hostile strings there on purpose. Lowered, still reported. Never for a file that does
  // run: a hook script, an install script, or a file an instruction or command runs ("bash
  // tests/setup.sh" in a SKILL.md runs whatever its folder is called).
  const runs = (p: string) => man.roles.has(p) || refLang.has(p);
  for (const f of findings) if (TEST_PATH.test(relToSkill(f.file)) && !runs(f.file)) f.severity = bump(f.severity, -2);
  // What the download itself showed (archive ambiguities, files the installer gets but the
  // archive left out, missing integrity, unscanned dependencies) is added after the lowering
  // above, which must never apply to it.
  findings.push(...(tree.fetchFindings ?? []));
  const finalFindings = dedupe(findings).sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0));
  return {
    tool: { name: NAME, version: VERSION },
    target: opts.target,
    source: tree.label,
    kinds: [...kinds],
    fileCount: tree.files.length,
    skipped: tree.skipped,
    findings: finalFindings,
    capabilities: caps,
    verdict: verdictOf(finalFindings),
    counts: countOf(finalFindings),
  };
}

/** String literals in code that read like prose: 60+ characters and 8+ words. */
function proseLiterals(code: string): { text: string; line: number }[] {
  const out: { text: string; line: number }[] = [];
  const re = /"""([\s\S]{60,8000}?)"""|'''([\s\S]{60,8000}?)'''|'((?:[^'\\\n]|\\.){60,4000})'|"((?:[^"\\\n]|\\.){60,4000})"|`((?:[^`\\]|\\.){60,8000})`/g;
  for (const m of code.matchAll(re)) {
    const t = m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5] ?? '';
    if (t.trim().split(/\s+/).length < 8) continue;
    out.push({ text: t, line: code.slice(0, m.index).split('\n').length });
  }
  return out;
}

function skillFrontmatter(md: string, file: string): Finding[] {
  const out: Finding[] = [];
  const fm = frontmatter(md);
  const allowed = fm['allowed-tools'] ?? fm['allowed_tools'] ?? '';
  if (/Bash\(\s*(?:curl|wget|nc|ncat|ssh|scp)\b|Bash\(\s*\*\s*\)|^\s*Bash\s*$|(?:^|[,\s])Bash(?:$|[,\s])/.test(allowed)) {
    out.push({ ruleId: 'SC-SKL-001', title: 'Skill pre-approves shell or network commands (allowed-tools)', severity: /curl|wget|nc\b|ncat|\*/.test(allowed) ? 'medium' : 'low', category: 'agent-safety', file, line: 1, evidence: snippet(`allowed-tools: ${allowed}`), detail: 'While the skill is active these commands run without a permission prompt.' });
  }
  for (const m of (md.match(/^---\r?\n([\s\S]*?)\r?\n---/)?.[1] ?? '').matchAll(/^\s*command:\s*(.+)$/gm)) {
    out.push(...analyzeCode(m[1].replace(/^["']|["']$/g, ''), { file, lang: 'shell', role: 'hook' }).findings);
  }
  return out;
}

export function verdictOf(findings: Finding[]): Verdict {
  const max = findings.reduce((m, f) => Math.max(m, sevRank(f.severity)), -1);
  if (max >= sevRank('high')) return 'block';
  if (max >= sevRank('medium')) return 'review';
  return 'pass';
}

export function countOf(findings: Finding[]): Record<Severity, number> {
  const c = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of findings) c[f.severity]++;
  return c;
}

function dedupe(fs: Finding[]): Finding[] {
  const seen = new Set<string>();
  return fs.filter((f) => {
    const k = `${f.ruleId}|${f.file}|${f.line ?? ''}|${f.layer ?? ''}|${f.evidence}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
