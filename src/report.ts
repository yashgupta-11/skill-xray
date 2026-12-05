// Output formats: readable text for people, JSON for scripts, SARIF 2.1.0 for code scanning.

import type { DiffResult, Finding, ScanResult, Severity } from './types.js';
import { sevRank } from './types.js';
import { visible } from './analyzers/util.js';
import { HOMEPAGE, NAME } from './version.js';

// Every string that came from the scanned package is passed through clean(): raw escape
// codes in a server name could clear the terminal and draw a fake verdict.
const clean = (s: string) => visible(s).replace(/\x1b/g, '<ESC>').replace(/\r?\n/g, '<U+000A>').replace(/\t/g, ' ');

const COLORS: Record<Severity, string> = { critical: '\x1b[1;31m', high: '\x1b[31m', medium: '\x1b[33m', low: '\x1b[36m', info: '\x1b[2m' };
const RESET = '\x1b[0m';

function paint(s: string, sev: Severity, color: boolean): string {
  return color ? COLORS[sev] + s + RESET : s;
}

function findingLines(f: Finding, color: boolean): string[] {
  const loc = clean(f.file) + (f.line ? `:${f.line}` : '') + (f.layer ? `  (in ${clean(f.layer)})` : '');
  const out = [`${paint(f.severity.padEnd(8), f.severity, color)} ${clean(f.title)}  [${f.ruleId}]`, `         ${loc}`];
  if (f.evidence) out.push(`         ${clean(f.evidence)}`);
  if (f.detail) out.push(`         ${clean(f.detail)}`);
  return out;
}

function countLine(c: Record<Severity, number>): string {
  return (['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map((s) => `${c[s]} ${s}`).join(', ');
}

export function textReport(r: ScanResult, opts: { color: boolean; minSeverity: Severity }): string {
  const lines: string[] = [];
  lines.push(`${NAME} ${r.tool.version}: ${clean(r.source)}`);
  lines.push(`Type: ${r.kinds.join(', ')}; ${r.fileCount} files read${r.skipped.length ? `, ${r.skipped.length} skipped` : ''}`);
  const v = r.verdict === 'block' ? 'block' : r.verdict === 'review' ? 'review' : 'pass';
  const vsev: Severity = v === 'block' ? 'critical' : v === 'review' ? 'medium' : 'info';
  lines.push(`Verdict: ${paint(v, vsev, opts.color)} (${countLine(r.counts)})`);
  if (r.stages) {
    const st = [`static ${r.stages.static}`];
    const m = r.stages.model;
    if (m) st.push(`model ${m.verdict}${m.model ? ` (${clean(m.model)} via ${m.provider})` : ` (${m.provider})`}${m.demoted ? ', lowered a static block to review' : ''}${m.error ? ': ' + clean(m.error) : ''}`);
    const b = r.stages.behaviour;
    if (b) st.push(`behaviour ${b.verdict} (${b.sandbox}, ${b.runs.length} runs${b.notRun?.length ? `, ${b.notRun.length} not run: ${b.notRun.slice(0, 4).map(clean).join(', ')}` : ''})${b.error ? ': ' + clean(b.error) : ''}`);
    lines.push(`Stages: ${st.join('; ')}`);
    if (m?.summary) lines.push(`Model summary: ${clean(m.summary)}`);
  }
  const shown = r.findings.filter((f) => sevRank(f.severity) >= sevRank(opts.minSeverity));
  if (shown.length) lines.push('');
  for (const f of shown) lines.push(...findingLines(f, opts.color), '');
  const hidden = r.findings.length - shown.length;
  if (hidden) lines.push(`${hidden} lower-severity findings not shown (--min-severity info shows all).`);
  const c = r.capabilities;
  const capLines: string[] = [];
  const list = (xs: string[], n = 12) => xs.slice(0, n).map(clean).join(', ') + (xs.length > n ? ` and ${xs.length - n} more` : '');
  if (c.networkHosts.length) capLines.push(`Network: ${list(c.networkHosts)}`);
  if (c.credentialPaths.length) capLines.push(`Reads: ${list(c.credentialPaths)}`);
  if (c.hooks.length) capLines.push(`Hooks: ${list(c.hooks.map((h) => h.event + (h.matcher ? `[${h.matcher}]` : '')))}`);
  if (Object.keys(c.lifecycleScripts).length) capLines.push(`Install scripts: ${list(Object.keys(c.lifecycleScripts))}`);
  if (c.tools.length) capLines.push(`MCP tool descriptions read: ${c.tools.length}`);
  if (c.mcpServers.length) capLines.push(`MCP servers: ${list(c.mcpServers.map((x) => x.name))}`);
  if (capLines.length) lines.push('Capabilities', ...capLines.map((l) => '  ' + l));
  // A pass is the absence of known patterns, not a safety verdict: say so where it is read.
  if (r.verdict === 'pass') lines.push('', 'No known risk pattern was found. That is not a guarantee that the package is safe: detection is best effort, and false negatives and false positives occur.');
  return lines.join('\n').replace(/\n{3,}/g, '\n\n') + '\n';
}

export function diffTextReport(d: DiffResult, opts: { color: boolean; minSeverity: Severity }): string {
  const lines: string[] = [];
  lines.push(`${NAME} ${d.tool.version}: diff`);
  lines.push(`Old: ${clean(d.old.source)} (${d.old.verdict})`);
  lines.push(`New: ${clean(d.new.source)} (${d.new.verdict})`);
  const vsev: Severity = d.verdict === 'block' ? 'critical' : d.verdict === 'review' ? 'medium' : 'info';
  lines.push(`New risk: ${paint(d.verdict, vsev, opts.color)} (${countLine(d.counts)})`);
  const shown = d.added.filter((f) => sevRank(f.severity) >= sevRank(opts.minSeverity));
  if (shown.length) lines.push('', 'Added in the new version:', '');
  for (const f of shown) lines.push(...findingLines(f, opts.color), '');
  if (d.removed.length) lines.push(`${d.removed.length} findings from the old version are gone.`);
  return lines.join('\n') + '\n';
}

const SEC_SCORE: Record<Severity, string> = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '1.0' };
const LEVEL: Record<Severity, string> = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };

export function sarifReport(findings: Finding[], version: string, target: string): object {
  const rules = new Map<string, Finding>();
  for (const f of findings) if (!rules.has(f.ruleId)) rules.set(f.ruleId, f);
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: NAME,
            version,
            // Code scanning links each alert's tool to this page.
            informationUri: HOMEPAGE,
            rules: [...rules.values()].map((f) => ({
              id: f.ruleId,
              name: f.ruleId,
              shortDescription: { text: f.title },
              properties: { tags: ['security', f.category], 'security-severity': SEC_SCORE[f.severity] },
            })),
          },
        },
        automationDetails: { id: `${NAME}/${target}` },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: LEVEL[f.severity],
          message: { text: `${f.title}: ${f.evidence}${f.detail ? ' ' + f.detail : ''}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file.startsWith('(') ? '.' : f.file },
                ...(f.line ? { region: { startLine: f.line } } : {}),
              },
            },
          ],
          properties: { severity: f.severity, category: f.category, ...(f.layer ? { layer: f.layer } : {}), 'security-severity': SEC_SCORE[f.severity] },
        })),
      },
    ],
  };
}
