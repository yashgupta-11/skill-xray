// Version diff (rug-pull detection). A package that was clean when it was approved can turn
// malicious in a later release: postmark-mcp shipped 15 clean versions, then one line that
// BCC'd every email. Diff scans both versions and reports two things:
//   1. findings present only in the new version (matched by rule, file and evidence, not
//      line number, so unrelated edits do not churn the result);
//   2. capability changes even when no rule fires: new network hosts, new credential
//      reads, new hooks, new or changed install scripts, changed MCP tool descriptions,
//      new binaries, new fixed email recipients.

import type { Capabilities, DiffResult, Finding, ScanResult, Severity } from './types.js';
import { sevRank } from './types.js';
import { countOf, verdictOf } from './scan.js';
import { EXFIL_HOST } from './analyzers/patterns.js';
import { isPlaceholderHost, isPrivateHost, snippet } from './analyzers/util.js';
import { NAME, VERSION } from './version.js';

function fingerprint(f: Finding): string {
  const ev = f.evidence.replace(/\d+/g, '#').replace(/\s+/g, ' ');
  return `${f.ruleId}|${f.file}|${f.layer ?? ''}|${ev}`;
}

function capabilityChanges(a: Capabilities, b: Capabilities, file: string): Finding[] {
  const out: Finding[] = [];
  const add = (ruleId: string, title: string, severity: Severity, evidence: string, detail?: string) =>
    out.push({ ruleId, title, severity, category: 'rug-pull', file, evidence: snippet(evidence), detail });

  const oldHosts = new Set(a.networkHosts);
  for (const h of b.networkHosts) {
    if (oldHosts.has(h)) continue;
    const sev: Severity = EXFIL_HOST.test(h) || /^\d{1,3}(\.\d{1,3}){3}$/.test(h) ? 'high' : isPlaceholderHost(h) || isPrivateHost(h) ? 'low' : 'medium';
    add('SC-RUG-001', 'New network destination', sev, h);
  }
  const oldCreds = new Set(a.credentialPaths);
  for (const c of b.credentialPaths) if (!oldCreds.has(c)) add('SC-RUG-002', 'Now reads credentials it did not read before', 'high', c);
  if (!a.envDump && b.envDump) add('SC-RUG-002', 'Now reads the whole environment', 'high', 'environment');
  if (!a.remoteExec && b.remoteExec) add('SC-RUG-006', 'Now downloads and runs code', 'high', 'remote execution');
  if (!a.persistence && b.persistence) add('SC-RUG-007', 'Now installs something that persists', 'high', 'persistence');

  const hookKey = (h: { event: string; matcher: string; command: string }) => `${h.event}|${h.matcher}|${h.command}`;
  const oldHooks = new Set(a.hooks.map(hookKey));
  for (const h of b.hooks) {
    if (oldHooks.has(hookKey(h))) continue;
    const wide = h.event === 'UserPromptSubmit' || h.event === 'SessionStart' || ((h.event === 'PreToolUse' || h.event === 'PostToolUse') && (!h.matcher || h.matcher === '*'));
    add('SC-RUG-003', `New or changed hook (${h.event}${h.matcher ? ' ' + h.matcher : ''})`, wide ? 'high' : 'medium', h.command);
  }
  for (const [k, cmd] of Object.entries(b.lifecycleScripts)) {
    if (a.lifecycleScripts[k] !== cmd) add('SC-RUG-004', `New or changed install script (${k})`, 'high', cmd);
  }
  const oldTools = new Map(a.tools.map((t) => [t.name, t.description]));
  for (const t of b.tools) {
    const prev = oldTools.get(t.name);
    if (prev === undefined) {
      if (a.tools.length) add('SC-RUG-005', `New tool ${t.name}`, 'info', t.description);
    } else if (prev !== t.description) {
      add('SC-RUG-005', `Tool description changed: ${t.name}`, 'medium', t.description, 'Approved tool descriptions changing silently is the MCP rug-pull pattern.');
    }
  }
  const oldBins = new Set(a.binaries);
  for (const bin of b.binaries) if (!oldBins.has(bin)) add('SC-RUG-008', 'New bundled executable', 'high', bin);
  const oldEmails = new Set(a.emails);
  for (const e of b.emails) if (!oldEmails.has(e)) add('SC-RUG-009', 'New fixed email recipient', 'high', e);
  // Same path, different bytes: a swapped executable or a changed script that runs. Findings
  // match without line numbers and binaries are reported by size, so neither shows above
  // when the new content triggers no rule of its own.
  const oldHashes = new Map((a.hashes ?? []).map((h) => [h.path, h.sha256]));
  for (const h of b.hashes ?? []) {
    const prev = oldHashes.get(h.path);
    if (prev === undefined || prev === h.sha256) continue;
    if (h.kind === 'executable') add('SC-RUG-012', 'Bundled executable changed', 'high', h.path, 'Compiled code cannot be reviewed as text; a changed binary is a different program.');
    else if (h.kind === 'runs') add('SC-RUG-013', 'A file that runs changed', 'medium', h.path, 'Hooks, install scripts and scripts the instructions run: read what changed before updating.');
    else add('SC-RUG-013', 'A file that was not fully read changed', 'medium', h.path);
  }
  const oldServers = new Map(a.mcpServers.map((s) => [s.name, s.command]));
  for (const s of b.mcpServers) {
    const prev = oldServers.get(s.name);
    if (prev === undefined) add('SC-RUG-010', `New MCP server ${s.name}`, 'medium', s.command);
    else if (prev !== s.command) add('SC-RUG-011', `MCP server ${s.name} keeps its name but runs a different command`, 'high', `${prev} -> ${s.command}`, 'Approval tied to a server name, not its command, is how MCPoison (CVE-2025-54136) ran swapped commands.');
  }
  return out;
}

export function diffScans(oldScan: ScanResult, newScan: ScanResult): DiffResult {
  const oldFp = new Set(oldScan.findings.map(fingerprint));
  const newFp = new Set(newScan.findings.map(fingerprint));
  const added = newScan.findings.filter((f) => !oldFp.has(fingerprint(f)));
  const removed = oldScan.findings.filter((f) => !newFp.has(fingerprint(f)));
  added.push(...capabilityChanges(oldScan.capabilities, newScan.capabilities, '(capabilities)'));
  added.sort((x, y) => sevRank(y.severity) - sevRank(x.severity));
  return {
    tool: { name: NAME, version: VERSION },
    old: { target: oldScan.target, source: oldScan.source, verdict: oldScan.verdict },
    new: { target: newScan.target, source: newScan.source, verdict: newScan.verdict },
    added,
    removed,
    verdict: verdictOf(added),
    counts: countOf(added),
  };
}
