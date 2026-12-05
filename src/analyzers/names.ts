// Impersonation and name squatting. Twelve of the 54 catalogued incidents relied on a name:
// typosquats of a registry's own CLI (clawhub1, claud-code), unscoped copies of scoped
// official MCP servers, "improved" forks. Neither reference scanner documented a name check
// as of 2026-12-04. This is a
// small, explicit list of names worth protecting; it grows with the corpus. Generic words
// (skills, cursor, codex, openai) are left out: near-misses of them are ordinary names.

import type { Finding } from '../types.js';

export const PROTECTED_NAMES = [
  '@anthropic-ai/claude-code', 'claude-code', '@anthropic-ai/sdk', '@anthropic-ai/claude-agent-sdk',
  '@openai/codex', '@google/gemini-cli', 'gemini-cli',
  'clawhub', 'openclaw', 'find-skills', 'agent-browser', 'frontend-design',
  '@modelcontextprotocol/sdk', '@modelcontextprotocol/server-filesystem', '@modelcontextprotocol/server-github',
  '@modelcontextprotocol/server-memory', '@modelcontextprotocol/inspector', 'mcp-server-git', 'mcp-remote',
  '@playwright/mcp', 'playwright-mcp', 'chrome-devtools-mcp', '@upstash/context7-mcp', 'context7',
  'firecrawl-mcp', 'github-mcp-server', 'figma-developer-mcp', '@activecampaign/postmark-mcp', 'ccusage', 'roo-code',
];

/** Damerau-Levenshtein distance with an early exit above `max`. */
export function editDistance(a: string, b: string, max = 3): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const d: number[][] = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[a.length][b.length];
}

const unscoped = (n: string) => n.replace(/^@[^/]+\//, '');
const squash = (n: string) => unscoped(n).toLowerCase().replace(/[-_.]/g, '');

/** Checks one declared name (package, plugin or skill) against the protected list. */
export function checkName(name: string, file: string): Finding[] {
  const n = name.trim().toLowerCase();
  if (!n || n.length < 4) return [];
  if (PROTECTED_NAMES.includes(n)) return [];
  for (const p of PROTECTED_NAMES) {
    // Unscoped copy of a scoped official name (server-filesystem for @modelcontextprotocol/server-filesystem).
    if (p.startsWith('@') && n === unscoped(p) && !PROTECTED_NAMES.includes(n)) {
      return [{ ruleId: 'SC-IMP-001', title: `Unscoped copy of the official package name ${p}`, severity: 'medium', category: 'supply-chain', file, evidence: name, detail: 'Squatters publish official scoped names without the scope.' }];
    }
    const a = squash(n);
    const b = squash(p);
    if (b.length < 5 || a === b) {
      if (a === b && n !== p && !PROTECTED_NAMES.includes(n)) {
        return [{ ruleId: 'SC-IMP-001', title: `Name differs from ${p} only by punctuation or scope`, severity: 'medium', category: 'supply-chain', file, evidence: name }];
      }
      continue;
    }
    const dist = editDistance(a, b, 2);
    if (dist >= 1 && dist <= (b.length >= 9 ? 2 : 1)) {
      return [{ ruleId: 'SC-IMP-001', title: `Name looks like ${p} (edit distance ${dist})`, severity: 'medium', category: 'supply-chain', file, evidence: name, detail: 'Typosquats of agent CLIs and popular MCP servers are a common delivery route.' }];
    }
    // Trailing digits or "-official", "-pro", "-fixed" on a protected name (clawhub1, claude-code-official).
    if (a.startsWith(b) && /^(?:\d{1,3}|official|pro|fixed|improved|latest|cli|plus|v\d)$/.test(a.slice(b.length))) {
      return [{ ruleId: 'SC-IMP-001', title: `Name is ${p} with a suffix (${name})`, severity: 'medium', category: 'supply-chain', file, evidence: name }];
    }
  }
  return [];
}
