// Shared types for the scanner. Everything a scan produces is plain data so it can be
// serialised to JSON or SARIF, compared between versions (diff), and asserted in tests.

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export const SEVERITY_ORDER: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export function sevRank(s: Severity): number {
  return SEVERITY_ORDER.indexOf(s);
}

export function bump(s: Severity, by: number): Severity {
  const i = Math.max(0, Math.min(SEVERITY_ORDER.length - 1, sevRank(s) + by));
  return SEVERITY_ORDER[i];
}

export type Category =
  | 'prompt-injection'
  | 'hidden-content'
  | 'tool-poisoning'
  | 'credential-access'
  | 'exfiltration'
  | 'remote-code'
  | 'obfuscation'
  | 'persistence'
  | 'defense-evasion'
  | 'agent-safety'
  | 'hook'
  | 'install-script'
  | 'supply-chain'
  | 'rug-pull'
  | 'binary';

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: Category;
  /** Path relative to the scanned root, using forward slashes. */
  file: string;
  line?: number;
  /** Short excerpt that triggered the finding, already redacted and truncated. */
  evidence: string;
  /** Why this matters, in one or two sentences. */
  detail?: string;
  /** Where the content was found when it was not plain text, e.g. "html-comment", "base64", "unicode-tags". */
  layer?: string;
}

export type ArtifactKind =
  | 'skill'
  | 'claude-plugin'
  | 'codex-plugin'
  | 'mcp-server'
  | 'mcp-config'
  | 'npm-package'
  | 'tools-list'
  | 'agent-config'
  | 'repository';

export interface HookEntry {
  event: string;
  matcher: string;
  command: string;
  file: string;
}

export interface ToolDescription {
  name: string;
  description: string;
  file: string;
  line?: number;
}

/** What the artifact can do, independent of whether it looks malicious. Used by diff. */
export interface Capabilities {
  networkHosts: string[];
  credentialPaths: string[];
  envDump: boolean;
  remoteExec: boolean;
  dynamicExec: boolean;
  persistence: boolean;
  hooks: HookEntry[];
  lifecycleScripts: Record<string, string>;
  tools: ToolDescription[];
  mcpServers: { name: string; command: string; file: string }[];
  binaries: string[];
  /** Fixed email recipients found in code (BCC/CC). */
  emails: string[];
  /**
   * SHA-256 of every bundled executable, every file that runs (hook, install script, a file
   * an instruction or command runs) and every file that was not fully read. A diff compares
   * them: a swapped binary or a changed script that no rule fires on still shows.
   */
  hashes?: { path: string; sha256: string; kind: 'executable' | 'runs' | 'unread' }[];
}

export type Verdict = 'pass' | 'review' | 'block';

export interface ScanResult {
  tool: { name: string; version: string };
  target: string;
  /** Human-readable description of what was fetched, e.g. "npm postmark-mcp@1.0.16". */
  source: string;
  kinds: ArtifactKind[];
  fileCount: number;
  skipped: string[];
  findings: Finding[];
  capabilities: Capabilities;
  verdict: Verdict;
  counts: Record<Severity, number>;
  /** Per-stage verdicts when more than the static stage ran. */
  stages?: Stages;
}

export interface Stages {
  static: Verdict;
  model?: {
    provider: string;
    model?: string;
    verdict: 'malicious' | 'suspicious' | 'benign' | 'error';
    summary?: string;
    error?: string;
    files: string[];
    ungrounded?: number;
    demoted?: boolean;
  };
  behaviour?: {
    sandbox: string;
    verdict: Verdict | 'error';
    runs: { what: string; command: string; exit: number | null; timedOut: boolean; events: number; stderr?: string }[];
    /** Candidates the overall time budget left no room for (each is also a review finding). */
    notRun?: string[];
    error?: string;
  };
}

export interface DiffResult {
  tool: { name: string; version: string };
  old: { target: string; source: string; verdict: Verdict };
  new: { target: string; source: string; verdict: Verdict };
  /** Findings present in the new version and not in the old one, plus capability changes. */
  added: Finding[];
  removed: Finding[];
  verdict: Verdict;
  counts: Record<Severity, number>;
}

/** An in-memory file tree. Nothing fetched from a registry is ever written to disk or run. */
export interface VFile {
  path: string;
  data: Buffer;
  mode?: number;
  /** Original size when only the head and tail were kept (oversized file). */
  truncated?: number;
}

export interface FileTree {
  label: string;
  files: VFile[];
  skipped: string[];
  /** Symlinks inside the target: reported, never followed. */
  links?: { path: string; target: string }[];
  /**
   * Findings about the fetch itself rather than any file's content: an archive that can be
   * read in more than one way, files the installer gets that the download left out
   * (export-ignore, submodules), a missing or weak integrity value, dependencies that were
   * not scanned. The resolver builds them; scanTree appends them unchanged.
   */
  fetchFindings?: Finding[];
}
