// Library entry point. Other tools (installers, registries, CI actions) import these.

import { resolveTarget, type ResolveOptions } from './resolve/index.js';
import { scanTree } from './scan.js';
import { diffScans } from './diff.js';
import type { DiffResult, ScanResult } from './types.js';
import { judgeScan, type JudgeOptions } from './judge/index.js';

export type * from './types.js';
export { scanTree, verdictOf } from './scan.js';
export { diffScans } from './diff.js';
export { resolveTarget, parseTarget } from './resolve/index.js';
export { sarifReport, textReport, diffTextReport } from './report.js';
export { VERSION } from './version.js';

export * from './judge/index.js';

export interface CheckOptions extends ResolveOptions {
  /** Ask a model to review the package after the static scan (see judge/). */
  judge?: JudgeOptions;
}

/** Scans a local path, GitHub repo (owner/repo), npm package (npm:name) or MCP config. */
export async function check(target: string, opts: CheckOptions = {}): Promise<ScanResult> {
  const tree = await resolveTarget(target, opts);
  const scan = scanTree(tree, { target });
  if (!opts.judge) return scan;
  return (await judgeScan(tree, scan, opts.judge)).result;
}

/** Reports risk that a new version adds over an old one. */
export async function diff(oldTarget: string, newTarget: string, opts: ResolveOptions = {}): Promise<DiffResult> {
  const [a, b] = await Promise.all([check(oldTarget, opts), check(newTarget, opts)]);
  return diffScans(a, b);
}
