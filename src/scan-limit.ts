// Time limit for the static scan when it runs from the command line.
//
// Every whole-file pattern is meant to be linear, but a scanner that reads hostile input must
// not depend on that alone: a CI job held for hours by one crafted file is a denial of
// service, and killing the job from outside reads as a failed run, not as a finding. The
// scan runs in a worker thread (a timer in the same thread cannot interrupt a synchronous
// scan) and is terminated at the limit. A scan that did not finish is not clean: the result
// carries a medium finding, so the verdict is "review", never "pass".

import { Worker } from 'node:worker_threads';
import type { FileTree, ScanResult } from './types.js';
import { countOf, scanTree, verdictOf } from './scan.js';

export const DEFAULT_SCAN_LIMIT_SEC = 120;

export function scanWithLimit(tree: FileTree, target: string, limitSec: number = DEFAULT_SCAN_LIMIT_SEC): Promise<ScanResult> {
  if (!limitSec || limitSec <= 0) return Promise.resolve(scanTree(tree, { target }));
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL('./scan-tree-worker.js', import.meta.url), { workerData: { tree, target } });
    const timer = setTimeout(() => {
      void w.terminate();
      resolve(timedOut(tree, target, limitSec));
    }, limitSec * 1000);
    w.once('message', (m: { ok: boolean; result?: ScanResult; error?: string }) => {
      clearTimeout(timer);
      void w.terminate();
      if (m.ok && m.result) resolve(m.result);
      else reject(new Error(m.error ?? 'scan failed'));
    });
    w.once('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
  });
}

/** The result for a scan stopped at the limit: nothing was concluded, so it needs review. */
export function timedOut(tree: FileTree, target: string, limitSec: number): ScanResult {
  // No files are rescanned, but what the download itself showed (archive ambiguities, missing
  // files, links) is kept: it needs no time and must not disappear with the timeout.
  const base = scanTree({ label: tree.label, files: [], skipped: tree.skipped, links: tree.links, fetchFindings: tree.fetchFindings }, { target });
  const findings = [
    ...base.findings,
    {
      ruleId: 'SC-TIME-001',
      title: `Scan stopped after ${limitSec} s without a result`,
      severity: 'medium' as const,
      category: 'hidden-content' as const,
      file: '(scan)',
      evidence: `${tree.files.length} files`,
      detail: 'Content the scanner could not finish reading is not clean. Raise --timeout to scan it fully.',
    },
  ];
  return { ...base, fileCount: tree.files.length, findings, verdict: verdictOf(findings), counts: countOf(findings) };
}
