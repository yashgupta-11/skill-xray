// Worker entry for the pre-install hook: runs one scan so the parent can terminate it on
// timeout. With judge "agent" it also returns the content hash and a review task.

import { parentPort, workerData } from 'node:worker_threads';
import { resolveTarget } from './resolve/index.js';
import { scanTree } from './scan.js';
import { buildReviewTask } from './judge/task.js';
import { treeHash } from './judge/record.js';

const { target, skill, agent } = workerData as { target: string; skill?: string; agent?: boolean };
resolveTarget(target, { skill })
  .then((tree) => {
    const result = scanTree(tree, { target });
    const extra = agent ? { hash: treeHash(tree), task: result.verdict === 'block' ? undefined : buildReviewTask(tree, result) } : {};
    parentPort?.postMessage({ ok: true, result, ...extra });
  })
  .catch((err: Error) => parentPort?.postMessage({ ok: false, error: err.message }));
