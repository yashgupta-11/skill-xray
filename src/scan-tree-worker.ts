// Worker entry for scanWithLimit (scan-limit.ts): scans one in-memory tree so the parent can
// terminate it at the time limit. File contents arrive as Uint8Array after the structured
// clone and are turned back into Buffers without copying.

import { parentPort, workerData } from 'node:worker_threads';
import { scanTree } from './scan.js';
import type { FileTree } from './types.js';

const { tree, target } = workerData as { tree: FileTree; target: string };
try {
  const files = tree.files.map((f) => ({ ...f, data: Buffer.from(f.data.buffer, f.data.byteOffset, f.data.byteLength) }));
  parentPort?.postMessage({ ok: true, result: scanTree({ ...tree, files }, { target }) });
} catch (e) {
  parentPort?.postMessage({ ok: false, error: (e as Error).message });
}
