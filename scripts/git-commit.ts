// The commit a result file was produced from, for bench and eval scripts.
//
// "-dirty" marks a run made with uncommitted changes to anything but the result files
// themselves: such a result cannot be reproduced from the commit it names. Changes under
// bench/results/ do not count, because writing one result file must not mark the next run
// of the same commit as dirty.

import { execFileSync } from 'node:child_process';

export function gitCommit(root: string): string {
  try {
    const sha = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
    const dirty = execFileSync('git', ['status', '--porcelain', '--untracked-files=no', '--', '.', ':(exclude)bench/results'], { cwd: root, encoding: 'utf8' }).trim();
    return dirty ? `${sha}-dirty` : sha;
  } catch {
    return 'unknown';
  }
}
