#!/usr/bin/env node
// Keeps every place that names the package and its version in step with package.json.
//
// Why this exists: the hook presets, the bundled skill and the text the hook hands to an
// agent all tell a machine to run `npx --yes <name>@<version>`. If any of them named a
// different package, or a version that was never published, an agent or a hook would fetch
// and run whatever sits under that name on npm, on every Bash call, with --yes. For a
// supply-chain scanner that is the worst failure it could have. So package.json is the one
// source, and the other files are generated from it:
//
//   src/version.ts                    NAME, VERSION, NPX (the pinned command) and HOMEPAGE
//   presets/*.json                    the hook command
//   skills/skill-xray/SKILL.md        every command the skill tells an agent to run
//   plugins/skill-xray/               the Claude Code plugin: plugin.json's hook command and
//                                     "version" (Claude Code keeps users on that version until it
//                                     changes), and skills/skill-xray/SKILL.md, a copy of the skill
//                                     above (the plugin lives in its own folder so an install copies
//                                     only that folder, not the corpus or a node_modules built from
//                                     package-lock.json)
//
// Usage:
//   node scripts/sync-version.mjs           rewrite the files (run after a version bump; npm
//                                           runs it from the "version" script)
//   node scripts/sync-version.mjs --check   change nothing; exit 1 if any file has drifted
//                                           (the build runs this, so a drifted tree fails CI)

import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const NPX = `npx --yes ${pkg.name}@${pkg.version}`;
const check = process.argv.includes('--check');

// Any pinned npx command, whatever name and version it carries now. Matching the old name
// too means a rename is picked up instead of silently leaving the old command in place.
const PINNED = /npx --yes [a-z0-9@/._-]+@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?/g;

const wanted = new Map();
wanted.set(
  join(root, 'src', 'version.ts'),
  [
    '// Generated from package.json by scripts/sync-version.mjs. Do not edit by hand: change',
    '// package.json and run `node scripts/sync-version.mjs` (npm version does it for you).',
    `export const NAME = '${pkg.name}';`,
    `export const VERSION = '${pkg.version}';`,
    '/** The pinned command agents and hooks are told to run. */',
    `export const NPX = '${NPX}';`,
    '/** Project page, used as the SARIF informationUri. */',
    `export const HOMEPAGE = '${String(pkg.homepage ?? '').replace(/#.*$/, '')}';`,
    '',
  ].join('\n'),
);
for (const f of readdirSync(join(root, 'presets')).filter((n) => n.endsWith('.json'))) {
  const p = join(root, 'presets', f);
  wanted.set(p, readFileSync(p, 'utf8').replace(PINNED, NPX));
}
const skill = readFileSync(join(root, 'skills', pkg.name, 'SKILL.md'), 'utf8').replace(PINNED, NPX);
wanted.set(join(root, 'skills', pkg.name, 'SKILL.md'), skill);
{
  // The plugin's version decides when Claude Code offers users an update, so it follows the
  // package version too; a release that forgot it would leave plugin users on the old hook.
  const dir = join(root, 'plugins', pkg.name);
  const p = join(dir, '.claude-plugin', 'plugin.json');
  wanted.set(p, readFileSync(p, 'utf8').replace(PINNED, NPX).replace(/"version": "[^"]*"/, `"version": "${pkg.version}"`));
  // The plugin's skill is byte-for-byte the packaged one: edit skills/, then run this script.
  wanted.set(join(dir, 'skills', pkg.name, 'SKILL.md'), skill);
}

let drift = 0;
let bad = 0;
for (const [p, text] of wanted) {
  let now = '';
  try {
    now = readFileSync(p, 'utf8');
  } catch {
    // Missing counts as drift.
  }
  if (now === text) continue;
  drift++;
  if (check) console.error(`sync-version: ${p.slice(root.length + 1)} does not match package.json (${NPX}). Run: node scripts/sync-version.mjs`);
  else writeFileSync(p, text);
}
// Every preset and the skill must carry the pinned command at least once: an unpinned
// `npx <name>` would fetch whatever version is latest at the time it runs.
for (const [p] of wanted) {
  if (p.endsWith('version.ts')) continue;
  const text = readFileSync(p, 'utf8');
  if (!text.includes(NPX)) {
    console.error(`sync-version: ${p.slice(root.length + 1)} has no "${NPX}" command`);
    bad++;
  }
  const loose = text.match(new RegExp(`npx (?!--yes ${pkg.name.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}@)[^\\n\`]*\\b${pkg.name}\\b`, 'g'));
  if (loose) {
    console.error(`sync-version: ${p.slice(root.length + 1)} runs the package without the pinned form: ${loose.join(' | ')}`);
    bad++;
  }
}
if (bad || (check && drift)) process.exit(1);
if (!check && drift) console.log(`sync-version: ${NPX} written`);
