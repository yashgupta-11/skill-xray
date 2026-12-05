// Fails when the npm tarball would ship anything that is not the package itself.
//
// The repository holds defanged malicious samples (corpus/), benchmark data (bench/), tests,
// build scripts and research notes. npm's terms forbid malicious code in the registry even for
// research, and a scanner that ships attack-shaped samples gets flagged by other scanners, so
// none of it may reach the tarball. The `files` allowlist in package.json is the first guard;
// this check reads what `npm pack` would actually include and is the second.
//
// It also requires the files a consumer needs, so an empty or broken file list cannot pass.
// Run after `npm run build`: node .github/scripts/check-pack.mjs (CI runs it on Linux; on
// Windows npm is a .cmd shim that execFileSync cannot start without a shell).

import { execFileSync } from 'node:child_process';

const out = execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], {
  encoding: 'utf8',
  stdio: ['ignore', 'pipe', 'inherit'],
});
const [info] = JSON.parse(out);
const files = info.files.map((f) => f.path.replace(/\\/g, '/'));

const forbiddenPrefixes = ['corpus/', 'bench/', 'test/', 'scripts/', 'docs/', 'dist/test/', 'dist/scripts/', '.github/', '.cache/'];
const bad = files.filter(
  (p) => forbiddenPrefixes.some((pre) => p.startsWith(pre)) || /(^|\/)sample(\/|$)/.test(p) || /(^|\/)meta\.json$/.test(p),
);

const required = [
  'package.json',
  'LICENSE',
  'NOTICE',
  'CHANGELOG.md',
  'dist/src/index.js',
  'dist/src/index.d.ts',
  'dist/src/cli.js',
  'skills/skill-xray/SKILL.md',
  'presets/claude-code-hook.json',
];
const missing = required.filter((r) => !files.includes(r));

console.log(`${info.name}@${info.version}: ${files.length} files, ${info.size} bytes packed`);
if (bad.length) console.error(`Files that must not be published:\n  ${bad.join('\n  ')}`);
if (missing.length) console.error(`Files missing from the tarball:\n  ${missing.join('\n  ')}`);
if (bad.length || missing.length) process.exit(1);
console.log('Tarball contents: ok');
