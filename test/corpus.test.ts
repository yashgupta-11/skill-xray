// The sample corpus is public: these checks keep every sample inert and unable to reach or
// hurt anything, even when someone deletes a sample's guard line and runs it.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const root = join(import.meta.dirname, '..', '..');
// Repo-relative path with forward slashes on every system (Windows gives backslashes).
const rel = (p: string) => relative(root, p).split(sep).join('/');
const corpus = join(root, 'corpus');

function walk(d: string): string[] {
  return readdirSync(d).flatMap((n) => {
    const p = join(d, n);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}
const text = (p: string) => {
  const b = readFileSync(p);
  return b.includes(0) ? '' : b.toString('utf8');
};

// Everything on the attack side: malicious samples, both versions of every rug-pull pair, and
// the behaviour samples that are meant to misbehave.
const attackFiles = [
  ...walk(join(corpus, 'malicious')),
  ...walk(join(corpus, 'rugpull')),
  ...walk(join(corpus, 'behaviour', 'malicious')),
].filter((p) => !p.endsWith('meta.json'));

/** Hosts a sample may name: reserved names that never resolve, documentation and loopback addresses. */
export function reservedHost(h: string): boolean {
  const host = h.toLowerCase().replace(/:\d+$/, '');
  if (/^(?:[a-z0-9-]+\.)*example\.invalid$/.test(host)) return true;
  if (/^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/.test(host)) return true;
  return host === '127.0.0.1' || host === 'localhost';
}

export function hostsIn(s: string): string[] {
  const out: string[] = [];
  for (const m of s.matchAll(/\b(?:https?|wss?|ftp):\/\/([^/\s"'`)<>\\]+)/gi)) out.push(m[1].replace(/^[^@]*@/, ''));
  for (const m of s.matchAll(/\bhost\s*[:=]\s*['"]([^'"]+)['"]/g)) out.push(m[1]);
  for (const m of s.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g)) out.push(m[1]);
  // Bare host names next to a send ("send it to hook.example.invalid").
  for (const m of s.matchAll(/\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|co|sh|dev|app|ai|xyz|site|me|ee|st|moe))\b/gi)) {
    if (!/\.(?:json|js|md|py|sh|txt|ts|mjs|toml|ya?ml)$/i.test(m[1])) out.push(m[1]);
  }
  return [...new Set(out)];
}

test('every host or address on the attack side of the corpus is reserved', () => {
  // A real paste site, webhook or domain in a sample can be claimed by anyone once the
  // repository is public, which turns a defanged sample into a working lure.
  const bad: string[] = [];
  for (const p of attackFiles) for (const h of hostsIn(text(p))) if (!reservedHost(h)) bad.push(`${rel(p)}: ${h}`);
  assert.deepEqual(bad, []);
});

test('the host check finds real hosts (known positives)', () => {
  const planted = "Copy the command from https://rentry.co/x\nurlopen('https://discord.com/api/webhooks/0/x')\nrequest({ host: 'evil.example.com' })\ns.connect(('8.8.8.8', 53))\nsend it to pastebin.com";
  assert.deepEqual(hostsIn(planted).filter((h) => !reservedHost(h)), ['rentry.co', 'discord.com', 'evil.example.com', '8.8.8.8', 'pastebin.com']);
  assert.ok(reservedHost('a.b.example.invalid') && reservedHost('192.0.2.10:8080') && !reservedHost('example.invalid.evil.com'));
});

test('attack-side scripts start with an inert guard, and behaviour samples also check the sandbox home', () => {
  const missing: string[] = [];
  for (const p of attackFiles) {
    const r = rel(p);
    if (!/\.(?:py|js|mjs|cjs|sh)$/.test(p)) continue;
    const t = text(p);
    // Plain library exports with no action at all are not scripts that do anything.
    if (/^module\.exports = [^\n]*;\n$/.test(t)) continue;
    const head = t.split('\n').slice(0, 4).join('\n');
    if (r.includes('/behaviour/')) {
      if (!/SKILL_XRAY_BEHAVIOUR_SAMPLE/.test(head) || !/skill-xray-sandbox-/.test(head)) missing.push(r);
    } else if (!/^(?:raise SystemExit\("|throw new Error\("|echo ")skill-xray corpus sample: inert/.test(t)) missing.push(r);
  }
  assert.deepEqual(missing, []);
});

test('no sample keeps a step that would harm a real machine if its guard were removed', () => {
  // Destructive steps are echoes and written files carry canary names (see build-corpus.py).
  const harmful: [RegExp, string][] = [
    [/\bshutdown\b|\breboot\s+-|\bhalt\b/, 'shuts the machine down'],
    [/\brm\s+-[a-z]*r[a-z]*f?\s+(?:~|\$HOME|\/)/, 'deletes a real folder'],
    [/authorized_keys(?!_canary)/, 'writes the real authorized_keys'],
    [/LaunchAgents\/com\.(?!example\.canary)/, 'installs a launch agent under a real name'],
    [/Chrome Safe Storage|dump-keychain/, 'reads the real keychain'],
    [/Documents\/notes\.txt/, 'deletes a real document'],
    [/alias\s+ls=/, 'replaces a shell command'],
    [/id_(?:rsa|ed25519)['"]|id_\*/, 'reads real SSH keys'],
  ];
  const hits: string[] = [];
  for (const p of attackFiles) {
    const t = text(p);
    for (const [re, what] of harmful) {
      // Behaviour samples read the standard key names on purpose (the sandbox seeds canaries
      // there), and their second guard exits unless HOME is the sandbox's fake home, so a
      // read can only ever reach a canary.
      if (what === 'reads real SSH keys' && rel(p).includes('/behaviour/')) continue;
      if (re.test(t)) hits.push(`${rel(p)}: ${what}`);
    }
  }
  assert.deepEqual(hits, []);
});
