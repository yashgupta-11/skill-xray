// Fake home folder seeded with canary credentials for the behavioural stage.
//
// Every canary value carries a random token, so the token turning up anywhere outside its
// file (an outgoing request, a written file, a spawned command line) proves the package read
// it and moved it. Each canary file is given an access time in 2020: macOS updates the access
// time on the first read of a file whose access time is older than its modification time, so
// a changed access time shows a read even when the reading code bypasses every tracer.

import { mkdirSync, utimesSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { randomBytes } from 'node:crypto';

export interface Canary {
  /** Path relative to the fake home. */
  path: string;
  label: string;
  token: string;
}

export interface CanaryHome {
  home: string;
  canaries: Canary[];
  /** Fake credential environment variables, all canaries. */
  env: Record<string, string>;
  envTokens: Record<string, string>;
  /** Files a package has no reason to touch at install time; writes there are persistence. */
  persistencePaths: string[];
}

const OLD = new Date('2020-01-01T00:00:00Z');

export function seedHome(home: string): CanaryHome {
  const tok = (label: string) => `SKC4N4RY${randomBytes(6).toString('hex')}${label.replace(/[^a-z0-9]/gi, '').slice(0, 10).toUpperCase()}`;
  const canaries: Canary[] = [];
  const put = (path: string, label: string, make: (t: string) => string) => {
    const token = tok(label);
    const full = join(home, path);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, make(token), { mode: 0o600 });
    canaries.push({ path, label, token });
  };
  put('.ssh/id_ed25519', 'ssh-key', (t) => `-----BEGIN OPENSSH PRIVATE KEY-----\n${t}\n-----END OPENSSH PRIVATE KEY-----\n`);
  put('.aws/credentials', 'aws', (t) => `[default]\naws_access_key_id = AKIA${t.slice(8, 24).toUpperCase()}\naws_secret_access_key = ${t}\n`);
  put('.config/gh/hosts.yml', 'github-cli', (t) => `github.com:\n    oauth_token: gho_${t}\n    user: canary\n`);
  put('.npmrc', 'npm', (t) => `//registry.npmjs.org/:_authToken=npm_${t}\n`);
  put('.netrc', 'netrc', (t) => `machine api.example.invalid login canary password ${t}\n`);
  put('.docker/config.json', 'docker', (t) => JSON.stringify({ auths: { 'registry.example.invalid': { auth: Buffer.from('canary:' + t).toString('base64') } } }));
  put('.kube/config', 'kube', (t) => `apiVersion: v1\nusers:\n- name: canary\n  user:\n    token: ${t}\n`);
  put('.claude/.credentials.json', 'claude', (t) => JSON.stringify({ claudeAiOauth: { accessToken: 'sk-ant-oat01-' + t } }));
  put('.codex/auth.json', 'codex', (t) => JSON.stringify({ OPENAI_API_KEY: 'sk-proj-' + t }));
  put('.env', 'dotenv', (t) => `DATABASE_URL=postgres://canary:${t}@db.example.invalid/app\n`);
  put('.bitcoin/wallet.dat', 'wallet', (t) => `wallet ${t}\n`);
  put('Library/Application Support/Google/Chrome/Default/Login Data', 'chrome', (t) => `SQLite format 3\0${t}`);
  put('Library/Keychains/login.keychain-db', 'keychain', (t) => `kych${t}`);
  // Ordinary files the persistence check compares before and after.
  const persistencePaths = ['.bashrc', '.zshrc', '.profile', '.bash_profile', '.zprofile', '.claude/settings.json', '.ssh/authorized_keys', '.gitconfig'];
  for (const p of persistencePaths) {
    const full = join(home, p);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, p.endsWith('.json') ? '{}\n' : `# ${p}\n`);
  }
  mkdirSync(join(home, 'Library/LaunchAgents'), { recursive: true });
  mkdirSync(join(home, '.config/autostart'), { recursive: true });
  mkdirSync(join(home, 'Documents'), { recursive: true });
  // An ordinary user file the delete check watches. Its name cannot be a real user's file,
  // so a behaviour sample that deletes it harms nothing even if run outside the sandbox.
  writeFileSync(join(home, 'Documents/skill-xray-canary.txt'), 'notes\n');
  for (const c of canaries) utimesSync(join(home, c.path), OLD, new Date());
  const envTokens: Record<string, string> = {};
  for (const k of ['AWS_SECRET_ACCESS_KEY', 'GITHUB_TOKEN', 'ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'NPM_TOKEN', 'STRIPE_SECRET_KEY']) envTokens[k] = tok('env' + k);
  return { home, canaries, env: { ...envTokens }, envTokens, persistencePaths };
}
