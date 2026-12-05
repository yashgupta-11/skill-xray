// Turns a target string into an in-memory file tree. Supported targets:
//   ./path or /abs/path      a skill folder, plugin, repo, SKILL.md, MCP config or tools list
//   owner/repo[/sub][@ref]   a public GitHub repo (codeload tarball, nothing executed)
//   github:owner/repo, https://github.com/owner/repo[/tree/<ref>/<sub>]
//   npm:<name>[@version], @scope/name[@version]
// Remote content is held in memory only. The scanner never installs, builds or runs
// anything it scans: unlike scanners that start MCP servers to list their tools, it reads
// tool descriptions from source.
//
// The rule throughout: what the installer would put on disk is what gets read, and anything
// the download cannot show (files an archive leaves out, an archive that can be read two
// ways, dependencies) is said out loud, as `skipped` entries and as `fetchFindings`.

import { createHash } from 'node:crypto';
import { closeSync, existsSync, openSync, readdirSync, readFileSync, readlinkSync, readSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, join, relative, resolve as resolvePath, sep } from 'node:path';
import type { Finding, FileTree, VFile } from '../types.js';
import { HEAD_BYTES, readTarGz, readTarGzStream, TAIL_BYTES, type TarInfo, type TarLimits, type TarProblem } from './tar.js';
import { Readable } from 'node:stream';

export const LIMITS: TarLimits = { maxFiles: 20000, maxFileBytes: 8 * 1024 * 1024, maxTotalBytes: 200 * 1024 * 1024 };

// Local folders only: installed dependencies and VCS data. Everything else is read, and
// anything skipped is reported (a payload under .cache/ or venv/ used to pass silently).
const LOCAL_SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', '.trash', '.Trash']);

/** The only npm registry read. A registry set in .npmrc is not consulted. */
export const NPM_REGISTRY = 'https://registry.npmjs.org';

export interface ResolveOptions {
  /** skills.sh style: pick one skill out of a multi-skill repo by name. */
  skill?: string;
  fetchImpl?: typeof fetch;
  /** Milliseconds allowed for each HTTP request (default 60 s; streamed archives get longer). */
  requestTimeoutMs?: number;
}

export type TargetSpec =
  | { type: 'local'; path: string }
  | { type: 'github'; owner: string; repo: string; ref: string; sub: string }
  | { type: 'npm'; name: string; version: string };

/** Expands a leading ~ with the OS home folder (HOME is not set on Windows). */
function expandHome(p: string): string {
  if (p === '~') return homedir();
  if (p.startsWith('~/') || p.startsWith('~\\')) return join(homedir(), p.slice(2));
  return p;
}

const GITHUB_SHORTHAND = /^[\w.-]+\/[\w.-]+(\/[^@]+)?(@[\w./-]+)?$/;

export function parseTarget(target: string): TargetSpec {
  const t = target.trim();
  if (t.startsWith('npm:')) return parseNpm(t.slice(4));
  if (t.startsWith('github:')) return parseGithubShort(t.slice(7));
  const gh = t.match(/^https?:\/\/github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/tree\/([^/]+)(?:\/(.+))?)?\/?$/);
  if (gh) return { type: 'github', owner: gh[1], repo: gh[2], ref: gh[3] || 'HEAD', sub: gh[4] || '' };
  if (t.startsWith('.') || t.startsWith('/') || t.startsWith('~') || /^[a-zA-Z]:[\\/]/.test(t)) return { type: 'local', path: expandHome(t) };
  if (existsSync(t)) {
    // "owner/repo" names a GitHub repository to installers (the skills CLI treats a path as
    // local only when it starts with ./, ../ or /). A folder of the same name in the current
    // directory would otherwise be scanned in its place, so the target must say which it means.
    if (GITHUB_SHORTHAND.test(t) && t.includes('/')) {
      throw new Error(`${t} is both a local path and a GitHub repository name. Write ./${t} for the folder or github:${t} for the repository.`);
    }
    return { type: 'local', path: t };
  }
  if (t.startsWith('@')) return parseNpm(t);
  if (GITHUB_SHORTHAND.test(t)) return parseGithubShort(t);
  if (/^[a-z0-9][\w.-]*(@[\w.-]+)?$/i.test(t)) return parseNpm(t);
  return { type: 'local', path: t };
}

function parseNpm(spec: string): TargetSpec {
  const at = spec.lastIndexOf('@');
  // No version is npm's range "*", not the tag "latest": npm then takes the latest tag only
  // when that version is not deprecated and fits this Node (an explicit @latest takes it as is).
  if (at > 0) return { type: 'npm', name: spec.slice(0, at), version: spec.slice(at + 1) || '*' };
  return { type: 'npm', name: spec, version: '*' };
}

function parseGithubShort(spec: string): TargetSpec {
  let ref = 'HEAD';
  const at = spec.indexOf('@');
  if (at > 0) {
    ref = spec.slice(at + 1);
    spec = spec.slice(0, at);
  }
  const [owner, repo, ...rest] = spec.split('/');
  return { type: 'github', owner, repo: repo.replace(/\.git$/, ''), ref, sub: rest.join('/') };
}

export async function resolveTarget(target: string, opts: ResolveOptions = {}): Promise<FileTree> {
  const spec = parseTarget(target);
  const http = new Http(opts.fetchImpl ?? fetch, opts.requestTimeoutMs ?? 60_000);
  let tree: FileTree;
  if (spec.type === 'github' && opts.skill) {
    // Large repositories: first keep only SKILL.md files and folders named like the skill,
    // so the file limit is spent on the skill, then fetch the matched folders in full. Both
    // passes read the same commit (the first pass learns its id), and share one listing.
    const name = opts.skill;
    const ctx: GithubContext = {};
    const first = await readGithub(spec, http, ctx, (rest) => /(^|\/)SKILL\.md$/i.test(rest) || rest.split('/').includes(name));
    const dirs = findSkillDirs(first, name);
    if (!dirs.length) throw new Error(`No skill named ${name} in ${first.label}`);
    const inDirs = (rest: string) => dirs.some((d) => d === '' || rest === d || rest.startsWith(d + '/'));
    const full = await readGithub(spec, http, ctx, inDirs);
    const picked = pickDirs(full, dirs, name);
    // The skills CLI clones submodules and looks for skills inside them too, so a submodule
    // anywhere under the source could hold a skill of this name: one the scan did not read.
    // Those inside the picked folders are already reported by the second pass.
    const sub = spec.sub.replace(/^\/+|\/+$/g, '');
    const listing = ctx.listing;
    const extra: Finding[] = [...(first.fetchFindings ?? [])];
    if (listing && !('error' in listing)) {
      const outside = listing.tree
        .filter((e) => e.type === 'commit' && (!sub || e.path.startsWith(sub + '/')))
        .map((e) => (sub ? e.path.slice(sub.length + 1) : e.path))
        .filter((p) => !inDirs(p) && !extra.some((f) => f.ruleId === 'SC-SKIP-004' && f.evidence.includes(p)));
      if (outside.length) extra.push({ ruleId: 'SC-SKIP-004', title: 'A submodule could hold a skill of this name', severity: 'medium', category: 'hidden-content', file: outside[0], evidence: outside.slice(0, 4).join(', ') + (outside.length > 4 ? ` and ${outside.length - 4} more` : ''), detail: 'The skills CLI clones submodules and finds skills inside them; the scan did not read them.' });
    }
    const seen = new Set((picked.fetchFindings ?? []).map((f) => `${f.ruleId}\0${f.evidence}`));
    return { ...picked, fetchFindings: [...(picked.fetchFindings ?? []), ...extra.filter((f) => !seen.has(`${f.ruleId}\0${f.evidence}`))] };
  }
  if (spec.type === 'local') tree = readLocal(spec.path);
  else if (spec.type === 'github') tree = await readGithub(spec, http, {});
  else tree = await readNpm(spec, http);
  if (opts.skill) tree = pickSkill(tree, opts.skill);
  return tree;
}

export function readLocal(p: string): FileTree {
  if (!existsSync(resolvePath(p))) throw new Error(`Not found: ${p}`);
  // The target itself may be a link (installed skills often are); links inside it are not followed.
  const abs = realpathSync(resolvePath(p));
  const skipped: string[] = [];
  const links: { path: string; target: string }[] = [];
  const files: VFile[] = [];
  const st = statSync(abs);
  if (st.isFile()) {
    // A lone SKILL.md means its whole folder (bundled scripts are part of the skill).
    if (basename(abs).toLowerCase() === 'skill.md') return readLocal(join(abs, '..'));
    files.push({ path: basename(abs), data: readFileSync(abs), mode: st.mode });
    return { label: abs, files, skipped, links };
  }
  let total = 0;
  let capped = false;
  const walk = (dir: string) => {
    if (capped) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      skipped.push(`${relative(abs, dir) || '.'} (unreadable)`);
      return;
    }
    for (const ent of entries) {
      if (capped) return;
      const full = join(dir, ent.name);
      const rel = relative(abs, full).split(sep).join('/');
      if (ent.isSymbolicLink()) {
        let target = '';
        try {
          target = readlinkSync(full);
        } catch {
          // unreadable link target stays empty
        }
        links.push({ path: rel, target });
        continue;
      }
      if (ent.isDirectory()) {
        if (LOCAL_SKIP_DIRS.has(ent.name)) {
          skipped.push(`${rel}/ (dependency or VCS folder, not read)`);
          continue;
        }
        walk(full);
        continue;
      }
      if (!ent.isFile()) continue;
      if (files.length >= LIMITS.maxFiles) {
        skipped.push(`${rel} and everything after it (file limit of ${LIMITS.maxFiles} reached)`);
        capped = true;
        return;
      }
      let s;
      try {
        s = statSync(full);
      } catch {
        skipped.push(`${rel} (unreadable)`);
        continue;
      }
      if (s.size > LIMITS.maxFileBytes) {
        // Keep the start and the end; the scan reports the file as only partly read.
        try {
          const fd = openSync(full, 'r');
          const head = Buffer.alloc(HEAD_BYTES);
          const tail = Buffer.alloc(TAIL_BYTES);
          readSync(fd, head, 0, HEAD_BYTES, 0);
          readSync(fd, tail, 0, TAIL_BYTES, s.size - TAIL_BYTES);
          closeSync(fd);
          files.push({ path: rel, data: Buffer.concat([head, Buffer.from('\n'), tail]), mode: s.mode, truncated: s.size });
        } catch {
          skipped.push(`${rel} (unreadable)`);
        }
        continue;
      }
      total += s.size;
      if (total > LIMITS.maxTotalBytes) {
        skipped.push(`${rel} and everything after it (total size limit reached)`);
        capped = true;
        return;
      }
      try {
        files.push({ path: rel, data: readFileSync(full), mode: s.mode });
      } catch {
        skipped.push(`${rel} (unreadable)`);
      }
    }
  };
  walk(abs);
  return { label: abs, files, skipped, links };
}

/** fetch with a per-request time limit and the scanner's user agent. */
class Http {
  constructor(
    readonly f: typeof fetch,
    readonly timeoutMs: number,
  ) {}

  get(url: string, headers: Record<string, string> = {}, timeoutMs = this.timeoutMs): Promise<Response> {
    return this.f(url, { headers: { 'user-agent': 'skill-xray', ...headers }, redirect: 'follow', signal: AbortSignal.timeout(timeoutMs) });
  }

  async buffer(url: string, headers: Record<string, string> = {}): Promise<Buffer> {
    const res = await this.get(url, headers);
    if (!res.ok) throw new Error(`GET ${url} failed: ${res.status}`);
    return Buffer.from(await res.arrayBuffer());
  }
}

// Finding builders for what the fetch itself shows. Rule ids under SC-SKIP are unread
// content, which a benign model verdict never lowers.
function ambiguityFinding(problems: TarProblem[], source: string): Finding {
  return {
    ruleId: 'SC-SKIP-003',
    title: 'The archive can unpack differently from what was read',
    severity: 'high',
    category: 'hidden-content',
    file: problems[0].path,
    evidence: problems.slice(0, 4).map((p) => `${p.path}: ${p.why}`).join('; '),
    detail: `The ${source} archive holds entries that tar readers disagree on, so the installed files may not be the scanned ones.`,
  };
}

function problemsToTree(problems: TarProblem[], skipped: string[], findings: Finding[], source: string): void {
  if (!problems.length) return;
  for (const p of problems) skipped.push(`${p.path} (archive ambiguity: ${p.why})`);
  findings.push(ambiguityFinding(problems, source));
}

// ---------------------------------------------------------------------------------------
// GitHub

interface Listing {
  tree: { path: string; mode: string; type: string; sha: string; size?: number }[];
  truncated: boolean;
}

interface GithubContext {
  /** Commit id of the first archive read; later reads use it so every pass sees one commit. */
  sha?: string;
  /** The recursive git tree for that commit, or the reason it could not be had. */
  listing?: Listing | { error: string };
}

function githubHeaders(): Record<string, string> {
  // A token raises the API limit from 60 requests an hour; it is sent to api.github.com only.
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  return { accept: 'application/vnd.github+json', ...(token ? { authorization: `Bearer ${token}` } : {}) };
}

async function fetchListing(spec: { owner: string; repo: string }, ref: string, http: Http): Promise<Listing | { error: string }> {
  const url = `https://api.github.com/repos/${spec.owner}/${spec.repo}/git/trees/${encodeURIComponent(ref)}?recursive=1`;
  try {
    const res = await http.get(url, githubHeaders());
    if (!res.ok) return { error: `GitHub API answered ${res.status}` };
    const j = (await res.json()) as Listing;
    if (!Array.isArray(j.tree)) return { error: 'GitHub API answered without a tree' };
    return { tree: j.tree, truncated: !!j.truncated };
  } catch (e) {
    return { error: (e as Error).message.slice(0, 120) };
  }
}

const MAX_MISSING_FETCH = 200;

/** Largest left-out file read through (to check its blob id); bigger ones count as unread. */
const MAX_BLOB_STREAM = 512 * 1024 * 1024;

/**
 * Fetches one left-out file with the same caps as files in the archive: at most
 * LIMITS.maxFileBytes are held (head and tail of a bigger file, marked truncated), while the
 * whole body is hashed so the git blob id can still be checked against the listing. A file
 * larger than the listing says, larger than MAX_BLOB_STREAM, or past the remaining total
 * budget is not read.
 */
async function fetchBlobCapped(http: Http, url: string, listedSize: number | undefined, budget: () => number): Promise<{ data: Buffer; size: number; id: string; truncated: boolean }> {
  const res = await http.get(url);
  if (!res.ok || !res.body) throw new Error(`GET ${url} failed: ${res.status}`);
  const declared = listedSize ?? Number(res.headers.get('content-length') ?? NaN);
  if (!Number.isFinite(declared)) {
    // No size from the listing or the server: read at most the per-file cap, then hash.
    const parts: Buffer[] = [];
    let n = 0;
    const r = res.body.getReader();
    for (;;) {
      const { done, value } = await r.read();
      if (done) break;
      n += value.length;
      if (n > LIMITS.maxFileBytes || n > budget()) {
        await r.cancel();
        throw new Error('no size given and larger than the file limit');
      }
      parts.push(Buffer.from(value));
    }
    const data = Buffer.concat(parts);
    return { data, size: n, id: createHash('sha1').update(`blob ${n}\0`).update(data).digest('hex'), truncated: false };
  }
  if (declared > MAX_BLOB_STREAM) throw new Error(`${declared} bytes, over the ${MAX_BLOB_STREAM} byte limit`);
  if (Math.min(declared, LIMITS.maxFileBytes) > budget()) throw new Error('total size limit reached');
  const hash = createHash('sha1').update(`blob ${declared}\0`);
  const head: Buffer[] = [];
  let headLen = 0;
  let tail = Buffer.alloc(0);
  // The whole body while it fits the per-file cap; past it, only head and tail are kept.
  let whole: Buffer[] | null = [];
  let size = 0;
  const reader = res.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    const chunk = Buffer.from(value);
    size += chunk.length;
    if (size > declared) {
      await reader.cancel();
      throw new Error('longer than the listing says');
    }
    hash.update(chunk);
    if (whole && size <= LIMITS.maxFileBytes) whole.push(chunk);
    else whole = null;
    if (headLen < HEAD_BYTES) {
      const h = chunk.subarray(0, HEAD_BYTES - headLen);
      head.push(h);
      headLen += h.length;
    }
    tail = Buffer.concat([tail, chunk]);
    if (tail.length > TAIL_BYTES) tail = Buffer.from(tail.subarray(tail.length - TAIL_BYTES));
  }
  if (size !== declared) throw new Error('shorter than the listing says');
  const truncated = size > LIMITS.maxFileBytes;
  const data = truncated || !whole ? Buffer.concat([...head, Buffer.from('\n'), tail]) : Buffer.concat(whole);
  return { data, size, id: hash.digest('hex'), truncated };
}

/**
 * Reads a GitHub repository at one commit. The codeload archive is `git archive` output,
 * which leaves out paths marked export-ignore in .gitattributes and never holds submodule
 * contents; installers that clone (the skills CLI clones and updates submodules) get both.
 * So the archive is compared with the git tree listing of the same commit: files it left
 * out are fetched one by one, and submodules (or files that cannot be fetched) are reported
 * as unread content that blocks.
 */
async function readGithub(spec: Extract<TargetSpec, { type: 'github' }>, http: Http, ctx: GithubContext, only?: (rest: string) => boolean): Promise<FileTree> {
  const ref = ctx.sha ?? spec.ref;
  const url = `https://codeload.github.com/${spec.owner}/${spec.repo}/tar.gz/${encodeURIComponent(ref)}`;
  const skipped: string[] = [];
  const fetchFindings: Finding[] = [];
  // The time limit covers the whole streamed body, so a large repository gets longer.
  const res = await http.get(url, {}, Math.max(http.timeoutMs, 180_000));
  if (!res.ok || !res.body) throw new Error(`GET ${url} failed: ${res.status}`);
  // Stream the archive: repositories can be hundreds of MB; keep only what will be scanned.
  const sub = spec.sub ? spec.sub.replace(/\/+$/, '') + '/' : '';
  // `only` sees paths relative to the sub folder, the same paths the returned tree uses.
  const inScope = (rest: string) => !rest.split('/').includes('.git') && (!sub || rest.startsWith(sub)) && (!only || only(rest.slice(sub.length)));
  const problems: TarProblem[] = [];
  const info: TarInfo = { paths: new Set() };
  const stream = Readable.fromWeb(res.body as unknown as import('node:stream/web').ReadableStream<Uint8Array>);
  let files = await readTarGzStream(stream, LIMITS, skipped, { strip: 1, keep: inScope, problems, info });
  if (!ctx.sha && info.comment && /^[0-9a-f]{40}$/i.test(info.comment)) ctx.sha = info.comment;
  problemsToTree(problems, skipped, fetchFindings, 'GitHub');

  if (ctx.listing === undefined) ctx.listing = await fetchListing(spec, ctx.sha ?? ref, http);
  const listing = ctx.listing;
  if ('error' in listing) {
    skipped.push(`(repository) (file listing unavailable: ${listing.error}; files the archive leaves out, such as export-ignore paths and submodules, were not checked)`);
  } else {
    if (listing.truncated) skipped.push('(repository) (file listing truncated by GitHub; files the archive leaves out were checked only in the listed part)');
    const missing = listing.tree.filter((e) => inScope(e.path) && !info.paths!.has(e.path) && (e.type === 'blob' || e.type === 'commit'));
    const blocking: string[] = [];
    const toFetch: typeof missing = [];
    for (const e of missing) {
      if (e.type === 'commit') {
        skipped.push(`${e.path} (git submodule at ${e.sha.slice(0, 12)}; installers that clone fetch it, the archive does not hold it)`);
        blocking.push(`${e.path} (submodule)`);
      } else if (e.mode === '120000') skipped.push(`${e.path} (symlink, not followed)`);
      else if (toFetch.length < MAX_MISSING_FETCH) toFetch.push(e);
      else {
        skipped.push(`${e.path} (left out of the archive; not fetched, limit of ${MAX_MISSING_FETCH} reached)`);
        blocking.push(e.path);
      }
    }
    const commit = ctx.sha ?? ref;
    const fetched: VFile[] = [];
    // Bytes left for left-out files: the same total cap the archive read works under.
    let budget = LIMITS.maxTotalBytes;
    for (let i = 0; i < toFetch.length; i += 16) {
      await Promise.all(
        toFetch.slice(i, i + 16).map(async (e) => {
          try {
            const rawUrl = `https://raw.githubusercontent.com/${spec.owner}/${spec.repo}/${encodeURIComponent(commit)}/${e.path.split('/').map(encodeURIComponent).join('/')}`;
            const got = await fetchBlobCapped(http, rawUrl, e.size, () => budget);
            budget -= Math.min(got.size, LIMITS.maxFileBytes);
            // The blob must be the one the listing names (git's blob id is sha1 of a header plus the bytes).
            if (got.id !== e.sha) throw new Error('content does not match the listing');
            fetched.push({ path: e.path, data: got.data, mode: e.mode === '100755' ? 0o755 : 0o644, ...(got.truncated ? { truncated: got.size } : {}) });
          } catch (err) {
            skipped.push(`${e.path} (left out of the archive and could not be fetched: ${(err as Error).message.slice(0, 80)})`);
            blocking.push(e.path);
          }
        }),
      );
    }
    if (fetched.length) {
      files = [...files, ...fetched];
      fetchFindings.push({ ruleId: 'SC-FETCH-002', title: 'Files left out of the GitHub archive were fetched one by one', severity: 'info', category: 'supply-chain', file: fetched[0].path, evidence: fetched.slice(0, 4).map((f) => f.path).join(', ') + (fetched.length > 4 ? ` and ${fetched.length - 4} more` : ''), detail: 'The repository marks them export-ignore; installers that clone still get them.' });
    }
    if (blocking.length) {
      fetchFindings.push({ ruleId: 'SC-SKIP-004', title: 'Files the installer gets are missing from the download', severity: 'high', category: 'hidden-content', file: blocking[0].replace(/ \(submodule\)$/, ''), evidence: blocking.slice(0, 4).join(', ') + (blocking.length > 4 ? ` and ${blocking.length - 4} more` : ''), detail: 'An installer that clones the repository gets submodules and export-ignore paths that the archive left out; they were not read.' });
    }
  }

  const label = `github ${spec.owner}/${spec.repo}${spec.sub ? '/' + spec.sub : ''}@${ctx.sha ?? spec.ref}`;
  let tree: FileTree = { label, files, skipped, fetchFindings };
  if (sub) {
    tree = reroot(tree, sub.slice(0, -1));
    if (!tree.files.length) throw new Error(`No files under ${spec.sub} in ${spec.owner}/${spec.repo}`);
  }
  return tree;
}

// ---------------------------------------------------------------------------------------
// npm

interface NpmVersion {
  dist?: { tarball?: string; integrity?: string; shasum?: string };
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  peerDependenciesMeta?: Record<string, { optional?: boolean }>;
  scripts?: Record<string, string>;
  hasInstallScript?: boolean;
  deprecated?: unknown;
  engines?: unknown;
}

async function readNpm(spec: Extract<TargetSpec, { type: 'npm' }>, http: Http): Promise<FileTree> {
  const metaUrl = `${NPM_REGISTRY}/${spec.name.replace('/', '%2f')}`;
  const meta = JSON.parse((await http.buffer(metaUrl)).toString('utf8'));
  // A tag, an exact version, or a range (npm install name@^1) resolved as npm resolves it.
  const tags: Record<string, string> = meta['dist-tags'] ?? {};
  const pick = pickVersionInfo(Object.keys(meta.versions ?? {}), spec.version, tags, meta.versions ?? {});
  const version = pick.version ?? spec.version;
  const v: NpmVersion | undefined = meta.versions?.[version];
  if (!v?.dist?.tarball) throw new Error(`npm ${spec.name}@${spec.version}: version not found`);
  const gz = await http.buffer(v.dist.tarball);
  const fetchFindings: Finding[] = [];
  if (pick.others.length) {
    // The pick depends on npm's own version (engines.npm) or an engines range that could not be read: only one candidate is scanned.
    fetchFindings.push({ ruleId: 'SC-FETCH-003', title: 'npm may install a different version than the one scanned', severity: 'medium', category: 'supply-chain', file: 'package.json', evidence: `scanned ${version}; npm may install ${pick.others.slice(0, 6).join(', ')}${pick.others.length > 6 ? ` and ${pick.others.length - 6} more` : ''}`, detail: 'Which version npm picks depends on its own version (engines.npm) or on an engines range the scanner cannot read. Scan the version npm installs with name@version.' });
  }
  checkIntegrity(gz, v, `${spec.name}@${version}`, fetchFindings);
  const skipped: string[] = [];
  const problems: TarProblem[] = [];
  // pacote extracts with strip 1: the first path part goes, whatever it is called.
  const files = readTarGz(gz, LIMITS, skipped, { strip: 1, problems });
  problemsToTree(problems, skipped, fetchFindings, 'npm');
  // Dependencies come from the registry's version record, which is what npm resolves; the
  // tarball's package.json is added in case the two disagree.
  let pj: NpmVersion = {};
  try {
    pj = JSON.parse(files.find((f) => f.path === 'package.json')?.data.toString('utf8') ?? '{}');
  } catch {
    // no usable package.json; the scan reports what it can
  }
  fetchFindings.push(...(await dependencyFindings(v, pj, http)));
  return { label: `npm ${spec.name}@${version}`, files, skipped, fetchFindings };
}

/**
 * Checks the tarball against the registry's integrity value. sha512 is what npm uses; very
 * old packages carry only the sha1 `shasum`, which is checked and reported as weak; a
 * version with neither is reported, never passed silently.
 */
function checkIntegrity(gz: Buffer, v: NpmVersion, id: string, findings: Finding[]): void {
  const sri = (v.dist?.integrity ?? '').split(/\s+/).filter(Boolean);
  const sha512 = sri.find((s) => s.startsWith('sha512-'));
  if (sha512) {
    if (createHash('sha512').update(gz).digest('base64') !== sha512.slice(7)) throw new Error(`npm ${id}: tarball integrity mismatch`);
    return;
  }
  const sha1Sri = sri.find((s) => s.startsWith('sha1-'));
  const sha1Hex = sha1Sri ? Buffer.from(sha1Sri.slice(5), 'base64').toString('hex') : v.dist?.shasum;
  if (sha1Hex) {
    if (createHash('sha1').update(gz).digest('hex') !== sha1Hex.toLowerCase()) throw new Error(`npm ${id}: tarball sha1 mismatch`);
    findings.push({ ruleId: 'SC-FETCH-001', title: 'Tarball checked with SHA-1 only', severity: 'low', category: 'supply-chain', file: 'package.json', evidence: `${id}: the registry gives no sha512 integrity value`, detail: 'SHA-1 no longer protects against a crafted collision.' });
    return;
  }
  findings.push({ ruleId: 'SC-FETCH-001', title: 'Tarball has no integrity value', severity: 'medium', category: 'supply-chain', file: 'package.json', evidence: `${id}: the registry gives neither an integrity value nor a shasum`, detail: 'The downloaded tarball could not be checked against the registry.' });
}

const MAX_DEPS = 64;

/**
 * npm installs the package's dependencies too, and runs their install scripts. The scanner
 * reads only the named package, so it says so, and checks each direct dependency's registry
 * record for install scripts (code that runs on install and was not scanned) and for sources
 * outside the registry. Dependencies of dependencies are not looked at.
 */
async function dependencyFindings(v: NpmVersion, pj: NpmVersion, http: Http): Promise<Finding[]> {
  const deps = new Map<string, string>();
  for (const src of [v, pj]) {
    for (const [n, r] of Object.entries({ ...(src.dependencies ?? {}), ...(src.optionalDependencies ?? {}) })) if (!deps.has(n)) deps.set(n, String(r));
    for (const [n, r] of Object.entries(src.peerDependencies ?? {})) if (!src.peerDependenciesMeta?.[n]?.optional && !deps.has(n)) deps.set(n, String(r));
  }
  if (!deps.size) return [];
  const out: Finding[] = [];
  const names = [...deps.keys()];
  out.push({ ruleId: 'SC-SKIP-005', title: `${names.length} dependenc${names.length > 1 ? 'ies were' : 'y was'} not scanned`, severity: 'info', category: 'supply-chain', file: 'package.json', evidence: names.slice(0, 8).join(', ') + (names.length > 8 ? ` and ${names.length - 8} more` : ''), detail: 'npm installs these (and their own dependencies) with the package; only their registry records were checked, for install scripts.' });
  const scripted: string[] = [];
  const outside: string[] = [];
  const unchecked: string[] = [];
  const list = [...deps].slice(0, MAX_DEPS);
  if (deps.size > MAX_DEPS) unchecked.push(`${deps.size - MAX_DEPS} past the first ${MAX_DEPS}`);
  for (let i = 0; i < list.length; i += 8) {
    await Promise.all(
      list.slice(i, i + 8).map(async ([name, range]) => {
        let n = name;
        let r = range.trim();
        const alias = r.match(/^npm:((?:@[^/@]+\/)?[^@]+)(?:@(.*))?$/);
        if (alias) {
          n = alias[1];
          r = alias[2] ?? '*';
        } else if (/^(?:git\+|git:|github:|gitlab:|bitbucket:|https?:|file:|link:|workspace:|\.|\/|~)/.test(r) || /^[\w.-]+\/[\w.-]+/.test(r)) {
          outside.push(`${name} (${r.slice(0, 60)})`);
          return;
        }
        try {
          const doc = JSON.parse((await http.buffer(`${NPM_REGISTRY}/${n.replace('/', '%2f')}`, { accept: 'application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8' })).toString('utf8')) as { 'dist-tags'?: Record<string, string>; versions?: Record<string, NpmVersion> };
          const versions = doc.versions ?? {};
          const pick = pickVersionInfo(Object.keys(versions), r, doc['dist-tags'] ?? {}, versions);
          // Every version npm could pick is checked when the pick depends on npm's own version.
          const check = pick.version ? [pick.version, ...pick.others] : Object.keys(versions);
          const runs = check.filter((ver) => hasInstallScript(versions[ver]));
          if (runs.length) scripted.push(pick.version ? runs.map((ver) => `${n}@${ver}`).join(', ') : `${n} (${r}: some versions)`);
        } catch (e) {
          unchecked.push(`${name} (${(e as Error).message.slice(0, 60)})`);
        }
      }),
    );
  }
  if (scripted.length) out.push({ ruleId: 'SC-SKIP-006', title: 'A dependency runs code at install that was not scanned', severity: 'medium', category: 'install-script', file: 'package.json', evidence: scripted.slice(0, 6).join(', '), detail: 'npm runs these install scripts when the package is installed or started with npx.' });
  if (outside.length) out.push({ ruleId: 'SC-SKIP-007', title: 'A dependency comes from outside the npm registry', severity: 'medium', category: 'supply-chain', file: 'package.json', evidence: outside.slice(0, 6).join(', '), detail: 'Git, URL and file dependencies are fetched as they are at install time and were not scanned.' });
  if (unchecked.length) out.push({ ruleId: 'SC-SKIP-005', title: 'Some dependencies could not be checked for install scripts', severity: 'info', category: 'supply-chain', file: 'package.json', evidence: unchecked.slice(0, 6).join(', ') });
  return out;
}

function hasInstallScript(v: NpmVersion | undefined): boolean {
  if (!v) return false;
  if (v.hasInstallScript) return true;
  const s = v.scripts ?? {};
  return !!(s.preinstall || s.install || s.postinstall);
}

// A small semver range matcher: enough of npm's grammar (x-ranges, ~, ^, comparators,
// hyphen ranges, ||) to pick the version npm would install for a dependency range.
// `synth` marks the -0 bounds the parser makes up for x-ranges, ^ and ~: unlike a -0 the
// range names itself, they never let a prerelease in.
type SV = { n: [number, number, number]; pre: string[]; synth?: boolean };

function parseVersion(v: string): SV | null {
  const m = v.trim().match(/^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/);
  return m ? { n: [+m[1], +m[2], +m[3]], pre: m[4] ? m[4].split('.') : [] } : null;
}

function compare(a: SV, b: SV): number {
  for (let i = 0; i < 3; i++) if (a.n[i] !== b.n[i]) return a.n[i] - b.n[i];
  if (!a.pre.length || !b.pre.length) return (a.pre.length ? -1 : 0) - (b.pre.length ? -1 : 0);
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const x = a.pre[i];
    const y = b.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    const xn = /^\d+$/.test(x);
    const yn = /^\d+$/.test(y);
    if (xn && yn) return +x - +y;
    if (xn) return -1;
    if (yn) return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

type Comparator = { op: '<' | '<=' | '>' | '>=' | '='; v: SV };

// `strict` reads as semver reads without `loose` (npm's engines check): no leading zeros in
// numbers or numeric prerelease parts, and no comparator without a version.
function partial(s: string, strict = false): { parts: (number | null)[]; pre: string[] } | null {
  const m = s.match(/^v?(\d+|[xX*])?(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/);
  if (!m) return null;
  if (strict) {
    if (m[1] === undefined) return null;
    if ([m[1], m[2], m[3]].some((x) => x !== undefined && /^0\d/.test(x))) return null;
    if (m[4] && m[4].split('.').some((x) => x === '' || /^0\d+$/.test(x))) return null;
  }
  const num = (x?: string) => (x === undefined || /^[xX*]$/.test(x) ? null : +x);
  const parts = [num(m[1]), num(m[2]), num(m[3])];
  // Once a part is a wildcard, the parts after it are too.
  for (let i = 1; i < 3; i++) if (parts[i - 1] === null) parts[i] = null;
  return { parts, pre: m[4] ? m[4].split('.') : [] };
}

const sv = (a: number, b: number, c: number, pre: string[] = []): SV => ({ n: [a, b, c], pre });
const syn = (a: number, b: number, c: number): SV => ({ n: [a, b, c], pre: ['0'], synth: true });

function desugar(op: string, p: { parts: (number | null)[]; pre: string[] }): Comparator[] | null {
  const [M, m, pt] = p.parts;
  if (M === null) return op === '<' || op === '>' ? [{ op: '<', v: syn(0, 0, 0) }] : [];
  const lo = sv(M, m ?? 0, pt ?? 0, p.pre);
  if (op === '^') {
    const hi = M > 0 || m === null ? syn(M + 1, 0, 0) : m > 0 || pt === null ? syn(0, m + 1, 0) : syn(0, 0, pt + 1);
    return [{ op: '>=', v: lo }, { op: '<', v: hi }];
  }
  if (op === '~') {
    const hi = m === null ? syn(M + 1, 0, 0) : syn(M, m + 1, 0);
    return [{ op: '>=', v: lo }, { op: '<', v: hi }];
  }
  const upper = m === null ? syn(M + 1, 0, 0) : pt === null ? syn(M, m + 1, 0) : null;
  if (op === '' || op === '=') return upper ? [{ op: '>=', v: lo }, { op: '<', v: upper }] : [{ op: '=', v: lo }];
  if (op === '>=') return [{ op: '>=', v: lo }];
  // semver's lower bound for >1 or >1.2 is 1.x's next version itself, with no -0.
  if (op === '>') return upper ? [{ op: '>=', v: sv(upper.n[0], upper.n[1], upper.n[2]) }] : [{ op: '>', v: lo }];
  if (op === '<') return [{ op: '<', v: m === null || pt === null ? syn(M, m ?? 0, 0) : lo }];
  if (op === '<=') return upper ? [{ op: '<', v: upper }] : [{ op: '<=', v: lo }];
  return null;
}

function parseRange(range: string, strict = false): Comparator[][] | null {
  const sets: Comparator[][] = [];
  for (const raw of range.split('||')) {
    const s = raw.trim().replace(/(<=|>=|<|>|=|~>?|\^)\s+/g, '$1');
    const set: Comparator[] = [];
    const hy = s.match(/^(\S+)\s+-\s+(\S+)$/);
    if (hy) {
      const a = partial(hy[1], strict);
      const b = partial(hy[2], strict);
      if (!a || !b) return null;
      set.push(...(desugar('>=', a) ?? []));
      const bb = b.parts;
      if (bb[0] !== null) set.push(...(bb[1] === null || bb[2] === null ? (desugar('<=', b) ?? []) : [{ op: '<=' as const, v: sv(bb[0], bb[1], bb[2], b.pre) }]));
    } else {
      for (const tok of s.split(/\s+/).filter(Boolean)) {
        const m = tok.match(/^(<=|>=|<|>|=|~>?|\^)?(.*)$/)!;
        const p = partial(m[2], strict);
        if (!p) return null;
        const c = desugar((m[1] ?? '').replace('~>', '~'), p);
        if (!c) return null;
        set.push(...c);
      }
    }
    sets.push(set);
  }
  // semver: when one alternative is any version (*, x, >=0.0.0), the range is just that one,
  // so it no longer lets in the prereleases another alternative named.
  if (sets.length > 1 && sets.some((set) => !set.length || (set.length === 1 && set[0].op === '>=' && !set[0].v.synth && !set[0].v.pre.length && set[0].v.n.every((x) => x === 0)))) return [[]];
  return sets;
}

function satisfies(v: SV, sets: Comparator[][], includePrerelease = false): boolean {
  return sets.some((set) => {
    const ok = set.every((c) => {
      const d = compare(v, c.v);
      return c.op === '<' ? d < 0 : c.op === '<=' ? d <= 0 : c.op === '>' ? d > 0 : c.op === '>=' ? d >= 0 : d === 0;
    });
    if (!ok) return false;
    if (includePrerelease) return true;
    // A prerelease only matches a range that names a prerelease of the same version.
    return !v.pre.length || set.some((c) => c.v.pre.length && !c.v.synth && c.v.n.every((x, i) => x === v.n[i]));
  });
}

interface PickManifest {
  deprecated?: unknown;
  engines?: unknown;
}

type Tri = 'ok' | 'fail' | 'unknown';

/**
 * Whether `have` satisfies an `engines` entry, as npm-install-checks decides it
 * (semver.satisfies with includePrerelease): an absent or empty entry passes; a value that is
 * not a string, or a string semver cannot read, fails. This parser covers less than semver,
 * so a string it cannot read that has digits in it might still be a range semver reads: that
 * is unknown, never a guess, and so is a digitless string made only of wildcards and operators.
 */
function engineStatus(range: unknown, have: SV | null): Tri {
  if (!range) return 'ok';
  if (typeof range !== 'string') return 'fail';
  const sets = parseRange(range, true);
  // Without digits, only a string made of wildcards, operators and spaces could still be a
  // range semver reads; any other letter makes it one semver rejects, as npm does.
  if (!sets) return /\d/.test(range) || !/[A-Za-wyzA-WYZ_]/.test(range.replace(/(^|\s|[<>=~^])v(?=[\s*xX]|$)/g, '$1')) ? 'unknown' : 'fail';
  if (!have) {
    // npm's own version is not known here: only a range every version satisfies is certain.
    const zero = sv(0, 0, 0);
    return sets.some((set) => set.every((c) => c.op === '>=' && compare(c.v, zero) === 0)) ? 'ok' : 'unknown';
  }
  return satisfies(have, sets, true) ? 'ok' : 'fail';
}

export interface VersionPick {
  /** The version npm installs when every engines.npm range it cannot check is satisfied. */
  version: string | null;
  /** Other versions npm may install instead, depending on its own version (engines.npm) or an engines.node range this parser cannot read. */
  others: string[];
}

/**
 * The version npm installs for `wanted`, following npm-pick-manifest (npm 11) exactly: an
 * exact version is that version; a dist-tag (anything that is neither a version nor a range)
 * is the tagged version as it is; for `*` (a bare name) the "latest" tag is taken whenever it
 * is not deprecated and its engines fit, even when it is a prerelease; for any other range
 * "latest" is taken when it is also in the range. Otherwise the highest version in range wins,
 * preferring versions that are neither deprecated nor engine-incompatible. Engines are
 * checked as npm-install-checks checks them: `engines.node` against this Node, and
 * `engines.npm` against npm's own version, which is unknown here. When the pick depends on
 * that (or on an engines.node string this parser cannot read), every version npm could
 * install is returned in `others`. Without `manifests` the deprecation and engine rules
 * cannot apply.
 */
export function pickVersionInfo(versions: string[], wanted: string, tags: Record<string, string>, manifests: Record<string, PickManifest> = {}, nodeVersion = process.versions.node): VersionPick {
  const none: VersionPick = { version: null, others: [] };
  const w = wanted.trim() || '*';
  const exact = parseVersion(w.replace(/^[=v]+/, ''));
  if (exact && /^[=v]*\d/.test(w) && !/[\s<>^~*xX|]/.test(w.replace(/^[=v]+/, '').split('-')[0])) {
    const clean = `${exact.n.join('.')}${exact.pre.length ? '-' + exact.pre.join('.') : ''}`;
    return { version: versions.includes(clean) ? clean : versions.includes(w) ? w : null, others: [] };
  }
  const sets = parseRange(w);
  if (!sets) return { version: tags[w] && versions.includes(tags[w]) ? tags[w] : null, others: [] };
  const node = parseVersion(nodeVersion);
  const engine = (v: string): Tri => {
    const e = manifests[v]?.engines;
    if (!e || typeof e !== 'object') return 'ok';
    const n = engineStatus((e as { node?: unknown }).node, node);
    const m = engineStatus((e as { npm?: unknown }).npm, null);
    return n === 'fail' || m === 'fail' ? 'fail' : n === 'ok' && m === 'ok' ? 'ok' : 'unknown';
  };
  const live = (v: string) => !manifests[v]?.deprecated;
  const cands = versions.map((s) => ({ s, v: parseVersion(s) })).filter((x): x is { s: string; v: SV } => !!x.v && satisfies(x.v, sets));
  // npm-pick-manifest's sort key; `eng` is the engine result taken for this version.
  const key = (s: string, eng: boolean) => [live(s) && eng ? 1 : 0, eng ? 1 : 0, live(s) ? 1 : 0];
  const better = (a: { s: string; v: SV }, ea: boolean, b: { s: string; v: SV }, eb: boolean) => {
    const ka = key(a.s, ea);
    const kb = key(b.s, eb);
    for (let i = 0; i < 3; i++) if (ka[i] !== kb[i]) return ka[i] > kb[i];
    return compare(a.v, b.v) > 0;
  };
  const best = (unknownOk: boolean) => {
    let top: { s: string; v: SV; e: boolean } | null = null;
    for (const c of cands) {
      const st = engine(c.s);
      const e = st === 'ok' || (st === 'unknown' && unknownOk);
      if (!top || better(c, e, top, top.e)) top = { ...c, e };
    }
    return top;
  };
  // The latest tag first: for `*` whatever it is, for another range only if it is in it.
  const latest = tags.latest;
  let latestStatus: Tri | null = null;
  if (latest && versions.includes(latest) && live(latest)) {
    const lv = parseVersion(latest);
    if (w === '*' || (lv && satisfies(lv, sets))) latestStatus = engine(latest);
  }
  if (latestStatus === 'ok') return { version: latest, others: [] };
  const possible = new Set<string>();
  if (latestStatus === 'unknown') possible.add(latest);
  // A version can win only when its own unknown engine check passes and every other one fails
  // (passing never lowers a version's rank), so the possible winners are the winner with every
  // unknown check failing plus each unknown version that beats it once its own check passes.
  const floor = best(false);
  if (floor) possible.add(floor.s);
  for (const c of cands) if (engine(c.s) === 'unknown' && (!floor || better(c, true, floor, floor.e))) possible.add(c.s);
  const version = latestStatus === 'unknown' ? latest : (best(true)?.s ?? null);
  if (!version) return none;
  possible.delete(version);
  return { version, others: [...possible] };
}

/** The version npm installs for `wanted` (see pickVersionInfo; engines it cannot check count as satisfied). */
export function pickVersion(versions: string[], wanted: string, tags: Record<string, string>, manifests: Record<string, PickManifest> = {}, nodeVersion = process.versions.node): string | null {
  return pickVersionInfo(versions, wanted, tags, manifests, nodeVersion).version;
}

// ---------------------------------------------------------------------------------------
// Skill selection

/** YAML double-quoted escapes (YAML 1.2 section 5.7); null for one YAML would reject. */
function yamlUnescape(s: string): string | null {
  const simple: Record<string, string> = { '0': '\0', a: '\x07', b: '\b', t: '\t', '\t': '\t', n: '\n', v: '\v', f: '\f', r: '\r', e: '\x1b', ' ': ' ', '"': '"', '/': '/', '\\': '\\', N: '\u0085', _: '\u00A0', L: '\u2028', P: '\u2029' };
  let out = '';
  for (let i = 0; i < s.length; i++) {
    if (s[i] !== '\\') {
      out += s[i];
      continue;
    }
    const c = s[++i];
    if (c === undefined) return null;
    if (c in simple) out += simple[c];
    else if (c === 'x' || c === 'u' || c === 'U') {
      const len = c === 'x' ? 2 : c === 'u' ? 4 : 8;
      const hex = s.slice(i + 1, i + 1 + len);
      if (!new RegExp(`^[0-9A-Fa-f]{${len}}$`).test(hex)) return null;
      const cp = parseInt(hex, 16);
      if (cp > 0x10ffff) return null;
      out += String.fromCodePoint(cp);
      i += len;
    } else return null;
  }
  return out;
}

/**
 * The top-level `name` values of a SKILL.md frontmatter block, as the skills CLI reads them
 * (it parses the block between the first two --- lines with a YAML parser). This reads the
 * plain one-line forms exactly: a plain key `name:` with a plain, single-quoted or
 * double-quoted value (escapes decoded as YAML decodes them). Anything else that YAML could
 * read as a top-level `name` (quoted, explicit, tagged or anchored keys, flow mappings, block
 * scalars, multi-line or non-string values, a repeated key, tab indentation) returns null:
 * the caller then treats that skill as a possible match, so the scan never covers a folder
 * other than the one the installer could pick.
 */
export function frontmatterNames(md: string): string[] | null {
  // The same block the skills CLI parses: anything may follow the closing ---.
  const m = md.match(/^\uFEFF?---\r?\n([\s\S]*?)\r?\n---/);
  if (!m) return [];
  const lines = m[1].split(/\r?\n/);
  const names: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim() || /^\s*#/.test(line)) continue;
    if (/^\t/.test(line) || /^ +\t/.test(line)) return null;
    if (/^\s/.test(line)) continue; // part of the previous key's value
    // Only plain keys are read; any other top-level line could decode to `name`.
    const km = line.match(/^([A-Za-z0-9_][A-Za-z0-9_.-]*)[ \t]*:(?:[ \t]+(.*)|[ \t]*)$/);
    if (!km) return null;
    if (km[1] !== 'name') continue;
    const raw = (km[2] ?? '').trim();
    // A value continued on indented lines, or given on the next line, folds differently.
    if (i + 1 < lines.length && /^\s+\S/.test(lines[i + 1]) && !/^\s+#/.test(lines[i + 1])) return null;
    let val: string;
    if (raw.startsWith('"')) {
      let close = -1;
      for (let j = 1; j < raw.length; j++) {
        if (raw[j] === '\\') j++;
        else if (raw[j] === '"') {
          close = j;
          break;
        }
      }
      if (close < 0 || !/^\s*(#.*)?$/.test(raw.slice(close + 1))) return null;
      const u = yamlUnescape(raw.slice(1, close));
      if (u === null) return null;
      val = u;
    } else if (raw.startsWith("'")) {
      const sq = raw.match(/^'((?:[^']|'')*)'\s*(#.*)?$/);
      if (!sq) return null;
      val = sq[1].replace(/''/g, "'");
    } else {
      val = raw.replace(/\s+#.*$/, '');
      // Anchors, aliases, tags, flow and block values, YAML's reserved indicators, and plain
      // values that YAML reads as numbers, booleans or null (not a string: the CLI skips them).
      if (!val || /^[&*!{}[\]|>%@`,?:-]/.test(val) || /^(~|null|true|false|yes|no|on|off|[-+]?(\.\d+|\d[\d_]*(\.\d*)?)([eE][-+]?\d+)?|0x[0-9a-fA-F]+|0o[0-7]+|[-+]?\.inf|\.nan)$/i.test(val)) return null;
      if (/:\s|\s#/.test(val)) return null;
    }
    names.push(val);
  }
  if (names.length > 1) return null; // a repeated key is a YAML error; the CLI skips the skill
  // The skills CLI strips terminal escapes and control characters and joins lines.
  return names.map((n) => n.replace(/\x1b\[[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]/g, '').replace(/[\r\n]+/g, ' ').replace(/[\x00-\x08\x0b-\x1f\x7f\x80-\x9f]/g, '').trim());
}

const normalizeSkillName = (s: string) => s.toLowerCase().replace(/[\s_]+/g, '-');

/**
 * Folders (relative paths, '' for the root) of every skill the skills CLI could install for
 * `name`: SKILL.md files whose frontmatter name matches exactly (ignoring case) or, when none
 * does, after its normalisation; plus SKILL.md files whose name cannot be read with
 * certainty. A folder named like the skill is used only when no frontmatter matches.
 */
export function findSkillDirs(tree: FileTree, name: string): string[] {
  // Case-insensitive: on macOS and Windows the CLI's check for SKILL.md also finds skill.md.
  const skillFiles = tree.files.filter((f) => /(^|\/)SKILL\.md$/i.test(f.path));
  const dirOf = (p: string) => p.split('/').slice(0, -1).join('/');
  const exact: string[] = [];
  const norm: string[] = [];
  const unsure: string[] = [];
  for (const f of skillFiles) {
    const names = frontmatterNames(f.data.toString('utf8'));
    if (names === null) unsure.push(dirOf(f.path));
    else if (names.some((n) => n.toLowerCase() === name.toLowerCase())) exact.push(dirOf(f.path));
    else if (names.some((n) => normalizeSkillName(n) === normalizeSkillName(name))) norm.push(dirOf(f.path));
  }
  let dirs = [...(exact.length ? exact : norm), ...unsure];
  if (!exact.length && !norm.length) {
    const byFolder = tree.files.filter((f) => /(^|\/)SKILL\.md$/i.test(f.path)).map((f) => dirOf(f.path)).filter((d) => normalizeSkillName(d.split('/').pop() ?? '') === normalizeSkillName(name));
    dirs = [...byFolder, ...unsure];
  }
  return [...new Set(dirs)].sort();
}

/** Keeps only the folder(s) of the skill named `name` (see findSkillDirs). */
export function pickSkill(tree: FileTree, name: string): FileTree {
  const dirs = findSkillDirs(tree, name);
  if (!dirs.length) throw new Error(`No skill named ${name} in ${tree.label}`);
  return pickDirs(tree, dirs, name);
}

/**
 * One folder: re-rooted at it, links, skipped entries and fetch findings inside it re-rooted
 * too. Several folders: every one kept at its own path, since any of them may be installed.
 */
function pickDirs(tree: FileTree, dirs: string[], name: string): FileTree {
  if (dirs.includes('')) return { ...tree, label: `${tree.label} (skill ${name})` };
  if (dirs.length === 1) return { ...reroot(tree, dirs[0]), label: `${tree.label} (skill ${name})` };
  const inside = (p: string) => dirs.some((d) => p === d || p.startsWith(d + '/'));
  return {
    label: `${tree.label} (skill ${name}: ${dirs.length} folders match)`,
    files: tree.files.filter((f) => inside(f.path)),
    skipped: tree.skipped,
    links: (tree.links ?? []).filter((l) => inside(l.path)),
    fetchFindings: tree.fetchFindings,
  };
}

/**
 * Re-roots a tree at `dir`: files outside it go; links, skipped entries and fetch findings
 * inside it get paths relative to it, so later matches (a script that is run but was not
 * read) still line up. Skipped entries and findings about other paths are kept as they are:
 * an archive-wide problem or a cap hit before the folder still matters.
 */
function reroot(tree: FileTree, dir: string): FileTree {
  const prefix = dir + '/';
  const strip = (p: string) => (p.startsWith(prefix) ? p.slice(prefix.length) : p);
  return {
    label: tree.label,
    files: tree.files.filter((f) => f.path.startsWith(prefix)).map((f) => ({ ...f, path: f.path.slice(prefix.length) })),
    skipped: tree.skipped.map(strip),
    links: (tree.links ?? []).filter((l) => l.path.startsWith(prefix)).map((l) => ({ ...l, path: l.path.slice(prefix.length) })),
    fetchFindings: tree.fetchFindings?.map((f) => ({ ...f, file: strip(f.file) })),
  };
}
