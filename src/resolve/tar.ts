// In-memory reader for gzipped tar archives (npm tarballs, GitHub codeload).
//
// Written here rather than pulled in as a dependency: the scanner must not depend on a
// package that could itself be a supply-chain risk. Nothing is written to disk; symlinks,
// devices and other entry types are never followed or created.
//
// Why it imitates node-tar so closely: a scanner that reads an archive differently from the
// installer scans one package and lets another one install. npm (through pacote) extracts
// every tarball with node-tar, so this reader walks the archive with node-tar's rules (as of
// node-tar 7.5): the end is two zero blocks in a row, not one; a PAX "size" replaces the
// header's size; a GNU long name or a PAX path replaces the header's name; a header with a
// bad checksum is skipped as a single 512-byte block and the bytes after it are read as the
// next header; directories have no body even when their header claims one; and so on. Every
// place where node-tar's reading could differ from another reader's (GNU tar, bsdtar, git, an
// older node-tar), or from what this reader keeps, is recorded as a problem: data after a lone
// zero block, data after the end, a PAX size that differs from the header, a bad checksum,
// duplicate paths, a body cut short. The resolver turns each problem into unread content that
// blocks, because the package that installs may not be the one that was read.
//
// One parser serves both the whole-buffer reader (npm) and the streaming reader (GitHub), so
// the two cannot drift apart.

import { createGunzip, gunzipSync } from 'node:zlib';
import { Readable } from 'node:stream';
import type { VFile } from '../types.js';

const BLOCK = 512;
/** node-tar ignores (does not apply) metadata entries larger than this. */
const MAX_META = 1024 * 1024;

export const HEAD_BYTES = 1024 * 1024;
export const TAIL_BYTES = 256 * 1024;

export interface TarLimits {
  maxFiles: number;
  maxFileBytes: number;
  maxTotalBytes: number;
}

/** A place where the archive can be read in more than one way. */
export interface TarProblem {
  /** Path inside the archive after stripping, or "(archive)" when no path applies. */
  path: string;
  why: string;
}

export interface TarOptions {
  /** Leading path parts to remove, as npm does (pacote extracts with strip 1). */
  strip?: number;
  /** Keep only entries whose stripped path this accepts (GitHub skill folders). */
  keep?: (path: string) => boolean;
  /** Receives every ambiguity found. */
  problems?: TarProblem[];
  /** Receives facts about the archive as a whole. */
  info?: TarInfo;
}

export interface TarInfo {
  /** The "comment" of the PAX global header: git archive writes the commit id there. */
  comment?: string;
  /** Every path the archive holds after stripping (files, links, directories). */
  paths?: Set<string>;
}

// Field decoders, written to give the same values as node-tar's header.js.
function decString(buf: Buffer, off: number, size: number): string {
  return buf.subarray(off, off + size).toString('utf8').replace(/\0.*/, '');
}

function decNumber(buf: Buffer, off: number, size: number): number | undefined {
  if (buf[off] & 0x80) {
    // Base-256. 0x80 starts a positive number, 0xff a negative one; anything else is invalid
    // and makes node-tar reject the header.
    if (buf[off] === 0x80) {
      let n = 0;
      for (let i = off + 1; i < off + size; i++) n = n * 256 + buf[i];
      if (!Number.isSafeInteger(n)) throw new Error('number out of range');
      return n;
    }
    if (buf[off] === 0xff) return -1;
    throw new Error('invalid base-256 number');
  }
  const n = parseInt(buf.subarray(off, off + size).toString('utf8').replace(/\0.*$/, '').trim(), 8);
  return Number.isNaN(n) ? undefined : n;
}

const notNegative = (n: number | undefined) => (n === undefined || n < 0 ? undefined : n);

type Pax = Record<string, string | number>;

/** node-tar's PAX parser: one "<len> key=value" record per line, the length must match. */
function parsePax(text: string, prev: Pax | undefined): Pax {
  const set: Pax = {};
  for (const line of text.replace(/\n$/, '').split('\n')) {
    const n = parseInt(line, 10);
    if (n !== Buffer.byteLength(line) + 1) continue;
    const rest = line.slice((n + ' ').length);
    const kv = rest.split('=');
    const r = kv.shift();
    if (!r) continue;
    const k = r.replace(/^SCHILY\.(dev|ino|nlink)/, '$1');
    const v = kv.join('=').replace(/\0.*/, '');
    if (['path', 'linkpath', 'type', 'charset', 'comment', 'gname', 'uname'].includes(k)) set[k] = v;
    else if (k === 'size') {
      const s = +v;
      if (s >= 0) set[k] = s;
    } else if (['gid', 'uid', 'dev', 'ino', 'nlink', 'mode'].includes(k)) set[k] = +v;
    else if (['ctime', 'atime', 'mtime'].includes(k)) set[k] = v;
  }
  // Later records override earlier ones (node-tar's merge).
  return prev ? { ...prev, ...set } : set;
}

// Entry types node-tar knows, and which of them may carry PAX or long-name overrides.
const TYPE_NAMES: Record<string, string> = {
  '0': 'File', '': 'OldFile', '1': 'Link', '2': 'SymbolicLink', '3': 'CharacterDevice', '4': 'BlockDevice', '5': 'Directory', '6': 'FIFO', '7': 'ContiguousFile',
  g: 'GlobalExtendedHeader', x: 'ExtendedHeader', A: 'SolarisACL', D: 'GNUDumpDir', I: 'Inode', K: 'NextFileHasLongLinkpath', L: 'NextFileHasLongPath', M: 'ContinuationFile', N: 'OldGnuLongPath', S: 'SparseFile', V: 'TapeVolumeHeader', X: 'OldExtendedHeader',
};
const NORMAL_FS = new Set(['0', '', '1', '2', '3', '4', '5', '6', '7', 'D']);
const META_TYPES = new Set(['NextFileHasLongLinkpath', 'NextFileHasLongPath', 'OldGnuLongPath', 'GlobalExtendedHeader', 'ExtendedHeader', 'OldExtendedHeader']);
const KNOWN_NON_META = new Set(['File', 'OldFile', 'Link', 'SymbolicLink', 'CharacterDevice', 'BlockDevice', 'Directory', 'FIFO', 'ContiguousFile', 'GNUDumpDir']);
const FILE_TYPES = new Set(['File', 'OldFile', 'ContiguousFile']);

interface Header {
  path: string;
  typeName: string;
  size: number;
  rawSize: number | undefined;
  mode: number | undefined;
  linkpath: string;
  cksumValid: boolean;
  nullBlock: boolean;
}

function decodeHeader(h: Buffer, ex: Pax | undefined, gex: Pax | undefined): Header {
  const t = decString(h, 156, 1);
  const normal = NORMAL_FS.has(t);
  const exF = normal ? ex : undefined;
  const gexF = normal ? gex : undefined;
  let path = (exF?.path as string | undefined) ?? decString(h, 0, 100);
  const mode = (exF?.mode as number | undefined) ?? (gexF?.mode as number | undefined) ?? decNumber(h, 100, 8);
  decNumber(h, 108, 8);
  decNumber(h, 116, 8);
  const rawSize = decNumber(h, 124, 12);
  const size = notNegative((exF?.size as number | undefined) ?? (gexF?.size as number | undefined) ?? rawSize);
  decNumber(h, 136, 12);
  const cksum = decNumber(h, 148, 12);
  let code: string | null = t in TYPE_NAMES ? t || '0' : null;
  if (code === '0' && path.endsWith('/')) code = '5';
  let finalSize = size ?? 0;
  if (code === '5') finalSize = 0;
  const linkpath = decString(h, 157, 100);
  if (h.subarray(257, 265).toString() === 'ustar\u000000') {
    decNumber(h, 329, 8);
    decNumber(h, 337, 8);
    if (h[475] !== 0) path = decString(h, 345, 155) + '/' + path;
    else {
      const prefix = decString(h, 345, 130);
      if (prefix) path = prefix + '/' + path;
      decNumber(h, 476, 12);
      decNumber(h, 488, 12);
    }
  }
  let sum = 8 * 0x20;
  for (let i = 0; i < 148; i++) sum += h[i];
  for (let i = 156; i < BLOCK; i++) sum += h[i];
  return {
    path,
    typeName: code === null ? 'Unsupported' : TYPE_NAMES[code],
    size: finalSize,
    rawSize,
    mode,
    linkpath,
    cksumValid: sum === cksum,
    nullBlock: cksum === undefined && sum === 8 * 0x20,
  };
}

/**
 * node-tar's strip, then its removal of absolute roots, then path.resolve's clean-up.
 * `rewritten` says the written path is not the archive's path as it stands (a root, an empty
 * or "." part, a Windows device or drive prefix): extractors disagree on such paths (node-tar
 * strips a "//?/" root with Windows rules on every system), so the reader reports them
 * rather than trusting one reading.
 */
function installPath(p: string, strip: number): { path: string; rewritten?: boolean } | { refused: string } | null {
  let parts = p.split('/');
  if (strip) {
    if (parts.length < strip) return null;
    parts = parts.slice(strip);
  }
  let joined = parts.join('/');
  if (parts.includes('..')) return { refused: joined };
  // Absolute roots (/, //, C:/) are stripped and the entry is still extracted.
  for (;;) {
    const m = joined.match(/^(?:\/+|[a-zA-Z]:\/*|\/\/\?\/)/);
    if (!m || !m[0]) break;
    joined = joined.slice(m[0].length);
  }
  const clean = joined.split('/').filter((s) => s && s !== '.').join('/');
  const original = parts.join('/').replace(/\/$/, '');
  return clean ? { path: clean, rewritten: clean !== original || /[:?*<>|"\u0000-\u001f]/.test(original) } : null;
}

interface Entry {
  path: string;
  install: string | null;
  typeName: string;
  mode?: number;
  /** Data bytes still to come, and data plus padding still to come. */
  remain: number;
  blockRemain: number;
  size: number;
  role: 'file' | 'meta' | 'skip';
  /** Whole data (meta, small kept files) or head and rolling tail (oversized kept files). */
  chunks: Buffer[];
  head: Buffer[];
  headLen: number;
  tail: Buffer;
  keep: boolean;
}

/**
 * The shared parser. push() takes decompressed bytes in any chunking; end() reports a body
 * or header cut short. Files land in `files` in archive order; a later entry with the same
 * path replaces the earlier one, as extraction would.
 */
class TarParser {
  private byPath = new Map<string, VFile>();
  private seenKey = new Map<string, string>();
  private pending: Buffer = Buffer.alloc(0);
  private entry: Entry | null = null;
  private ex: Pax | undefined;
  private gex: Pax | undefined;
  private sawNull = false;
  private eof = false;
  private afterEofData = false;
  private total = 0;
  private count = 0;
  private readonly strip: number;
  private readonly keep: (p: string) => boolean;
  private readonly problems: TarProblem[];
  private readonly info: TarInfo;

  constructor(
    private readonly limits: TarLimits,
    private readonly skipped: string[],
    opts: TarOptions,
  ) {
    this.strip = opts.strip ?? 0;
    this.keep = opts.keep ?? (() => true);
    this.problems = opts.problems ?? [];
    this.info = opts.info ?? {};
  }

  get files(): VFile[] {
    return [...this.byPath.values()];
  }

  private problem(path: string, why: string) {
    if (this.problems.length < 200 && !this.problems.some((p) => p.path === path && p.why === why)) this.problems.push({ path, why });
  }

  push(chunk: Buffer): void {
    if (this.eof) {
      // Two zero blocks ended the archive for node-tar. Anything but zero padding after that
      // is content some other reader may extract.
      if (!this.afterEofData && chunk.some((b) => b !== 0)) {
        this.afterEofData = true;
        this.problem('(archive)', 'data after the end-of-archive marker');
      }
      return;
    }
    const buf = this.pending.length ? Buffer.concat([this.pending, chunk]) : chunk;
    let off = 0;
    while (off < buf.length) {
      if (this.entry) {
        const take = Math.min(this.entry.blockRemain, buf.length - off);
        const dataTake = Math.min(take, this.entry.remain);
        if (dataTake > 0) this.collect(this.entry, buf.subarray(off, off + dataTake));
        this.entry.remain -= dataTake;
        this.entry.blockRemain -= take;
        off += take;
        if (this.entry.blockRemain === 0) {
          const e = this.entry;
          this.entry = null;
          this.finish(e);
        }
        continue;
      }
      if (buf.length - off < BLOCK) break;
      const h = buf.subarray(off, off + BLOCK);
      off += BLOCK;
      this.header(h);
      if (this.eof) {
        const rest = buf.subarray(off);
        off = buf.length;
        if (rest.some((b) => b !== 0)) {
          this.afterEofData = true;
          this.problem('(archive)', 'data after the end-of-archive marker');
        }
      }
    }
    this.pending = off >= buf.length ? Buffer.alloc(0) : Buffer.from(buf.subarray(off));
  }

  end(): void {
    if (this.entry) this.problem(this.entry.install ?? this.entry.path, 'the archive ends inside this entry');
    else if (this.pending.some((b) => b !== 0)) this.problem('(archive)', 'the archive ends inside a header');
    this.entry = null;
  }

  private header(h: Buffer): void {
    // Base-256 numbers are rare (sizes over 8 GB, huge ids) and decoded differently by
    // different readers: node-tar rejects most first bytes and short-circuits fields a PAX
    // record replaces, others decode or ignore them. Any of them is a reading that can differ.
    if (!h.every((b) => b === 0)) {
      const posix = h.subarray(257, 263).toString('latin1') === 'ustar\u0000';
      const fields: [number, string][] = [[100, 'mode'], [108, 'uid'], [116, 'gid'], [124, 'size'], [136, 'mtime'], [148, 'checksum']];
      if (h.subarray(257, 262).toString('latin1') === 'ustar') fields.push([329, 'device major'], [337, 'device minor']);
      if (posix && h[475] === 0) fields.push([476, 'atime'], [488, 'ctime']);
      const odd = fields.filter(([off]) => h[off] & 0x80).map(([, n]) => n);
      const sizeText = h.subarray(124, 136).toString('latin1').replace(/\0.*$/s, '').trim();
      if (!(h[124] & 0x80) && sizeText && !/^[0-7]+$/.test(sizeText)) odd.push('size (not plain octal)');
      if (odd.length) this.problem(decString(h, 0, 100) || '(archive)', `header field ${odd.join(', ')} is not a plain octal number; tar readers decode it differently`);
    }
    let hd: Header;
    try {
      hd = decodeHeader(h, this.ex, this.gex);
    } catch (e) {
      // node-tar warns and reads the next block as a header (its zero-block count is kept).
      this.problem('(archive)', `unreadable header (${(e as Error).message})`);
      return;
    }
    if (hd.nullBlock) {
      if (this.sawNull) this.eof = true;
      else this.sawNull = true;
      return;
    }
    const afterNull = this.sawNull;
    this.sawNull = false;
    const where = (p: string) => {
      const ip = installPath(p, this.strip);
      return ip && 'path' in ip ? ip.path : p || '(archive)';
    };
    if (afterNull) this.problem(where(hd.path), 'entry after a lone zero block (GNU tar stops there; npm reads on)');
    if (!hd.cksumValid) {
      this.problem(where(hd.path), 'header checksum does not match (npm skips 512 bytes and reads the next block as a header)');
      return;
    }
    if (!hd.path) {
      this.problem('(archive)', 'entry without a path');
      return;
    }
    const isLink = hd.typeName === 'Link' || hd.typeName === 'SymbolicLink';
    if (isLink && !hd.linkpath) {
      this.problem(where(hd.path), 'link without a target');
      return;
    }
    if (!isLink && hd.typeName !== 'ExtendedHeader' && hd.typeName !== 'GlobalExtendedHeader' && hd.linkpath) {
      this.problem(where(hd.path), 'non-link entry with a link target');
      return;
    }
    const meta = META_TYPES.has(hd.typeName);
    const known = meta || KNOWN_NON_META.has(hd.typeName);
    let path = hd.path;
    let install: string | null = null;
    if (!meta) {
      // The entry's path is the PAX or long-name path when there is one (node-tar's ReadEntry
      // takes it from the extended header, without the ustar prefix).
      const pending = NORMAL_FS.has(String(this.rawType(h))) ? this.ex : undefined;
      if (pending?.path) path = String(pending.path);
      if (pending && 'type' in pending) this.problem(where(path), 'PAX header changes the entry type');
      if (this.gex && ('size' in this.gex || 'type' in this.gex || 'path' in this.gex || 'linkpath' in this.gex)) this.problem(where(path), 'global PAX header overrides size, type or path for every entry');
      if (pending && 'size' in pending && hd.rawSize !== undefined && pending.size !== hd.rawSize) this.problem(where(path), `PAX size ${pending.size} differs from the header size ${hd.rawSize}`);
      if (hd.typeName === 'Directory' && (hd.rawSize ?? 0) > 0) this.problem(where(path), 'directory entry claims a body (npm reads those bytes as headers)');
      if (path.includes('\\')) this.problem(where(path), 'backslash in a path (Windows extracts it as a folder separator)');
      this.ex = undefined;
      const ip = installPath(path, this.strip);
      if (ip && 'refused' in ip) {
        if (this.keep(ip.refused)) this.skipped.push(`${ip.refused} (path escapes the archive)`);
      } else if (ip) {
        install = ip.path;
        if (ip.rewritten && hd.typeName !== 'Directory') this.problem(install, `stored as "${path.slice(0, 120)}", a path extractors rewrite differently (roots, empty or "." parts, device or drive prefixes, : ? * < > | ")`);
        this.info.paths?.add(install);
        if (FILE_TYPES.has(hd.typeName)) this.checkDuplicate(install);
      }
    }
    const isFile = FILE_TYPES.has(hd.typeName) && install !== null;
    let role: Entry['role'] = 'skip';
    if (meta) {
      if (hd.size > MAX_META) this.problem(where(hd.path), 'metadata entry over 1 MiB (npm ignores it)');
      else if (hd.size > 0) role = 'meta';
    } else if (isFile) role = 'file';
    else if (install !== null && hd.typeName === 'SymbolicLink' && this.keep(install)) this.skipped.push(`${install} (symlink, not followed)`);
    else if (!known && install !== null && this.keep(install)) this.problem(install, `entry type "${decString(h, 156, 1)}" that npm does not extract (GNU tar and bsdtar may extract it as a file)`);
    const keep = role === 'meta' || (role === 'file' && this.keep(install!));
    const e: Entry = { path, install, typeName: hd.typeName, mode: hd.mode, remain: hd.size, blockRemain: Math.ceil(hd.size / BLOCK) * BLOCK, size: hd.size, role, chunks: [], head: [], headLen: 0, tail: Buffer.alloc(0), keep };
    if (e.blockRemain === 0) this.finish(e);
    else this.entry = e;
  }

  private rawType(h: Buffer): string {
    return decString(h, 156, 1);
  }

  private checkDuplicate(p: string): void {
    // Same path, or a path that is the same on a case-insensitive or Unicode-normalising file
    // system (macOS, Windows): the later entry overwrites the earlier one there.
    const key = p.normalize('NFC').toLowerCase();
    const prev = this.seenKey.get(key);
    if (prev !== undefined && this.keep(p)) this.problem(p, prev === p ? 'the archive holds this path more than once' : `differs from ${prev} only in case or Unicode form`);
    this.seenKey.set(key, p);
  }

  private collect(e: Entry, piece: Buffer): void {
    if (!e.keep) return;
    if (e.role === 'meta' || e.size <= this.limits.maxFileBytes) {
      e.chunks.push(Buffer.from(piece));
      return;
    }
    // Oversized file: keep the start and a rolling end, never the whole body.
    if (e.headLen < HEAD_BYTES) {
      const h = piece.subarray(0, HEAD_BYTES - e.headLen);
      e.head.push(Buffer.from(h));
      e.headLen += h.length;
    }
    e.tail = Buffer.concat([e.tail, piece]);
    if (e.tail.length > TAIL_BYTES) e.tail = Buffer.from(e.tail.subarray(e.tail.length - TAIL_BYTES));
  }

  private finish(e: Entry): void {
    if (e.role === 'meta') {
      const text = Buffer.concat(e.chunks).toString('utf8');
      if (e.typeName === 'ExtendedHeader' || e.typeName === 'OldExtendedHeader') this.ex = parsePax(text, this.ex);
      else if (e.typeName === 'GlobalExtendedHeader') {
        this.gex = parsePax(text, this.gex);
        if (typeof this.gex.comment === 'string') this.info.comment = this.gex.comment;
      } else if (e.typeName === 'NextFileHasLongPath' || e.typeName === 'OldGnuLongPath') this.ex = { ...(this.ex ?? {}), path: text.replace(/\0.*/, '') };
      else if (e.typeName === 'NextFileHasLongLinkpath') this.ex = { ...(this.ex ?? {}), linkpath: text.replace(/\0.*/, '') };
      return;
    }
    if (e.role !== 'file' || !e.keep || e.install === null) return;
    const name = e.install;
    if (!this.byPath.has(name) && this.count >= this.limits.maxFiles) {
      this.skipped.push(`${name} (file limit reached)`);
      return;
    }
    if (e.size > this.limits.maxFileBytes) {
      // Keep the start and the end: padding a file past size limits is a known evasion.
      this.put({ path: name, data: Buffer.concat([...e.head, Buffer.from('\n'), e.tail]), mode: e.mode, truncated: e.size });
      return;
    }
    this.total += e.size;
    if (this.total > this.limits.maxTotalBytes) {
      this.skipped.push(`${name} (total size limit reached)`);
      return;
    }
    this.put({ path: name, data: Buffer.concat(e.chunks), mode: e.mode });
  }

  private put(f: VFile): void {
    if (!this.byPath.has(f.path)) this.count++;
    // Delete first so the replacement takes the later position, as on disk.
    this.byPath.delete(f.path);
    this.byPath.set(f.path, f);
  }
}

/** Reads a whole gzipped tar held in memory. */
export function readTarGz(gz: Buffer, limits: TarLimits, skipped: string[], opts: TarOptions = {}): VFile[] {
  const p = new TarParser(limits, skipped, opts);
  p.push(gunzipSync(gz, { maxOutputLength: limits.maxTotalBytes * 4 }));
  p.end();
  return p.files;
}

/**
 * Streaming variant: reads a gzipped tar from a byte stream and keeps only the files that
 * `opts.keep` accepts, so a repository of any size can be scanned for one skill folder
 * without holding the archive in memory. Same parser, same rules as readTarGz.
 */
export async function readTarGzStream(input: Readable, limits: TarLimits, skipped: string[], opts: TarOptions = {}): Promise<VFile[]> {
  const p = new TarParser(limits, skipped, opts);
  for await (const chunk of input.pipe(createGunzip()) as AsyncIterable<Buffer>) p.push(chunk);
  p.end();
  return p.files;
}

export function headTail(data: Buffer): Buffer {
  return Buffer.concat([data.subarray(0, HEAD_BYTES), Buffer.from('\n'), data.subarray(Math.max(HEAD_BYTES, data.length - TAIL_BYTES))]);
}

/** Strips the single top-level folder that npm ("package/") and GitHub ("repo-sha/") add. */
export function stripTopFolder(files: VFile[]): VFile[] {
  const tops = new Set(files.map((f) => f.path.split('/')[0]));
  if (tops.size !== 1) return files;
  const top = [...tops][0] + '/';
  return files
    .filter((f) => f.path.startsWith(top))
    .map((f) => ({ ...f, path: f.path.slice(top.length) }))
    .filter((f) => f.path.length > 0);
}
