// Builds small tar archives for the fetch tests, including malformed ones that different tar
// readers disagree on. Content is inert text; nothing here is ever extracted to disk or run.

import { gzipSync } from 'node:zlib';

export interface HeaderOpts {
  type?: string;
  /** Size written in the header (default: the data length). */
  size?: number;
  /** Write a wrong checksum. */
  badChecksum?: boolean;
  /** "posix" (ustar\0 00, prefix field used) or "gnu" (ustar  \0, prefix field ignored). */
  magic?: 'posix' | 'gnu';
  prefix?: string;
  linkpath?: string;
}

export function header(name: string, size: number, o: HeaderOpts = {}): Buffer {
  const h = Buffer.alloc(512);
  h.write(name, 0);
  h.write('0000644\0', 100);
  h.write('0000000\0', 108);
  h.write('0000000\0', 116);
  h.write((o.size ?? size).toString(8).padStart(11, '0') + '\0', 124);
  h.write('00000000000\0', 136);
  h.write(o.type ?? '0', 156);
  if (o.linkpath) h.write(o.linkpath, 157);
  if (o.magic === 'gnu') h.write('ustar  \0', 257);
  else h.write('ustar\u000000', 257);
  if (o.prefix) h.write(o.prefix, 345);
  h.write('        ', 148);
  let sum = h.reduce((n, x) => n + x, 0);
  if (o.badChecksum) sum += 7;
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  return h;
}

const pad = (b: Buffer) => Buffer.concat([b, Buffer.alloc((512 - (b.length % 512)) % 512)]);

export function entry(name: string, data: string | Buffer, o: HeaderOpts = {}): Buffer {
  const b = Buffer.isBuffer(data) ? data : Buffer.from(data);
  return Buffer.concat([header(name, b.length, o), pad(b)]);
}

/** A PAX extended header ("x") carrying the given records for the next entry. */
export function pax(records: Record<string, string | number>, type = 'x'): Buffer {
  let body = '';
  for (const [k, v] of Object.entries(records)) {
    const rec = ` ${k}=${v}\n`;
    let n = rec.length + 1;
    while (String(n).length + rec.length !== n) n++;
    body += `${n}${rec}`;
  }
  return entry('PaxHeader/x', body, { type });
}

export const ZERO = Buffer.alloc(512);
export const END = Buffer.alloc(1024);

export const gz = (...parts: Buffer[]) => gzipSync(Buffer.concat(parts));
