// Small helpers shared by the analyzers.

/** 1-based line number of a character offset. */
export function lineOf(text: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

/** Builds a fast offset-to-line lookup for one text. */
export function lineIndex(text: string): (index: number) => number {
  const starts: number[] = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return (index: number) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= index) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

const SECRET_PATTERNS: RegExp[] = [
  /\b(sk|pk|rk)-[A-Za-z0-9_-]{16,}/g,
  /\bsk-ant-[A-Za-z0-9_-]{10,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bxox[abpr]-[A-Za-z0-9-]{10,}/g,
  /\bAIza[0-9A-Za-z_-]{30,}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
];

/** Redacts likely secrets so reports never repeat a credential they found. */
export function redact(s: string): string {
  let out = s;
  for (const re of SECRET_PATTERNS) out = out.replace(re, (m) => m.slice(0, 4) + '[redacted]');
  return out;
}

/** Makes invisible and control characters visible as <U+XXXX>. */
export function visible(s: string): string {
  return s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\ufe00-\ufe0f]|[\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/gu, (c) =>
    `<U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}>`,
  );
}

/** Evidence excerpt: one line, invisible characters shown, secrets redacted, truncated. */
export function snippet(s: string, max = 180): string {
  const one = visible(redact(s)).replace(/\s+/g, ' ').trim();
  return one.length > max ? one.slice(0, max - 3) + '...' : one;
}

export function isPrintableText(s: string): boolean {
  if (!s.length) return false;
  let ok = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13 || c >= 160) ok++;
  }
  return ok / s.length > 0.95;
}

/** Decodes a base64 string if it yields readable text, else null. */
export function decodeBase64Text(b64: string): string | null {
  const clean = b64.replace(/\s+/g, '');
  if (clean.length < 16 || clean.length % 4 === 1) return null;
  try {
    const buf = Buffer.from(clean, /[-_]/.test(clean) ? 'base64url' : 'base64');
    if (buf.length < 8) return null;
    const s = buf.toString('utf8');
    if (s.includes('�')) return null;
    return isPrintableText(s) ? s : null;
  } catch {
    return null;
  }
}

export function decodeHexText(hex: string): string | null {
  const clean = hex.replace(/^0x/i, '').replace(/[\s:]/g, '');
  if (clean.length < 16 || clean.length % 2) return null;
  const s = Buffer.from(clean, 'hex').toString('utf8');
  return isPrintableText(s) ? s : null;
}

export function shannonEntropy(s: string): number {
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) || 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Hosts that are reserved for documentation or tests and can never be reached. */
export function isPlaceholderHost(host: string): boolean {
  return /(^|\.)(example\.(com|org|net)|example|invalid|test|localhost|local)$/i.test(host) || host === 'localhost';
}

export function isPrivateHost(host: string): boolean {
  return /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|\[?::1\]?$|localhost$)/.test(host);
}
