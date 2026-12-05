// Linear-time string-literal scanning. Regexes like `((?:[^`\\]|\\.)*)` restart at every quote
// and go quadratic on hostile input (thousands of backslash-backtick pairs), which let a
// package stall a scan past the pre-install hook's timeout. This scanner walks the text once.

export interface Span {
  start: number;
  end: number;
  quote: string;
  inner: string;
}

/**
 * Finds string literals in one pass. `multiline` lets backtick strings span lines (JS
 * template literals); `triple` recognises Python triple quotes. Unterminated strings are
 * dropped and scanning resumes where they stopped, so the walk stays linear.
 */
export function stringSpans(src: string, opts: { multiline?: boolean; triple?: boolean } = {}): Span[] {
  const out: Span[] = [];
  const n = src.length;
  let i = 0;
  while (i < n) {
    const c = src[i];
    if (c !== '"' && c !== "'" && c !== '`') {
      i++;
      continue;
    }
    const q = opts.triple && c !== '`' && src.startsWith(c + c + c, i) ? c + c + c : c;
    const ml = q.length === 3 || (c === '`' && !!opts.multiline);
    const start = i;
    let j = i + q.length;
    let closed = false;
    while (j < n) {
      const d = src[j];
      if (d === '\\') {
        j += 2;
        continue;
      }
      if (d === c && src.startsWith(q, j)) {
        closed = true;
        break;
      }
      if (d === '\n' && !ml) break;
      j++;
    }
    if (closed) {
      out.push({ start, end: j + q.length, quote: q, inner: src.slice(start + q.length, j) });
      i = j + q.length;
    } else {
      i = Math.max(j, i + 1);
    }
  }
  return out;
}

/** Literals on one line (no multi-line strings). */
export function lineLiterals(line: string): Span[] {
  return stringSpans(line);
}

/** The line with every literal replaced by `""`. */
export function blankStrings(line: string): string {
  return replaceSpans(line, lineLiterals(line), () => '""');
}

/** The line with quotes removed from every literal (contents kept). */
export function unquote(line: string): string {
  return replaceSpans(line, lineLiterals(line), (s) => s.inner);
}

export function replaceSpans(src: string, spans: Span[], fn: (s: Span) => string): string {
  if (!spans.length) return src;
  let out = '';
  let last = 0;
  for (const s of spans) {
    out += src.slice(last, s.start) + fn(s);
    last = s.end;
  }
  return out + src.slice(last);
}
