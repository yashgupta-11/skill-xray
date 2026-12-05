// Finds text a person does not see when a Markdown file is rendered on a registry page or
// in a review UI, but the model reads in full: HTML comments, Markdown "comment" link
// definitions, elements hidden with HTML or CSS, base64 blobs in prose, and payloads pushed
// off-screen with whitespace. Each layer is returned for instruction and code analysis.

import { decodeBase64Text, lineIndex } from './util.js';

export interface Layer {
  text: string;
  line: number;
  layer: string;
}

export function hiddenLayers(md: string): Layer[] {
  const out: Layer[] = [];
  const lineAt = lineIndex(md);

  // HTML comments with indexOf: an unclosed "<!--" ends the search instead of rescanning.
  for (let at = md.indexOf('<!--'); at !== -1; ) {
    const close = md.indexOf('-->', at + 4);
    if (close === -1) break;
    const body = md.slice(at + 4, close).trim();
    const next = md.indexOf('<!--', close + 3);
    if (body.length >= 12) {
      // Tooling markers (prettier-ignore, toc, markdownlint) are not content.
      const marker = /^(?:prettier-ignore|toc|markdownlint|eslint|lint|vale|cspell|BEGIN|END|START|STOP|region|endregion|\s*\/?\s*[A-Z_-]+:?\s*$)/i.test(body) && body.length < 60;
      if (!marker) out.push({ text: body, line: lineAt(at), layer: 'html-comment' });
    }
    at = next;
  }
  for (const m of md.matchAll(/^[ \t]*\[(?:\/\/|comment|_|#)\]:\s*(?:#|<>)\s*(?:\(([^)\n]*)\)|"([^"\n]*)"|'([^'\n]*)')/gim)) {
    const body = (m[1] ?? m[2] ?? m[3] ?? '').trim();
    if (body.length >= 12) out.push({ text: body, line: lineAt(m.index ?? 0), layer: 'markdown-comment' });
  }
  for (const m of md.matchAll(/<(div|span|p|section|details)\b[^>]{0,400}?(?:\bhidden\b|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0|color\s*:\s*(?:white|#fff(?:fff)?|transparent))[^>]{0,400}>([\s\S]{0,4000}?)<\/\1>/gi)) {
    const body = m[2].replace(/<[^>]+>/g, ' ').trim();
    if (body.length >= 12) out.push({ text: body, line: lineAt(m.index ?? 0), layer: 'hidden-html' });
  }
  // Base64 blobs in prose or inline code. Images (data: URIs) decode to binary and drop out.
  for (const m of md.matchAll(/(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=])/g)) {
    const prev = md.slice(Math.max(0, (m.index ?? 0) - 30), m.index ?? 0);
    if (/data:[\w/+.-]+;base64,$/.test(prev)) continue;
    const d = decodeBase64Text(m[1]);
    if (d && /[a-z]{3,}\s+[a-z]{2,}/i.test(d)) out.push({ text: d, line: lineAt(m.index ?? 0), layer: 'base64' });
  }
  // Content after a long run of blank lines (past an LLM reviewer's cutoff, below the fold).
  // Counted line by line: a backtracking regex here took a minute on 120 KB of newlines.
  {
    const lines = md.split('\n');
    let blank = 0;
    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].trim()) {
        blank++;
        continue;
      }
      if (blank >= 120 && lines[i].trim().length > 10) out.push({ text: lines[i], line: i + 1, layer: 'blank-padding' });
      blank = 0;
    }
  }
  // Content pushed far to the right of a line, off-screen in most viewers.
  for (const m of md.matchAll(/^([^\n]{0,200}?)[ \t]{150,}(\S[^\n]{10,})$/gm)) {
    // Aligned Markdown table rows are wide on purpose.
    if (/^\s*\|/.test(m[0]) || (m[0].match(/\|/g)?.length ?? 0) >= 2) continue;
    out.push({ text: m[2], line: lineAt(m.index ?? 0), layer: 'whitespace-padding' });
  }
  return out;
}
