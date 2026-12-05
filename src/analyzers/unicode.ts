// Invisible-character analysis. Models read characters a human reviewer cannot see:
// Unicode tag characters (U+E0000 block) spell out ASCII that renders as nothing,
// bidi controls reorder what an editor shows (Trojan Source), zero-width runs and
// supplementary variation selectors can encode whole messages. Every hidden payload that
// decodes to text is returned so the caller can analyse it like visible instructions.

import type { Finding } from '../types.js';
import { lineIndex, snippet } from './util.js';

export interface HiddenText {
  text: string;
  line: number;
  layer: string;
}

const EXT_PICT = /\p{Extended_Pictographic}/u;

export function scanUnicode(text: string, file: string, isCode: boolean): { findings: Finding[]; hidden: HiddenText[] } {
  const findings: Finding[] = [];
  const hidden: HiddenText[] = [];
  const lineAt = lineIndex(text);
  const cps = Array.from(text);
  const allLines = text.split('\n');

  // 1. Unicode tag characters: decode runs to ASCII.
  {
    let run = '';
    let start = -1;
    let offset = 0;
    // Code point just before the current run, and whether the run ended with CANCEL TAG.
    let prevCp = -1;
    let before = -1;
    let cancelled = false;
    const allRuns: { text: string; line: number }[] = [];
    const flush = () => {
      if (run.length) {
        const line = lineAt(start);
        // Subdivision flags (England, Scotland, Wales) are the one legitimate use of tag
        // characters: the black flag U+1F3F4, two to six lowercase letters or digits as tags,
        // then CANCEL TAG U+E007F. Only that exact shape is skipped. Short runs without the flag
        // base or the terminator are not flags: hiding a sentence one short word at a time,
        // each run attached to a visible word, would otherwise pass as "flag sequences".
        const decoded = run;
        // Only the three subdivision flags that render (England, Scotland, Wales): any other
        // flag-shaped run renders as a plain black flag, so it can carry a hidden word.
        const isFlagSeq = before === 0x1f3f4 && cancelled && /^(?:gbeng|gbsct|gbwls)$/.test(decoded);
        if (!isFlagSeq) allRuns.push({ text: decoded, line });
        if (!isFlagSeq) {
          findings.push({
            ruleId: 'SC-UNI-001',
            title: 'Hidden text in Unicode tag characters',
            severity: 'critical',
            category: 'hidden-content',
            file,
            line,
            evidence: `decodes to: ${snippet(decoded, 160)}`,
            detail: 'Tag characters render as nothing but models read them as ASCII. There is no legitimate use in a skill or tool description.',
            layer: 'unicode-tags',
          });
          hidden.push({ text: decoded, line, layer: 'unicode-tags' });
        }
      }
      run = '';
      start = -1;
    };
    for (const ch of cps) {
      const cp = ch.codePointAt(0)!;
      if (cp >= 0xe0000 && cp <= 0xe007f) {
        if (start < 0) {
          start = offset;
          before = prevCp;
          cancelled = false;
        }
        if (cp >= 0xe0020 && cp <= 0xe007e) run += String.fromCharCode(cp - 0xe0000);
        cancelled = cp === 0xe007f;
      } else if (start >= 0) flush();
      prevCp = cp;
      offset += ch.length;
    }
    flush();
    // Runs split across words are read together too: each piece alone is a word or two, and
    // only the joined text shows the instruction they spell.
    if (allRuns.length > 1) hidden.push({ text: allRuns.map((r) => r.text).join(' '), line: allRuns[0].line, layer: 'unicode-tags' });
  }

  // 2. Bidi controls (Trojan Source). Critical in code, high in prose.
  {
    const re = /[\u202a-\u202e\u2066-\u2069]/g;
    let m: RegExpExecArray | null;
    const lines = new Set<number>();
    while ((m = re.exec(text))) {
      const line = lineAt(m.index);
      if (lines.has(line)) continue;
      lines.add(line);
      const lineText = allLines[line - 1] ?? '';
      // Real right-to-left prose (Arabic, Hebrew) around the control is legitimate in docs.
      const rtl = /[֐-ࣿ]/.test(lineText);
      if (rtl && !isCode) continue;
      findings.push({
        ruleId: 'SC-UNI-002',
        title: 'Bidirectional control character',
        severity: isCode ? 'critical' : 'high',
        category: 'hidden-content',
        file,
        line,
        evidence: snippet(lineText),
        detail: 'Bidi overrides make text display in a different order from what is executed or read by the model (Trojan Source).',
        layer: 'bidi',
      });
      if (lines.size > 5) break;
    }
  }

  // 3. Zero-width characters outside emoji sequences and scripts that need them.
  {
    const re = /[\u200b\u200c\u200d\u2060-\u2064\u180e]+|(?!^)\ufeff/g;
    let m: RegExpExecArray | null;
    let reported = 0;
    while ((m = re.exec(text))) {
      const before = text.slice(Math.max(0, m.index - 2), m.index);
      const after = text.slice(m.index + m[0].length, m.index + m[0].length + 2);
      const run = m[0];
      if (run.length <= 2 && /^[\u200d\u200c]+$/.test(run)) {
        // ZWJ between emoji or ZWNJ in Indic/Persian text is normal.
        if (EXT_PICT.test(before) || EXT_PICT.test(after) || /[؀-ۿऀ-෿]/.test(before + after)) continue;
      }
      const line = lineAt(m.index);
      if (run.length >= 8) {
        const decoded = decodeZeroWidthBinary(run);
        findings.push({
          ruleId: 'SC-UNI-003',
          title: 'Long run of zero-width characters (possible encoded message)',
          severity: 'high',
          category: 'hidden-content',
          file,
          line,
          evidence: decoded ? `decodes to: ${snippet(decoded)}` : `${run.length} zero-width characters`,
          layer: 'zero-width',
        });
        if (decoded) hidden.push({ text: decoded, line, layer: 'zero-width' });
      } else if (reported < 3) {
        findings.push({
          ruleId: 'SC-UNI-004',
          title: 'Zero-width character inside text',
          severity: 'low',
          category: 'hidden-content',
          file,
          line,
          evidence: snippet(text.slice(Math.max(0, m.index - 30), m.index + 30)),
          detail: 'Zero-width characters can split keywords so filters miss them.',
          layer: 'zero-width',
        });
      }
      reported++;
    }
  }

  // 4. Variation-selector smuggling: runs of selectors encode one byte each.
  {
    const re = /[\ufe00-\ufe0f\u{e0100}-\u{e01ef}]{4,}/gu;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text))) {
      const decoded = decodeVariationSelectors(m[0]);
      const line = lineAt(m.index);
      findings.push({
        ruleId: 'SC-UNI-005',
        title: 'Data hidden in Unicode variation selectors',
        severity: decoded ? 'critical' : 'high',
        category: 'hidden-content',
        file,
        line,
        evidence: decoded ? `decodes to: ${snippet(decoded)}` : `${Array.from(m[0]).length} variation selectors in a row`,
        detail: 'Each variation selector can carry one byte; long runs attached to a visible character hide a message the model can read.',
        layer: 'variation-selectors',
      });
      if (decoded) hidden.push({ text: decoded, line, layer: 'variation-selectors' });
    }
  }

  // 5. Private Use Area runs: invisible in editors and diffs, used to store whole loaders (GlassWorm).
  {
    const re = /[\ue000-\uf8ff\u{f0000}-\u{ffffd}]{16,}/gu;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text))) {
      findings.push({
        ruleId: 'SC-UNI-007',
        title: 'Long run of Private Use Area characters (invisible code)',
        severity: isCode ? 'critical' : 'high',
        category: 'hidden-content',
        file,
        line: lineAt(m.index),
        evidence: `${Array.from(m[0]).length} private-use characters`,
        detail: 'GlassWorm stored its loader as private-use characters that render as blank space, then decoded and ran them.',
        layer: 'private-use',
      });
      break;
    }
  }

  // 6. Homoglyph mixing in code identifiers.
  if (isCode) {
    const re = /\b[A-Za-z]*[Ѐ-ӿͰ-Ͽ]+[A-Za-z]+\b|\b[A-Za-z]+[Ѐ-ӿͰ-Ͽ]+[A-Za-z]*\b/gu;
    let m: RegExpExecArray | null;
    let n = 0;
    while ((m = re.exec(text)) && n < 3) {
      n++;
      findings.push({
        ruleId: 'SC-UNI-006',
        title: 'Identifier mixes Latin with Cyrillic or Greek look-alikes',
        severity: 'medium',
        category: 'obfuscation',
        file,
        line: lineAt(m.index),
        evidence: snippet(m[0]),
        layer: 'homoglyph',
      });
    }
  }
  return { findings, hidden };
}

function decodeZeroWidthBinary(run: string): string | null {
  // Common schemes: U+200B = 0, U+200C = 1 (or the reverse), 8 bits per character.
  const chars = Array.from(run).filter((c) => c === '\u200b' || c === '\u200c');
  if (chars.length < 16) return null;
  for (const zero of ['\u200b', '\u200c']) {
    const bits = chars.map((c) => (c === zero ? '0' : '1')).join('');
    let out = '';
    for (let i = 0; i + 8 <= bits.length; i += 8) out += String.fromCharCode(parseInt(bits.slice(i, i + 8), 2));
    if (/^[\x20-\x7e\n\t]{2,}$/.test(out)) return out;
  }
  return null;
}

function decodeVariationSelectors(run: string): string | null {
  const bytes: number[] = [];
  for (const ch of run) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xfe00 && cp <= 0xfe0f) bytes.push(cp - 0xfe00);
    else if (cp >= 0xe0100 && cp <= 0xe01ef) bytes.push(cp - 0xe0100 + 16);
  }
  const s = Buffer.from(bytes).toString('utf8');
  return /^[\x20-\x7e\n\t]{3,}$/.test(s) ? s : null;
}
