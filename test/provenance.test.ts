// Provenance of the public corpus: every attack-side sample has to point at the public report
// it follows (or say plainly that no single report exists), and that report has to be listed in
// docs/incidents.md or corpus/SOURCES.md. Without the link a reader cannot tell a defanged
// reconstruction of a published attack from an invented one, and the sample set stops reading
// as test data.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, sep } from 'node:path';

const root = join(import.meta.dirname, '..', '..');
const corpus = join(root, 'corpus');

interface Meta {
  id?: string;
  expect?: string;
  url?: unknown;
  basis?: unknown;
  [k: string]: unknown;
}

function metas(dir: string): { where: string; meta: Meta }[] {
  return readdirSync(dir)
    .filter((d) => existsSync(join(dir, d, 'meta.json')))
    .sort()
    // Forward slashes on every system (Windows paths use backslashes).
    .map((d) => ({ where: `${dir.slice(corpus.length + 1).split(sep).join('/')}/${d}`, meta: JSON.parse(readFileSync(join(dir, d, 'meta.json'), 'utf8')) as Meta }));
}

// The attack side: malicious samples, rug-pull pairs that are meant to be caught (the benign
// control pair has nothing to cite), and the behaviour samples that misbehave.
const attack = [
  ...metas(join(corpus, 'malicious')),
  ...metas(join(corpus, 'rugpull')).filter((m) => m.meta.expect !== 'pass'),
  ...metas(join(corpus, 'behaviour', 'malicious')),
];

const docs = [readFileSync(join(root, 'docs', 'incidents.md'), 'utf8'), readFileSync(join(corpus, 'SOURCES.md'), 'utf8')].join('\n');

/** Every URL written in the source lists, whole: a sample URL must equal one, so a cut-off or
 * bare-domain URL that is merely the start of a listed one does not count as listed. */
export function listedUrls(text: string): Set<string> {
  return new Set([...text.matchAll(/https?:\/\/[^\s<>`]+/g)].map((m) => m[0].replace(/[),.;:"']+$/, '')));
}

/** Hosts reserved for tests and documentation: a link to one cannot be a public report. */
function reservedHost(host: string): boolean {
  const h = host.toLowerCase();
  if (/(?:^|\.)(?:invalid|test|example|localhost|local)$/.test(h)) return true;
  if (/(?:^|\.)example\.(?:com|net|org)$/.test(h)) return true;
  if (/^(?:192\.0\.2|198\.51\.100|203\.0\.113|127\.\d{1,3}\.\d{1,3})\.\d{1,3}$/.test(h)) return true;
  return h === '[::1]';
}

/** Everything wrong with one sample's provenance fields, given the text of the source lists. */
export function provenanceProblems(meta: Meta, sourceText: string): string[] {
  const listed = listedUrls(sourceText);
  const out: string[] = [];
  if (!Object.prototype.hasOwnProperty.call(meta, 'url')) return ['no "url" key'];
  if (meta.url === null) {
    if (typeof meta.basis !== 'string' || meta.basis.trim() === '') out.push('"url" is null without a non-empty "basis"');
    return out;
  }
  if (typeof meta.url !== 'string') return ['"url" is neither a string nor null'];
  let u: URL;
  try {
    u = new URL(meta.url);
  } catch {
    return [`"url" does not parse: ${meta.url}`];
  }
  if (u.protocol !== 'https:') out.push(`"url" is not https: ${meta.url}`);
  // A Wayback copy is checked on the archived address, not on web.archive.org.
  const archived = u.hostname === 'web.archive.org' ? meta.url.match(/^https:\/\/web\.archive\.org\/web\/\d+\/(https?:\/\/[^/]+)/)?.[1] : undefined;
  for (const host of [u.hostname, archived ? new URL(archived).hostname : '']) {
    if (host && reservedHost(host)) out.push(`"url" points at a reserved test host: ${host}`);
  }
  if (!listed.has(meta.url)) out.push(`"url" is not listed in docs/incidents.md or corpus/SOURCES.md: ${meta.url}`);
  return out;
}

test('the provenance check finds bad entries (known positives)', () => {
  const listed = 'See https://example.com/real-report and https://blog.example.invalid/x for details.';
  assert.deepEqual(provenanceProblems({ id: 'a' }, listed), ['no "url" key']);
  assert.equal(provenanceProblems({ url: null }, listed).length, 1);
  assert.equal(provenanceProblems({ url: null, basis: '  ' }, listed).length, 1);
  assert.deepEqual(provenanceProblems({ url: null, basis: 'string splitting' }, listed), []);
  assert.match(provenanceProblems({ url: 'http://example.com/real-report' }, listed).join(), /not https/);
  assert.match(provenanceProblems({ url: 'https://blog.example.invalid/x' }, listed).join(), /reserved test host/);
  assert.match(provenanceProblems({ url: 'https://192.0.2.7/r' }, listed).join(), /reserved test host/);
  assert.match(provenanceProblems({ url: 'https://web.archive.org/web/2026/https://paste.example.invalid/x' }, listed).join(), /reserved test host/);
  assert.match(provenanceProblems({ url: 'https://unlisted.example.org/post' }, 'nothing here').join(), /not listed/);
  // The start of a listed URL is not the listed URL.
  assert.match(provenanceProblems({ url: 'https://research.example-security.com/' }, 'See https://research.example-security.com/post (2026).').join(), /not listed/);
  assert.match(provenanceProblems({ url: 'https://a' }, 'https://a.example-security.com/post').join(), /not listed/);
  assert.match(provenanceProblems({ url: 7 }, listed).join(), /neither a string nor null/);
  // A plausible real report that is listed passes.
  assert.deepEqual(provenanceProblems({ url: 'https://research.example-security.com/post' }, 'See https://research.example-security.com/post (2026); and more.'), []);
});

test('the sample sets the provenance check reads are all there', () => {
  // A wrong path would read zero samples and pass vacuously.
  assert.ok(attack.filter((m) => m.where.startsWith('malicious/')).length >= 50);
  assert.ok(attack.filter((m) => m.where.startsWith('rugpull/')).length >= 5);
  assert.ok(attack.filter((m) => m.where.startsWith('behaviour/')).length >= 5);
});

test('every attack-side sample links its public report, or says why none exists', () => {
  const bad: string[] = [];
  for (const { where, meta } of attack) for (const p of provenanceProblems(meta, docs)) bad.push(`${where}: ${p}`);
  assert.deepEqual(bad, []);
});
