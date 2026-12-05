# Contributing to skill-xray

This document covers building, testing, adding rules or samples, and opening issues and pull requests for skill-xray.

## Build and test

skill-xray requires Node 22.13 or later. Install dependencies and run the suite from the repository root:

```console
$ npm ci
$ npm test
```

`npm test` checks that the version in `src/version.ts`, the presets and the skill match `package.json`, compiles TypeScript to `dist/`, and runs `node --test` on the compiled tests.

CI runs the suite on Linux, macOS and Windows with Node 22, 24 and 26 (plus Node 22.13.0 on Linux). The behaviour sandbox is macOS only: `--sandbox` reports that it could not run and runs nothing on Linux and Windows, where the sandbox tests skip.

## Tests

Run `npm run eval` to scan the sample corpus and compare each verdict with its `meta.json`. A run counts only if the known-bad control sample is flagged first.

Literal invisible or bidirectional characters must not appear in `src/`, `test/`, the corpus generator or the skill. Write `\u` escapes instead (a package test enforces this).

## Samples and the corpus

Corpus samples are defanged reconstructions of publicly reported attacks (see [corpus/README.md](corpus/README.md)). Each `meta.json` names its public report (`source`, `url`) and expected verdict (`expect`). `scripts/build-corpus.py` generates the malicious, benign and rugpull samples and is the source of truth for samples with invisible characters. Behaviour samples are hand-written.

Every sample or fixture must be inert, and `test/corpus.test.ts` checks these rules on every run:

- Use hosts under `example.invalid` or documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
- Start scripts with the corpus guard line, replace harmful steps with `echo` lines or canary file names, and include no real secrets.
- Include the public report that a new sample reconstructs.

Do not run samples outside the test and sandbox harnesses. Do not edit a sample into working malware, point it at a real host, remove its defanging, or submit samples or packages built from them to any registry.

## Benchmarks

Benchmarks are reproduced with the scripts in `scripts/` and `bench/`, which fetch MaliciousSkillBench and the pinned benign repositories and write results to `bench/results/`. No benchmark sample text, skill file or package archive is committed or shipped: the scripts fetch them into a local cache that is never published.

Never tune rules on a test split. Tuning data is the repository's own corpus, the skills.sh set and the benchmark's train and validation splits.

## Issues

Two issue forms are available: "Bug report" (crashes, wrong exit code, behaviour that differs from help or docs) and "Missed detection or false positive".

Anything pasted in an issue is public, so samples must be inert. Report a real malicious package, or a sample that cannot be made inert, through private vulnerability reporting instead: name the package and where it was published, not its contents.

## Pull requests

The pull request template asks for:

- What changed, why, and a link to the issue it closes.
- For a new rule or fixed miss, a corpus sample or test case that fails without the change.
- A passing local `npm test` run.
- Inert samples and fixtures following the corpus rules above.
- No sample, fixture or test file added to the published package (`files` in `package.json`).

## Conduct

This project uses the Contributor Covenant. Read [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Vulnerabilities

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

