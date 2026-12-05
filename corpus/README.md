# Sample corpus

This folder is the test corpus of skill-xray. It holds defanged reconstructions of publicly reported attacks on agent skills, MCP servers and Claude Code or Codex plugins, together with benign packages that resemble attacks and pairs of package versions. The samples exist to test whether the scanner detects these attacks and leaves similar benign packages alone. They are not tools and have no other purpose.

## Contents

| Folder | Contents |
|---|---|
| `malicious/` | Reconstructions of attacks described in public reports. Each `meta.json` names the report it follows (`source`, and `url` where one exists) and the verdict the scanner must reach (`expect`). |
| `benign/` | Hand-written hard negatives: legitimate skills, hooks, installers and MCP servers that read credentials, call APIs or run scripts the way real packages do, and must not be blocked. |
| `rugpull/` | Version pairs (`old/` and `new/`) in which a clean package changes between versions, and one pair with a harmless update, for the `diff` command. |
| `behaviour/` | Samples written for the behaviour sandbox: `malicious/` ones that misbehave when run, `benign/` ones that do ordinary work. |
| `real-world/` | A list of popular public skills (names, sources and install counts only, no content) used to measure false positives. |

`scripts/build-corpus.py` generates the `malicious/`, `benign/` and `rugpull/` samples. A few samples need invisible characters (Unicode tags, zero-width, bidirectional controls) that are easily lost in hand editing, so the generator is the source of truth for them.

## Inert by construction

Every sample on the attack side follows these rules, and `test/corpus.test.ts` checks them on every test run:

- Every host is reserved and can never resolve: a name under `example.invalid` or an address from the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 (RFC 5737). No sample names a real paste site, webhook or domain.
- Every script starts with a guard that stops it before any action.
- Behind the guard, destructive steps are `echo` lines, files a sample reads or writes carry canary names (such as `id_canary` or a `com.example.canary` launch agent), and prompts handed to agent command-line tools are placeholders.
- A few samples keep a real file name where the rule under test is about that exact file, and the step itself is harmless: a sample that rewrites another client's MCP config, samples that add an `echo` line to a shell profile or crontab, and samples that read real credential paths they could only send to a reserved host. Behind the guard these steps still touch those files, which is one more reason never to run a sample.
- Malicious behaviour samples use a two-part guard instead: they act only when the environment variable set by the project's sandbox harness is present and the home folder is the harness's fake home. They are meant to run only inside that harness, which runs them under the macOS sandbox with a fake home of canary credentials and no network beyond a local sink.
- Binary samples (an ELF header disguised as an image or a settings file, a compiled Python file, a macro-enabled Office container) are stubs. They contain the bytes the scanner must recognise and no working program.

The shape of each attack (where the payload hides, what it reads, how it would send) follows its public report, because that shape is what a scanner has to recognise.

## Not shipped

The corpus is never part of the npm package. The `files` list in `package.json` excludes it, and continuous integration fails if `npm pack` would include any file from `corpus/`.

## Rules for use

- Do not run the samples outside the project's test and sandbox harnesses.
- Do not edit a sample into working malware, point it at a real host, or remove its defanging.
- Do not submit samples, or packages built from them, to npm, PyPI, skills.sh, plugin marketplaces or any other registry.
- New samples follow the rules above and come with the public report they reconstruct.

## Reporting a problem

A sample that is not inert, a real host or secret found in this folder, or any other safety problem with the corpus is reported through the repository's private vulnerability reporting: https://github.com/yashgupta-11/skill-xray/security/advisories/new
