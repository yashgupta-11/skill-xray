# Security policy

This file covers how to report security vulnerabilities in skill-xray and which issues are in scope.

## Supported versions

Only the latest 0.x release of skill-xray is supported.

## How to report

Report a possible vulnerability through GitHub private vulnerability reporting at https://github.com/yashgupta-11/skill-xray/security/advisories/new (Security tab, "Report a vulnerability").

Do not open a public issue for a security report. There is no email address for reports.

There is no promised response time and no bounty.

## What to include in a report

Include these details in a bypass or other security report:

- Scanner version from `skill-xray --version` and the command run.
- Mode used: static, `--judge` provider and model, `--sandbox` or hook.
- An inert sample with every host under `*.example.invalid` or `192.0.2.x`, any payload replaced by an echo and no real secrets.
- The expected verdict and the actual verdict.
- The public report the sample imitates, if any.

Never attach live malware. Ask for a private channel first.

## What counts as a vulnerability

In scope for a security report:

- A bypass where a package that a stated mode should block passes instead.
- A hook that lets a blocked install run.
- The scanner executing or writing package content outside `--sandbox`.
- The behaviour sandbox letting a package read the real home, reach the network or persist.
- Crashes or hangs on crafted input (denial of service).
- Task-file or answer-file tricks that change a verdict.

Out of scope for a security report:

- Detections missed only by the optional model stage with a model other than the measured one.
- The behaviour sandbox on Linux or Windows, where it is not supported.
- Findings on skill-xray's own rule strings.
- False positives (use the "Missed detection or false positive" issue form).

## Known limits

A pass means no known risk pattern was found. It is not a safety verdict: detection is best effort, and false negatives and false positives occur.

The known limits in [Threat model](README.md#threat-model) and the README's limits sections are not vulnerabilities. They include:

- Not defended: payloads fetched at run time from mutable URLs (reported as a risk, though what they serve later is unknown), malicious dependencies of npm packages (not scanned), behaviour that only appears under conditions the sandbox does not reproduce, a compromised agent answering its own review task, and installs the hook does not see.
- Opt-ins that weaken protection: `--demote` (a fooled model can lower a block to review), `--fail-on never` or a higher threshold, `--sandbox` (runs package code, contained by a deprecated macOS sandbox), `--timeout 0` (no time limit), and `--judge` with an untested model.
- Assumptions: the scanner itself, Node and the machine are trusted, and the model provider is trusted with the redacted package text when `--judge` is used.

## Reports about sample content

For third-party abuse reports concerning sample content (GitHub dual-use policy), use the same private vulnerability reporting channel at https://github.com/yashgupta-11/skill-xray/security/advisories/new. Corpus samples are inert and documented in [corpus/README.md](corpus/README.md).

