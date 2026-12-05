# Changelog

All notable changes to skill-xray are listed here, newest first.

skill-xray follows [Semantic Versioning](https://semver.org/). While the version is 0.x, a breaking change raises the minor number (0.1.x to 0.2.0) and a fix or a backwards-compatible addition raises the patch number (0.1.0 to 0.1.1). Breaking changes are listed first in their entry under "Breaking". A caret range such as `^0.1.0` therefore accepts fixes but never a breaking change.

## 0.1.1 (2026-12-05)

### Added

- Claude Code plugin: `/plugin marketplace add yashgupta-11/skill-xray` installs the skill and the pinned install hook.
- The README names the `npx skills add` install line for the skill.

### Changed

- npm keywords.

## 0.1.0 (2026-12-05)

First release.

### Command line

- `skill-xray check <target>` scans an agent skill, MCP server, MCP config or Claude Code or Codex plugin before it is installed and gives a verdict: pass, review or block.
- Targets: a local folder or file, a GitHub repository (`owner/repo`, a subfolder, a ref or a GitHub URL), an npm package (`npm:name@version` or `@scope/name`), an MCP config (`.mcp.json`, `claude_desktop_config.json`, `~/.cursor/mcp.json`, Codex `config.toml`) and a saved `tools/list` response. `--skill <name>` picks one skill out of a repository that holds several.
- `skill-xray diff <old> <new>` reports the risk a new version adds over an old one: new findings, new hosts, new credential reads, new hooks or install scripts, changed tool descriptions, new binaries and MCP commands swapped under the same name.
- Output as text, JSON or SARIF 2.1.0 (`--format`), to a file with `--output`.
- Exit codes: 0 below the `--fail-on` severity (default high), 1 at or above it, 2 for a usage or scan error, 3 when a model review has been handed to the calling agent and is not done yet.

### Static stage

- Always runs, offline, and reads every file as text without running it.
- Instructions in SKILL.md files, tool descriptions and other prose: requests to send secrets, concealment, cross-tool orders, download-and-run steps.
- Hidden layers decoded and checked: Unicode tag characters, zero-width and bidirectional characters, variation selectors, HTML and Markdown comments, CSS-hidden HTML, base64, whitespace and blank-line padding, ANSI escapes.
- Code: a data-flow pass that follows credentials, environment variables, hook input and downloads into network calls and command execution, after decoding obfuscated strings.
- Manifests and configs: broad hooks, auto-approving hooks, install scripts, unpinned or plain-HTTP MCP servers, known-vulnerable MCP packages, VS Code tasks that run on folder open, agent settings that disable safety prompts or redirect the API base URL, name squatting, and opaque files such as compiled Python without source, disguised executables and macro-enabled Office files.
- Content that could not be read (skipped, truncated, binary or symlinked) is reported for review rather than treated as clean.

### Model review stage

- Optional, with `--judge`. The model reads the package and never runs it.
- `--judge agent` hands the review to the coding agent that ran skill-xray, with no API key; `skill-xray review apply <task> <answer>` checks the files are unchanged and merges the answer.
- `--judge claude-cli` uses the signed-in Claude Code CLI with no tools and no settings; `--judge anthropic`, `openai` and `ollama` call those APIs directly.
- Package text is framed so that text addressed to the reviewer is reported as an injection attempt. A model verdict can raise a finding; it lowers a static block only with `--demote`.

### Behaviour sandbox

- Optional, with `--sandbox`, macOS only (Seatbelt).
- Runs the package's install scripts, hooks, shipped scripts and MCP start-up in a copy of the package, with a fake home folder holding canary credentials and no network except a local sink.
- Reports canary reads and sends, network attempts, persistence (shell profiles, agent settings, launch agents, git hooks), keychain and scheduler access, real-home paths and deletes.

### Agent integration

- `skill-xray hook claude-code`: a Claude Code PreToolUse hook that scans skills, plugins and MCP servers before an install command runs.
- Two hook presets in `presets/`: deny on block and ask on review, and the same with an agent model review before any install the static stage does not block.
- A bundled agent skill in `skills/skill-xray/` that tells agents to check installs and updates and how to do the model review.

### Library

- ESM entry point with types: `check`, `diff`, `scanTree`, `diffScans`, `resolveTarget`, `parseTarget`, `verdictOf`, report functions (`textReport`, `diffTextReport`, `sarifReport`), the model review functions and `VERSION`. Loadable with `require()` from CommonJS on Node 22.13 and later.
- No runtime dependencies. Requires Node 22.13 or later.
