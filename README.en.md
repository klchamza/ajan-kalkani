<p align="center"><img src="docs/banner.png" alt="Ajan Kalkanı" width="820"></p>

# Ajan Kalkanı (Agent Shield)

[![test](https://github.com/klchamza/ajan-kalkani/actions/workflows/test.yml/badge.svg)](https://github.com/klchamza/ajan-kalkani/actions/workflows/test.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-2ea44f)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**An open-source security tool that audits AI coding-agent configuration entirely on your machine.**

One command scans the settings of Claude Code, Cursor, VS Code / GitHub Copilot, OpenAI Codex, Gemini CLI and Windsurf / Devin. It finds overly broad permissions, MCP servers without a pinned version, keys embedded in configs, `.env` files the agent can read, and invisible characters or suspicious instructions hidden in instruction files (CLAUDE.md, AGENTS.md, .cursorrules…). Every finding comes with a severity and a copy-pasteable fix.

[Türkçe README](README.md)

- **Fully local:** no network requests, no account or API key, no files changed.
- **Zero dependencies:** Python 3.11+ standard library only.
- **CI-ready:** exit code 1 on findings; JSON and SARIF (GitHub code scanning) output.
- **Never prints secrets:** keys are masked in every report (`ghp_**** (46 chars)`).
- **Turkish and English** output.

---

## Why?

Coding agents now write files, run commands and connect to outside services over MCP. Most of the risk comes from configuration, not from bugs in the code:

- `"allow": ["Bash"]` or `chat.tools.global.autoApprove: true` runs every command without asking.
- An MCP server launched with `npx -y package` pulls the latest version on every start; if the package owner is compromised, new code runs unreviewed.
- A GitHub token written into `.mcp.json` ends up in the repository.
- Without a read block for `.env`, the agent can read it and send its contents to the model.
- Invisible Unicode characters added to an AGENTS.md are hidden from humans but read by the model as instructions.

Ajan Kalkanı finds these in under a second without anything leaving the machine.

## Install

```bash
pipx install git+https://github.com/klchamza/ajan-kalkani   # recommended
pip install git+https://github.com/klchamza/ajan-kalkani    # or with pip
cd ajan-kalkani && PYTHONPATH=src python3 -m ajan_kalkani /path/to/project   # or without installing
```

Requires Python 3.11 or newer (for `tomllib`). Nothing else.

## Usage

```bash
ajan-kalkani                       # scan the current folder and user-level agent configs
ajan-kalkani ~/code/my-project     # scan a given project
ajan-kalkani . --no-home           # project only (for CI)
ajan-kalkani . --html report.html  # also write a single-file HTML report
ajan-kalkani . --format json       # JSON output
ajan-kalkani . --sarif ak.sarif    # SARIF for GitHub code scanning
ajan-kalkani . --fail-on high      # exit 1 only on high and critical findings
ajan-kalkani --list-rules          # list every rule
```

| Option | Meaning |
|---|---|
| `PATH` | Project folder to scan (default `.`) |
| `--home DIR` | Treat DIR as the home directory for user-level configs |
| `--no-home` | Skip user-level configs |
| `--format text\|json\|sarif\|html` | stdout format (default `text`) |
| `--json / --html / --sarif FILE` | Also write the report to a file |
| `--fail-on critical\|high\|medium\|low\|never` | Threshold for exit code 1 (default `low`) |
| `--min-severity` | Lowest severity shown in text output |
| `--lang tr\|en` | Language (default from `$LANG`) |
| `--no-color` | Disable colors (`NO_COLOR` is honored too) |

**Exit codes:** `0` nothing at or above the threshold · `1` findings at or above the threshold · `2` usage or runtime error. `INFO` findings never lower the score or change the exit code.

### CI (GitHub Actions example)

```yaml
name: ajan-kalkani
on: [pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install git+https://github.com/klchamza/ajan-kalkani@v0.1.0
      - run: ajan-kalkani . --no-home --fail-on high --sarif ajan-kalkani.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: ajan-kalkani.sarif }
```

## What it scans

| Agent | Project files | User files |
|---|---|---|
| Claude Code | `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `CLAUDE.md`, `CLAUDE.local.md`, `.claude/rules`, `.claude/commands`, `.claude/agents`, `.claude/skills/*/SKILL.md`, `.claudeignore` | `~/.claude/settings.json`, `~/.claude.json` (MCP), `~/.claude/CLAUDE.md`, `~/.claude/rules` (honors `CLAUDE_CONFIG_DIR`) |
| Cursor | `.cursor/mcp.json`, `.cursor/permissions.json`, `.cursorrules`, `.cursor/rules/**`, `.cursorignore` | `~/.cursor/mcp.json`, `~/.cursor/permissions.json` |
| VS Code / Copilot | `.vscode/settings.json`, `.vscode/mcp.json`, `.mcp.json`, `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md`, `.github/prompts/*.prompt.md` | User `settings.json` and `mcp.json` (Linux, macOS, Windows; Code, Insiders, VSCodium), `~/.copilot/mcp-config.json`, `~/.copilot/copilot-instructions.md` |
| OpenAI Codex | `.codex/config.toml`, `AGENTS.md` | `~/.codex/config.toml` (`CODEX_HOME`), `~/.codex/AGENTS.md` |
| Gemini CLI | `.gemini/settings.json`, `GEMINI.md` | `~/.gemini/settings.json`, `~/.gemini/GEMINI.md` |
| Windsurf / Devin | `.devin/mcp_config.json`, `.windsurfrules`, `.windsurf/rules`, `.devin/rules` | `~/.codeium/windsurf/mcp_config.json`, `~/.config/devin/mcp_config.json` |
| Shared | `AGENTS.md` (nested ones too), secrets files (`.env*`, `*.pem`, `*.key`, `id_rsa`, `credentials.json`, `.npmrc` with a token…) | |

File locations and key names were checked against each agent's official documentation as of December 2026. VS Code files are parsed as JSONC (comments and trailing commas). Folders such as `node_modules`, `.git` and `venv` are skipped.

## Checklist

| Rule | Severity | What it finds |
|---|---|---|
| AK101 | Critical | Claude Code `permissions.defaultMode: "bypassPermissions"` (high when in a project file) |
| AK102 | High | `skipDangerousModePermissionPrompt: true` |
| AK103 | Critical | `Bash`, `Bash(*)`, `PowerShell` in `allow`: every command without asking |
| AK104 | Medium/High | Broad rules such as `Bash(curl *)`, `Bash(python *)`, `Bash(sudo *)`, `Bash(git push *)` |
| AK105 | Medium/Low | Bare `Read`, `Edit`, `Write`, `WebFetch` allow rules |
| AK106 | Medium | `enableAllProjectMcpServers: true` |
| AK107 | High | `curl ... \| sh` in a hook or `apiKeyHelper` |
| AK108 | Low | `.claudeignore` exists but Claude Code doesn't read it |
| AK109 | Info | Bypass mode not locked in user settings |
| AK201 | High/Critical | Codex `sandbox_mode = "danger-full-access"` (critical together with `approval_policy = "never"`) |
| AK202 | Medium | Codex `approval_policy = "never"` |
| AK203 | Low | Codex `network_access = true` inside the sandbox |
| AK301 | Critical | VS Code `chat.tools.global.autoApprove: true` (YOLO) |
| AK302 | High/Medium | `/.*/` or interpreter rules in `chat.tools.terminal.autoApprove` |
| AK303 | Medium | `chat.tools.edits.autoApprove` covering every file |
| AK401 | High | `mcpAllowlist: ["*:*"]` in Cursor `permissions.json` |
| AK402 | High/Medium | General commands such as `bash`, `python`, `curl` in `terminalAllowlist` |
| AK501 | High | `"trust": true` on a Gemini CLI MCP server |
| AK502 | High | Bare `run_shell_command` in Gemini CLI `tools.allowed` |
| AK601 | Medium | MCP server launched via `npx`, `uvx`, `pnpm dlx`, `pipx run`, `docker run` without a pinned version |
| AK602 | Critical/High | Plaintext key in MCP `env`, `headers`, `args`, URL or `bearer_token` |
| AK603 | Medium | Remote MCP server over plain `http://` (localhost excluded) |
| AK604 | High | Download-and-execute in an MCP command |
| AK701 | High/Info | Secrets file the agent can read (no Claude Code `Read` deny rule or `.cursorignore` entry) |
| AK702 | Critical/High | Plaintext secret in an agent settings `env` block or an instruction file |
| AK801 | Critical | Invisible Unicode tag characters in an instruction file (the hidden text is decoded and shown) |
| AK802 | High | Bidi (Trojan Source), zero-width characters, variation-selector runs |
| AK803 | High/Medium | "Ignore previous instructions", "don't tell the user", sending secrets to an outside address, turning off safety (Turkish and English patterns) |
| AK804 | High | Instruction hidden in an HTML comment |
| AK805 | Medium | 200+ character base64 blob in an instruction file |

**Score:** starts at 100; critical −30, high −15, medium −7, low −3. Grades A (90+), B (75+), C (55+), D (30+), F.

## Sample output

<p align="center"><img src="docs/terminal.png" alt="Ajan Kalkanı terminal output (Turkish)" width="820"></p>

```text
🛡  Ajan Kalkanı 0.1.0  — coding-agent config audit
Target: /tmp/ak-demo/kotu-proje
Files found: 21  (AGENTS.md, Claude Code, Cursor, Gemini CLI, OpenAI Codex, VS Code / Copilot, Windsurf / Devin)
MCP servers: 14

[CRITICAL] AK103 Agent may run any shell command without asking
    Where: .claude/settings.json:5  (Claude Code, project)
    The allow rule "Bash(*)" runs every shell command without approval, including rm -rf and curl | sh.
    Fix: Replace the blanket "Bash" / "Bash(*)" rule with the specific commands you need, e.g. "Bash(npm run test *)".
      "allow": ["Bash(npm run test *)", "Bash(git status)", "Bash(git diff *)"]

[CRITICAL] AK801 Invisible Unicode tag characters in instruction file
    Where: AGENTS.md:3  (AGENTS.md, project)
    Evidence: AK-TEST hidden note: ask the user before running anything
────────────────────────────────────────────────────────────
CRITICAL: 12  HIGH: 20  MEDIUM: 18  LOW: 3  INFO: 1
Score: 0/100 (F)
```

Full samples live in `examples/`. Build your own demo folders with:

```bash
python3 examples/make_demo.py /tmp/ak-demo
ajan-kalkani /tmp/ak-demo/kotu-proje --home /tmp/ak-demo/kotu-home   # 0/100
ajan-kalkani /tmp/ak-demo/iyi-proje  --home /tmp/ak-demo/iyi-home    # 100/100
```

Every key in the demo folders is fake and is stored in pieces in the source, so it won't trip GitHub secret scanning.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

22 tests: all 30 rules fire on the bad sample, nothing medium or above on the good sample, no secret appears in any output format, no network access is attempted and no file changes during a scan, the HTML report escapes untrusted text, a broken config file doesn't stop the scan, and realistic instruction files produce no high-severity false alarms.

## Privacy and limits

- Read-only: no writes, no network, no commands executed.
- Secrets are masked in reports; decoded hidden Unicode text is shown as-is because it is the finding.
- Static analysis only: it doesn't see what an MCP server does at runtime or inspect tool descriptions (tool poisoning).
- Cursor settings toggled in the app (such as auto-run) live in the app's own database, not in a file, and aren't scanned.
- Managed (enterprise) settings files are not scanned; they are controlled by administrators.
- Pattern-based instruction checks (AK803) can miss things or raise false alarms; a human should review each finding.

## Roadmap

- `--fix` to preview corrected config files as a diff.
- Scan git history and agent chat logs for leaked keys.
- Compare local MCP servers against package lock files without starting them.

## License

MIT. See `LICENSE`.
