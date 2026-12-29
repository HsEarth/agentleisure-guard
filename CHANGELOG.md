# Changelog

## 0.9.1 — docs only

- Added a Quick start and a summary of the main features to the README, expanded the `team push` and `team pull` documentation, removed redundant translated sections and updated version wording.
- Updated the npm description, homepage and keywords. No changes to guard behavior.

## 0.9.0

- **Red-team bypass hardening:** catches chained commands (`&&`, `||`, `;`, `|`, `$(...)`, backticks), inline interpreters (`python -c`, `node -e`, `bash/sh -c`, `pwsh/powershell -Command`), base64/eval/`iex` obfuscation, PowerShell destructive/env-exfil commands, and indirect `.env`/`~/.ssh` reads/copies/uploads with 0 false positives on the ordinary-command suite.
- **Real-incident recursive-delete fixes:** resolves symlinks (`fs.realpathSync`) on delete targets to block symlink escapes to home/users/root/system folders (mirroring `anthropics/claude-code#119923`), and denies unresolvable `$(...)`/backtick command substitutions in recursive-delete targets (mirroring `anthropics/claude-code#95426`).
- **PreToolUse hook checkpoint & undo:** automatic session-start and pre-mutation/pre-delete file snapshots directly inside the `PreToolUse` hook (Claude Code, Cursor, Codex — not only the MCP gateway), with snapshot count (~100) and size caps plus `checkpoint [label]` and `undo [--list|--last|<id>]` CLI commands that never rewrite git history.
- **Preset defaults & secret read enforcement:** `init --preset <claude-code|cursor|codex|openclaw>` aligned with `/safety/presets`; every `init` writes `secrets.read_mode: enforce` by default.
- **Spend Kill-Switch:** `budget: { maxSessionUsd, maxDailyUsd }` enforced at hook level as well as gateway, with per-model default rates and overrides, configured out of the box by `init --preset` (with documented note that Codex via ChatGPT does not route through the gateway, so hook-level caps apply).
- **Team Hub sync:** `team push` and `team pull` commands wired to `/api/team/*` using `AGENTLEISURE_TEAM_KEY` / `AGENTLEISURE_LICENSE_KEY` and `AGENTLEISURE_HUB_URL` (default `https://agentleisure.com`).
