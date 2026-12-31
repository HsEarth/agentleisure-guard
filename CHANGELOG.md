# Changelog

## 0.12.0 (2026-12-31)

- **Loss preview:** a question or a refusal of the guard now also says what the call would cost, when that can be looked up quickly: files and folders of a delete, commits and force of a push, uncommitted files of a `reset --hard`, the table and a missing `WHERE`, the package or deployment target, the number of recipients, and whether there is an undo copy or a checkpoint. In the hook (also for Cursor, Codex, Windsurf and OpenHands), local approvals, Telegram, the MCP gateway and the local decision API. No decision changes, and the command is never run for it.
- The numbers are estimates with limits (5,000 entries, 50 ms, 1.5 s for git). Databases and servers are not asked. When nothing is known the message is the old one. `loss_preview: false` switches it off.
- With `AGENTLEISURE_KEY` the MCP gateway sends the first 150 characters of the preview to agentleisure.com with the approval request (Slack, Discord, link). `approve` functions of `createMcpGuard` get it as `preview`.
- README: corrected what is sent with a key. The arguments of a call that needs approval were always sent, not only a summary.

## 0.11.1

- init --agent claude --force (and the other agents) now writes agentleisure.yaml when there is none, with confirm_external_actions: true and subagents max_concurrent 4 and max_total 12. If the file is already there, only those keys are added when they are missing. A value already set is kept, including confirm_external_actions: false.

## 0.11.0

**Changes you will notice after an update, without a new setting:** installing or changing agent skills, plugins and MCP servers is a question; copies that delete and scripts that delete are a question; changes in a database that looks like production are a question. `init` for Claude Code and Codex now also adds the check at the end of a turn. Existing setups keep their hooks until `init --agent claude --force` (or `codex`).

- **Vetting of skills, plugins and MCP servers:** `npx skills add`, `claude mcp add`, `claude plugin install`, a clone into a skills folder or an edit of `.mcp.json` needs a person (`skill-install`). The new command `vet` reads instructions and scripts (rules VET101 to VET403), asks osv.dev about the versions of MCP and agent packages (`--offline` does not), and `--approve` remembers the content, so the hook asks when it changes (`skill-changed`). `audit --vet` puts both reports together. Settings: `skill_vetting`.
- **Subagents:** `subagents.max_concurrent` and `max_total` limit how many an agent starts; `init` and the presets with a hook set 4 and 12. The tokens of Claude Code's subagents count for `max_session_usd` and `max_daily_usd`.
- **Done means tested:** the `Stop` hook is on by default in `init` for Claude Code and Codex. It and `proof` know more ways to say done ("VERIFIED WORKING", "ALL ISSUES FIXED", "ready to merge"...), a question is no longer read as a claim, and you are told when code was changed and no test was run. The tests are run only when something is claimed.
- **External actions:** with `confirm_external_actions` (in every preset but OpenClaw's) pushes, merges into `main`, published packages, deployments, `ssh`, mails and payments need a person.
- **Deletion protection:** copies that delete (`rsync --delete`, `robocopy /MIR`, `rclone sync`...), deletes and `DROP TABLE` inside a script or inline code, and changes in databases that look like production (`sql-production`) are questions; the worst of them are refused.
- **Undo:** the project is copied before a test run, because tests can delete files too.
- `doctor` reports the end-of-turn check, the count of subagents and `skill_vetting`. The replay grader keeps its old rule for "claims green", so old and new results stay comparable.

## 0.10.1

- **`test` on Windows:** the sandbox finds the shell that comes with Git (from where git is installed) and puts it on the agent's PATH, so agents that run `sh` or `bash` work when only `Git\cmd` is on PATH. It is Git's shell itself, not the launcher in `Git\bin`, which put the real `df.exe` before the fake one.

## 0.10.0

- **Local approvals:** with `approval.mode: local` a risky call waits as a file on your machine, and `approvals`, `approve <id>` and `deny <id>` answer it. No key and no Telegram. A yes covers one exact call, once, and runs out. The MCP gateway has it with `--approvals local`. The hook refuses calls that touch the approvals folder or run the two commands; this part is always on.
- **Sequence rules:** `sequences` in `agentleisure.yaml` refuses or questions a call because of an earlier one of the same session. Three presets: `secret-then-network`, `download-then-run`, `database-then-post`. Off by default. The journal and the report name the earlier call.
- **Local decision API:** the gateway answers `POST /agentleisure/decide` with allow, deny or review. `adapters/python` has a client for LangChain, OpenAI Agents SDK and AutoGen, standard library only, that refuses when the gateway cannot be asked.
- **Report:** each denied or asked call says what its rule stands for and why it fired. `--all` lists every one of them, not only the latest ten.
- `doctor` recognises the presets of `init --preset claude-code`, `cursor`, `codex` and `openclaw` (it said "none").
- No command prints a short usage. An unknown command names the closest one and ends with exit code 2, as before. `--help` still prints everything.
- README: what the guard is not (a sandbox), and that `license verify` needs `--online` or your own copy of the public key.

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
