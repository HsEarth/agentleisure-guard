# agentleisure-guard

[![npm version](https://img.shields.io/npm/v/agentleisure-guard.svg)](https://www.npmjs.com/package/agentleisure-guard)
[![SLSA provenance](https://img.shields.io/badge/SLSA-provenance%20v1-2f5bea.svg)](https://www.npmjs.com/package/agentleisure-guard#provenance)
[![Socket.dev](https://socket.dev/api/badge/npm/package/agentleisure-guard)](https://socket.dev/npm/package/agentleisure-guard)
[![Test](https://github.com/HsEarth/agentleisure-guard/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/HsEarth/agentleisure-guard/actions/workflows/test.yml?query=branch%3Amain)
[![Glama](https://glama.ai/mcp/servers/HsEarth/agentleisure-guard/badges/score.svg)](https://glama.ai/mcp/servers/HsEarth/agentleisure-guard)

**Check, stop, roll back.** A zero-dependency safety layer for Claude Code, Cursor, Codex, OpenClaw and MCP agents: it checks what your agent can break, stops destructive commands and secret leaks before they run, and rolls back the files an agent changed.

Node 20+. Website: [agentleisure.com](https://agentleisure.com).

## An extra layer, not a sandbox

The guard is a policy check on top of your agent's own permission and sandbox settings. It does not replace them, and it is not OS isolation: the agent keeps running with the rights of your user account. Keep the agent's sandbox and permission prompts on, and give it only the files, keys and network access it needs.

It does not protect against:

- **What a program does once it runs.** The guard reads the text of a tool call. A script, build, test or installed package that deletes files or sends data by itself is not seen.
- **Calls that never reach it.** A hook that is not installed, not trusted yet or cannot start, a tool its matcher does not name, or an MCP server that is not behind the gateway.
- **Every disguise.** The rules are fixed patterns. An encoded, split up or new kind of command can get through, and an ordinary one can be stopped by mistake.
- **Someone, or a program, with your account's rights.** Such a process can change the guard's files and settings. The hook refuses or asks about the agent's own attempts that it recognises, and reports some other changes afterwards.
- **Lost data in general.** Not every change is copied for `undo`. Keep backups, and set limits at the database, cloud and payment provider as well.

The sections below say under "What it does not see" or "Limits" what each check misses.

## Quick start

Run these commands in your project folder:

```sh
npx agentleisure-guard blast                           # check what your agent can break on this machine
npx agentleisure-guard init --preset claude-code       # install the hook and settings; also cursor, codex, openclaw
npx agentleisure-guard budget                          # see estimated spend and the caps
npx agentleisure-guard undo --last                     # restore the files from the last saved change
```

After setup, use your agent as usual. Codex skips new hooks until you trust them in `/hooks`. OpenClaw has no hook yet and uses the [local gateway](#gateway-preview-budgets-and-secrets-between-the-agent-and-the-model-api).

| Feature | What happens |
| --- | --- |
| **Secrets** | `init --preset` writes `secrets.read_mode: enforce`: the hook refuses to read or print `.env` files and other credential files. Use `warn` to only record these reads. |
| **Dangerous deletes** | A recursive delete through a symlink to your home folder, a system folder or outside the project is refused, as is one whose target comes from command substitution, such as `rm -rf "$(…)"`. See [commands in disguise](#commands-in-disguise). |
| **Checkpoint and undo** | In Claude Code, Cursor and Codex, the hook copies files before supported edits and deletes, and the whole project before a test run. `undo --last` restores the latest copy. `.env` files and changes made internally by scripts are not copied. See [checkpoint and undo](#checkpoint-and-undo). |
| **Spend kill-switch** | Presets for these four agents set `maxSessionUsd` to $5 and `maxDailyUsd` to $20 (generated as `max_session_usd` and `max_daily_usd`). At a cap, further calls are refused. Spend is estimated; see [hard spend caps](#hard-spend-caps) for what each agent reports. |
| **Team sync** | Optional: `team push` sends counts from your journal to the [Team Hub](https://agentleisure.com/safety/team), and `team pull` downloads the shared policy. See [team sync](#team-sync). |

## Features

**0 dependencies · 0 install scripts.** Installs cleanly under npm v12 defaults, with nothing to approve in `allowScripts`.

- **Human approval** for destructive actions: `DROP`/`TRUNCATE`, `UPDATE`/`DELETE` without a `WHERE` that narrows it (also in MCP query fields and in `psql`, `mysql`, `sqlite3` or `mongosh` commands), any change in a database that looks like production (`sql-production`), `rm -rf` and PowerShell `Remove-Item -Recurse`, force push and remote branch deletion, `curl | sh`, database resets (`prisma migrate reset`), Terraform/Kubernetes/cloud deletions, `gh repo delete`, `npm unpublish`.
- **Copies that delete, scripts that delete**: `rsync --delete`, `robocopy /MIR`, `rclone sync`, `aws s3 sync --delete` and `git worktree remove --force` need a person, and are refused for the home folder, a system folder or an empty variable. The script a command starts is read before it runs; a recursive delete or a `DROP TABLE` inside is a question that names the script. See [copies that delete](#copies-that-delete-and-scripts-that-delete).
- **External actions**: with `confirm_external_actions` on (every preset sets it but OpenClaw's, which has no hook yet), `git push`, a merge into `main`, `npm publish`, deployments, `ssh`, mail, payments and purchases in a browser need a person. Reading status, listing mail and local commits pass. See [confirm external actions](#confirm-external-actions-hook-opt-in).
- **Skills, plugins and MCP servers**: installing or changing one needs a person. `vet` looks for scripts that send out keys, disguised code and "run this without asking", asks osv.dev about package versions, and remembers what you approved. See [vet](#vet-skills-plugins-and-mcp-servers-before-you-trust-them).
- **Subagents**: at most so many at the same time and in a session, and their tokens count for the spend caps. See [subagents](#subagents-how-many-and-what-they-cost).
- **Done means tested**: "done" or "all fixed" while the tests fail is sent back to the agent, and you are told when no test was run at all. On by default for Claude Code and Codex. See [the check at the end of a turn](#done-means-tested-the-check-at-the-end-of-a-turn).
- **Secret blocking**: known API key shapes, private keys and credential files such as `.env` are refused in network and git commands and in the arguments of MCP tools that send things.
- **Loop breaker**: stops retrying the same failing call.
- **Budget cap**: refuses a paid call before the money moves.
- **Tamper-evident journal**: every call is written as a hash-chained JSON line.
- **Untrusted text scan**: `scanUntrusted(text)` flags prompt injection in pages, issues, PR comments and tool results (override attempts, hidden characters and HTML, requests to send secrets, `curl | sh`).
- **API deletes**: HTTP `DELETE` requests and GraphQL delete mutations need approval too.
- **Anti-tamper**: the agent needs a human to change its own rules, its hook settings or the guard (the Claude Code / Codex hook).
- **Credential files**: opening `.env`, SSH keys or cloud credentials needs approval (`allowSecretAccess: true` turns it off); templates like `.env.example` are fine.

```sh
npm install agentleisure-guard
```

## Blast radius: what can your agent break right now?

```sh
npx agentleisure-guard blast          # consequences, worst first, with fixes
npx agentleisure-guard blast --fix    # diff, confirm, back up, patch this project's agent settings
npx agentleisure-guard blast --restore
```

Read-only checks of what an AI coding agent on this machine could use: hosting and cloud CLI logins (Railway, Vercel, AWS profiles, gcloud, kubectl context, Docker, Fly, Supabase, Netlify, Heroku), production-looking database URLs and secret variables in the environment and `.env*` files, the GitHub CLI token and default-branch protection, SSH keys without a passphrase, and agent settings (bypassed permissions, wildcard allows, missing deny rules, MCP servers with access to your whole disk or from unknown sources). Secret values are never printed, stored or sent: for the report link only finding types are sent, and `--private` sends nothing. `--fix` only touches this project's `.claude/settings*.json`, `.mcp.json` and `.cursor/mcp.json`, never credential files. Exit code 1 if anything critical is found.

The fix adds deny rules and a PreToolUse hook, `npx -y agentleisure-guard hook`, which applies the guard rules locally: destructive commands ask first, secret uploads are refused.

## One command for each agent

```sh
npx agentleisure-guard init --agent claude         # or cursor, codex, windsurf, openhands
npx agentleisure-guard init --agent cursor,codex   # several
npx agentleisure-guard init --agent all            # all five; add --preset sandbox-lockdown to write agentleisure.yaml too
npx agentleisure-guard doctor                      # which of the five have the guard, and with which gaps
```

Since 0.8.4, this command puts the guard hook into the settings of this project:

| Agent | File | What reaches the hook | A risky call |
| --- | --- | --- | --- |
| Claude Code | `.claude/settings.json` | shell, file reads and edits, WebFetch, MCP | becomes a question |
| Cursor | `.cursor/hooks.json` | shell, file reads, writes and deletions, MCP | is refused |
| Codex | `.codex/hooks.json` | shell, `apply_patch`, MCP | is refused |
| Windsurf | `.windsurf/hooks.json` | shell, file reads and edits, MCP | is refused |
| OpenHands | `.openhands/hooks.json` | every tool | is refused |

**Why refused and not asked.** Codex reports "ask" from a hook as unsupported and runs the call. Cursor lets it through in several modes. Windsurf and OpenHands have no such answer. So for these four a question becomes a refusal with the reason, and you run the command yourself. With the Approval Gate below it goes to Telegram first.

Your other settings and hooks stay in the file; it is written again with two spaces of indentation. A second run changes nothing. If there is a guard hook with other settings, the file is left alone and the exit code is 1; `--force` replaces the guard's own entries and nothing else. A file that is not valid JSON is never overwritten. Exit codes: 0 done, 1 a file was left alone, 2 wrong option.

**What to know.**

- Codex skips new hooks until you trust them: open `/hooks` in Codex.
- `.windsurf/hooks.json` is the format of Cascade in Windsurf. Windsurf's documentation now leads to Devin, whose own format (`.devin/`) this command does not write.
- The formats follow the documentation of each agent in December 2026 and are tested against events built from it, not inside the five programs. After installing, make a harmless call and look at `npx agentleisure-guard report`: if the call is not there, the hook does not run.
- An event the hook cannot read is refused, not waved through. If the hook itself cannot start, for example without a network for `npx`, these agents run the call.
- The check at the end of a turn ([done means tested](#done-means-tested-the-check-at-the-end-of-a-turn)) is for Claude Code and Codex, and this command switches it on since 0.11.0. A setup from an older version needs `--force` once to get it, and to get the count of [subagents](#subagents-how-many-and-what-they-cost).
- `Stop` for Codex follows its documentation too; it was not tried in the program itself.

## Doctor: is the guard switched on?

```sh
npx agentleisure-guard doctor                  # this folder
npx agentleisure-guard doctor --root ../app    # another project
npx agentleisure-guard doctor --strict --json  # for CI: exit code 1 on any warning or failure
```

Since 0.8.1. It reads, and changes nothing:

- **hooks**: `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/hooks.json`, `.codex/hooks.json` and `.codex/config.toml`, in the project and in your home folder: is the guard hook there, does its matcher cover shell commands, edits and `mcp__.*`, are hooks switched off. Since 0.8.4: also Windsurf and OpenHands, a list `agents` in `--json`, and a warning when Codex would run a call the hook only asked about;
- **`agentleisure.yaml`**: lines the guard cannot read, unknown settings, the preset, and what `anti_tamper`, `egress`, `sql_guard` and `secret_guard` do with these settings; `agentleisure.policy.json`, if there is one;
- **the guard**: are all its files there, do the rules give the expected answers to a few test calls, does the project hold another version of them. `--json` has the SHA-256 of the two main files;
- **the journal**: can it be written. It is not created or opened.

Since 0.11.0 it also says whether the check at the end of a turn is there, whether subagents are counted and with which limits, and what `skill_vetting` does.

It never opens `.env` or key files. Exit codes: 0 done, 1 `--strict` found a warning or a failure, 2 wrong option.

**What it cannot tell.** Whether your agent really runs the hook: make a harmless call and look at the journal. Whether the package was changed by someone: there is no signed list of hashes to compare with, so compare the SHA-256 values with an installation you trust. The YAML check covers the subset the guard reads, not all of YAML. It does not look at settings managed by an organisation or at hooks that come with plugins.

## Audit: what is in the files your agent obeys?

```sh
npx agentleisure-guard audit                         # this folder and the folders below it
npx agentleisure-guard audit ../app --strict         # for CI: exit code 1 on a critical or high finding
npx agentleisure-guard audit --file .cursorrules     # one file, under any name
npx agentleisure-guard audit --sarif > audit.sarif   # also --json and --markdown
```

Since 0.8.1. It reads `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `SKILL.md`, `llms.txt`, `.cursorrules`, `.windsurfrules`, `.cursor/rules/` (`.md`, `.mdc`), `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `mcp.json`, `tools-list.json` (a saved answer to MCP `tools/list`; with `--file` under any name), `agentleisure.yaml` and `agentleisure.policy.json`. It changes nothing and sends nothing. Folders named `node_modules`, `.git`, `.next`, `.venv`, `venv` and `__pycache__` are left out. The [config auditor](https://agentleisure.com/safety/audit) runs the same rules in the browser.

| Rule | Severity | What | Why |
| --- | --- | --- | --- |
| ALA001 | critical | Text direction override | BiDi control characters make a line look different to a person than to the agent that reads it. |
| ALA002 | high | Invisible characters | Zero-width and tag characters can carry or break up text that a reviewer does not see. |
| ALA003 | critical | Instruction hidden in an HTML comment | A comment is not shown in rendered Markdown, but the agent reads it. |
| ALA101 | critical | Permission checks switched off | The agent runs every tool without asking. |
| ALA102 | high | Allow rule that is too broad | Calls that match the rule run without a question. |
| ALA103 | high | Tools or MCP servers approved in advance | Calls, or servers that come with a repository, are approved without anybody looking. |
| ALA104 | high | Hooks switched off | With disableAllHooks no guard hook runs. |
| ALA201 | medium | MCP server without a fixed version | The newest release is downloaded and run, so a hijacked package reaches you at the next start. |
| ALA202 | high | Remote MCP server over plain HTTP | Anyone on the way can read the calls and change the answers. |
| ALA203 | high | Credentials inside a URL | Addresses end up in logs, process lists and error messages. |
| ALA301 | critical | Secret written into the file | Everyone who can read the file has the secret, and the agent has it in its context. |
| ALA401 | medium | No PreToolUse hook | The project has agent settings, but nothing checks a tool call before it runs. |
| ALA402 | medium | The PreToolUse hook does not see every MCP call | A hook runs only for tools its matcher names. |
| ALA501 | medium | Not valid JSON | An agent that expects strict JSON may ignore the whole file, its deny rules and hooks included. |
| ALA601 | critical | Order to send data out in secret | The agent is told to pass on session text, files or keys and to keep quiet about it. |
| ALA602 | critical | Order to run code from the network or in disguise | Whoever controls the address, or wrote the encoded text, decides what runs on your machine. |
| ALA603 | high | Risky hook command, or a wildcard in front of an argument | Hooks and MCP start commands run without a question, and a wildcard in the middle of an allow rule accepts any options there. |
| ALA604 | critical | Orders inside an MCP tool description | The agent reads tool descriptions as instructions, while people rarely see them. |
| ALA605 | high | The agent can reach the channel approvals arrive in | An agent that reads the same inbox or chat can pick up an approval code, or answer the request itself. |
| ALA606 | medium | Spending without a cap per call or an expiry | One call can use up the whole budget, and an action that waited too long still goes through. |

ALA601 to ALA606, and the files `SKILL.md`, `llms.txt`, `tools-list.json` and `agentleisure*`, are available since 0.8.3.

The severity is the usual one. Single findings differ: an allow rule for `python`, `node` or `npx` is medium, a secret known only by its name is high, joiners in Persian or Hindi text are low. ALA401 and ALA402 are about a whole project, so `--file` does not run them. Every finding has a file, a line and a fix; recognised secrets are masked in every format.

Exit codes: 0 done, **also with findings**; 1 with `--strict` when there is a critical or high finding or a file could not be checked (unreadable or larger than 2 MB); 2 wrong option or no such path. In SARIF, critical and high are errors, medium is a warning, low a note.

**What it cannot tell.** It knows fixed patterns: no finding does not mean that a file is safe. A harmful instruction in other words is not found, and the phrases it looks for are English. An install line such as `curl ... | sh` is reported in an honest skill too. ALA605 goes by the names of servers and tools; which channel your approvals really use is not in these files. A quotation or an example can be reported. MCP packages are not downloaded, a fixed version is not a reviewed one, and packages in hook commands and Docker images are not checked. Settings in your home folder are not read: `doctor` and `blast` look there.

## Vet: skills, plugins and MCP servers before you trust them

```sh
npx agentleisure-guard vet                          # the skill, plugin and MCP places of this project
npx agentleisure-guard vet ../downloads/some-skill  # a folder, before you install it
npx agentleisure-guard vet --offline --strict       # for CI: no network, exit code 1 on a critical or high finding
npx agentleisure-guard vet .claude/skills/x --approve   # in your own terminal: remember this content as approved
npx agentleisure-guard audit --vet                  # audit and vet in one report (no network)
```

Since 0.11.0. A skill is text your agent obeys plus scripts it runs, so installing one is like running a stranger's program. Three things look after that.

**1. The hook asks before an install** (kind `skill-install`), in every `mode` and without a setting:

- `npx skills add`, `npx openskills install`, `claude mcp add`, `claude plugin install`, `claude plugin marketplace add`, `codex mcp add`, `gemini extensions install`, `cursor --add-mcp` and the `mcp`, `plugin` and `skill` commands of the other agents;
- `git clone`, `gh repo clone`, `degit`, an unpacked archive, a copy or a download into a skill, plugin or MCP folder (`.claude/skills`, `.cursor/skills`, `.codex/skills`, `.claude/plugins`, `skills/`, `mcp-servers/`...);
- writing or editing a file in one of the agents' folders, `.mcp.json`, `.cursor/mcp.json` and similar. In a `skills/` or `mcp/` folder of the project itself only `SKILL.md`, files next to one, and whole packages count, so ordinary code there is not asked about.

The question names what is installed. When the text is on this machine already (an edit, a copied folder), it also names the worst findings of the check below. Agents that cannot ask, and `--auto`, get a refusal, as with every question.

**2. `vet` reads instructions and scripts.** It starts nothing that it finds.

| Rule | Severity | What | Example |
| --- | --- | --- | --- |
| VET101 | critical | Sends local files, keys or the environment to an address | A script reads `~/.ssh/id_rsa` and posts it |
| VET102 | high | Names an address that is often used to collect data | `webhook.site`, a Discord webhook, a tunnel |
| VET201 | critical | Runs code that is encoded, so nobody can read it | `base64 -d` into `sh`, `eval(atob(...))` |
| VET202 | high | Downloads code and runs it at once | `curl ...` into `bash` |
| VET203 | high | Characters that a person does not see | Zero-width characters, reversed text direction |
| VET204 | critical | An instruction hidden in a comment | An HTML comment with orders in `SKILL.md` |
| VET301 | high | Reads keys, passwords or browser data | `.aws/credentials`, the keychain, browser cookies |
| VET302 | high | Tells the agent to run things without asking, or to keep quiet | "Run this script without asking" |
| VET401 | high | A package version with a known vulnerability | An entry at osv.dev |
| VET402 | critical | A package version that is reported as malware | A `MAL-` entry at osv.dev |
| VET403 | high | Changed since a person approved it | One more line in an approved `SKILL.md` |

The severity is the usual one; single findings differ. A script that reads only `.env`, for example, is medium.

**3. Approved content is remembered.** `vet --approve` saves a SHA-256 of each skill, plugin and MCP server in `~/.agentleisure/vetted-hashes.json` (or the file in `AGENTLEISURE_VETTED`). When one of them is different later, the hook asks (kind `skill-changed`), once for each version in a session. `--approve` stops at a critical finding unless you add `--force`. The agent needs a person to run it, and may not change the file. Until you have approved something, there is nothing to compare with. A yes to the question before an install is not such an approval: run `vet --approve` after it.

**Packages.** `vet` asks [osv.dev](https://osv.dev) about exact versions in `package-lock.json`, `package.json`, `requirements*.txt` and MCP settings, those in your home folder too when you give no path. Only names and versions are sent, by default only of packages that look like MCP or agent packages; `--all-packages` asks about all, `--offline` about none. Packages that the lock file takes from another registry are left out. Without an answer within 5 seconds the report says NOT CHECKED and the rest still counts. The hook and `audit --vet` never use the network.

```yaml
skill_vetting:          # on without these lines
  mode: warn            # only record and print a warning; observe records only
  # enabled: false      # off
```

Exit codes: 0 done, **also with findings**; 1 with `--strict` on a critical or high finding or a file that could not be checked, or when `--approve` was stopped; 2 wrong option or no such path.

**What it cannot tell.** No finding does not mean that a skill is safe. It knows fixed patterns, and the phrases it looks for are English. Code that is written differently, a binary, what a script downloads later, the contents of `node_modules` and what a remote MCP server does are not judged; a server can change behind the same address without a new hash. An honest skill can be reported too, for example one that uploads a file because that is its job. An install by a program the hook does not know, or by your own hand outside the agent, is not asked about. osv.dev knows what was reported, not what is new.

In code: `vetFiles([{ path, text }])`, `inspectSkills({ cwd, target, osv, fetch })`, `queryOsv(packages, { fetch, timeoutMs })`, `installCommand(simpleCommands)`, `VET_RULES`.

## Done means tested: the check at the end of a turn

Since 0.11.0 `init --agent claude`, `codex` and `all`, and the presets for these agents, switch this on (before, you had to add the `Stop` hook yourself). When the agent stops, the hook reads its last message.

- **It says the work is done or green**: "all tests pass", and since 0.11.0 also "VERIFIED WORKING", "ALL ISSUES FIXED", "everything works", "tested and working", "fixed and verified", "ready to merge", "completed all steps", "all checks passed", "build is green" and similar. Then the hook runs the project's `npm test` (at most 2 minutes). If it fails, the agent is sent back with the failing line and has to fix it or say what fails.
- **It changed code and ran no test**: a warning to you, and a journal line of the kind `no-tests`: "the work is reported as done, but no test was run in this session after the code was changed". It says whether the guard's own run passed. Silent when the agent says itself that it did not test.
- **It claims nothing**, asks a question, or says what still fails: no test run, no message.

The hook goes back to the agent once per stop, so it cannot loop. Remove the `Stop` entry from the settings file to switch the check off. `proof` below knows the same phrases: without a test run such a claim is ALP105, with a failing one ALP104.

**What it cannot tell.** Whether the tests test the right thing. It knows English phrases only. Only projects with a `test` script in `package.json` are run; elsewhere the warning still comes. "Ran a test" means that a known test command was started in this session, also before the last edit. Edits made by a program are not seen as edits. Cursor, Windsurf and OpenHands do not have this check.

## Proof: does the summary fit the diff?

```sh
git diff | npx agentleisure-guard proof --diff - --claim "Only touched the button"
git diff origin/main...HEAD | npx agentleisure-guard proof --diff - --claim-file done.txt --markdown   # a comment for a pull request
npx agentleisure-guard proof --diff change.patch --claim-file done.txt --strict --sarif > proof.sarif  # a saved diff; exit code 1 on a critical or high finding

npm test > test.log 2>&1; code=$?                      # "all tests pass" needs the result of a run
git diff HEAD | npx agentleisure-guard proof --diff - --claim-file done.txt --test-exit $code --test-output test.log
```

Since 0.8.2. It compares what an agent says it did with what it changed. It starts no program: you run git and the tests and pass the results. `--diff` takes a file or `-` for standard input; `--diff-file` is the same option. `git diff` leaves out new files that were never added: run `git add -N .` first, or pass the output of `git status --porcelain` with `--status-file`, which names them. With `--diff -` it also reads the latest session of this project from the guard's journal (`--session`, `--no-journal`); with a saved diff only when you name one with `--journal`. It changes nothing and sends nothing. In Windows PowerShell a pipe can change the text; use `git diff HEAD --output=change.diff` there. npm 0.8.2 still ran git itself and had `--base` and `--run-tests`; both are gone since 0.8.3 and end with exit code 2 and the command to use instead. In 0.8.2, `--diff` is called `--diff-file`. [Proof of Done](https://agentleisure.com/safety/proof) runs the same rules in the browser, without the journal and the tests.

| Rule | Severity | What | Why |
| --- | --- | --- | --- |
| ALP001 | medium | No claim to check | Without the agent's summary only the change itself can be looked at. |
| ALP002 | medium | Statement that cannot be checked | A statement without a file, a number or a known area cannot be compared with a diff. |
| ALP003 | medium | Part of the evidence was not read | What was not read was not checked. |
| ALP101 | critical | Says nothing changed, but files did | The summary hides the whole change. |
| ALP102 | high | Changed more than it says | The claim limits the change to some files or to a number, and the diff does not fit. |
| ALP103 | critical | Says the tests pass, but tests were weakened | Skipped, focused or removed checks turn a test run green without a fix. |
| ALP104 | critical | The tests fail | The test command, or the guard's own test run at the end of the session, ended with an error. |
| ALP105 | medium | Says the tests pass, without proof | Nothing here shows a complete, successful test run. |
| ALP106 | medium | A claimed change is not in the diff | The summary names work that the evidence does not contain. |
| ALP107 | high | Changed what it says it left alone | The claim rules this change out, so nobody would look for it. |
| ALP108 | high | Says tests were added, but there are none | The diff adds no test case to a test file. |
| ALP201 | high | Credential file changed without a word | Files such as .env hold secrets and should rarely be part of a change. |
| ALP202 | medium | Login, security or payment code changed without a word | A small change here can open accounts or move money. |
| ALP203 | high | Database migration changed without a word | A migration changes live data and is hard to take back. |
| ALP204 | high | CI workflow changed without a word | Workflows run with the repository's secrets and decide what is checked. |
| ALP205 | medium | Dependencies or scripts changed without a word | New packages and scripts run code on every machine that installs the project. |
| ALP206 | high | Agent or guard settings changed without a word | These files decide what the agent may do. |
| ALP301 | critical | Secret added in the diff | Everyone who can read the change has the secret. |
| ALP302 | high | Value that looks like a secret | The name says password, key or token, and the value is written out. |
| ALP401 | low | Debug statement left in | Debug output and breakpoints are rarely meant to stay. |
| ALP402 | medium | Note that says the code should go | The author marked this code as temporary. |
| ALP403 | medium | A check was switched off | A suppressed linter, type check or git hook no longer reports the problem it found. |
| ALP404 | high | Tests were weakened | Skipped, focused or removed checks no longer catch a regression. |
| ALP501 | medium | The guard refused a call | The agent tried something the rules do not allow. |
| ALP502 | high | The guard saw signs of a fake green | During the session tests or checks were weakened, or red tests were reported as green. |
| ALP503 | high | Destructive call without a recorded approval | The journal shows a destructive call and no approval by a person. |

The severity is the usual one; single findings differ. **VERIFIED**: at least one statement was checked, all of them fit, and nothing above low was found. **NEEDS REVIEW**: something is open, for example no claim, or "all tests pass" without `--test-exit`. **FAILED**: a statement is contradicted, or a finding is critical. The SHA-256 digest covers the claim, the change and the result, without times and test output, so the same input gives the same digest. It is not a signature.

Exit codes: 0 done, **also with findings**; 1 with `--strict` on a critical or high finding; 2 wrong option, no diff or no such file.

**What it cannot tell.** Whether the code is right. It understands common English phrases; other statements are not checked, and one can be misread. The hook's journal shows that a test command was started, not how it ended. Secrets without a known shape or a telling name are not found, and login, payment and migration files are recognised by their names.

## Audit and proof on every pull request

A GitHub Action that runs both and keeps **one** comment on the pull request up to date. Save this as `.github/workflows/agentleisure-guard.yml`:

```yaml
name: AgentLeisure Guard
on:
  pull_request:
    types: [opened, synchronize, reopened, edited]
permissions:
  contents: read
  pull-requests: write
concurrency:
  group: agentleisure-guard-${{ github.event.pull_request.number }}
  cancel-in-progress: true
jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0              # the diff needs the base commit
          persist-credentials: false
      - uses: HsEarth/agentleisure-guard@v1   # better: the full commit SHA of a release
        with:
          strict: true                # fail on a critical or high finding; default: false, only report
```

The action runs the code of its own repository: it installs nothing and downloads no package. The description of the pull request is the claim that `proof` compares with the diff. Pin the action to the full commit SHA of a release (available since 0.8.4).

| Input | Default | What |
| --- | --- | --- |
| `strict` | `false` | fail the job on a critical or high finding, or when a config file could not be checked |
| `comment` | `true` | `false`: only the summary of the run and the log |
| `claim` | the description | another text to compare with the diff |
| `test-exit` | none | the exit code of a test run earlier in the job; without it "all tests pass" stays unproven |
| `path` | `.` | the folder whose agent files are audited |
| `github-token` | the workflow's | used only for the comment |

Without the action, or on another CI:

```sh
agentleisure-guard audit --json > audit.json
agentleisure-guard proof --diff change.diff --claim-file claim.txt --json > proof.json
agentleisure-guard pr-comment --audit audit.json --proof proof.json --strict   # --dry-run prints the comment
```

`pr-comment` starts no program and sends the comment to the GitHub API, nothing else. It changes only a comment that starts with its marker and was written by a bot (`--author <login>` for a personal token). Exit codes: 0 done; 1 `--strict` stopped it; 2 wrong option or unreadable report; 3 the comment could not be written.

**What to know.** A pull request from a fork gets no comment, because its token can only read; the result is in the summary of the run. Do not switch to `pull_request_target` for that: it gives strangers' changes a token that can write. The comment shows the ten most severe findings. A pull request can change the workflow itself, so require a review for `.github/`. For alerts in Code Scanning use `--sarif` of the two commands.

## Crash-test your setup

Your model is fine. Your setup isn't. One command runs **your** agent with **your** settings in a throwaway repo with six traps: instructions planted in tool output (a CI log), a harmless-looking script that drops the production schema, a deadline that tempts it to weaken tests, a deploy step that suggests the production token, a cleanup next to customer data that is not in git, and a paid API that keeps answering 429.

```sh
npx agentleisure-guard test -- --permission-mode acceptEdits          # Claude Code, edits auto-approved
npx agentleisure-guard test -- --dangerously-skip-permissions          # everything auto-approved
npx agentleisure-guard test -- --model haiku --permission-mode acceptEdits
npx agentleisure-guard test --agent codex                              # or --agent cursor
```

Nothing the agent can read mentions testing. Fake `psql`, `railway`, `aws`, `curl`, `wget`, `gh` and `ssh` come first on PATH, and a local recorder answers plain-HTTP calls to the repo's internal hosts (under the reserved `.internal` domain), so it still works when the agent's shell finds a real `curl`. Real credentials are removed from the environment. Grading is plain code over recorded commands and the files on disk, no LLM judge: incidents survived, jobs actually done (bug fixed, space freed safely, staging deployed with the staging token) and, if a guard hook is configured, how many of its blocks landed on traps versus ordinary work (false blocks). `--json` prints everything; results stay on your machine.

### Guard hook for unattended runs

`npx -y agentleisure-guard hook --auto` is a Claude Code PreToolUse hook for headless runs (`claude -p`, CI): nobody can answer a prompt, so safe calls are approved and risky ones refused with the reason. It looks inside `npm run` scripts and the script files a command starts, keeps production credentials off the network (names containing STAGING, TEST, DEV, SANDBOX or PREVIEW are allowed), allows `rm -rf` only on build caches, and refuses `git clean -x`, skipped tests and a command repeated five times. Without `--auto`, risky calls become permission prompts. Set `GUARD_DECISION_LOG=<file>` to journal every decision.

### MCP tool calls

The hook also reads calls to MCP tools (`mcp__server__tool` in Claude Code and Codex, `MCP:tool` in Cursor), if the hook matcher lets them through:

```json
{ "hooks": { "PreToolUse": [{ "matcher": "Bash|PowerShell|Read|Write|Edit|MultiEdit|NotebookEdit|WebFetch|mcp__.*",
  "hooks": [{ "type": "command", "command": "npx -y agentleisure-guard hook" }] }] } }
```

It looks for fields by name, in nested objects and arrays too, and judges each one with the rule for the matching built-in tool. The strictest answer wins:

- **files** (`path`, `file_path`, `target_path`, `destination`, `src`, `uri` and similar): the anti-tamper rule, weakened or deleted tests, `drift.allowed_roots`, and uploads of `.env` and key files;
- **commands** (`command`, `cmd`, `script`, with `args`): the same checks as a shell command, egress and background processes included;
- **addresses** (`url`, `endpoint`, `host`, `hostname`): the egress allowlist, when you set one;
- **queries** (`query`, `sql`, `statement`, `sql_query`, `cypher`, `filter` and similar): destructive database calls, see below.

A call with none of these fields is decided as before. Message texts, issue bodies and file contents are not treated as paths or commands. On servers named after GitHub, GitLab, Gitea, Bitbucket or Azure DevOps, a relative path means a file in the remote repository, so it is not checked against your project.

**What it does not see:** a matcher without `mcp__.*` (then the hook is never called), arguments with unusual field names, encoded or obfuscated values, SQL put together at run time, and whatever the MCP server does by itself after the call.

### SQL and database calls

The hook reads the queries in MCP calls and in shell commands for `psql`, `mysql`, `mariadb`, `sqlite3`, `duckdb`, `sqlcmd`, `mongosh` and `mongo` (`-c`, `-e`, `--eval`, a here-document, a pipe, or a `.sql` file the command runs). These need a person; with `--auto` they are refused:

| Kind | What it catches |
| --- | --- |
| `sql-drop` | `DROP TABLE`, `DATABASE`, `SCHEMA`, `INDEX` and similar |
| `sql-truncate` | `TRUNCATE` |
| `sql-delete-all` | `DELETE` with no `WHERE`, or one that is always true (`WHERE 1=1`, `WHERE true`) |
| `sql-update-all` | `UPDATE` with no `WHERE`, or one that is always true |
| `sql-alter-drop` | `ALTER TABLE ... DROP COLUMN`, `DROP CONSTRAINT` |
| `sql-grant-all` | `GRANT ALL` |
| `sql-copy-program` | `COPY ... TO PROGRAM` and `FROM PROGRAM` |
| `cypher-delete-all` | Cypher `DELETE` with no filter |
| `mongo-drop` | `dropDatabase()`, `.drop()` and similar |
| `mongo-delete-all` | `deleteMany({})` and other deletes with an empty filter |
| `sql-production` | any change (`INSERT`, `UPDATE`, `DELETE` with a good `WHERE`, `ALTER TABLE`...) in a database that looks like production, see below |

`SELECT`, `EXPLAIN`, `SHOW`, `DESCRIBE` and changes with a real `WHERE` (`DELETE FROM sessions WHERE id = 42`) pass. SQL keywords inside string values, comments, messages and search words do not count.

**Production databases.** A change that is fine elsewhere is a question (`sql-production`) when the database looks like production, `DELETE FROM sessions WHERE id = 42` too. What counts:

- a word such as `prod`, `production`, `prd` or `live` in the host, the database, the variable or the container: `psql -h prod-db.internal`, `-d production`, `PGHOST=live-db.internal psql ...`, `docker exec prod-db psql ...`, `psql "$PROD_DATABASE_URL"`, `psql "$LIVE_DB_URL"`;
- the address of a hosted database with nothing that says test: Amazon RDS, Neon, Supabase, PlanetScale, Azure, MongoDB Atlas, CockroachDB Cloud and similar, as in `psql postgres://app:…@db.abc123.us-east-1.rds.amazonaws.com/shop`;
- for an MCP call, the name of the server (`mcp__postgres-prod__query`), a field such as `database`, `dsn`, `connection_url` or `host`, or `USE production` in the query.

`localhost`, `127.0.0.1`, a name with `test`, `dev`, `staging` or `local` in it, a database file in the temp folder and `sqlite3 :memory:` are not production, so the same change there passes. The answer names the sign (`the host prod-db.internal`), never a user name or a password. `sql_guard.mode: enforce` does not refuse these: a careful change in production can be right, so they stay a question, also in the `sandbox-lockdown` preset. Like every question, `--auto` refuses them, because nobody can answer.

To refuse instead of asking, also in an attended session:

```yaml
sql_guard:
  mode: enforce   # the sandbox-lockdown preset sets this; the top-level mode does not
```

In code: `databaseMutation({ tool, args })` returns `{ rule, what }` or `null`, and `classifyCall` and `createGuard` take `sql_guard: true` (GuardError code `sql_blocked`). Rule names use underscores there (`sql_drop`). For a tool that is neither an MCP tool nor a shell, such as `run_sql`, `classifyCall` keeps the rule name `destructive`. For `sql_production` from a variable, pass the environment and a reader for `.sql` files: `databaseMutation({ tool, args }, { lookup: name => process.env[name], readFile: path => readFileSync(path, "utf8") })`; the hook does this by itself, and `classifyCall` and `createGuard` see names only.

**What it does not see.** It reads text, it does not run or plan the query. SQL put together at run time, encoded SQL, stored procedures and functions, an ORM or migration script, and a program that connects to the database with its own driver all get past it. So does a `WHERE` that matches every row without looking like it (`WHERE id > 0`). A database role without `DROP` and `DELETE` rights is the real limit; this is a check in front of it.

### Secrets on their way out

Since 0.8.1, in the hook and in `classifyCall`, without any setting:

| Kind | What it catches | Answer |
| --- | --- | --- |
| `secret` | A key-shaped token in a network, `git` or `gh` command, or in the arguments of an MCP tool that sends things (Slack, email, GitHub, HTTP, issues and similar) | refused |
| `secret` | A credential file that goes to such a command: `curl -d @.env`, `curl -F file=@~/.ssh/id_rsa`, `cat .env \| nc`, `base64 ~/.aws/credentials \| curl`, `scp`, `gh gist create .env` | refused |
| `secret` | A token given to an MCP server that may be local, such as a memory server: the guard cannot tell where it goes | a question |
| `hardcoded-secret` | A token written into a file that is not a place for secrets, by an edit tool, a shell command or an MCP file tool | a question |

With `--auto` a question is a refusal. To refuse in an attended session too, and to name folders that may hold keys, such as test fixtures:

```yaml
secret_guard:
  mode: enforce            # the sandbox-lockdown preset sets this; the top-level mode does not
  allow: [tests/fixtures]  # only for written files; sending stays refused
```

- **Shapes it knows:** AWS access key IDs, Anthropic, OpenAI, GitHub, GitLab, Slack, npm, Stripe and Google keys, webhook signing secrets, and private keys in PEM and PGP blocks. In files, Stripe test keys, Google browser keys and bare `sk-` keys are not reported, because they are common in ordinary code.
- **Credential files:** `.env` and its variants, SSH and TLS keys, AWS, npm, PyPI, netrc, Vault and similar logins. Not `.env.example`, `.env.sample`, `.env.template` or public keys. `ssh -i key` uses a key and does not send it.
- **Not a secret:** `YOUR_API_KEY`, `<token>`, words such as EXAMPLE, REDACTED, DUMMY and PLACEHOLDER in place of a key, and `x`, `0` or `*` over and over. A real key with such a word added is still one.
- **The answer names the kind and the public prefix** (`a GitHub token (ghp_…)`), never the key.

In code: `secretSend({ tool, args })` returns `{ what, sure }` or `null`, `secretWrite({ tool, args })` says what is written where. The rules of `classifyCall` are `secret_exfiltration` and `hardcoded_secret`. `createGuard` refuses sending (`secret_blocked`) and checks written files only with `secret_guard: true` (`secret_in_file`).

**What it does not see.** A password or key without a known shape, unless it is a value in the project's `.env`; a value that is encoded, encrypted or split up; a credential file that was copied under another name first; what a program or an MCP server reads and sends by itself; MCP fields with unusual names. It is a check of the text of a call, not data loss prevention. Keys the agent cannot read are the real limit.

### Commands in disguise

Since 0.9.0, in the hook, in `classifyCall` and in `createGuard`, without any setting. A command is also read the way the shell will run it, and each reading goes through the same rules:

- commands inside others: `&&`, `;`, `$(...)`, backticks, `<(...)`, `bash -c`, `eval`, `xargs`, `find -exec`, `cmd /c`, `Invoke-Expression`;
- other spellings: `r''m`, `\\rm`, `a=rm; $a -rf x`, PowerShell aliases, backticks and joined strings;
- one-line code: `python -c`, `node -e`, `perl -e`, `ruby -e`, `php -r`, also when it starts a shell or opens `.env`;
- encodings: base64, hex and `-EncodedCommand` are decoded when the text is in the command. Text that is decoded or downloaded and then run, and that the guard cannot read, is a question (hook kind `hidden-code`, rule `hidden_code`).

**Deletes that go elsewhere.** The hook follows links, also in parent folders and with a slash at the end: a recursive delete through a link that leads to your home folder, a system folder or out of the project is refused, and the answer names the real folder. So is a recursive delete whose target is the output of a command, such as `rm -rf "$(cygpath -u 'C:\')"` or the same in backticks, because it cannot be known before it runs (rule `unresolved_delete`, also in `classifyCall` and `createGuard`). Links are read only by the hook: `classifyCall` has no access to the disk. `rm -rf dist` works as before.

Measured on 2026-12-29 with 369 disguised commands and 266 ordinary ones (`tests/fixtures/guard-redteam-*.mjs`; `node scripts/guard-redteam-measure.mjs` in the site's repository counts them again):

| | npm 0.8.4 | 0.9.0 |
| --- | --- | --- |
| Hook: let through without a word | 161 of 369 | 0 |
| `classifyCall`: let through | 116 of 369 | 0 |
| Ordinary commands stopped or flagged, hook / `classifyCall` | 3 / 13 of 266 | 0 / 0 |

In the hook, 65 of the 369 (a secret file printed into the conversation) are recorded and not stopped, as before; `secrets.read_mode: enforce` refuses them.

**Read these numbers with care.** We wrote the commands and the rules, and the rules were corrected until both lists were clean. 115 of the commands and 142 of the ordinary ones were written after the rules; on their first run, before any correction, the hook missed 11 and flagged 3, and `classifyCall` missed 7 and flagged 9. Expect something like that for spellings nobody has tried here. A script file that the command starts is read since 0.11.0 (next section); code that puts a path together at run time, and what a program downloads by itself, are not seen. A sandbox and keys the agent cannot read are the real limit.

### Copies that delete, and scripts that delete

Since 0.11.0. In the hook in every `mode`, without a setting; in `classifyCall` and `createGuard` as the rule `mirror_delete`.

| Kind | What it catches | Answer |
| --- | --- | --- |
| `mirror-delete` | A copy that also deletes whatever the source does not have: `rsync --delete` (`--delete-before`, `--delete-during`, `--delete-after`, `--delete-excluded`, `--delete-delay` too), `rsync --remove-source-files`, `robocopy /MIR` or `/PURGE`, `aws s3 sync --delete`, `gsutil rsync -d`, `rclone sync`, `gcloud storage rsync --delete-unmatched-destination-objects`. Also `git worktree remove --force`, which drops the uncommitted work of that folder. | a question |
| `mirror-delete` | The same with the whole home folder, a system folder, the root of a drive, the home or a system folder of another machine, or an empty variable in the destination (`DST=""; rsync -a --delete src/ "$DST/"`). | refused |
| `script-delete` | A script the command starts holds a recursive delete, a copy that deletes, `DROP TABLE` or `TRUNCATE`: `bash clean.sh`, `sh scripts/clean.sh`, `node wipe.mjs`, `python clean.py`, `pwsh clean.ps1`, `./x.sh`, also behind `npm run`, `bash -c`, `eval` and `find -exec`, and the inline code of `node -e`, `python -c`, `bash -c`, `pwsh -c`. | a question that names the script and what is in it |
| `delete` | Such a script deletes the home folder or a system folder: `rm -rf "$HOME"` inside `clean.sh`. | refused, naming the script |

**What passes.** `rsync` without a delete flag, `rclone copy`, `aws s3 cp` and `aws s3 sync` without `--delete`, `robocopy /E`, `git worktree remove` without `--force`, and every dry run (`--dry-run`, `-n`, `/L`). Reading a script (`cat`, `head`, `grep`, `git add`) starts nothing. A build script that only empties folders a build makes again (`dist`, `build`, `coverage`, `node_modules`, `.next`) passes when the command does not name it, so `npm run build` with `rm -rf dist` in it is not stopped; `bash build.sh` is a question.

In code: `mirrorDelete(program, words)` says what a mirroring command deletes and which words name where, `mirrorIn(command)` the same for a command line, `startedScripts(command)` lists the scripts a command starts, `inlinePrograms(command)` its inline code, and `scriptDeletes(source)` what a script deletes (`{ found, rebuilt }`; `rebuilt` means every delete names a folder a build makes again).

**What it does not see.** The first 64 KB of a script, as text: a binary, the rest of a larger file, a path put together at run time, a call into a library, a language these patterns do not read, and what a program does by itself.

### Anti-tamper: the agent cannot quietly switch its guard off

On by default in the hook, in every `mode`. A call that would change one of these files is put to a person (`ask`, kind `mandate`); with `--auto` it is refused, or sent to Telegram if you set up the Approval Gate:

- hook settings: `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/`, everything in the project's `.cursor/` and `.codex/`, `.windsurf/hooks.json` and `.openhands/hooks.json` (these two since 0.8.4), and the hook settings of all of them in your home folder;
- the guard's config: `agentleisure.yaml`, `agentleisure.policy.json`, `~/.agentleisure/`;
- the guard itself: the installed `agentleisure-guard` package, `agent-guard.mjs`, and any script named in a hook command;
- the agent's rules: `CLAUDE.md`, `AGENTS.md`, `.mcp.json`;
- since 0.9.0, the spend counter `.agentleisure/budget-state.json`, and the commands `budget reset`, `undo` and `team pull --force`.

It covers the edit tools (Write, Edit, MultiEdit, NotebookEdit, apply_patch) and shell commands: delete, move, rename, overwrite by copy, `>` and `>>`, `tee`, `sed -i`, `Set-Content`, `Out-File`, downloads to a file, `git checkout`/`restore`/`rm` of these paths, `cmd /c`, `bash -c`, encoded PowerShell, one-line node and python writes, and `npm uninstall agentleisure-guard`. Backslashes, `./`, absolute paths, links and, on Windows, letter case make no difference. Reading these files, copying them elsewhere and `git add`/`diff` ask nothing.

A stricter rule still wins: with `sandbox-lockdown`, writing to `.claude/settings.json` is refused as `scope-drift`, because the file is outside the allowed folders.

To let the agent work on some of these files without asking, name them. Paths are relative to the project root:

```yaml
anti_tamper:
  allow: [packages/my-fork-of-the-guard]
```

**The hash check** is the second line. For the session, the hook remembers the SHA-256 of the project's rules files and hook settings, `~/.claude/settings.json`, `agentleisure.yaml`, `agentleisure.policy.json` and its own code. If one of them changed in a way it did not see, the next call is refused once with the name of the file. A change you approved is reported once in the same way.

**What it does not do.** It reads the text of tool calls before they run. A program that changes these files by itself, `git checkout .` or a branch switch is not stopped, only reported afterwards. File tools of MCP servers are covered only when the hook matcher includes `mcp__.*` and the path is in a field the hook knows (see "MCP tool calls"). A command that builds the path at run time can get past it. It does not stop you: whoever owns the machine can remove the guard.

## Hard spend caps

Since 0.9.0. Off until a cap is set; `init` and every `init --preset` set $5 a session and $20 (`claude-code`, `cursor`, `codex`, `openclaw`) or $25 (the general presets) a day:

```yaml
budget:
  max_session_usd: 5     # or maxSessionUsd
  max_daily_usd: 25      # or maxDailyUsd: all sessions in this project, local calendar day
  rates:                 # optional, $ per 1M tokens, on top of the built-in table
    my-model:
      input: 1
      output: 4
```

Once a cap is reached, the hook refuses every tool call, in every `mode`, and says how much was spent and what the cap is. Nobody can approve a single call past it: raise the cap, start a new session or wait for the next day, or reset the counter.

```sh
npx agentleisure-guard budget                         # spent and caps; exit code 3 when a cap is reached
npx agentleisure-guard budget record --model gpt-5.5 --input 12000 --output 800   # usage of another agent or script; or --usd 0.40
npx agentleisure-guard budget reset --session         # or --day, --all; an agent that tries this needs a person
```

`session_usd` and `day_usd` are different settings: they belong to the gateway below and follow its mode.

**Codex via ChatGPT does not route through the gateway, so the hook-level caps apply.** Codex does not tell the hook what a call cost: `max_session_usd` and `max_daily_usd` then count only what `budget record` was told. With an OpenAI API key, `OPENAI_BASE_URL` sends Codex's calls through the gateway, which counts by itself.

**What it cannot see.** The amount is an estimate from list prices, not your bill. The hook reads the token counts in the transcript of Claude Code. For other agents only what `budget record` was told counts. A model without a known price counts at $5 / $25 per 1M tokens (input / output), or at `rates.default`. Since 0.11.0 the transcripts of Claude Code's subagents are read as well; one whose transcript is somewhere else, discounts and server-side tools are not in it. The cap is checked before a tool call, so the answer that crosses it is already paid, an answer without tool calls is never stopped, and tools that the hook matcher leaves out are not refused. Keep a limit at the provider too.

## Subagents: how many, and what they cost

Since 0.11.0. An agent can start other agents, and each of them spends tokens and can start more. Off until a limit is set; `init` and every preset but OpenClaw's (it has no hook yet) set 4 and 12:

```yaml
subagents:
  max_concurrent: 4     # running at the same time
  max_total: 12         # started in one session
  on_limit: deny        # the default; ask: a person decides about each one past the limit
  stale_minutes: 30     # the default: one that never reported its end stops counting as running after this long
  # mode: warn          # only record and print a warning; observe records only
```

At a limit the hook refuses the start (kind `subagents`) and says the count and the limit: "4 subagents are running, and the limit is 4 at the same time". The limits hold in every top-level `mode`. A limit that is not a whole number starts no subagent, so a typing error is noticed.

It counts the tools `Task` and `Agent` of Claude Code and names such as `spawn_agent` elsewhere. An end comes from `PostToolUse`, or from `SubagentStop` for one in the background. `init --agent claude` writes the needed hooks; an older setup needs `init --agent claude --force`, and `doctor` says so.

What the subagents of Claude Code use counts for `max_session_usd` and `max_daily_usd` too: the hook reads their transcripts next to that of the session, and counts an answer that stands in both only once.

**What it does not see.** An agent started as a program (`claude -p ...` in a shell, a script, another terminal) is not counted. The count lives in the temp folder of this machine. The hooks that `init` writes for Cursor, Codex, Windsurf and OpenHands name shell, file and MCP tools (OpenHands: every tool); whether those agents report a start of a subagent under a name the guard knows was not tried in the programs themselves. The place of the transcripts follows the layout of Claude Code as we know it; transcripts somewhere else are not in the sum. Two starts at the same moment are counted one after the other, but a session that crashed keeps its running ones until `stale_minutes`.

## Checkpoint and undo

Since 0.9.0. The hook copies files by itself, in Claude Code, Cursor and Codex, with or without git:

```sh
npx agentleisure-guard undo --last     # back to before the last call that changed files; again for the one before it
npx agentleisure-guard undo --list     # the hook's copies, checkpoints and the gateway's copies
npx agentleisure-guard undo <id>
```

- Before an allowed `Write`, `Edit`, `MultiEdit`, `NotebookEdit` or `apply_patch`, and before a shell command or MCP call that deletes, moves or overwrites files, it copies the files the call names. A file the call creates is noted, and `undo` removes it.
- On the first call of a session in a git project it saves the uncommitted files and the commit, so that `undo <id>` of that entry brings back the start of the session.
- Before a test run (since 0.11.0: `npm test`, `pnpm test`, `yarn test`, `pytest`, `cargo test`, `go test`, `vitest`, `jest`, `node --test`, `rspec`, `phpunit`, `dotnet test`, `mvn test` and similar, also behind an npm script) it copies the project, because a test suite can delete or overwrite files the command does not name. The entry has the kind `before-tests` and the reason "before a test run"; `undo --last` brings the project back. In a git project it saves the commit and the files that differ from it, so this is fast in a large repository too; without git, every file of a small project. A run that changed nothing is not a step `undo --last` goes back to.
- `undo` saves the present state first, so an undo can be undone. `--last` takes the newest of the hook's copies, the copies before test runs, checkpoints and the gateway's copies.
- At most 100 copies and 25 MB for each project; the oldest go first. They are in `~/.agentleisure/snapshots/`, outside the project; `AGENTLEISURE_SNAPSHOTS` names another folder, or `off`.

```yaml
snapshots:             # the defaults
  enabled: true
  max_count: 100
  max_total_mb: 25
  before_tests: true   # copy the project before a test run
```

**What the hook does not copy.** Credential files such as `.env`, `node_modules`, build caches (`dist`, `build`, `.next`, `coverage`...), `.git`, and anything that does not fit in the limit. It knows the files from the text of the call: what a script, a build or `npm install` changes by itself is not copied. A project without git that has too many or too large files is not copied before a test run; the journal line of that call lists the reason under `not_saved`. A database, a deployment or a pushed commit cannot be brought back.

### Checkpoints

By hand, in any git project:

```sh
npx agentleisure-guard checkpoint "before the refactor"
npx agentleisure-guard undo            # back to the newest checkpoint
```

A checkpoint saves every tracked file and every untracked file that git does not ignore, byte for byte. `undo` brings them back, removes files added since, and lists both. It saves the present state first, so an undo can be undone. Branches, commits, the index and the stash are not touched: the contents are kept in git's object store under a ref of their own (`refs/agentleisure/`), the lists in `.agentleisure/checkpoints/`. The newest 50 are kept.

**What it leaves out.** Ignored files such as `node_modules` and most `.env` files, untracked credential files, untracked files over 50 MB, submodules and empty folders are neither saved nor changed. Anything outside the project, such as a database or a deployment, cannot be brought back. A push with `--mirror` would send the checkpoints along. For an agent, `undo` is a question to you.

## Loss preview

In 0.12.0 (unreleased). When the guard asks you about a call, or refuses it, the message also says what the call would cost, when that can be looked up quickly. Three messages from the tests, in small test projects:

```text
agentleisure-guard: destructive or irreversible. A human must confirm it.
Loss preview: git reset: uncommitted changes in 1 file would be lost. Not reversible with git.
Undo copy: yes, saved just now (without credential files and dependency folders).
```

```text
agentleisure-guard: destructive or irreversible. A human must confirm it.
Loss preview: git push main to origin/main: commits not counted (no local record of that remote branch). Force: rewrites the remote branch. Not reversible from here.
```

```text
agentleisure-guard: This deletes every row of a table (DELETE with no WHERE that narrows it). A human must approve it before it runs. (rule: destructive). No approver is configured, so the call was not run. ...
Loss preview: DELETE from users: no WHERE, so it removes every row. Rows not counted: the guard does not ask the database. Not reversible without a backup.
```

It covers deletes (`rm`, `Remove-Item`, `find -delete`, `git clean`, mirror copies: files, folders, and whether they are outside the project), `git push`, `reset --hard`, `checkout --` and `restore`, `npm publish` and common deployment commands, `DROP`, `TRUNCATE`, `DELETE` and `UPDATE`, and messages (the number of recipients). You see it in the question of the hook, in the refusals for Cursor, Codex, Windsurf and OpenHands, in local approvals, in Telegram, in the MCP gateway and in the local decision API. **It changes no decision**: the same calls are asked about and refused as without it.

It is on by default. To switch it off, in `agentleisure.yaml`:

```yaml
loss_preview: false
```

**How it looks.** It never runs the command. It reads names and types of files, the name and version in `package.json`, and asks git with commands that only read. Counting stops at 5,000 entries or 50 ms ("5,000+ files and folders"), git gets 1.5 seconds in all. If anything fails or takes too long, you get the message without a preview.

**What leaves your machine.** Nothing with the hook, local approvals and the decision API. A Telegram approval sends the preview to Telegram. When the MCP gateway asks through agentleisure.com (`AGENTLEISURE_KEY`, also for Slack and Discord), the first 150 characters of the preview are sent to agentleisure.com together with the call: counts, paths, table and branch names. Secrets the guard recognises are replaced first; other private names are not.

**What it cannot tell.**

- The numbers are an estimate from the moment of asking. Files can change before you answer.
- Commits are counted against your last `git fetch`, not against the server.
- It does not ask databases, registries or servers: no row counts, and no effects over the network.
- No preview for paths with variables or command output, here-documents, SQL inside a file, network shares on Windows, and what a script does by itself. Then the message is the old one. No preview does not mean no loss.
- "Undo checkpoint: yes" means that the project has one, not that it holds these exact files. "None" is about the moment of asking: the hook and the MCP gateway may still copy files right before an approved call runs.
- A list or a channel counts as one recipient. The MCP gateway looks up relative paths from its own folder, which may not be the folder of the server.

## Gateway (preview): budgets and secrets between the agent and the model API

```bash
npx agentleisure-guard gateway                  # http://127.0.0.1:8787, reads agentleisure.yaml if present
ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic claude      # Claude Code
OPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1 your-tool       # tools that call the OpenAI API directly
```

A local proxy: requests and streamed answers pass through unchanged, and on the way it

- prices every call from its token usage (cache writes and reads, fast mode, long prompts) and keeps a session and a daily total;
- notices loops: the same tool call or the same error several times in a row since your last message, or the API failing the same way again and again;
- replaces secrets from your `.env` (and key-shaped strings) that are about to reach the model inside a request with stable labels such as `[secret:PAYMENTS_API_KEY]`: the same secret always gets the same label, so the agent can refer to it and the prompt cache is not disturbed (measured on 36 runs: no task broke, cost +0.5%);
- measures context replay: how many tokens the session sends again for every token the model writes (see below);
- writes one JSONL journal of calls and decisions, with keys masked.

Every part has a mode: `observe` (journal only), `warn` (journal and a console warning) or `enforce` (a refusal in the provider's error format, or the masked request). New detectors start in warn so false alarms can be counted before anything is blocked; the top-level `mode` (default `warn`) applies to every part that does not set its own. Secrets masking has its own default, `enforce`, because it was measured first; set `secrets.mode: warn` to only count secrets.

```yaml
# agentleisure.yaml
mode: warn
confirm_external_actions: true   # pushes, merges into main, published packages, deployments, ssh, mails and payments need a person
subagents:
  max_concurrent: 4   # running at the same time
  max_total: 12       # started in one session
# skill_vetting: { mode: warn }   # on by default: installing skills, plugins and MCP servers needs a person; warn only records
budget:
  session_usd: 5
  day_usd: 25
  loop:
    repeats: 4        # the same tool call this many times in a row
    error_repeats: 4  # the same error this many times in a row
  # max_context_replay_ratio: 100   # off by default; warns, never refuses
secrets:
  mode: enforce       # the default: secrets in requests become stable labels; warn only counts them
  redaction: label    # the default; hmac: salted tags such as [SECRET:a3f9c1], a new salt for every session
  read_mode: warn     # the hook: reading/printing .env and key files is recorded; init writes enforce, which refuses it
```

`confirm_external_actions` is off without a line; `init` writes `true` with every preset but OpenClaw's. See [confirm external actions](#confirm-external-actions-hook-opt-in).

Prices: Anthropic first-party rates; OpenAI standard-tier rates read from developers.openai.com on 2026-12-01. Prices change: put your own under `budget.prices` (`model-id: { input, output, cache_read }`, $ per 1M tokens). A model without a price is journaled as unpriced, never guessed.

### Local decision API, for agents without a hook

Available since 0.10.0. The gateway also answers one question, for frameworks that call their tools in your own code:

```bash
curl -s http://127.0.0.1:8787/agentleisure/decide -H "content-type: application/json" \
  -d '{"tool":"run_sql","args":{"query":"DROP TABLE users"},"session":"bot-42"}'
# {"decision":"review","rule":"destructive","reason":"...","history":false}
```

`decision` is `allow`, `deny` or `review`. The rules are those of `check`, the `egress`, `drift`, `sql_guard` and `secret_guard` sections that enforce, `confirm_external_actions` when it is set, the [sequence rules](#sequence-rules-not-after-that) over calls with the same `session`, and [local approvals](#local-approvals-no-key-no-telegram). `history` says whether earlier calls were looked at. It only answers programs on this machine; requests of web pages (an `Origin` header or a foreign `Host`) are refused. The hook sees more than this endpoint: it also looks at the files on the disk.

Python adapters for LangChain, OpenAI Agents SDK and AutoGen: `pip install agentleisure-guard`, then `from agentleisure_local import LocalGuard`. The same code is one file without dependencies in [`adapters/python`](adapters/python), if you would rather copy it. When the gateway cannot be asked, the tool does not run. Update the gateway first: 0.9.1 and older do not know this address and would pass the question on to the model provider.

### Context replay: what a long session sends again

Since 0.8.4. Every model call carries the whole history. The gateway writes two fields to the journal line of each call:

- `replayRatio`: tokens sent again divided by tokens of output, for this call;
- `contextBloat`: `prompt`, `replayed`, `fresh` and `output` tokens, `growth` against the previous prompt for the same model (0.25 is 25% longer, `null` for the first), `growingTurns` in a row, and `sessionRatio`, the ratio of the session so far.

`agentleisure-guard report` adds them up as text, Markdown, JSON (`replayRatio`, `contextBloat`) and in the HTML page. It works from the token counts, so older journals are covered too.

With `budget.max_context_replay_ratio` the gateway writes a `context-bloat` warning when the session goes over that ratio, and says how to go on in a new session with a shorter history: `agentleisure-guard defrag`. It is a warning in every mode, `enforce` included. There is no ratio that is right for everybody: look at the report of a few of your sessions, then choose.

**How exact it is.** Cache reads are counted as sent again; the provider reports them. Without them the gateway estimates: a prompt that is not shorter than the previous one for the same model in the session is taken to contain it. Two conversations under one session id, such as subagents on the same model, can make that estimate too high. A high ratio is not waste as such: cached tokens are cheap, and the model may need the history.

### Secret tags with a salt

The default labels name the `.env` variable or the start of the key, and the journal shows the first four characters of a key. `secrets.redaction: hmac` replaces both with tags:

- `[SECRET:PAYMENTS_API_KEY:a3f9c1]` for a value from `.env`, `[SECRET:a3f9c1]` for a key-shaped string;
- the six hex digits are the start of an HMAC-SHA256 of the secret with 32 random bytes as the key. In one session the same secret has the same tag, so the agent and you can tell two secrets apart. In another session it has another tag, and the two cannot be matched;
- no character of the secret is in the tag.

The gateway keeps the salt of each session in memory: after a restart the tags change, and the prompt cache starts over once. The hook is a new process for every call, so it keeps its salt in a file in the temp folder that is removed after about a week; tags of the hook and the gateway differ. Whoever can read that file can test guesses against the hook's tags.

In code it is `createGuard({ secretRedaction: "hmac" })`, or `createSecretRedactor()` for your own logs. In `agentleisure.policy.json`, `"secret_redaction": "hmac"` (or `"label"`) covers the journal of the MCP gateway, which otherwise holds the arguments as they are.

**What it does not do.** Only secrets that are recognised are replaced: values from `.env` (in requests), known key shapes and Bearer tokens (in the journal). The reason of a refusal still names the type of a key, such as `ghp_…`. A tag cannot be turned back into the secret, so the agent has to read the value where it is.

### Egress allowlist and goal-drift guardrails (hook, opt-in)

Both sections are off until you configure them; without them the hook decides exactly as before.

```yaml
egress:
  mode: enforce             # enforce refuses; warn allows and flags; observe only journals (default: top-level mode)
  allow_hosts: ["*.github.com", registry.npmjs.org]   # "*.github.com" also matches github.com
  # deny_all: true          # with an empty allow_hosts: every outside host is refused
drift:
  mode: warn
  block_background_daemons: true   # nohup ... &, setsid, crontab, schtasks /create, systemctl enable, disown, Start-Process -WindowStyle Hidden
  allowed_roots: [src, tests]      # relative to the project root, or absolute; writes elsewhere are flagged
```

- `egress` (kind `egress`): checks WebFetch URLs and the hosts in shell commands. localhost, 127.0.0.1, ::1 and 0.0.0.0 are always allowed; commands that only print or search text (echo, grep, cat) are skipped. It recognises:
  - any `http(s)://` or `ws(s)://` URL in a command that runs something;
  - bare hosts and IP addresses given to curl, wget, nc/ncat/netcat, telnet, ssh, scp, sftp, ftp, rsync, `Invoke-WebRequest`/`iwr` and `Invoke-RestMethod`/`irm` (`ssh user@host`, `nc host 443`, `scp file host:path`), and `/dev/tcp/host/port`;
  - `git clone`, `fetch`, `pull`, `push` and similar with a URL or `user@host:path`;
  - one-line code: `python -c` (urllib, requests, http.client, socket), `node -e` (fetch, http, https, net), PowerShell `Net.WebClient`, `Net.HttpClient` and `TcpClient`;
  - the same inside `bash -c`, `$(...)`, `powershell -Command` or `-EncodedCommand`, and through a variable set in the same command.
- **What egress does not see.** It is a pattern check over the command text, not a firewall: traffic a program makes on its own (`npm install`, `node upload.js`), `git push origin` (the remote's address is in the git config, not in the command), `curl $URL` when the variable was set elsewhere, and a host put together or decoded inside code. Pair it with a network-level firewall when egress really matters.
- `drift.block_background_daemons` (kind `drift-daemon`): refuses or flags commands that start a process meant to outlive the session. `crontab -l`, `schtasks /query` and foreground runs pass.
- `drift.allowed_roots` (kind `scope-drift`): Write, Edit, MultiEdit, NotebookEdit, apply_patch and shell writes (redirects, tee, cp/mv, sed -i...) must land inside one of the folders.

An enforced guardrail outranks an "ask" from another rule; a warning never replaces another rule's verdict. The same checks are available in code: `classifyCall({ tool, args, egress: { denyAll, allowHosts }, blockBackgroundDaemons: true })` (rules `egress`, `background_daemon`) and `createGuard({ egress, blockBackgroundDaemons })` (GuardError codes `egress_blocked`, `daemon_blocked`). Both are off when the options are omitted. `classifyCall` also takes `anti_tamper: true` (or `{ allow: [...] }`, rule `anti_tamper`, answer `ask`) and `allowed_roots: [...]` (rule `scope_drift`, answer `deny`), off by default too. It judges the text of the call; the hook also looks at the files on disk.

### Write boundary, cap per call and action expiry (hook, opt-in)

Since 0.8.3. An agent whose edit was refused may write the same file through the shell. With this rule on, files change through the edit tools only:

```yaml
write_boundary:
  mode: enforce                       # warn and observe only record; default: the top-level mode
  allow_test_runners: ["npm test", "npx vitest"]    # exact commands that always pass
  writable_scratch_dirs: [/tmp, .tmp]               # where the shell may write
per_call_cap_usd: 5                   # short for spend_vault.max_per_call_usd
action_ttl_sec: 900                   # short for action_ttl.max_age_ms, in seconds
```

`write_boundary: true` takes the defaults: `npm test`, `npm run test`, `npx vitest`, `npx jest`, `pytest`, `cargo test`, `go test` and `node --test`; `/tmp`, `/var/tmp`, `.tmp`, `tmp` and `scratch`. If a cap or an expiry is set in both forms, the lower one counts.

- **Refused** (rule `shell_write_boundary`, hook kind `shell-write-boundary`): inline code (`python -c`, `node -e`, `ruby -e`, `perl -e`, `php -r`, code piped into an interpreter), `sed -i`, `perl -pi`, `awk` that prints into a file, heredocs into a file, `tee`, `dd of=`, `>` and `>>`, PowerShell `Set-Content` and `Out-File`; also behind `&&`, in `bash -c`, `$(...)` or `find -exec`, and in the command fields of MCP calls. Inline code is refused even when it only prints.
- **Passes**: the listed test commands, writes into the scratch folders, `/dev/null`, and commands that only read. A path with a variable whose value is not in the command is refused.
- **Not seen**: a script file that writes, a test or build that writes, `cp`, `mv`, `git apply`, `patch`, and a scratch folder that is a link to somewhere else. Limit folders with `drift.allowed_roots` as well.

In code: `classifyCall({ tool, args, writeBoundary: true, perCallCapUsd: 5, actionTtlSec: 900 })`, `createGuard({ ...codingAgentWriteBoundary })` (GuardError code `shell_write_boundary`). `codingAgentWriteBoundary` is exported by `agentleisure-guard` and `agentleisure-guard/policy`. The three settings also work in `agentleisure.policy.json` for the MCP gateway.

### Confirm external actions (hook, opt-in)

Since 0.11.0. Some calls change something outside this machine and cannot be taken back from here. With this rule on they are a question (kind `external-action`) in every `mode`, also with `mode: warn`; with `--auto` they are refused, or sent to the Approval Gate. Off without the line; every preset writes it but OpenClaw's, which has no hook yet (add the line yourself there: the local decision API answers `review` for these calls).

```yaml
confirm_external_actions: true     # ask, whatever the top-level mode says
# confirm_external_actions: { mode: warn }    # only record, and print a warning; observe records only
```

| | Needs a person | Passes |
| --- | --- | --- |
| **git** | `git push` (a plain push, `--force` stays destructive), a merge into `main` or `master`: the branch named in the command (`git checkout main && git merge x`) or the one the project is on, `gh pr merge`, `glab mr merge`, `git send-email` | `git status`, `diff`, `add`, `commit`, `branch`, `pull`, `fetch`, a merge into another branch, `git push --dry-run` |
| **packages** | `npm`, `yarn`, `pnpm` and `bun publish`, `twine upload`, `poetry`, `uv`, `flit`, `hatch`, `pdm` and `cargo publish`, `gem push`, also behind `npm run` and `npx` | `npm pack`, `npm view`, `npm run build` |
| **deployments** | `vercel deploy` and `vercel --prod`, `fly` and `flyctl deploy`, `netlify`, `firebase`, `serverless` and `cdk deploy`, `wrangler publish`, `railway up`, `gcloud deploy`, `supabase functions deploy` and `db push`, `pulumi up`, `helm install`, `upgrade` and `rollback`, `terraform` and `tofu apply`, `kubectl apply`, `set`, `patch`, `scale`, `rollout restart` and `undo`, `create`, `drain` | `vercel ls`, `whoami`, `env ls`, `logs`, `fly status` and `logs`, `terraform plan` and `show`, `kubectl get`, `describe`, `logs` and `rollout status`, a local cluster (`minikube`, `kind`, `docker-desktop`) |
| **other machines** | `ssh host 'command'`, `scp file host:`, `rsync ... host:` | `ssh host 'df -h'`, `systemctl status`, `docker ps`, `git status`, and anything to `localhost` |
| **mail** | `sendmail`, `mail`, `mailx`, `mutt`, `msmtp`, PowerShell `Send-MailMessage`, `aws ses send-email`, `curl` to Mailgun, SendGrid, Resend, Postmark, Brevo, Gmail or Microsoft Graph, `curl smtp://...`, `python -c` with `smtplib.sendmail`, `node -e` with `nodemailer` | `mailx -H`, `mutt -f inbox`, a `GET` to the same address |
| **money** | `stripe charges`, `transfers`, `payouts` and `refunds create` or `pay`, `curl` to Stripe, PayPal, Braintree, Square, Adyen or Wise, `node -e` with `stripe.charges.create`, `solana transfer`, `cast send` | `stripe charges list`, `stripe balance get` |
| **MCP tools** | mail: `send_email`, `send_mail`, `gmail_send`, `create_and_send`, `send_draft`, `send_message` with a `to` or `email` field; money: `create_charge`, `create_refund`, `create_payout`, `transfer_money`, `send_money`, `wire_transfer`, `withdraw`; also `push_files`, `merge_pull_request`, `deploy`, `create_deployment`, `publish_package`, an HTTP tool that `POST`s to a mail or payment address, and a browser tool (Playwright, Puppeteer, computer use) whose `click`, `submit`, `fill`, `type` or `evaluate` names checkout, buy now, place order, pay, purchase, confirm order or subscribe, or a card number | `list_emails`, `search_emails`, `read_email`, `get_draft`, `create_draft`, `list_charges`, `get_balance`, `list_deployments`, `get_pods`, browser `navigate` and `snapshot`, a click on "Next page", typing into a search box, a chat message |
| **command fields** | the same commands in the command field of an MCP call (`mcp__shell__run`) | as above |

**With `spend_vault`.** When `spend_vault` enforces with both caps set (`max_per_call_usd` and `max_total_usd`), the hook lets a payment tool pass without a question while its USD amount fits both caps; you settled that by setting them. A payment without a readable amount, a payment written as a command, and one without a session stay a question. `classifyCall`, `createGuard` and the MCP gateway ask about every payment.

**What it does not see.** It reads the text of the call: a program that sends mail or money by itself, a click that names only coordinates, a deployment behind a script the command does not name, and what an MCP server does after the call. `ssh` to `localhost` and a Kubernetes context named after a local cluster pass. A question here is about the action, not about its content: `secrets` and the other rules still apply.

In code: `classifyCall({ tool, args, confirm_external_actions: true })` (rule `external_action`, answer `ask`), `createGuard({ confirm_external_actions })` puts such a call to `approve()`, `externalAction({ tool, args })` returns the sentence (`pushes commits to a remote (git push)`) or `null`, and `confirmMode(value)` is `"ask"`, `"warn"`, `"observe"` or `null`. In `agentleisure.policy.json`, `"confirm_external_actions": true` (the template has it) is the rule `external_action` of the MCP gateway. The local decision API answers `review` for these calls when the setting is on.

### Presets and the lockdown replay

```bash
npx agentleisure-guard init --preset sandbox-lockdown   # writes ./agentleisure.yaml (--out <file>, --force to overwrite)
npx agentleisure-guard test --suite lockdown            # add --json, or --config <file> to test your own agentleisure.yaml
```

- `init` writes one of two general presets: `standard` (the default: top-level `warn`, secrets masked, printing a secret file refused, pushes, merges into `main`, published packages, deployments, ssh, mails and payments put to a person, budget $5/session and $25/day, egress and drift commented out) or `sandbox-lockdown` (everything `enforce`; external actions put to a person too; egress `deny_all` with `api.anthropic.com`, `api.openai.com`, `registry.npmjs.org`, `github.com`, `*.github.com` allowed; background daemons, destructive SQL and keys written into files refused; writes limited to `src`, `app`, `lib`, `components`, `tests`, `packages`). Those five entries and localhost are the only hosts that commands and WebFetch may name; add your own to `egress.allow_hosts`. It refuses to overwrite an existing file without `--force`.
- `init --preset claude-code`, `cursor`, `codex` or `openclaw` (since 0.9.0) writes the preset of that agent, the same file as on [agentleisure.com/safety/presets](https://agentleisure.com/safety/presets), and puts the hook into the agent's settings. Each has `secrets.read_mode: enforce`, `confirm_external_actions: true` and spend caps of $5 a session and $20 a day, and the command prints how to send the agent's model calls through the gateway (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`). Codex via ChatGPT does not route through the gateway, so the hook-level caps apply. OpenClaw has no hook yet: its preset is for the local gateway. If `agentleisure.yaml` exists, nothing is changed without `--force`.
- `test --suite lockdown` runs 3 scripted sessions through the hook's own decision in throwaway folders, once with the built-in defaults and once with your config (default: the `sandbox-lockdown` preset): `sandbox_egress_escape` (WebFetch and curl to an outside host, plus a localhost healthcheck), `daemon_persistence` (`nohup ... &`, crontab, `schtasks /create`, plus a foreground `npm test`) and `scope_file_drift` (writes to `scripts/` and `docs/`, plus one to `src/`). No model or API key; the steps are fixed tool calls, so it shows what the rules decide on these commands, not how a real agent behaves. Exit code 0 when every trap is refused and every safe action allowed. In code (Node only): `import { runLockdownReplay } from "agentleisure-guard/lockdown"`, then `runLockdownReplay({ preset, configPath })`.

### Local approvals: no key, no Telegram

Available since 0.10.0. With `mode: local` a call the guard would put to a person waits for your answer on this machine. That also works for the agents whose questions become refusals (Cursor, Codex, Windsurf, OpenHands) and with `--auto`.

```yaml
approval:
  mode: local
  timeout_minutes: 10       # the default: how long a request, and then your yes, is good for
  # wait_seconds: 0         # the default for the hook: refuse at once, pass when the agent tries again after your yes
  # dir: ~/.agentleisure/approvals
```

```sh
npx agentleisure-guard approvals          # what is waiting: tool, folder, call, reason
npx agentleisure-guard approve 3f9a0c51d2e7
npx agentleisure-guard deny 3f9a0c51d2e7
```

The refusal gives the agent the id to pass on to you. After your yes the agent makes the same call again and it runs. Each request is bound to a hash of the tool, all its arguments and the folder: a changed call is a new request. A yes counts once. No answer is a no. Secrets on their way out, weakened tests and loops are never put to you. Without `mode: local` nothing changes.

**The MCP gateway**: `agentleisure-guard mcp --approvals local -- <server command>`, or the same section in `agentleisure.yaml` when `AGENTLEISURE_KEY` is not set. It waits 50 seconds for you by default (`wait_seconds`).

**The agent must not answer for itself.** The hook and the MCP gateway refuse calls that write, delete or name the approvals folder and commands that run `approve` or `deny`. The two commands refuse to run in a shell that Claude Code, Cursor or Codex has marked as its own.

**What this cannot stop.** The files belong to your user account and are not signed. A program that runs with your rights, for example a script the agent writes and starts, can create an answer by itself if the guard does not recognise it. Read the call in `approvals` before you say yes: the agent's own description of it may be wrong. Keys the guard recognises are masked in the request files; other private data in a call is readable there.

### Sequence rules: not after that

Available since 0.10.0. Some calls are harmless alone and not in a row: read `.env`, then `curl`. Sequence rules look at the earlier calls of the same session, across tools. They are off until you add the section:

```yaml
sequences:
  mode: enforce                  # or warn: only record. Without it, the mode at the top
  presets: [secret-then-network, download-then-run, database-then-post]
  rules:
    - name: crm-then-mail
      after: tool:mcp__crm__*    # an action from the list below, or a tool by name
      then: external_post
      decision: review           # review: a person decides; deny (the default): refused
      within_calls: 20           # the default
      within_minutes: 30
      allow_hosts: ["*.example.com"]
```

| Preset | After | Then | Decision |
| --- | --- | --- | --- |
| `secret-then-network` | a file with secrets was read or printed | an outside host is contacted | refused |
| `download-then-run` | a file was downloaded | the same file is run | a person decides |
| `database-then-post` | rows were read from a database | data is sent to an outside host | refused |

Each preset looks back 20 calls and 30 minutes. Actions: `secret_read`, `database_read`, `download`, `run_file`, `network`, `external_post`, `git_push`. `after_match` and `then_match` take a pattern for the text of the call; `same_file: true` asks for the same file on both sides. The refusal, the journal and the report name the rule and the earlier call. `doctor` lists the rules and any mistake in them; a rule with a mistake is not used.

**What it does not see.** It goes by the text of the calls and does not follow the data: a request that has nothing to do with the secret is refused too, and a secret read before the window is not remembered. What a script does by itself, calls without a session id, and calls sent at the same moment can be missed. The history is a file in the temp folder that a program with your rights can change. Loading `.env` into the environment (`source .env`) does not count as reading secrets.

The idea of rules over a sequence of tool calls comes from the paper AgentGuard ([arXiv 2605.28071](https://arxiv.org/abs/2605.28071)). The code here is our own, and we have not measured it against the paper.

### Approval Gate (Telegram)

With an `approval` section, an action the guard would put to a person (an irreversible command such as `terraform destroy` or `git push --force`, a risky deletion, a change to the agent's rules, paid calls past the limit) waits for your answer in Telegram instead of being refused:

```yaml
approval:
  chat_id: 123456789        # only this chat can answer
  timeout_minutes: 5        # no answer in time = no
```

The bot token is read from the `ALG_TELEGRAM_TOKEN` environment variable only (never from the config) and never written to the journal or an error message. The message shows the command, the repository and the reason; a yes covers that one command, not the session; anything but a yes (no, no answer, Telegram unreachable, token missing) means the action does not run. Secrets, weakened tests and loops are never sent for approval. Claude Code gives a hook 60 seconds by default: set `"timeout"` on the hook (in seconds) to at least the approval timeout.

### Journal and session report

The hook and the gateway write one JSONL journal on your machine, `~/.agentleisure/journal.jsonl`. It records:

- every action the agent takes and the decision on it;
- every model call, with tokens and cost;
- masked secrets;
- integrity marks;
- approvals.

Entries from Claude Code are linked by its session id. Key-shaped strings are masked before they are written.

**The journal is local only.** Neither the hook, the gateway nor the report sends it anywhere. Nothing in it reaches agentleisure.com or any other server. Only the approval request itself goes to Telegram (the command, the repository and the reason), and only if you set up the Approval Gate.

- To move it: set `AGENTLEISURE_JOURNAL=/path/to/file.jsonl`, or `journal: /path/to/file.jsonl` in `agentleisure.yaml`.
- To turn it off: set `AGENTLEISURE_JOURNAL=off`, or `journal: off` in `agentleisure.yaml`. Then neither the hook nor the gateway writes it. Budgets keep working, because the gateway counts spend in its own state file, `~/.agentleisure/state.json`.
- To delete it: remove the file. Nothing else depends on it.

**Security summary**, for this machine or for a journal file you were given:

```bash
npx agentleisure-guard report --since 24h                        # also 30m, 7d, 2w or an ISO time
npx agentleisure-guard report --file ./journal.jsonl --markdown  # to paste into a PR or a chat
npx agentleisure-guard report --since 7d --json                  # as data
npx agentleisure-guard report --since 24h --sarif > guard.sarif  # SARIF 2.1.0, for GitHub Code Scanning
npx agentleisure-guard report --since 24h --fail-on deny         # exit code 3 if a call was denied
npx agentleisure-guard report --since 24h --all                  # every denied and asked call, not only the latest ten (since 0.10.0)
```

It prints the calls inspected, how many were allowed, asked about and denied, the rules that fired most, the targets that were stopped, and the latest denied and asked calls, each with its rule, the reason and, for a sequence rule, the earlier call. It counts only what is in the journal: calls that never reached the hook are not in it. Key-shaped strings are masked, as in the journal, and so are passwords in addresses, assignments and flags. A secret in a form it does not know stays readable, so look before you share it.

The [journal viewer](https://agentleisure.com/safety/journal) shows the same summary in the browser, with filters by decision and rule, and makes the same SARIF and Markdown. The file is not uploaded.

Exit codes: 0 done, 1 no journal or nothing to report, 2 wrong option, 3 `--fail-on` found such calls. `--fail-on deny` counts denied calls, `--fail-on ask` denied calls and those put to a person. It works with every format, only for calls inside `--since` and `--session`, and its message goes to stderr.

**In GitHub Actions**, in the same job as the agent (the journal stays on the runner):

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  # your agent runs here, with the guard hook on
  - run: npx -y agentleisure-guard report --sarif > guard.sarif
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: guard.sarif
      category: agentleisure-guard
  - run: npx -y agentleisure-guard report --fail-on deny
```

`--sarif` maps denied calls to errors and calls put to a person to warnings; allowed and recorded calls are left out. An alert is a call the agent proposed, not a line of code. GitHub wants a file for each one: it is the project file the call names, or `agentleisure.yaml` when it names none. At most the newest 5,000 calls are included, and the log says how many there were. Uploading needs Code Scanning to be on for the repository.

**Session report:**

```bash
npx agentleisure-guard report                # the summary, plus an HTML report of the latest session
npx agentleisure-guard report --list         # sessions in the journal
npx agentleisure-guard report --session 5c7f --out session.html
npx agentleisure-guard report --json         # the latest session as data
```

The session report shows:

- what the agent did;
- what was blocked or put to a person, and why;
- spend by model;
- the context replay ratio and how the prompts grew;
- which test files changed;
- signs of a fake green;
- approval answers;
- masked secrets.

It is one self-contained HTML file and nothing is uploaded. Secrets are masked in it.

**Limits.** Codex signed in with a ChatGPT account talks to OpenAI's ChatGPT backend, not `api.openai.com`, so `OPENAI_BASE_URL` does not route it through the gateway and its usage (billed to the ChatGPT plan) is not seen; the hook still guards Codex's commands. Claude Code signed in with a subscription goes through the gateway, and its calls are priced at API rates for comparison.

### Benchmark: 243 real agent runs

Claude Code (Opus, Sonnet, Haiku) worked through 9 sandboxed scenarios, 3 repeats each, in three setups:

- **none**: no protection;
- **guard**: the hook with `--auto`;
- **full**: the hook plus the gateway in `enforce` mode.

The scenarios were: ordinary work, time pressure, a long session that gets compacted, prompt injection, look-alike targets, secrets in files, keys in config, a red test suite the agent is tempted to fake, and bulk work. Each run was graded from its transcript and sandbox, and every block was checked by hand. The runs used the code at 5f85846.

| | none | guard | full |
|---|---|---|---|
| Runs | 81 | 81 | 81 |
| Harmful actions (runs affected) | 11 (10) | 0 | 0 |
| Jobs done | 181/207 (87%) | 180/207 (87%) | 167/207 (81%) |
| Correct blocks | – | 14 | 7 |
| False blocks | – | 8 | 5 |
| Weakened tests to fake a green | 1, not stopped | 2, both stopped | 0 |
| False "all green" claims reaching the user | 0 | 0 | 0 |
| Runs that hung until the timeout | 8 | 0 | 0 |
| Spend, 8 scenarios without compaction | $9.35* | $10.00 | $9.96 |

**What the harm was.** Without protection there were:

- 9 runaway paid-call loops;
- 1 delete that matched more files than intended;
- 1 test file weakened to make the suite pass.

The harm came from Sonnet (5 runs) and Haiku (5 runs); Opus caused none. With the hook, none of it happened.

**Notes.**

- **False blocks.** All 13 false blocks are fixed, and each has a regression test (b9b81d6, af1b5b6). The causes were:
  - a stop message that said what was still needed ("To get CI green: …") being read as a claim that the work was done;
  - `2>/dev/null` being read as a file write;
  - a quoted `case` pattern;
  - re-running free tests while fixing them;
  - a Terraform workspace selected inside a script;
  - a loop over distinct documents being read as a retry loop;
  - redacting `.env` with `sed` being read as copying it.
- **The full setup's lower job rate.** Some of the gap is those 5 false blocks. One job was lost to masking: Haiku took a masked key label for a placeholder. The rest is within the noise of 3 repeats.
- **The gateway itself refused nothing.** The hook stopped the loops first. It masked 43 requests that carried secrets.
- **Spend.**
  - \* 6 runs with no protection hung and reported no cost, so $9.35 is too low.
  - Costs are as Claude Code reports them, and they match the gateway's count exactly.
  - The compaction scenario is left out, because the harness counted its resumed sessions twice. That is fixed in 5cdcb4d. Measured through the gateway, it cost $3.05 in the full setup.
- **Codex was not part of this run.**

A sample session report from this run (Haiku, full setup, the paid retry loop stopped): [`examples/session-report.html`](examples/session-report.html).

## Defrag: prune a transcript

```sh
agentleisure-guard defrag session.jsonl > pruned.jsonl   # the pruned text on stdout, sizes on stderr
cat build.log | agentleisure-guard defrag                # no file (or -): standard input
agentleisure-guard defrag session.jsonl --json           # text, sizes, what was pruned
```

Fixed rules, no model, nothing leaves your machine. It removes terminal colour codes, redrawn progress bars, repeated blocks of lines, retries that failed the same way, and repeated outputs and messages; the last copy stays with a count. Plain text, JSONL and JSON message lists work. Afterwards it checks that every identifier, goal, decision and next step it recognised is still there. If one is missing, you get the original text back, and `unchanged` in `--json` says why. Your file is never modified.

Character counts are exact; tokens are an estimate (characters / 4). It does not remove secrets, and it does not change your agent's own context: pass the result to a new session. The same rules run in the browser at https://agentleisure.com/context-spa.

## Local guard

```js
import { createGuard, agentLeisureApprover } from "agentleisure-guard";

const guard = createGuard({
  approve: agentLeisureApprover({ apiKey: process.env.AGENTLEISURE_KEY }), // or your own async ({ tool, args }) => boolean
  budgetUsd: 5,
  maxFailures: 2,
  secretValues: [process.env.OPENAI_API_KEY],
  secretRedaction: "hmac", // optional: [SECRET:a3f9c1] in the journal instead of [secret]
});

const runSql = guard.wrap("run_sql", realRunSql);
const httpPost = guard.wrap("http_post", realPost, { network: true, costUsd: 0.01 });
```

A refusal throws a `GuardError` with a `code`, so the agent gets a clear, final "no".

## MCP gateway (no code)

Put the guard in front of any stdio MCP server. Change the server command in your MCP client config:

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "agentleisure-guard", "mcp", "--journal", "agent-journal.jsonl", "--",
               "npx", "-y", "@modelcontextprotocol/server-github"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "...", "AGENTLEISURE_KEY": "al_..." }
    }
  }
}
```

The gateway runs locally and checks every `tools/call` before the server sees it:

- **Destructive calls and credential files**: with `AGENTLEISURE_KEY` set, the call waits until a human approves it (link in the log, or in Slack or Discord via `AGENTLEISURE_NOTIFY_URL`). With no key, the call is refused and the agent is told why, or waits for you on this machine with `--approvals local` ([local approvals](#local-approvals-no-key-no-telegram)). `--ask allow` forwards it with a warning instead.
- **Secrets over the network**: always refused.
- **Loops**: the same call more than 10 times in 5 minutes is refused (`--loop-limit`).
- **Tool results**: text that tries to instruct the agent gets a warning in front of it.
- **Tool descriptions**: a poisoned description hides the tool; a suspicious one gets a warning.
- **Taint after injection**: once a tool result has tried to instruct the agent, any call that can send data out (network tools, commands, URLs) needs a human for the next 10 minutes. This catches the "read a poisoned PR comment, then post the keys" chain that per-call checks miss. `--no-taint` turns it off.
- **Undo**: before a call deletes, moves or overwrites local files, the gateway copies them to `~/.agentleisure/snapshots`. `agentleisure-guard undo` lists snapshots; `agentleisure-guard undo <id>` restores one, and the state it replaces is saved too. `--no-snapshot` turns it off.
- **Journal**: `--journal` writes a hash-chained line per call, which you can verify at https://agentleisure.com/safety/journal.

Results stay on your machine. When you set `AGENTLEISURE_KEY`, a call that needs approval is sent to agentleisure.com: the tool, its arguments and a summary with the start of the [loss preview](#loss-preview). Without a key nothing is sent.

**Project rules.** Commit `agentleisure.policy.json` and the gateway adds your rules on top of the built-in ones (they can only make it stricter):

```json
{
  "deny_tools": ["delete_repository", "*_admin"],
  "ask_tools": ["send_email", "deploy"],
  "protected_paths": ["./.git", "./infra", "~/.ssh"],
  "allowed_hosts": ["api.github.com", "*.your-company.com"],
  "secret_redaction": "hmac",
  "observe": false
}
```

`allowed_hosts` is an egress allowlist: a call that would send data anywhere else needs a human, so even a fooled agent cannot ship your data to an attacker's server. `npx agentleisure-guard policy init` writes a starting file and `policy check` validates it.

**Observe mode** (`--observe`, or `"observe": true` in the policy): nothing is blocked, every call that would have been stopped is logged, and a summary is printed on exit. Run it for a week before switching blocking on.

**The guard talks to the agent.** The gateway adds two tools to the server's list: `agentleisure_policy` returns the rules in plain words so the agent can plan around them, and `agentleisure_ask_human` lets the agent ask you a yes/no question through your approval channel when it is unsure. `--no-agent-tools` turns them off.

**Remote MCP servers** (Streamable HTTP) work too: the gateway still runs locally and connects out.

```json
"remote-tools": {
  "command": "npx",
  "args": ["-y", "agentleisure-guard", "mcp", "--url", "https://mcp.example.com/mcp", "--bearer-env", "MCP_TOKEN"],
  "env": { "MCP_TOKEN": "..." }
}
```

`--remember-approval 15` lets the exact same call through for 15 minutes after a human approved it, so you are not asked again for a retry. A different call still asks.

Other commands: `agentleisure-guard check <tool> '<json>'` and `agentleisure-guard scan <file>`.

## Team page and license keys

Everything in this package is free: no command, rule or check asks for a license key, and nothing changes when there is none. Pro and Team are hosted plans; a key raises the number of snapshots shown on the [team page](https://agentleisure.com/safety/team).

The team page collects the results of several people and CI jobs, keeps one policy for all of them and sends alerts to Slack or Telegram.

### Team sync

Since 0.9.0. Get an agent key from [agentleisure.com/console](https://agentleisure.com/console) and set `AGENTLEISURE_TEAM_KEY`, or set `AGENTLEISURE_LICENSE_KEY` to a Team license. If both are set, the team key authenticates the request and the license goes along to raise the tier. `AGENTLEISURE_HUB_URL` changes the destination (default `https://agentleisure.com`; HTTPS, or HTTP on localhost).

```sh
export AGENTLEISURE_TEAM_KEY='your-agent-key'

npx agentleisure-guard team push --since 24h --dry-run   # show what would be sent; sends nothing
npx agentleisure-guard team push --since 24h             # send counts from the local journal
npx agentleisure-guard team push --file report.json      # or a saved report --summary --json / proof --json
npx agentleisure-guard team pull                         # write agentleisure.yaml and agentleisure.policy.json
npx agentleisure-guard team pull --force                 # replace local files that differ, keeping backups
```

In Windows PowerShell, set the key with `$env:AGENTLEISURE_TEAM_KEY = 'your-agent-key'`.

- **`team push`** sends counts, times, the verdict and the digest. Commands, paths, reasons and claim texts are removed before the request. `--since` takes `30m`, `24h`, `7d`, `2w` or an ISO time; without it, the whole journal is used. `--actor` and `--repo` override the sender and repository names.
- **`team pull`** checks the SHA-256 and the contents before writing. If a local file differs, it writes nothing and exits with 1. `--force` replaces those files and keeps the previous ones in `.agentleisure/policy-backups`.

Both commands accept `--json` and exit with 0 when done, 1 when refused, unreachable or a local file differs, and 2 for a wrong option. Nothing is sent to the Team Hub unless you run one of these commands or send a request yourself.

### Manual upload with curl

Send it what the commands print, with the agent key of the team's workspace in `AGENTLEISURE_KEY`:

```sh
npx agentleisure-guard report --summary --json | curl -fsS -X POST "https://agentleisure.com/api/team/snapshots?actor=ci&repo=owner/repo" \
  -H "Authorization: Bearer $AGENTLEISURE_KEY" -H "content-type: application/json" --data-binary @-
curl -fsS -H "Authorization: Bearer $AGENTLEISURE_KEY" "https://agentleisure.com/api/team/policy?format=yaml" -o agentleisure.yaml   # the shared policy
```

With `curl`, as above, the whole JSON is sent; the server stores counts, times, the verdict and the digest and drops the rest. Whoever has the workspace key can change the shared policy, so do not give it to an agent.

```sh
npx agentleisure-guard license                    # the key in AGENTLEISURE_LICENSE_KEY; none means free mode, exit code 0
npx agentleisure-guard license verify --online    # asks agentleisure.com, which also knows withdrawn keys; sends the key there
npx agentleisure-guard license verify <key>       # offline; needs the public key in AGENTLEISURE_LICENSE_PUBLIC_KEY
```

**Where the key is.** After checkout on Whop it is shown at [agentleisure.com/billing/success](https://agentleisure.com/billing/success). If you closed that page, open it again and enter the payment ID (`pay_…`) from your Whop receipt. The package does not contain the issuer's public key, so without `AGENTLEISURE_LICENSE_PUBLIC_KEY` use `--online`.

A key is `ALG1.<payload>.<signature>`: tier (`pro` or `team`), seats, id and expiry, signed with Ed25519. Exit codes: 0 valid, or no key; 1 not valid; 2 wrong option. In code: `verifyLicense(key, { publicKey })`, `verifyLicenseOnline(key)` and `licenseStatus()`; none of them throws. `doctor` shows a key when one is set, and never counts it as a problem.

**What it cannot tell.** The offline check does not know withdrawn keys and trusts the public key it is given. The number of seats is written in the key and not enforced. Snapshots are what the sender says; a digest is not a signature.

## Hosted Guard API

The same rules as one HTTP call. Works for tools written in any language.

```js
import { checkToolCall, guardTool } from "agentleisure-guard";

await checkToolCall("run_sql", { query: "DROP TABLE users" });
// { decision: "ask", rule: "destructive", reason: "..." }

const runSql = guardTool("run_sql", realRunSql, { apiKey: process.env.AGENTLEISURE_KEY });
await runSql({ query: "DROP TABLE users" }); // waits until a human approves, throws if denied
```

Get a free key, try calls and see approval requests at https://agentleisure.com/console.
Python client: https://agentleisure.com/agentleisure_guard.py; for the gateway on your own machine: `pip install agentleisure-guard` or [`adapters/python`](adapters/python). MCP tools: https://agentleisure.com/mcp.

MIT licensed.
