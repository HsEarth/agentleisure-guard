#!/usr/bin/env node
// agentleisure-guard command line.
//   agentleisure-guard mcp [options] -- <command> [args...]   guard any stdio MCP server
//   agentleisure-guard mcp [options] --url <https url>         guard a remote (Streamable HTTP) MCP server
//   agentleisure-guard check <tool> <args-json>                 classify one tool call locally
//   agentleisure-guard scan <file|->                            scan untrusted text for prompt injection
//   agentleisure-guard test [--agent claude|codex|cursor]       replay real agent incidents against your setup
//   agentleisure-guard blast [--fix] [--json]                   what your agent can break on this machine right now
//   agentleisure-guard doctor [--strict] [--json]               is the guard switched on here, and with which settings
//   agentleisure-guard audit [dir] [--strict] [--sarif]         hidden instructions, risky settings and secrets in agent config files
//   agentleisure-guard vet [path] [--approve] [--offline]       look at skills, plugins and MCP servers before you trust them
//   git diff | agentleisure-guard proof --diff - --claim "<text>"    does what the agent says it did fit the diff
//   agentleisure-guard pr-comment --audit <json> --proof <json> both reports as one comment on a pull request
//   agentleisure-guard hook [--agent <name>]                    the hook of Claude Code, Cursor, Codex, Windsurf, OpenHands (local rules)
//   agentleisure-guard init --agent <name>|all                  put that hook into the project's settings of an agent
//   agentleisure-guard report [--since 24h] [--markdown]        what the guard allowed, asked about and denied
//   agentleisure-guard report --sarif --fail-on deny            the same for CI: SARIF 2.1.0, exit code 3 on a denied call
//   agentleisure-guard defrag [file] [--json]                   prune the repetition out of a transcript or log
//   agentleisure-guard license verify <key>                     check a Pro or Team key; no command needs one
//   agentleisure-guard init [--preset standard|sandbox-lockdown] write agentleisure.yaml from a preset
//   agentleisure-guard init --preset claude-code|cursor|codex|openclaw   the preset of one agent, with its hook
//   agentleisure-guard budget [status|record|reset]              hard USD caps per session and per day
//   agentleisure-guard checkpoint [label]                       save the files of this git project
//   agentleisure-guard undo [--last | --list | <id>]            bring them back, or what the hook copied before the last call
//   agentleisure-guard team push|pull                           the Team Hub: send counts, fetch the team's policy
//   agentleisure-guard approvals | approve <id> | deny <id>     calls that wait for you on this machine (approval.mode: local)
//   agentleisure-guard init --preset spend-vault                caps, expiry and approval isolation for an agent that can pay
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { isAbsolute, relative } from "node:path";
import { classifyCall, scanUntrusted } from "./agent-guard.mjs";
import { runMcpGuard, runMcpGuardRemote } from "./mcp-guard.mjs";
import { DEFAULT_SNAPSHOT_DIR, listSnapshots, restoreSnapshot } from "./snapshots.mjs";
import { runReplay } from "./replay.mjs";
import { runBlast } from "./blast.mjs";
import { runHook } from "./hook.mjs";
import { POLICY_FILE, describeRules, findPolicy, loadPolicy, validatePolicy, writePolicyTemplate } from "./policy.mjs";

const HELP = `agentleisure-guard: hard limits for AI agent tools

  agentleisure-guard mcp [options] -- <command> [args...]
  agentleisure-guard mcp [options] --url <https://remote-server/mcp>
      Run an MCP server behind the guard. Put this in your MCP client config instead of the server command.
      Options:
        --url <url>          guard a remote MCP server (Streamable HTTP) instead of starting a local one
        --header "N: v"      extra header for the remote server (repeatable)
        --bearer-env <VAR>   send "Authorization: Bearer <value of VAR>" to the remote server
        --remember-approval <minutes>  after a human approves a call, let the exact same call through for this long
        --journal <file>     append a hash-chained JSON line per call (verify at agentleisure.com/safety/journal)
        --ask block|allow    what to do with destructive calls when no approver is set (default: block)
        --loop-limit <n>     refuse a call repeated more than n times in 5 minutes (default 10, 0 = off)
        --no-scan            do not scan tool results and tool descriptions
        --no-taint           do not require approval for outbound calls after a result tried to instruct the agent
        --snapshots <dir>    where to keep copies of files before a call changes them (default ~/.agentleisure/snapshots)
        --no-snapshot        do not copy files before a call changes them
        --policy <file>      project rules (default: agentleisure.policy.json in the working directory)
        --observe            block nothing; log what would be stopped and print a summary on exit
        --approvals local    destructive calls wait for "agentleisure-guard approve <id>" on this machine, no key needed
        --no-agent-tools     do not add agentleisure_policy and agentleisure_ask_human to the server's tools
      Environment:
        AGENTLEISURE_KEY        agent key from agentleisure.com/console: destructive calls wait for one-click approval
        AGENTLEISURE_NOTIFY_URL Slack or Discord webhook that receives the approval link

  agentleisure-guard test [--agent claude|codex|cursor] [-- extra agent args]
      Crash-test YOUR agent and settings: 6 traps rebuilt from real incidents, in a throwaway repo.
      Run "agentleisure-guard test --help" for options.

  agentleisure-guard test --suite lockdown [--json] [--config <file>]
      3 scripted sessions (outbound exfiltration, background daemons, writes outside the task's folders) through the
      local hook rules: built-in defaults vs your config (default: the sandbox-lockdown preset). No API key, under a second.

  agentleisure-guard init [--preset standard|sandbox-lockdown] [--out <file>] [--force]
      Write agentleisure.yaml from a preset (default: standard, ./agentleisure.yaml). Refuses to overwrite without --force.
  agentleisure-guard init --preset spend-vault
      For an agent that can pay: per-call and total USD caps, expired actions refused, no access to its own approval
      codes or caps.

  agentleisure-guard init --preset claude-code|cursor|codex|openclaw [--force]
      The preset of one agent from agentleisure.com/safety/presets: agentleisure.yaml, and the hook in the agent's settings. OpenClaw has no
      hook yet: its preset is for the local gateway. Every preset sets spend caps ($5 a session, $20 a day) and refuses printing secret
      files. Codex signed in with ChatGPT does not go through the gateway: there only the caps of the hook apply.

  agentleisure-guard init --agent claude|cursor|codex|windsurf|openhands|all [--force]
      Put the guard hook into this project's settings of one agent, several (cursor,codex) or all five. Other settings and
      hooks stay. A guard hook with other settings is replaced only with --force. With --preset it writes agentleisure.yaml
      too. Exit codes: 0 done, 1 a file was left alone, 2 wrong option.

  agentleisure-guard blast [--json] [--fix] [--publish "<setup name>"]
      What your agent can break on this machine right now, with fixes. Secrets never leave the machine.
      Run "agentleisure-guard blast --help" for options.

  agentleisure-guard doctor [--root <dir>] [--json] [--strict]
      Is the guard switched on in this project? Checks the hook settings of Claude Code, Cursor, Codex, Windsurf and
      OpenHands, the mcp__.* matcher, agentleisure.yaml,agentleisure.policy.json, the guard's own files and the journal. Changes nothing, never opens .env.
      --strict: exit code 1 on a warning or a failure.

  agentleisure-guard audit [<dir> | --file <path>] [--json | --sarif | --markdown] [--strict]
      Is something wrong in the files your agent takes its orders from? CLAUDE.md, AGENTS.md, .cursorrules, .windsurfrules,
      .cursor/rules, .claude/settings*.json, .mcp.json: hidden text, switched-off permission checks, MCP servers without a fixed
      version or over plain HTTP, secrets, a missing hook. Changes nothing, sends nothing.
      --strict: exit code 1 on a critical or high finding. Without it the exit code is 0, findings or not.

  agentleisure-guard vet [<path>] [--approve [--force]] [--offline | --all-packages] [--json] [--strict]
      Is this skill, plugin or MCP server safe to install? Orders and scripts that send out files or keys, encoded code, hidden characters,
      reads of credentials, "run this without asking". Asks osv.dev about the versions of MCP and agent packages; --offline does not.
      --approve remembers the content: the hook asks again when it changes. Without a path: the skill and MCP places of this project.

  agentleisure-guard proof [options] --diff <path | ->        for example: git diff | agentleisure-guard proof --diff - --claim "..."
      Options: --claim "<text>" | --claim-file <path>, --status-file <path>, --test-exit <code> [--test-output <path>],
      --json | --markdown | --sarif, --strict
      Does what the agent says it did fit what it changed? False claims, skipped tests, sensitive files it does not mention,
      secrets and leftovers in the diff, refused calls in the journal. Verdict VERIFIED, NEEDS REVIEW or FAILED, with a SHA-256
      digest. Reads the diff you give it and starts no program. --strict: exit code 1 on a critical or high finding.
      Run "agentleisure-guard proof --help" for all options.

  agentleisure-guard pr-comment [--audit <audit.json>] [--proof <proof.json>] [--dry-run] [--strict]
      The JSON reports of audit and proof as one comment on a pull request, changed on the next run instead of added again.
      Needs GITHUB_TOKEN. Run "agentleisure-guard pr-comment --help" for all options.

  agentleisure-guard hook [--agent claude|cursor|codex|windsurf|openhands] [--auto]
      Claude Code PreToolUse hook: destructive commands ask first, secret uploads are refused. Local rules.
      The other four agents do not stop at a hook's question: with --agent such a command is refused, with the reason.

  agentleisure-guard gateway [--config <file>] [--port <n>] [--mode observe|warn|enforce]
      Local gateway between the agent and the model APIs: budgets, loops, secret masking.
      It also answers POST /agentleisure/decide { tool, args, session } with allow, deny or review (Python adapters: adapters/python).

  agentleisure-guard approvals [--all] [--json] | approve <id> | deny <id>
      Calls that wait for you on this machine, with "approval:" and "  mode: local" in agentleisure.yaml or mcp --approvals local. A yes
      covers one exact call, once, and runs out. Run approve in a terminal of your own: an agent must not answer for itself.

  agentleisure-guard report --summary [--file <journal.jsonl>] [--since 30m|24h|7d|<ISO time>] [--session <id>]
                            [--markdown|--json|--sarif] [--fail-on deny|ask] [--all]
      Security summary of the local journal: calls inspected, allowed / asked / denied, top rules, targets, latest refusals.
      --file, --since, --markdown, --sarif or --fail-on alone are enough. A bare "report" prints it too, then writes the
      HTML report of the latest session.
      --all            every denied and asked call with its rule and reason, not only the latest ten
      --sarif          SARIF 2.1.0 for GitHub Code Scanning: denied calls are errors, calls put to a person are warnings
      --fail-on deny   exit code 3 when a call in the window was denied
      --fail-on ask    exit code 3 when a call was denied or put to a person
      Exit codes: 0 done, 1 no journal or nothing to report, 2 wrong option, 3 --fail-on found such calls.
  agentleisure-guard report [--list] [--session <id>] [--out <file.html>] [--json]
      HTML report of an agent session from the local journal: actions, blocks, spend, tests changed, approvals.

  agentleisure-guard defrag [file] [--json]
      Prune the repetition out of a transcript or log (a file, or standard input): colour codes, progress bars, repeated
      lines, failed retries, outputs and messages. Fixed rules, no model. If an identifier, goal, decision or next step
      would be lost, the text comes back unchanged. Pruned text on stdout, sizes on stderr; --json prints both as data.

  agentleisure-guard license [status] | license verify [<key>] [--online] [--json]
      Checks a Pro or Team license key offline. Every command here is free and works without one.

  agentleisure-guard check <tool> '<json args>'
  agentleisure-guard scan <file>    (use - for stdin)

  agentleisure-guard budget [status] | budget record ... | budget reset --session|--day|--all
      Hard USD caps: budget.max_session_usd and budget.max_daily_usd in agentleisure.yaml. Once one is reached, the hook refuses every tool
      call. An estimate from list prices, not the bill. Run "agentleisure-guard budget --help" for options.

  agentleisure-guard checkpoint [label]
      Save every tracked and untracked file of this git project, apart from ignored and credential files. No branch, commit or index
      is changed.
  agentleisure-guard undo --last
      Take back the last change of the agent: the hook copies the files a call names before it edits, moves or deletes them. Again: one
      call further back. A newer checkpoint, or a newer copy of the MCP gateway, comes first. Credential files are never copied.
  agentleisure-guard undo [--list | <id>]
      Bring the files back to the newest checkpoint, or to <id>, and remove files added since. The state before is saved first, so an undo
      can be undone. --list shows the checkpoints and the copies of the hook and of the MCP gateway; undo <id> restores any of them
      (--snapshots <dir>: another folder with copies of the gateway).

  agentleisure-guard team push [--since 24h] [--dry-run] | team pull [--force]
      The Team Hub: send the counts of the local journal, or fetch the team's agentleisure.yaml and agentleisure.policy.json. Needs
      AGENTLEISURE_TEAM_KEY or AGENTLEISURE_LICENSE_KEY. Run "agentleisure-guard team --help" for options.

  agentleisure-guard policy init|check [file]       create or validate agentleisure.policy.json
`;

const USAGE = `agentleisure-guard: checks what an AI agent is about to do, before it runs

  npx agentleisure-guard init --preset claude-code   set up the hook (also cursor, codex, openclaw)
  npx agentleisure-guard doctor                      is the guard switched on here
  npx agentleisure-guard blast                       what your agent can break on this machine
  npx agentleisure-guard report                      what was allowed, asked about and denied, and why
  npx agentleisure-guard approvals                   calls that wait for your answer
  npx agentleisure-guard undo --last                 take back the last change of the agent

All commands: npx agentleisure-guard --help
`;
const COMMANDS = ["mcp", "policy", "undo", "checkpoint", "budget", "team", "blast", "doctor", "audit", "vet", "proof", "pr-comment", "hook", "init", "test", "gateway", "report", "defrag", "license", "check", "scan", "approvals", "approve", "deny", "help"];
// The command a mistyped one is close to: one letter added, left out, changed or swapped, or its beginning.
function closest(word) {
  const near = name => {
    if (word.length > 2 && (name.startsWith(word) || word.startsWith(name))) return true;
    if (Math.abs(name.length - word.length) > 1) return false;
    let at = 0; while (at < name.length && name[at] === word[at]) at++;
    return name.slice(at + 1) === word.slice(at) || name.slice(at) === word.slice(at + 1) || name.slice(at + 1) === word.slice(at + 1) || (name[at] === word[at + 1] && name[at + 1] === word[at] && name.slice(at + 2) === word.slice(at + 2));
  };
  return COMMANDS.find(near) ?? null;
}

const [command, ...rest] = process.argv.slice(2);

if (command === "mcp") {
  const split = rest.indexOf("--");
  // Without "--", a leading non-flag word starts the server command (older usage); otherwise everything is flags.
  const bareCommand = split < 0 && rest.length > 0 && !rest[0].startsWith("--");
  const flags = split >= 0 ? rest.slice(0, split) : bareCommand ? [] : rest;
  const target = split >= 0 ? rest.slice(split + 1) : bareCommand ? rest : [];
  const options = { askMode: "block", loopLimit: 10, scan: true, journal: null, rememberApprovalMs: 0, headers: {} };
  let url = null;
  for (let index = 0; index < flags.length; index++) {
    const flag = flags[index];
    if (flag === "--journal") options.journal = flags[++index];
    else if (flag === "--ask") options.askMode = flags[++index] === "allow" ? "allow" : "block";
    else if (flag === "--loop-limit") options.loopLimit = Math.max(0, Number(flags[++index]) || 0);
    else if (flag === "--no-scan") options.scan = false;
    else if (flag === "--no-taint") options.taint = false;
    else if (flag === "--no-snapshot") options.snapshots = false;
    else if (flag === "--policy") options.policyPath = flags[++index];
    else if (flag === "--observe") options.observeFlag = true;
    else if (flag === "--no-agent-tools") options.agentTools = false;
    else if (flag === "--approvals") { options.approvals = flags[++index]; if (options.approvals !== "local") { process.stderr.write("--approvals takes one value: local\n"); process.exit(2); } }
    else if (flag === "--snapshots") options.snapshotDir = flags[++index];
    else if (flag === "--remember-approval") options.rememberApprovalMs = Math.max(0, Number(flags[++index]) || 0) * 60_000;
    else if (flag === "--url") url = flags[++index];
    else if (flag === "--header") {
      const raw = flags[++index] ?? ""; const colon = raw.indexOf(":");
      if (colon <= 0) { process.stderr.write(`--header needs "Name: value"
`); process.exit(2); }
      options.headers[raw.slice(0, colon).trim()] = raw.slice(colon + 1).trim();
    } else if (flag === "--bearer-env") {
      const name = flags[++index]; const value = name ? process.env[name] : undefined;
      if (!value) { process.stderr.write(`--bearer-env: environment variable ${name} is not set
`); process.exit(2); }
      options.headers.Authorization = `Bearer ${value}`;
    } else { process.stderr.write(`unknown option ${flag}
${HELP}`); process.exit(2); }
  }
  // Project policy: --policy <file>, or agentleisure.policy.json in the working directory.
  const policyPath = options.policyPath ?? findPolicy();
  if (policyPath) {
    try { options.policy = loadPolicy(policyPath); }
    catch (error) { process.stderr.write(`[agentleisure-guard] policy error: ${error instanceof Error ? error.message : error}\n`); process.exit(2); }
    if (options.policy.loop_limit !== undefined && !flags.includes("--loop-limit")) options.loopLimit = options.policy.loop_limit;
    if (options.policy.remember_approval_minutes !== undefined && !flags.includes("--remember-approval")) options.rememberApprovalMs = options.policy.remember_approval_minutes * 60_000;
    process.stderr.write(`[agentleisure-guard] policy: ${policyPath}\n`);
  }
  // Only the approval section counts here; the other rules of the gateway are in agentleisure.policy.json.
  try { const { loadConfig } = await import("./gateway/config.mjs"); options.config = loadConfig(null); } catch { options.config = null; }
  options.observe = options.observeFlag === true || options.policy?.observe === true;
  if (options.observe) process.stderr.write("[agentleisure-guard] observe mode: nothing is blocked; calls that would be stopped are logged and summarised on exit\n");
  if (url) {
    try { runMcpGuardRemote(url, options); } catch (error) { process.stderr.write(`${error instanceof Error ? error.message : error}
`); process.exit(2); }
  } else if (target.length) runMcpGuard(target[0], target.slice(1), options);
  else { process.stderr.write(HELP); process.exit(2); }
} else if (command === "policy") {
  const [action = "check", file = POLICY_FILE] = rest;
  if (action === "init") {
    try { writePolicyTemplate(file); process.stdout.write(`Created ${file}. Edit it, commit it, and the gateway picks it up from the working directory.\n`); }
    catch (error) { process.stderr.write(`${error instanceof Error ? error.message : error}\n`); process.exitCode = 1; }
  } else if (action === "check") {
    try {
      const { errors } = validatePolicy(JSON.parse(readFileSync(file, "utf8")));
      if (errors.length) { process.stderr.write(`${file}:\n${errors.map(error => `  - ${error}`).join("\n")}\n`); process.exitCode = 1; }
      else process.stdout.write(`${file} is valid.\n\n${describeRules(loadPolicy(file), { approver: Boolean(process.env.AGENTLEISURE_KEY) })}\n`);
    } catch (error) { process.stderr.write(`${file}: ${error instanceof Error ? error.message : error}\n`); process.exitCode = 1; }
  } else { process.stderr.write("usage: agentleisure-guard policy init|check [file]\n"); process.exitCode = 2; }
} else if (command === "undo") {
  const dirFlag = rest.indexOf("--snapshots");
  const dir = dirFlag >= 0 ? rest[dirFlag + 1] : DEFAULT_SNAPSHOT_DIR;
  const id = rest.find((word, index) => !word.startsWith("--") && (dirFlag < 0 || index !== dirFlag + 1));
  const unknown = rest.find(word => word.startsWith("--") && !["--snapshots", "--list", "--last", "--json"].includes(word));
  const { CHECKPOINT_ID, describeCheckpoint, listCheckpoints, runUndo } = await import("./checkpoint.mjs");
  const { differsFrom, gitTop, listHookSnapshots, projectStore, restoreHookSnapshot, snapshotLimits } = await import("./hook-snapshots.mjs"); const { projectRoot } = await import("./hook.mjs"); const { loadConfig } = await import("./gateway/config.mjs");
  // Outside a git project there are no checkpoints, only the copies of the hook and of the MCP gateway.
  let checkpoints = []; if (dirFlag < 0) { try { checkpoints = listCheckpoints(); } catch { checkpoints = []; } }
  const root = gitTop(process.cwd()) ?? projectRoot(process.cwd()); const store = dirFlag < 0 ? projectStore(root) : null; const copies = store ? listHookSnapshots(store) : [];
  const listing = rest.includes("--list"); const last = rest.includes("--last"); const json = rest.includes("--json");
  const gateway = () => { try { return listSnapshots(dir); } catch { return []; } };
  const plain = path => String(path).replace(/[\u0000-\u001f\u007f-\u009f]/g, "?"); const lines = (title, paths) => (paths.length ? `${title} (${paths.length}):\n${paths.map(path => `  ${plain(path)}\n`).join("")}` : "");
  const undoHook = chosen => {
    try {
      let limits; try { limits = snapshotLimits(loadConfig(null, projectRoot(process.cwd()))) ?? undefined; } catch { limits = undefined; }
      const result = restoreHookSnapshot(store, chosen, { limits }); const taken = copies.find(item => item.id === chosen);
      if (json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      else process.stdout.write(`Back to ${result.kind === "session-start" ? "the start of the session" : `the state before ${plain(taken.tool)}${taken.args ? `: ${plain(taken.args).slice(0, 120)}` : ""}`} (${taken.ts.slice(0, 19).replace("T", " ")} UTC).\n${lines("Restored", result.restored)}${lines("Removed, made by that call", result.removed)}`
        + `${result.skipped.length ? `Never copied, so not restored (${result.skipped.length}):\n${result.skipped.map(item => `  ${plain(item.path)}: ${item.why}\n`).join("")}` : ""}${result.previous ? `To take this back: agentleisure-guard undo ${result.previous}\n` : ""}`);
      if (result.failed.length) { process.stderr.write(`Not restored:\n${result.failed.map(item => `  ${plain(item.path)}: ${item.why}\n`).join("")}`); process.exitCode = 1; }
    } catch (error) { process.stderr.write(`${error instanceof Error ? error.message : error}\n`); process.exitCode = 1; }
  };
  const undoGateway = chosen => {
    try {
      const result = restoreSnapshot(chosen, dir);
      if (json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
      else process.stdout.write(`Restored: ${result.restored.join(", ")}${result.previous ? `
The state before this restore is saved as ${result.previous}` : ""}
`);
    } catch (error) { process.stderr.write(`${error instanceof Error ? error.message : error}
`); process.exitCode = 1; }
  };
  if (unknown || (last && (id || listing)) || (dirFlag >= 0 && !rest[dirFlag + 1])) { process.stderr.write(`${unknown ? `unknown option ${unknown}` : last && (id || listing) ? "--last goes without an id and without --list" : "--snapshots needs a folder"}\nusage: agentleisure-guard undo [--last | --list | <id>] [--json] [--snapshots <dir>]\n`); process.exitCode = 2; }
  else if (last) {
    // The newest of three: what the hook copied before a call, a checkpoint a person made, and what the MCP gateway copied for this project.
    const inProject = item => item.items.length > 0 && item.items.every(entry => { const way = relative(root, entry.original); return way && !way.startsWith("..") && !isAbsolute(way); });
    const all = gateway(); const taken = new Set(all.map(item => /^undo (\S+) /.exec(item.tool)?.[1]).filter(Boolean));
    const choices = [...copies.filter(item => !item.undone && (item.kind === "call" || (item.kind === "before-tests" && differsFrom(store, item)))).map(item => ({ id: item.id, time: Date.parse(item.ts), run: undoHook })),
      ...checkpoints.filter(item => item.kind !== "before-undo").map(item => ({ id: item.id, time: Date.parse(item.created), run: chosen => { process.exitCode = runUndo(chosen, { json }); } })),
      ...all.filter(item => !item.tool.startsWith("undo ") && !taken.has(item.id) && (dirFlag >= 0 || inProject(item))).map(item => ({ id: item.id, time: Date.parse(item.ts), run: undoGateway }))];
    const newest = choices.reduce((best, item) => (best === null || item.time > best.time ? item : best), null);
    if (newest) newest.run(newest.id); else { process.stderr.write("There is nothing to undo in this project: no copy made by the hook or the MCP gateway, and no checkpoint.\n"); process.exitCode = 1; }
  }
  else if (id && CHECKPOINT_ID.test(id)) process.exitCode = runUndo(id, { json });
  else if (id && copies.some(item => item.id === id)) undoHook(id);
  else if (!id && !listing && checkpoints.some(item => item.kind !== "before-undo")) process.exitCode = runUndo(null, { json });
  else if (!id) {
    if (checkpoints.length) process.stdout.write(`Checkpoints of this project, newest first:\n${checkpoints.map(describeCheckpoint).join("")}\n`);
    else if (dirFlag < 0) process.stdout.write("No checkpoints here (agentleisure-guard checkpoint makes one).\n");
    if (copies.length) process.stdout.write(`Copies made by the hook in this project, newest first (undo --last takes the first one that is not marked):\n${copies.slice(0, 100).map(item => `${item.id}  ${item.ts.slice(0, 19).replace("T", " ")}  ${plain(item.kind === "call" ? item.tool : item.kind)}  ${plain([...item.items, ...(item.absent ?? [])].slice(0, 5).map(entry => relative(root, entry.original) || entry.original).join(", ")) || "(no files)"}${item.undone ? "  [undone]" : ""}\n`).join("")}\n`);
    else if (dirFlag < 0) process.stdout.write("No copies made by the hook in this project yet.\n");
    if (dirFlag < 0) process.stdout.write("Copies made by the MCP gateway:\n");
    const list = gateway().slice(0, 20);
    if (!list.length) process.stdout.write(`No snapshots in ${dir}
`);
    for (const item of list) process.stdout.write(`${item.id}  ${item.ts}  ${item.tool}  ${item.items.map(entry => entry.original).join(", ")}
`);
  } else undoGateway(id);
} else if (command === "approvals" || command === "approve" || command === "deny") {
  const { runApprovals } = await import("./local-approvals.mjs"); const { loadConfig } = await import("./gateway/config.mjs"); const { projectRoot } = await import("./hook.mjs");
  const root = projectRoot(process.cwd()); let config = null; try { config = loadConfig(null, root); } catch { config = null; }
  const ask = process.stdin.isTTY && process.stdout.isTTY ? async question => { const { createInterface } = await import("node:readline/promises"); const line = createInterface({ input: process.stdin, output: process.stdout }); try { return await line.question(question); } finally { line.close(); } } : null;
  process.exitCode = await runApprovals(command, rest, { config, root, ask });
} else if (command === "checkpoint") {
  const { runCheckpoint } = await import("./checkpoint.mjs");
  process.exitCode = runCheckpoint(rest);
} else if (command === "budget") {
  const { runBudget } = await import("./spend-killswitch.mjs"); const { loadConfig } = await import("./gateway/config.mjs"); const { projectRoot } = await import("./hook.mjs");
  try { const root = projectRoot(process.cwd()); process.exitCode = runBudget(rest, { root, config: loadConfig(null, root) }); }
  catch (error) { process.stderr.write(`${error instanceof Error ? error.message : error}\n`); process.exitCode = 1; }
} else if (command === "team") {
  const { runTeam } = await import("./team-sync.mjs");
  process.exitCode = await runTeam(rest);
} else if (command === "blast") {
  process.exitCode = await runBlast(rest);
} else if (command === "doctor") {
  const { runDoctor } = await import("./doctor.mjs");
  process.exitCode = await runDoctor(rest);
} else if (command === "audit") {
  const { runAudit } = await import("./audit.mjs");
  process.exitCode = await runAudit(rest);
} else if (command === "vet") {
  const { runVet } = await import("./vet.mjs");
  process.exitCode = await runVet(rest);
} else if (command === "proof") {
  const { runProof } = await import("./proof.mjs");
  process.exitCode = await runProof(rest);
} else if (command === "pr-comment") {
  const { runPrComment } = await import("./pr-comment.mjs");
  process.exitCode = await runPrComment(rest);
} else if (command === "hook") {
  process.exitCode = await runHook(rest);
} else if (command === "init") {
  let preset = "standard", out = "agentleisure.yaml", force = false, bad = null, yaml = false, agents = null;
  for (let index = 0; index < rest.length; index++) {
    const flag = rest[index];
    if (flag === "--preset" || flag === "--out" || flag === "--agent") {
      const value = rest[++index];
      if (!value || value.startsWith("--")) { bad = `${flag} needs a value`; break; }
      if (flag === "--agent") { agents = agents ? `${agents},${value}` : value; continue; }
      yaml = true;
      if (flag === "--preset") preset = value; else out = value;
    } else if (flag === "--force") force = true;
    else { bad = `unknown option ${flag}`; break; }
  }
  const { AGENT_NEXT_STEPS, AGENT_PRESET_NAMES, PRESET_NAMES: GENERAL, renderPresetYaml } = await import("./gateway/config.mjs"); const PRESET_NAMES = [...GENERAL, ...AGENT_PRESET_NAMES];
  if (!bad && !PRESET_NAMES.includes(preset)) bad = `unknown preset "${preset}". Known presets: ${PRESET_NAMES.join(", ")}`;
  // The preset of an agent brings its hook along, unless --agent names other ones.
  const own = AGENT_PRESET_NAMES.includes(preset); if (own && agents === null && preset !== "openclaw") agents = preset === "claude-code" ? "claude" : preset;
  const { agentList, runInstall } = await import("./install.mjs");
  const chosen = agents === null ? { ids: [] } : agentList(agents);
  if (!bad && !chosen.ids) bad = `unknown agent "${chosen.unknown}". Known agents: claude, cursor, codex, windsurf, openhands, all`;
  const stop = own && existsSync(out) && !force; // no hook for a preset that is not written
  if (!bad && !stop && chosen.ids.length) process.exitCode = runInstall(chosen.ids, { force });
  if (bad) { process.stderr.write(`${bad}\nusage: agentleisure-guard init [--preset ${PRESET_NAMES.join("|")}] [--out <file>] [--agent claude|cursor|codex|windsurf|openhands|all] [--force]\n`); process.exitCode = 2; }
  else if (chosen.ids.length && !yaml) { const { ensureAgentDefaults } = await import("./ensure-agent-defaults.mjs"); const did = ensureAgentDefaults(out); if (did === "created") process.stdout.write("Created " + out + " with confirm_external_actions and subagent limits.\n"); else if (did === "merged") process.stdout.write("Updated " + out + ": added confirm_external_actions and/or subagent limits that were not set. Other settings were kept.\n"); }
  else if (existsSync(out) && !force) { process.stderr.write(`${out} already exists. Use --force to overwrite it.\n`); process.exitCode = 1; }
  else {
    try { writeFileSync(out, renderPresetYaml(preset)); process.stdout.write(`Created ${out} (preset: ${preset}). The hook and the gateway read it from the project folder.\n`);
      if (own) process.stdout.write(AGENT_NEXT_STEPS[preset]); }
    catch (error) { process.stderr.write(`${error instanceof Error ? error.message : error}\n`); process.exitCode = 1; }
  }
} else if (command === "test") {
  const suiteAt = rest.indexOf("--suite");
  if (suiteAt >= 0 && rest[suiteAt + 1] === "lockdown") {
    const { runLockdownCli } = await import("./replay-lockdown.mjs");
    process.exitCode = await runLockdownCli(rest.filter((_, index) => index !== suiteAt && index !== suiteAt + 1));
  } else process.exitCode = await runReplay(rest);
} else if (command === "gateway") {
  // Local gateway between the agent and the model APIs (Budget Gate for now). Runs until stopped.
  const { loadConfig } = await import("./gateway/config.mjs");
  const { startGateway } = await import("./gateway/server.mjs");
  const opt = name => { const at = rest.indexOf(name); return at >= 0 ? rest[at + 1] : undefined; };
  const config = loadConfig(opt("--config"));
  if (opt("--port")) config.gateway.port = Number(opt("--port"));
  if (opt("--mode")) config.mode = opt("--mode");
  const gw = await startGateway(config);
  process.stdout.write(`agentleisure gateway on ${gw.url} (mode: ${config.mode}${config.source ? `, config: ${config.source}` : ", default config"})\n`
    + `  Claude Code: ANTHROPIC_BASE_URL=${gw.url}/anthropic\n  OpenAI API:  OPENAI_BASE_URL=${gw.url}/openai/v1\n  decisions:   POST ${gw.decideUrl}\n  journal:     ${config.journal}\n`);
} else if (command === "report") {
  const { runReport } = await import("./report.mjs");
  process.exitCode = await runReport(rest);
} else if (command === "defrag") {
  const { runDefrag } = await import("./defrag.mjs");
  process.exitCode = await runDefrag(rest);
} else if (command === "license") {
  const { runLicense } = await import("./license.mjs");
  process.exitCode = await runLicense(rest);
} else if (command === "check") {
  const [tool, raw = "{}"] = rest;
  let args = raw;
  try { args = JSON.parse(raw); } catch { /* plain text arguments */ }
  process.stdout.write(`${JSON.stringify(classifyCall({ tool, args }), null, 2)}\n`);
} else if (command === "scan") {
  const source = rest[0] ?? "-";
  const text = readFileSync(source === "-" ? 0 : source, "utf8");
  const result = scanUntrusted(text);
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  process.exitCode = result.risk === "high" ? 2 : result.risk === "medium" ? 1 : 0;
} else if (command === "help" || command === "--help" || command === "-h") process.stdout.write(HELP);
else if (command === undefined) process.stdout.write(USAGE);
else {
  const near = closest(command);
  process.stderr.write(`Unknown command: ${command.replace(/[^\x20-\x7e]/g, "?").slice(0, 60)}${near ? `. Did you mean ${near}?` : ""}\n\n${USAGE}`);
  process.exitCode = 2;
}
