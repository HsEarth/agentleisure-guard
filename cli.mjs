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
//   git diff | agentleisure-guard proof --diff - --claim "<text>"    does what the agent says it did fit the diff
//   agentleisure-guard pr-comment --audit <json> --proof <json> both reports as one comment on a pull request
//   agentleisure-guard hook [--agent <name>]                    the hook of Claude Code, Cursor, Codex, Windsurf, OpenHands (local rules)
//   agentleisure-guard init --agent <name>|all                  put that hook into the project's settings of an agent
//   agentleisure-guard report [--since 24h] [--markdown]        what the guard allowed, asked about and denied
//   agentleisure-guard report --sarif --fail-on deny            the same for CI: SARIF 2.1.0, exit code 3 on a denied call
//   agentleisure-guard defrag [file] [--json]                   prune the repetition out of a transcript or log
//   agentleisure-guard license verify <key>                     check a Pro or Team key; no command needs one
//   agentleisure-guard init [--preset standard|sandbox-lockdown] write agentleisure.yaml from a preset
//   agentleisure-guard init --preset spend-vault                caps, expiry and approval isolation for an agent that can pay
import { existsSync, readFileSync, writeFileSync } from "node:fs";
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

  agentleisure-guard report --summary [--file <journal.jsonl>] [--since 30m|24h|7d|<ISO time>] [--session <id>]
                            [--markdown|--json|--sarif] [--fail-on deny|ask]
      Security summary of the local journal: calls inspected, allowed / asked / denied, top rules, targets, latest refusals.
      --file, --since, --markdown, --sarif or --fail-on alone are enough. A bare "report" prints it too, then writes the
      HTML report of the latest session.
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
  agentleisure-guard undo [id] [--snapshots <dir>]   list snapshots, or restore one
  agentleisure-guard policy init|check [file]       create or validate agentleisure.policy.json
`;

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
  const id = rest.find((word, index) => !word.startsWith("--") && index !== dirFlag + 1);
  if (!id) {
    const list = listSnapshots(dir).slice(0, 20);
    if (!list.length) process.stdout.write(`No snapshots in ${dir}
`);
    for (const item of list) process.stdout.write(`${item.id}  ${item.ts}  ${item.tool}  ${item.items.map(entry => entry.original).join(", ")}
`);
  } else {
    try {
      const result = restoreSnapshot(id, dir);
      process.stdout.write(`Restored: ${result.restored.join(", ")}${result.previous ? `
The state before this restore is saved as ${result.previous}` : ""}
`);
    } catch (error) { process.stderr.write(`${error instanceof Error ? error.message : error}
`); process.exitCode = 1; }
  }
} else if (command === "blast") {
  process.exitCode = await runBlast(rest);
} else if (command === "doctor") {
  const { runDoctor } = await import("./doctor.mjs");
  process.exitCode = await runDoctor(rest);
} else if (command === "audit") {
  const { runAudit } = await import("./audit.mjs");
  process.exitCode = await runAudit(rest);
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
  const { PRESET_NAMES, renderPresetYaml } = await import("./gateway/config.mjs");
  if (!bad && !PRESET_NAMES.includes(preset)) bad = `unknown preset "${preset}". Known presets: ${PRESET_NAMES.join(", ")}`;
  const { agentList, runInstall } = await import("./install.mjs");
  const chosen = agents === null ? { ids: [] } : agentList(agents);
  if (!bad && !chosen.ids) bad = `unknown agent "${chosen.unknown}". Known agents: claude, cursor, codex, windsurf, openhands, all`;
  if (!bad && chosen.ids.length) process.exitCode = runInstall(chosen.ids, { force });
  if (bad) { process.stderr.write(`${bad}\nusage: agentleisure-guard init [--preset ${PRESET_NAMES.join("|")}] [--out <file>] [--agent claude|cursor|codex|windsurf|openhands|all] [--force]\n`); process.exitCode = 2; }
  else if (chosen.ids.length && !yaml) { /* only the hook was asked for */ }
  else if (existsSync(out) && !force) { process.stderr.write(`${out} already exists. Use --force to overwrite it.\n`); process.exitCode = 1; }
  else {
    try { writeFileSync(out, renderPresetYaml(preset)); process.stdout.write(`Created ${out} (preset: ${preset}). The hook and the gateway read it from the project folder.\n`); }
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
    + `  Claude Code: ANTHROPIC_BASE_URL=${gw.url}/anthropic\n  OpenAI API:  OPENAI_BASE_URL=${gw.url}/openai/v1\n  journal:     ${config.journal}\n`);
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
} else {
  process.stdout.write(HELP);
  process.exitCode = command && command !== "help" && command !== "--help" ? 2 : 0;
}
