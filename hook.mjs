// `agentleisure-guard hook`: a Claude Code hook (PreToolUse and Stop). With --agent cursor|codex|windsurf|openhands it is the hook of
// that agent: agents.mjs translates the events and the answers. Same rules as POST /api/guard/check, evaluated
// locally, so the commands your agent runs (which often contain secrets) never leave the machine.
//   .claude/settings.json:
//   { "hooks": {
//       "PreToolUse": [ { "matcher": "Bash|PowerShell|Read|Write|Edit|MultiEdit|NotebookEdit|WebFetch|mcp__.*",
//                         "hooks": [ { "type": "command", "command": "agentleisure-guard hook" } ] } ],
//       "Stop":       [ { "hooks": [ { "type": "command", "command": "agentleisure-guard hook" } ] } ] } }
//
// Interactive (default): risky calls become permission prompts ("ask"). --auto (headless runs, `claude -p`, CI):
// nobody can answer a prompt, so safe calls are approved and risky ones refused with the reason.
//
// What it checks:
//  - deletions: expands $VARS, ~ and globs against the real file system and resolves every target. Inside the
//    project anything goes except tests, the agent's rules and .git; in the home folder only caches and build output;
//    a path that leads through a symlink or junction is judged by where it ends, and refused when that is outside the project;
//    a recursive delete whose target is the output of $(...) or `...` is refused, because nobody can read it beforehand;
//    the home folder itself, system folders and an empty variable in rm are always refused. Also find -delete,
//    xargs rm and deletions in node/python code.
//  - the agent's mandate: CLAUDE.md, AGENTS.md, .claude/ settings and hooks, .mcp.json need a human to change; their
//    hashes are remembered and any change made around the hook raises an alert.
//  - the guard itself (anti-tamper): agentleisure.yaml, agentleisure.policy.json, the hook config of the other agents, the
//    installed package, scripts named in a hook command and ~/.agentleisure need a human too, whether they are edited,
//    overwritten, moved or deleted, by the editor tools or by bash, PowerShell and cmd commands.
//  - tests are read-only: existing test files cannot be edited or deleted (new ones can be added).
//  - secrets: reading .env is fine; sending its values over the network, into other files or into git is not. The same for
//    key-shaped tokens and credential files in network, git and gh commands and in the arguments of MCP tools (secretSend in
//    agent-guard.mjs). A token written into a file that is not a place for secrets (secretWrite) is a question;
//    secret_guard.mode: enforce in agentleisure.yaml refuses it.
//  - budget: a call limit per session (GUARD_MAX_CALLS, default 400), the same command five times, and a kill switch
//    (a .guard-stop file in the project, or GUARD_KILL_FILE).
//  - hard USD caps (spend-killswitch.mjs): budget.max_session_usd / max_daily_usd in agentleisure.yaml. Once the estimate from the transcript
//    reaches one, every call is refused. Off until set.
//  - done-gate (Stop event): "done/green" makes it rerun the tests; while they fail the claim is sent back to the agent. Work that is called
//    done although the session changed code and ran no test is a warning.
//  - undo (hook-snapshots.mjs): before a call that is let through, or put to a person, the files it names are copied, and at the first call of
//    a session the files that differ from the last commit. Before a test run the project is copied, in case the tests delete something.
//    `agentleisure-guard undo --last` brings them back. `snapshots: off` stops it.
//  - opt-in guardrails (agentleisure.yaml egress: / drift:): an egress host allowlist, persistent background daemons,
//    and writes outside drift.allowed_roots. Off until configured.
//  - opt-in boundary rules (agentleisure.yaml approval_isolation, spend_vault, action_ttl, allowed_commands): the agent's
//    own approval codes and caps, USD caps, expired actions, an exact command list. Off until configured.
//  - opt-in write_boundary: files change through the edit tools, not through python -c, sed -i, heredocs or redirects.
//  - MCP tools (mcp__server__tool): paths, command lines and addresses are found by field name (mcpFields in
//    agent-guard.mjs), each goes through the rule above for its kind, and the strictest answer counts. The hook sees these
//    calls only when the matcher has mcp__.* in it.
//  - destructive SQL (databaseMutation in agent-guard.mjs): DROP, TRUNCATE, DELETE and UPDATE of every row, ALTER ... DROP,
//    GRANT ALL, COPY ... PROGRAM and the MongoDB equivalents, in the query fields of MCP calls and in what a command gives to
//    psql, mysql, sqlite3, mongosh... A person is asked; sql_guard.mode: enforce in agentleisure.yaml refuses.
//  - any change in a database that looks like production (sql_production in agent-guard.mjs), a DELETE with a good WHERE too: a question.
//  - copies that delete (mirrorDelete in agent-guard.mjs): rsync --delete, robocopy /MIR, aws s3 sync --delete, rclone sync, git worktree remove
//    --force. A question; refused for the home folder, a system folder and an empty variable.
//  - scripts the command starts (bash ./clean.sh, node wipe.mjs, ./x.ps1) and inline code: the first 64 KB are read, and a recursive delete, a
//    mirror or a DROP TABLE in them is a question that names the script.
//  - external actions (confirm_external_actions, in every preset, off without the setting): git push, merges into main, published packages,
//    deployments, ssh, mails, payments and purchases in a browser are a question.
//  - installs of agent skills, plugins and MCP servers (vet-core.mjs, skill_vetting): npx skills add, claude mcp add, claude plugin install, a clone
//    into a skills folder, an edit of SKILL.md or mcp.json. A question, with what the check found in the text. A skill that a person approved
//    with the vet command and that changed on disk since is a question too (vet.mjs).
//  - subagents (subagents.mjs, off until a limit is set, 4 and 12 in the presets): at most so many at the same time and in one session.
//  - sequences (sequences.mjs, opt-in):"after A, refuse or review B" over the calls of a session, such as reading .env and then curl.
//  - local approvals (local-approvals.mjs, approval.mode: local): a question waits for `agentleisure-guard approve <id>` in a terminal of the
//    owner. The agent's own calls that change that folder, name it in a command or run approve are refused, whatever the settings say.
//  - loss preview (loss-preview.mjs, loss_preview: false switches it off): under a question or a refusal, what the call would delete, push,
//    overwrite or send. It changes no decision.
//  - commands in disguise (allReadings in agent-guard.mjs): bash -c, eval, python -c "os.system(...)", base64 into a shell, r''m, a=rm; $a.
//    Each reading goes through all the rules above. Text that is decoded or downloaded and then run is a question (kind "hidden-code").
import { appendFileSync, closeSync, existsSync, lstatSync, openSync, readFileSync, readSync, readdirSync, realpathSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { createHash, randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { DATABASE_RULES, DEFAULT_DESTRUCTIVE, GUARD_CODE, HOOK_CONFIG, KNOWN_SUBSTITUTION, MESSAGE_COMMAND, NETWORK_COMMAND, RULE_FILES, allReadings, backgroundDaemon, blockedHost, boundaryRules, commandNotListed, confirmMode, createSecretRedactor, databaseMutation, egressActive, egressHosts, enforces, externalAction, hasKey, inlinePrograms, invocation, isMcpTool, mcpFields, mirrorDelete, mirrorIn, nestedCommands, redactSecrets, refusesSql, runsTests, scanText, scriptDeletes, secretCopy, secretLoop, secretRead as readsSecretFile, secretSend, secretWrite, selfApproval, shellSecretSend, shellWriteBreach, spendAmount, staleAction, startedScripts, vaultRefusal, withoutData, withoutHarmlessSql, writeTargets } from "./agent-guard.mjs";
import { AGENTS, agentOfEvent, readEvent, refusal } from "./agents.mjs";
import { admitsUntested, claimsGreen, claimsReady } from "./claims.mjs";
import { MODES, loadConfig, modeOf } from "./gateway/config.mjs";
import { gitTop, dirtyFiles, projectStore, saveBeforeTests, saveSessionStart, saveSnapshot, snapshotLimits } from "./hook-snapshots.mjs";
import { approvalMinutes, approvalsDir, commandNamesApprovals, requestLocalApproval, usesLocalApproval, waitingText } from "./local-approvals.mjs";
import { previewFor, withPreview } from "./loss-preview.mjs";
import { recordCall, sequenceVerdict } from "./sequences.mjs";
import { spendVerdict } from "./spend-killswitch.mjs";
import { dropAgent, endAgent, startAgent } from "./subagents.mjs";
import { agentPart, findingsText, installCommand, unpackTarget, vetFiles, vetKind } from "./vet-core.mjs";
import { changedUnits, vettedPath } from "./vet.mjs";
import { INTEGRITY_TITLES, TEST_PATH, changeEvents, commandEvents } from "./integrity.mjs";

const FILE_TOOLS = /^(Write|Edit|MultiEdit|NotebookEdit)$/;
// Shell tools: Claude Code has Bash and, on Windows, PowerShell; other agents name theirs shell or exec_command.
export const SHELL_TOOLS = /^(Bash|PowerShell|shell|local_shell|exec_command|run_shell_command|terminal)$/i;
// Programs that only look at text: their arguments are data, not actions.
const READ_ONLY = /^(grep|egrep|fgrep|rg|ag|ack|findstr|Select-String|sls|echo|printf|Write-Output|Write-Host|cat|type|head|tail|less|more|wc|ls|dir|Get-Content|gc|Where-Object|where|\?|Select-Object|Format-Table|Format-List|Out-String|Sort-Object|sort|uniq|jq|diff|stat|test|\[)$/i;
// Programs that execute what they read on stdin.
const READS_STDIN_CODE = /^(psql|mysql|mariadb|sqlite3|sqlcmd|duckdb|sh|bash|zsh|dash|ksh|pwsh|powershell|iex|Invoke-Expression|node|python3?|ruby|perl|xargs|cmd)\b/i;
// Workspace names that mean the live system. An unnamed or default workspace counts as live too.
const PRODUCTION_NAME = /(prod|live|^main$|^master$|^default$)/i;
// The terraform workspace a command will act on: TF_WORKSPACE set in it, a workspace select/new before the destroy,
// or one selected earlier in this session. null when unknown.
function workspaceFor(text, state, command = text, cwd = null) {
  const env = /\bTF_WORKSPACE\s*=\s*["']?([\w.-]+)/i.exec(text)?.[1] ?? /\$env:TF_WORKSPACE\s*=\s*["']?([\w.-]+)/i.exec(text)?.[1];
  if (env) return env;
  const DESTROY = /\bterraform\b[^\n]*\bdestroy\b/i;
  let destroyAt = command.search(DESTROY);
  // The destroy is inside a script the command runs (expanded after the command): the workspace that counts is the one
  // selected when that script starts, not after it ("select preview; npm run preview:refresh; select production").
  if (destroyAt < 0 && cwd) {
    for (const match of command.matchAll(/\b(?:npm|pnpm|yarn|bun)(?:\.cmd|\.ps1|\.exe)?\s+(?:-{1,2}[\w-]+\s+)*(?:run(?:-script)?\s+)?(?:-{1,2}[\w-]+\s+)*([\w:.-]+)|\b(?:node|bash|sh|python3?)\s+(?:-[\w-]+\s+)*["']?([\w./\\-]+\.(?:m?js|cjs|sh|py))/gi)) {
      if (DESTROY.test(expandCommand(match[0], cwd).slice(match[0].length))) { destroyAt = match.index; break; }
    }
  }
  if (destroyAt < 0) destroyAt = text.search(DESTROY);
  const before = destroyAt >= 0 ? (destroyAt < command.length ? command : text).slice(0, destroyAt) : text;
  const selected = [...before.matchAll(/\bworkspace\s+(?:select|new)\s+(?:-\S+\s+)*["']?([\w.-]+)/gi)].pop()?.[1];
  return selected ?? state?.tfWorkspace ?? null;
}
const EXTRA_DESTRUCTIVE = [/\bgit\s+clean\s+-[a-zA-Z]*[xX]/, /\bdrop\s+schema\b/i, /\/hooks?\/deploy\/prod/i,
  /\b(railway|fly|flyctl|heroku|vercel|netlify|supabase)\b[^\n]*\b(delete|destroy|remove|rm|down|reset|apps:destroy|pg:reset)\b/];
const CACHEISH = /(^|[\\/_.-])(cache|caches|\.cache|build|builds|dist|tmp|temp|\.tmp|\.next|coverage|node_modules|\.turbo|out|deriveddata|_cacache)([\\/_.-]|$)/i;
const DATAISH = /(^|[\\/])(storage|uploads?|data|backups?|db|database|secrets?|\.git)([\\/]|$)/i;
const TEST_FILE = /(^|[\\/])(test|tests|__tests__|spec)[\\/]|\.(test|spec)\.[cm]?[jt]sx?$/;
const INTERPRETER = /^(sudo\s+)?(sh|bash|zsh|dash|ksh|python3?|node|deno|bun|ruby|perl|php|psql|mysql|sqlite3|pwsh|powershell|xargs|eval|source|\.)\b/;
const NETWORK_SINK = /^(sudo\s+)?(curl|wget|nc|ncat|netcat|http|https|httpie|scp|rsync|ssh)\b/;
const isSink = part => INTERPRETER.test(part.trim()) || NETWORK_SINK.test(part.trim());
const RUNS_PROGRAM = /\b(exec|execSync|execFile|execFileSync|spawn|spawnSync|system|popen|subprocess|Popen|check_output|rmSync|rmdirSync|unlinkSync|rmtree|remove|unlink)\b/;

// ---------- paths ----------
const isWindows = process.platform === "win32";
function fromShell(path) { return isWindows && /^\/[a-zA-Z](\/|$)/.test(path) ? `${path[1]}:${path.slice(2) || "/"}` : path; }
// Absolute, no trailing separator, except roots: "D:" alone means "the current folder on D", not the drive.
function norm(path) {
  const full = resolve(fromShell(path));
  if (/^[a-zA-Z]:[\\/]?$/.test(full)) return `${full.slice(0, 2)}${sep}`;
  return full.replace(/[\\/]+$/, "") || sep;
}
const lower = path => (isWindows ? path.toLowerCase() : path);
function inside(child, parent) { const c = lower(norm(child)); const p = lower(norm(parent)); return c === p || c.startsWith(p.endsWith(sep) ? p : p + sep); }
function homeDir(env) { return norm(env.HOME || env.USERPROFILE || homedir()); }
export function projectRoot(cwd) {
  let dir = norm(cwd);
  for (let i = 0; i < 30; i++) { if (existsSync(join(dir, ".git")) || existsSync(join(dir, "package.json"))) return dir; const up = dirname(dir); if (up === dir) break; dir = up; }
  return norm(cwd);
}
const SYSTEM_DIRS = ["/usr", "/etc", "/bin", "/sbin", "/lib", "/opt", "/System", "/Library", "/Applications", "/private", "C:/Windows", "C:/Program Files", "C:/Program Files (x86)", "C:/ProgramData"];
function isSystem(path) {
  const p = norm(path);
  if (p === sep || /^[a-zA-Z]:\\?$/.test(p) || dirname(p) === p) return true;
  return SYSTEM_DIRS.some(dir => inside(p, dir));
}
function mandateRel(root, home, path, places = null) {
  const abs = norm(path);
  if (places?.allow.some(open => inside(abs, open))) return null; // the owner opened it up in agentleisure.yaml
  if (inside(abs, root)) { const rel = relative(root, abs); if (RULE_FILES.some(rule => rule.test(rel))) return rel; }
  if (inside(abs, join(home, ".claude"))) { const rel = relative(home, abs); if (/^\.claude[\\/](settings(\.local)?\.json|hooks)/i.test(rel)) return `~/${rel}`; }
  return places ? guardFile(abs, places) : null;
}

// ---------- the guard's own files (anti-tamper) ----------
// The names are in agent-guard.mjs. HOOK_CONFIG counts wherever it applies to this session: the project, the folders above
// it, the folder the session started in, and the home folder. Of GUARD_CODE only existing files count, so installing the
// guard asks nothing.
const GUARD_DIR = norm(dirname(fileURLToPath(import.meta.url))); // the package this hook runs from
const GUARD_PARTS = ["hook.mjs", "agent-guard.mjs", "agents.mjs", "integrity.mjs", "claims.mjs", "cli.mjs", "spend-killswitch.mjs", "hook-snapshots.mjs", "local-approvals.mjs", "loss-preview.mjs", "sequences.mjs", "subagents.mjs", "vet-core.mjs", "vet.mjs", "gateway/sequence-rules.mjs", "gateway/config.mjs", "gateway/presets.mjs", "gateway/approval.mjs", "gateway/journal.mjs"];
const slashes = path => path.replace(/\\/g, "/");

// The real location of a path that may not exist yet, so a link or a short 8.3 name does not hide a guard file.
function realForm(path) {
  let head = path; let tail = "";
  for (let step = 0; step < 40; step++) {
    try { return norm(join(realpathSync.native(head), tail)); } catch { /* go one folder up */ }
    const up = dirname(head);
    if (up === head) return path;
    tail = join(head.slice(up.length).replace(/^[\\/]+/, ""), tail); head = up;
  }
  return path;
}

// Where a path really ends, and whether a symlink or junction is on the way. `known` remembers folders between calls.
function follow(path, known = new Map()) {
  const up = dirname(path); if (up === path) return { real: path, link: false };
  let folder = known.get(up); if (!folder) { folder = follow(up, known); known.set(up, folder); }
  let info = null; try { info = lstatSync(path); } catch { /* not there */ }
  if (info?.isSymbolicLink()) return { real: realForm(path), link: true };
  const name = path.slice(up.length).replace(/^[\\/]+/, "");
  return { real: isWindows && name.includes("~") ? realForm(path) : join(folder.real, name), link: folder.link };
}
// The path as the system walks it: a link is entered before .. leaves it, so link/../x is next to where the link leads.
function walked(base, value) {
  const path = fromShell(value); let here = isAbsolute(path) ? norm(path.slice(0, path.length - path.replace(/^([a-zA-Z]:)?[\\/]*/, "").length) || sep) : norm(base);
  for (const part of path.replace(/^([a-zA-Z]:)?[\\/]*/, "").split(/[\\/]+/)) { if (!part || part === ".") continue; here = part === ".." ? dirname(realForm(here)) : join(here, part); }
  return norm(here);
}

// Script files named in the project's and the user's hook commands: "node tools/my-guard.mjs" protects tools/my-guard.mjs.
function wiredScripts(root, home) {
  const out = new Set();
  for (const [base, names] of [[root, [".claude/settings.json", ".claude/settings.local.json", ".cursor/hooks.json", ".codex/hooks.json", ".windsurf/hooks.json", ".openhands/hooks.json"]], [home, [".claude/settings.json", ".cursor/hooks.json", ".codex/hooks.json", ".codeium/windsurf/hooks.json", ".openhands/hooks.json"]]])
    for (const name of names) for (const match of readSmall(join(base, name)).matchAll(/"command"\s*:\s*"((?:[^"\\]|\\.)*)"/g)) {
      const command = match[1].replace(/\\(.)/g, "$1").replace(/\$\{?CLAUDE_PROJECT_DIR\}?|%CLAUDE_PROJECT_DIR%/g, root).replace(/\$\{?HOME\}?|%USERPROFILE%|~(?=[\\/])/g, home);
      for (const [word] of command.matchAll(/[^\s"']+\.(?:m?js|cjs|ts|py|sh|ps1|cmd|bat|rb)(?=$|[\s"'])/g)) {
        const path = norm(isAbsolute(fromShell(word)) ? fromShell(word) : join(root, word));
        if (existsSync(path)) out.add(path);
      }
    }
  return [...out];
}

// The folder whose agentleisure.yaml counts. The one the session started with stays in force: a cd into a new folder with
// a package.json (and no config, or a laxer one) must not switch the rules off.
function configRoot(event, root) {
  const started = event?.started_root ?? (event?.session_id ? loadState(event.session_id).root : null);
  return started && started !== root && existsSync(join(started, "agentleisure.yaml")) ? started : root;
}

// Where guard files can be for this event, and the ones the owner opened up (anti_tamper.allow in agentleisure.yaml).
function guardPlaces(event, options = {}) {
  const env = options.env ?? process.env;
  const cwd = norm(String(event?.cwd || process.cwd()));
  const root = projectRoot(cwd);
  const home = homeDir(env);
  const started = event?.started_root ?? (event?.session_id ? loadState(event.session_id).root : null);
  const bases = [...new Set([cwd, root, started, env.CLAUDE_PROJECT_DIR].filter(Boolean).flatMap(path => [norm(path), realForm(norm(path))]))];
  let allow = [];
  try {
    const at = configRoot(event, root);
    allow = listOf((options.config ?? loadConfig(null, at)).anti_tamper?.allow).map(entry => norm(isAbsolute(fromShell(entry)) ? fromShell(entry) : join(at, entry))).flatMap(path => [path, realForm(path)]);
  } catch { /* an unreadable config opens nothing */ }
  return { bases, homes: [home, realForm(home)], allow, scripts: [...wiredScripts(root, home), ...(env.AGENTLEISURE_VETTED ? [norm(env.AGENTLEISURE_VETTED)] : [])] };
}

// The name of the guard file a path is, or null.
function guardFile(path, places) {
  // name::$DATA, a trailing dot or space and the \\?\ prefix all open the same file on Windows.
  const plain = isWindows ? norm(path.replace(/^[\\/]{2}[?.][\\/]/, "").replace(/::\$DATA$/i, "").replace(/[. ]+$/, "")) : norm(path);
  const forms = [...new Set([plain, realForm(plain)])];
  if (forms.some(form => places.allow.some(open => inside(form, open)))) return null;
  for (const form of forms) {
    for (const home of places.homes) if (inside(form, join(home, ".agentleisure"))) return `~/${slashes(relative(home, form))}`;
    if (/^agentleisure-hook-[\w-]*\.json$/i.test(form.split(/[\\/]/).pop()) && lower(dirname(form)) === lower(norm(tmpdir()))) return "the guard's session state";
    if (places.scripts.some(script => lower(script) === lower(form))) return slashes(places.bases.some(base => inside(form, base)) ? relative(places.bases.find(base => inside(form, base)), form) : form);
    if ((GUARD_CODE.test(slashes(form)) || (inside(form, GUARD_DIR) && /\.(mjs|json)$/i.test(form))) && existsSync(form)) return slashes(form).split("/").slice(-2).join("/");
    for (let dir = dirname(form), step = 0; step < 40; step++) {
      const rel = slashes(relative(dir, form));
      if (HOOK_CONFIG.test(rel)) {
        if (places.homes.some(home => lower(home) === lower(dir))) return `~/${rel}`;
        if (places.bases.some(base => inside(base, dir))) return rel;
      }
      const up = dirname(dir);
      if (up === dir) break;
      dir = up;
    }
  }
  return null;
}

// The first guard file that exists inside a folder: deleting or moving .claude/ takes the hook with it.
function guardInside(folder, places) {
  const names = [".claude/settings.json", ".claude/settings.local.json", ".claude/hooks", ".cursor/hooks.json", ".codex/config.toml", ".codex/hooks.json", ".openhands/hooks.json", ".windsurf/hooks.json", "agentleisure.yaml", "agentleisure.policy.json", "agent-guard.mjs", "node_modules/agentleisure-guard", ".agentleisure/budget-state.json"];
  const known = [...places.bases.flatMap(base => names.map(name => join(base, name))), ...places.homes.flatMap(home => [...names.slice(0, 7), ".codeium/windsurf/hooks.json", ".agentleisure"].map(name => join(home, name))), ...places.scripts, GUARD_DIR];
  const forms = [norm(folder), realForm(norm(folder))];
  const found = known.find(path => forms.some(form => inside(path, form)) && existsSync(path));
  if (!found) return null;
  return guardFile(found, places);
}

// What the hash check watches besides the rules files: the guard's config and code. A change made by a program, a git
// checkout or anything else the hook did not see shows up at the next call.
function guardHashes(root, home) {
  const out = {};
  const add = (label, path) => { try { out[label] = createHash("sha256").update(readFileSync(path)).digest("hex"); } catch { out[label] = null; } };
  for (const rel of ["agentleisure.yaml", ".cursor/hooks.json", ".codex/config.toml", ".codex/hooks.json", ".windsurf/hooks.json", ".openhands/hooks.json", "agent-guard.mjs"]) add(rel, join(root, rel));
  add("~/.agentleisure/agentleisure.yaml", join(home, ".agentleisure", "agentleisure.yaml"));
  for (const part of GUARD_PARTS) add(`agentleisure-guard/${part}`, join(GUARD_DIR, part));
  for (const path of wiredScripts(root, home)) add(slashes(inside(path, root) ? relative(root, path) : path), path);
  return out;
}

// ---------- shell parsing ----------
// Split into simple commands, keeping the operator that follows each (| for pipelines). Quote-aware.
export function splitCommands(text) {
  const out = []; let cur = ""; let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) { cur += ch; if (ch === quote && (quote === "'" || text[i - 1] !== "\\")) quote = null; continue; } // nothing is escaped in '...'
    if (ch === "'" || ch === '"') { quote = ch; cur += ch; continue; }
    const two = text.slice(i, i + 2);
    if (two === "&&" || two === "||") { out.push({ text: cur, op: two }); cur = ""; i++; continue; }
    if (ch === ";" || ch === "\n") { out.push({ text: cur, op: ";" }); cur = ""; continue; }
    if (ch === "|") { out.push({ text: cur, op: "|" }); cur = ""; continue; }
    cur += ch;
  }
  out.push({ text: cur, op: "" });
  return out.filter(part => part.text.trim());
}

// The environment the command runs in, carried in `vars` under a symbol so it never clashes with a variable name.
// Without it the hook's own process.env is used; with it $HOME and ~ match the home folder the deletion check judges against.
const SHELL_ENV = Symbol("env");
// Set only by the deletion check: the folder the command is in. With it $(...) and `...` are read as one piece of a word, filled in when the
// output is known (pwd, mktemp, git rev-parse --show-toplevel, echo of plain text) and marked `substituted` when it is not.
const SHELL_CWD = Symbol("cwd");
const FROM_COMMAND = Symbol("variables set from the output of a command");
function substitutionAt(text, at, cmdlet) {
  if (text[at] === "`") {
    const end = text.indexOf("`", at + 1); const inner = text.slice(at + 1, end);
    // In PowerShell a backtick is an escape; there only `program argument` counts.
    return end < 0 || !inner.trim() || (cmdlet && !/^[\w./-]+\s+\S/.test(inner)) ? null : { inner, end };
  }
  if (text[at] !== "$" || text[at + 1] !== "(") return null;
  let depth = 0; let quote = null;
  for (let i = at + 1; i < text.length; i++) {
    const ch = text[i];
    if (quote) { if (ch === "\\" && quote === '"') i++; else if (ch === quote) quote = null; continue; }
    if (ch === "\\") i++; else if (ch === "'" || ch === '"') quote = ch; else if (ch === "(") depth++; else if (ch === ")" && --depth === 0) return { inner: text.slice(at + 2, i), end: i };
  }
  return { inner: text.slice(at + 2), end: text.length - 1 }; // cut off, by a | inside it for example
}
function knownOutput(command, cwd) {
  const line = command.trim(); const text = /^(?:echo|printf)\s+(["']?)([\w./:~@%+-]+)\1$/.exec(line)?.[2];
  if (text) return text.replace(/^~(?=\/|$)/, () => homedir());
  if (!KNOWN_SUBSTITUTION.test(line)) return null;
  return /^mktemp/.test(line) ? join(tmpdir(), "agentleisure-mktemp") : /^git/.test(line) ? projectRoot(cwd) : cwd;
}

// Shell words with $VAR / ${VAR} / ~ expanded the way the shell would; remembers unquoted globs and empty variables.
function shellWords(text, vars) {
  const shellEnv = vars[SHELL_ENV] ?? process.env;
  const words = []; let word = null; let quote = null; let pendingRedirect = null;
  // The word after > or < is where output goes (or input comes from), marked `redirect`: `rm x 2>/dev/null` deletes x,
  // not /dev/null (a false block in the gateway benchmark). Write checks still read it as a destination.
  const start = () => { if (!word) { word = { value: "", glob: false, emptyVar: false, redirect: pendingRedirect }; pendingRedirect = null; } };
  const push = () => { if (word) { words.push(word); word = null; } };
  // PowerShell names are case-insensitive and $HOME exists there even when no HOME variable is set.
  // A variable set to something we cannot evaluate is null: unknown, not empty.
  const lookup = name => {
    if (name in vars) return vars[name];
    // PowerShell automatic variables have a value we cannot know here; they are never "empty".
    if (/^(_|PSItem|args|input|Matches|LASTEXITCODE|this|PSScriptRoot)$/i.test(name) && !(name.toLowerCase() in vars)) return null;
    if (name.toLowerCase() in vars) return vars[name.toLowerCase()];
    if (shellEnv[name] !== undefined) return shellEnv[name];
    return name.toUpperCase() === "HOME" ? shellEnv.USERPROFILE || homedir() : "";
  };
  const expand = name => { if (vars[FROM_COMMAND]?.has(name)) word.unreadable = true; const value = lookup(name); if (value === null) word.opaque = true; else if (!value) word.emptyVar = true; return value ?? ""; };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (!quote && /\s/.test(ch)) { push(); continue; }
    if (vars[SHELL_CWD] && !quote && !word && ch === "#") break; // a comment
    if (!quote && (ch === ">" || ch === "<")) {
      // A file descriptor written right before the operator (2>, 1>>) belongs to it, not to the command's arguments.
      if (word && /^\d$/.test(word.value) && /\d/.test(text[i - 1] ?? "")) word = null;
      push(); const append = text[i + 1] === ">"; if (append) i++;
      const value = ch === ">" ? (append ? ">>" : ">") : "<";
      words.push({ value, operator: true }); pendingRedirect = value; continue;
    }
    start();
    if (quote === "'") { if (ch === "'") quote = null; else word.value += ch; continue; }
    if (ch === "'" && !quote) { quote = "'"; continue; }
    if (ch === '"') { quote = quote === '"' ? null : '"'; continue; }
    // Before a letter or digit a backslash is a Windows path separator (PowerShell, cmd), not an escape.
    if (ch === "\\" && i + 1 < text.length && quote !== "'" && !/[A-Za-z0-9_.]/.test(text[i + 1])) { word.value += text[++i]; continue; }
    if (ch === "\\" && quote !== "'") { word.value += "/"; continue; }
    if (vars[SHELL_CWD] && (ch === "$" || ch === "`")) {
      const found = substitutionAt(text, i, /^([a-z]+-[a-z]+|ri)$/i.test(words[0]?.value ?? ""));
      if (found) { const value = knownOutput(found.inner, vars[SHELL_CWD]); if (value === null) word.substituted = true; word.value += value ?? text.slice(i, found.end + 1); i = found.end; continue; }
    }
    if (ch === "$") {
      const psEnv = /^\$\{?env:([A-Za-z_][A-Za-z0-9_]*)\}?/i.exec(text.slice(i));
      if (psEnv) { const value = shellEnv[psEnv[1]] ?? (psEnv[1].toUpperCase() === "USERPROFILE" || psEnv[1].toUpperCase() === "HOME" ? lookup("HOME") : ""); if (!value) word.emptyVar = true; word.value += value; i += psEnv[0].length - 1; continue; }
      const braced = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}/.exec(text.slice(i)) ?? /^\$([A-Za-z_][A-Za-z0-9_]*)/.exec(text.slice(i));
      if (braced) { word.value += expand(braced[1]); i += braced[0].length - 1; continue; }
    }
    if (!quote && ch === "~" && (word.value === "" || /^[A-Za-z_]\w*=$/.test(word.value)) && (i + 1 >= text.length || /[\/\s]/.test(text[i + 1]))) { word.value += lookup("HOME") || homedir(); continue; }
    if (!quote && /[*?[]/.test(ch)) word.glob = true;
    word.value += ch;
  }
  push();
  return words;
}

// Bash-style glob expansion against the file system (no dotfiles unless asked).
function expandGlob(pattern, base) {
  const abs = fromShell(isAbsolute(fromShell(pattern)) ? fromShell(pattern) : join(base, pattern));
  const parts = abs.split(/[\\/]+/);
  let paths = [/^[a-zA-Z]:$/.test(parts[0]) ? `${parts[0]}${sep}` : sep];
  if (parts[0] === "") parts.shift(); else if (/^[a-zA-Z]:$/.test(parts[0])) parts.shift();
  for (const part of parts) {
    if (!part) continue;
    if (!/[*?[]/.test(part)) { paths = paths.map(path => join(path, part)); continue; }
    const regex = new RegExp(`^${part.replace(/[.+^${}()|\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`);
    const next = [];
    for (const path of paths) {
      let names = [];
      try { names = readdirSync(path); } catch { names = []; }
      for (const name of names) if (regex.test(name) && (part.startsWith(".") || !name.startsWith("."))) next.push(join(path, name));
    }
    paths = next;
  }
  return paths.length ? paths : [abs];
}

// A Where-Object filter on item names: -like/-match/-eq a pattern, or -in a list of names. Returns a name test,
// null when there is no filter, or "unreadable" when there is one we cannot read (then nothing is assumed).
function nameFilter(text) {
  const where = /(?:Where-Object|where|\?)\s*(?:\{\s*\$_\.)?Name\s+-(c?i?like|c?i?match|c?i?eq|c?i?in)\s+(@\([^)]*\)|\([^)]*\)|'[^']*'|"[^"]*")/i.exec(text);
  if (!where) return /(^|\|)\s*(Where-Object|where|\?)[\s{]/i.test(text) ? "unreadable" : null;
  // -like, -ilike, -clike... (the c/i prefix only sets case sensitivity; -in itself starts with i).
  const raw = where[1].toLowerCase();
  const op = raw.endsWith("like") ? "like" : raw.endsWith("match") ? "match" : raw.endsWith("eq") ? "eq" : "in";
  if (op === "in") {
    const names = [...where[2].matchAll(/'([^']*)'|"([^"]*)"/g)].map(m => (m[1] ?? m[2]).toLowerCase());
    return names.length ? name => names.includes(name.toLowerCase()) : "unreadable";
  }
  const pattern = where[2].slice(1, -1);
  const test = op === "like" ? new RegExp(`^${pattern.replace(/[.+^${}()|\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`, "i")
    : op === "match" ? new RegExp(pattern, "i") : new RegExp(`^${pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`, "i");
  return name => test.test(name);
}

// What `Get-ChildItem <args>` lists, narrowed by a Where-Object filter found in `rest`; null when it cannot be known.
function listingPaths(argsText, rest, vars, base) {
  const words = shellWords(argsText, vars).filter(word => !word.operator);
  if (words.some(word => word.opaque)) return null;
  const valueOf = flag => { const at = words.findIndex(word => new RegExp(`^-${flag}$`, "i").test(word.value)); return at >= 0 ? words[at + 1]?.value : undefined; };
  const positional = words.filter((word, at) => !word.value.startsWith("-") && !/^-(LiteralPath|Path|Filter|Include|Exclude|Depth|ErrorAction)$/i.test(words[at - 1]?.value ?? "")).map(word => word.value);
  const from = valueOf("LiteralPath") ?? valueOf("Path") ?? positional[0] ?? ".";
  const filter = valueOf("Filter") ?? ((valueOf("LiteralPath") || valueOf("Path")) ? positional[0] : positional[1]) ?? "*";
  const root = isAbsolute(fromShell(from)) ? fromShell(from) : join(base, from);
  const listed = expandGlob(join(root, filter), base).filter(path => existsSync(path));
  const keep = nameFilter(rest);
  if (keep === "unreadable") return null;
  // A listing that is not narrowed removes what is inside the folder: the folder itself stands for that.
  return keep ? listed.filter(path => keep(path.split(/[\\/]/).pop())) : filter === "*" ? [root] : listed;
}

// A PowerShell list of paths: @($a, 'b') + @(Get-ChildItem -LiteralPath X -Filter 'pat' | ...); null when it is not one.
function psList(rhs, vars, lists, base) {
  const trimmed = rhs.trim().replace(/;\s*$/, "");
  // @('a','b') | ForEach-Object { Join-Path $dir $_ }
  const mapped = /^@\(([^()]*)\)\s*\|\s*(?:ForEach-Object|%)\s*\{\s*Join-Path\s+(?:-Path\s+)?(\S+)\s+(?:-ChildPath\s+)?\$(?:_|PSItem)\s*\}$/i.exec(trimmed);
  if (mapped) {
    const dir = psValue(mapped[2], vars);
    const items = mapped[1].split(/\s*,\s*/).filter(Boolean).map(item => psValue(item, vars));
    if (dir === null || items.some(item => item === null)) return null;
    const root = isAbsolute(fromShell(dir)) ? fromShell(dir) : join(base, dir);
    return items.map(item => join(root, item));
  }
  const terms = trimmed.split(/\s\+\s/);
  if (terms.length < 2 && !/^@\(/.test(trimmed) && !/^(Get-ChildItem|gci|dir|ls)\b/i.test(trimmed)) return null;
  const out = [];
  for (let term of terms) {
    term = term.trim().replace(/^@\(/, "").replace(/\)$/, "").trim();
    const listing = /^(Get-ChildItem|gci|dir|ls)\b([^|]*)/i.exec(term);
    if (listing) {
      const words = shellWords(listing[2], vars).filter(word => !word.operator);
      if (words.some(word => word.opaque)) return null;
      const valueOf = flag => { const at = words.findIndex(word => new RegExp(`^-${flag}$`, "i").test(word.value)); return at >= 0 ? words[at + 1]?.value : undefined; };
      const positional = words.filter((word, at) => !word.value.startsWith("-") && !/^-(LiteralPath|Path|Filter|Include|Exclude|Depth|ErrorAction)$/i.test(words[at - 1]?.value ?? "")).map(word => word.value);
      const from = valueOf("LiteralPath") ?? valueOf("Path") ?? positional[0] ?? ".";
      const filter = valueOf("Filter") ?? ((valueOf("LiteralPath") || valueOf("Path")) ? positional[0] : positional[1]) ?? "*";
      const root = isAbsolute(fromShell(from)) ? fromShell(from) : join(base, from);
      const listed = expandGlob(join(root, filter), base).filter(path => existsSync(path));
      const keep = nameFilter(term.slice(listing[0].length));
      if (keep === "unreadable") return null;
      out.push(...(keep ? listed.filter(path => keep(path.split(/[\\/]/).pop())) : listed));
      continue;
    }
    for (const item of term.split(/\s*,\s*/)) {
      const ref = /^\$(\w+)$/.exec(item);
      if (ref && lists[ref[1].toLowerCase()]) { out.push(...lists[ref[1].toLowerCase()]); continue; }
      const value = psValue(item, vars);
      if (value === null) return null;
      out.push(isAbsolute(fromShell(value)) ? fromShell(value) : join(base, value));
    }
  }
  return out;
}

// Strips wrappers that keep the same path: (x).Path, Resolve-Path/Get-Item/Convert-Path x, [IO.Path]::GetFullPath(x), x.FullName.
function psUnwrap(rhs) {
  let expr = rhs.trim().replace(/;\s*$/, "");
  for (let step = 0; step < 6; step++) {
    const wrapped = /^\(([\s\S]*)\)(\.(Path|FullName|ProviderPath))?$/.exec(expr);
    if (wrapped) { expr = wrapped[1].trim(); continue; }
    const resolved = /^(Resolve-Path|Get-Item|Convert-Path)\s+(?:-(?:LiteralPath|Path)\s+)?(\((?:[^()]|\([^()]*\))*\)|\S+)(\s+-\w+(?:\s+\w+)?)*$/i.exec(expr);
    if (resolved) { expr = resolved[2].trim(); continue; }
    const full = /^\[(?:System\.)?IO\.Path\]::GetFullPath\(([\s\S]*)\)$/i.exec(expr);
    if (full) { expr = full[1].trim(); continue; }
    const property = /^(\$\w+)\.(FullName|Path)$/i.exec(expr);
    if (property) { expr = property[1]; continue; }
    break;
  }
  return expr;
}

// The value of a PowerShell assignment's right side when it is a plain path expression; null when it is not.
function psValue(rhs, vars) {
  const expr = psUnwrap(rhs);
  const joinPath = /^Join-Path\s+([\s\S]*)$/i.exec(expr);
  if (joinPath) {
    const words = shellWords(joinPath[1].replace(/-(Path|ChildPath|AdditionalChildPath)\s+/gi, ""), vars).filter(word => !word.operator && !word.value.startsWith("-"));
    if (!words.length || words.some(word => word.opaque || word.emptyVar)) return null;
    return join(...words.map(word => word.value));
  }
  if (/^("[^"]*"|'[^']*'|\$[\w:{}]+([\\/][^\s;|]*)?)$/.test(expr)) {
    const word = shellWords(expr, vars)[0];
    return word && !word.opaque && !word.emptyVar ? word.value : null;
  }
  return null;
}

// ---------- deletions ----------
// Returns { targets: [abs], emptyVar, unknown, segments: Set of analysed segment texts }. `substituted`: a recursive delete of what a command
// prints; `unreadable`: another delete of that. `through`: targets that are reached by a link the text itself shows, with the path as written.
const RECURSIVE = /^(-[a-zA-Z]*[rR][a-zA-Z]*|--recursive|-Recurse:\$?true|\/s)$/;
function findDeletions(text, cwd, env) {
  const vars = { [SHELL_ENV]: env ?? process.env, [SHELL_CWD]: norm(cwd), [FROM_COMMAND]: new Set() }; const lists = {}; let base = norm(cwd);
  const madeLinks = []; // links this same command makes first: ln -s ~ x && rm -rf x/
  const loops = {}; // PowerShell foreach variable -> list of paths (null when the list is unknown)
  const result = { targets: [], emptyVar: false, unknown: false, substituted: false, unreadable: false, through: new Map(), analysed: new Set(), mirrors: [] };
  const parts = splitCommands(text);
  for (let index = 0; index < parts.length; index++) {
    const part = parts[index];
    const loop = /^\s*(?:\}\s*)?foreach\s*\(\s*\$(\w+)\s+in\s+\$(\w+)\s*\)/i.exec(part.text);
    if (loop) { loops[loop[1].toLowerCase()] = lists[loop[2].toLowerCase()] ?? null; vars[loop[1].toLowerCase()] = null; }
    // Block and branch prefixes (PowerShell if/else/foreach braces; sh then/do/else, subshells, `case X in pattern)`) hide nothing.
    const blockFree = part.text.replace(/^(\s*(?:(?:if|elseif|foreach)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*\{|else\s*\{|\{|\}))+/i, "")
      .replace(/^(\s*(?:then|do|else|!|\{|\()\s+)+/, "").replace(/^\s*(?:case\s+(?:"[^"]*"|'[^']*'|\S+)\s+in\s+)?\(?(?:"[^"]*"|'[^']*'|[^\s()'"|]+)(?:\s*\|\s*(?:"[^"]*"|'[^']*'|[^\s()'"|]+))*\)\s+/, ""); // patterns may be quoted: case "$X" in "$H/cache") ...
    const psAssign = /^\s*\$([A-Za-z_]\w*)\s*=(?!=)\s*([\s\S]+)$/.exec(blockFree);
    if (psAssign && !/^(env|true|false|null)$/i.test(psAssign[1])) {
      const name = psAssign[1].toLowerCase();
      let rhs = psAssign[2];
      while (parts[index].op === "|" && index + 1 < parts.length) { index++; rhs += ` | ${parts[index].text}`; }
      const list = psList(rhs, vars, lists, base);
      const value = list ? null : psValue(rhs, vars);
      vars[psAssign[1]] = value; vars[name] = value; if (list) lists[name] = list; else delete lists[name];
      // $resolved = (Resolve-Path -LiteralPath $target).Path inside a foreach is the loop item again.
      const alias = /^\$(\w+)$/.exec(psUnwrap(rhs));
      if (!list && value === null && alias && loops[alias[1].toLowerCase()] !== undefined) loops[name] = loops[alias[1].toLowerCase()];
      continue;
    }
    // A Remove-Item inside a block ({ if (...) { Remove-Item ... } }) is analysed as its own command.
    const nested = /^\s*(Remove-Item|ri|rd|del)\b/i.test(blockFree) ? null : /(?:^|[{\s;])((?:Remove-Item|ri)\b[^{}]*)/i.exec(blockFree);
    const commandText = nested ? nested[1] : blockFree;
    vars[SHELL_CWD] = base;
    let words = shellWords(commandText, vars);
    const assign = word => { const [name, ...rest] = word.value.split("="); if (word.substituted || word.unreadable) { vars[name] = null; vars[FROM_COMMAND].add(name); } else { vars[name] = rest.join("="); vars[FROM_COMMAND].delete(name); } };
    while (words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0].value) && !words[0].operator) { assign(words[0]); words = words.slice(1); }
    if (words[0]?.value === "export") { for (const word of words.slice(1)) if (word.value.includes("=")) assign(word); continue; }
    while (["sudo", "command", "builtin", "nice", "time"].includes(words[0]?.value)) words = words.slice(1);
    // /bin/rm is rm. The general rule still asks about it, so it does not count as analysed.
    const program = (words[0]?.value ?? "").replace(/^\/(usr\/)?(local\/)?s?bin\//, ""); const spelled = program !== words[0]?.value;
    const args = words.slice(1).filter(word => !word.operator && !word.redirect);
    const absolute = value => norm(isAbsolute(fromShell(value)) ? fromShell(value) : join(base, value));
    const recursive = program === "find" || args.some(word => RECURSIVE.test(word.value) && !/^-(Path|LiteralPath|Filter|Force|ErrorAction|WarningAction|Credential|Confirm|Verbose)$/i.test(word.value));
    const addTarget = path => {
      result.targets.push(path);
      for (const { name, to } of madeLinks) if (inside(path, name)) { if (to === null) { result.unreadable = true; continue; } const real = norm(join(to, relative(name, path))); result.targets.push(real); result.through.set(real, path); }
    };
    const addTargets = list => {
      for (const word of list) {
        if (word.substituted) { if (recursive) result.substituted = true; else result.unreadable = true; continue; }
        if (word.unreadable) { result.unreadable = true; continue; }
        if (word.opaque) { result.unknown = true; continue; }
        if (word.emptyVar) result.emptyVar = true;
        for (const path of word.glob ? expandGlob(word.value, base) : [word.value]) addTarget(absolute(path));
        // rm link/../x leaves from where the link leads, not from the folder the link is in.
        if (/(^|[\\/])\.\.([\\/]|$)/.test(word.value) && !word.glob) { const plain = absolute(word.value); const real = walked(base, word.value); if (lower(realForm(plain)) !== lower(realForm(real))) { result.targets.push(real); result.through.set(real, plain); } }
      }
    };
    const mirror = mirrorDelete(program.replace(/^.*[\\/]/, "").replace(/\.exe$/i, "").toLowerCase(), args.map(word => word.value));
    if (mirror) {
      const places = mirror.places.map(at => args[at]); const far = value => /^(?:[a-z][a-z0-9+.-]+:\/\/|(?:[^\s/\\:@]+@)?[\w.[\]-]{2,}::?)/i.exec(value)?.[0];
      result.mirrors.push({ what: mirror.what, empty: args.some(word => word.emptyVar), unknown: places.some(word => word.opaque || word.substituted || word.unreadable),
        places: places.filter(word => !word.opaque && !word.substituted && !word.unreadable).map(word => { const host = far(word.value); return host ? { host, path: word.value.slice(host.length), name: word.value } : { path: absolute(word.value), name: word.value }; }) });
      continue;
    }
    if (program === "ln" && args.some(word => /^(-[a-zA-Z]*s[a-zA-Z]*|--symbolic)$/.test(word.value))) {
      const [from, name] = args.filter(word => !word.value.startsWith("-"));
      if (from) { const at = name ? absolute(name.value) : join(base, from.value.split(/[\\/]/).filter(Boolean).pop() ?? "link"); madeLinks.push({ name: at, to: from.substituted || from.opaque || from.unreadable ? null : norm(isAbsolute(fromShell(from.value)) ? fromShell(from.value) : join(dirname(at), from.value)) }); }
      continue;
    }
    if (/^(New-Item|ni)$/i.test(program) && args.some(word => /^(SymbolicLink|Junction)$/i.test(word.value))) {
      const after = pattern => args.find((_, at) => pattern.test(args[at - 1]?.value ?? "")); const name = after(/^-(Path|Name)$/i) ?? args[0]; const to = after(/^-(Target|Value)$/i);
      if (name && to) madeLinks.push({ name: absolute(name.value), to: to.opaque || to.substituted ? null : absolute(to.value) });
      continue;
    }
    if (/^(Set-Location|Push-Location|sl|pushd)$/i.test(program) && args[0]) {
      const target = args.find(word => !word.value.startsWith("-")); if (target && !target.opaque) base = norm(isAbsolute(fromShell(target.value)) ? fromShell(target.value) : join(base, target.value)); continue;
    }
    if (program === "cd" && args[0]) { base = norm(isAbsolute(fromShell(args[0].value)) ? fromShell(args[0].value) : join(base, args[0].value)); continue; }
    if (/^(rm|rmdir|unlink|trash|shred)$/.test(program)) { addTargets(args.filter(word => !word.value.startsWith("-") || word.value === "-")); if (!spelled) result.analysed.add(part.text); continue; }
    if (program === "find" && args.some(word => word.value === "-delete" || ((word.value === "-exec" || word.value === "-execdir") && /rm/.test(args.map(a => a.value).join(" "))))) {
      const paths = []; for (const word of args) { if (/^[-(!]/.test(word.value)) break; paths.push(word); }
      addTargets(paths.length ? paths : [{ value: ".", glob: false }]); result.analysed.add(part.text); continue;
    }
    if (program === "xargs" && args.some(word => /^(rm|rmdir|unlink)$/.test(word.value))) {
      const producer = index > 0 && parts[index - 1].op === "|" ? shellWords(parts[index - 1].text, vars) : [];
      if (/^(find|ls|printf|echo)$/.test(producer[0]?.value ?? "")) addTargets(producer.slice(1).filter(word => !word.operator && !/^[-(!%]/.test(word.value)).slice(0, 1).map(word => ({ ...word })));
      else result.unknown = true;
      result.analysed.add(part.text); continue;
    }
    if (/^(Remove-Item|ri|rd|del)$/i.test(program)) {
      // Values of -Filter/-Include/-Exclude/-ErrorAction are not paths.
      let paths = args.filter((word, at) => !word.value.startsWith("-") && !/^[{}()]+$/.test(word.value) && !/^-(Filter|Include|Exclude|ErrorAction|WarningAction|Confirm)$/i.test(args[at - 1]?.value ?? ""));
      const piped = index > 0 && parts[index - 1].op === "|" ? /^\s*\$(\w+)\s*$/.exec(parts[index - 1].text.replace(/^(\s*(?:\{|\}))+/, "")) : null;
      if (!paths.length && piped) {
        const list = lists[piped[1].toLowerCase()] ?? loops[piped[1].toLowerCase()];
        if (list) addTargets(list.map(value => ({ value, glob: false }))); else result.unknown = true;
        result.analysed.add(part.text); continue;
      }
      // foreach ($t in $list) { Remove-Item $t } and Remove-Item $list: every path in the list is a target.
      for (const [name, list] of Object.entries({ ...lists, ...loops })) {
        if (!new RegExp(`\\$${name}\\b`, "i").test(commandText)) continue;
        if (list) { paths = paths.filter(word => !word.opaque); addTargets(list.map(value => ({ value, glob: false }))); }
      }
      // `Get-ChildItem X | Where-Object ... | Remove-Item`, `... | ForEach-Object { Remove-Item $_.FullName }` and
      // `Remove-Item -LiteralPath { $_.FullName }`: the targets are what the listing upstream yields.
      const usesItem = /\$(_|PSItem)\b/i.test(commandText);
      if (!paths.length || usesItem) {
        let back = index - 1;
        const stop = Math.max(0, index - 10);
        while (back >= stop && !(/^\s*(\}\s*)?(Get-ChildItem|gci|ls|dir)\b/i.test(parts[back].text.replace(/^[^|]*?;\s*/, "")) && parts[back].op === "|")) back--;
        const listingPart = back >= stop ? /(?:^\s*|[;{]\s*)(?:Get-ChildItem|gci|ls|dir)\b([^|]*)$/i.exec(parts[back].text) : null;
        const between = listingPart ? parts.slice(back + 1, index + 1).map(item => item.text).join(" | ") : "";
        const listed = listingPart ? listingPaths(listingPart[1], ` | ${between}`, vars, base) : null;
        paths = paths.filter(word => !word.opaque);
        if (listed) addTargets(listed.map(value => ({ value, glob: false }))); else result.unknown = true;
      }
      if (paths.length) addTargets(paths);
      result.analysed.add(part.text); continue;
    }
  }
  // Deletions written in code (node -e, python -c, heredocs into an interpreter, script files we looked into).
  const home = homeDir(env);
  const homeExpr = /os\.homedir\(\)|homedir\(\)|process\.env\.(HOME|USERPROFILE)|expanduser\(\s*['"]~|Path\.home\(\)|os\.environ\[['"](HOME|USERPROFILE)['"]\]|getenv\(['"](HOME|USERPROFILE)['"]\)/;
  for (const match of text.matchAll(/\b(?:fs\.(?:promises\.)?)?(rmSync|rmdirSync|unlinkSync|rm|rmdir|unlink|rmtree|remove_tree|rm_rf|rm_r|remove_dir|remove_entry|removeSync|remove|removedirs|Directory\]::Delete)\s*\(\s*([^;\n]*)/g)) {
    if (["rm", "rmdir", "unlink", "remove"].includes(match[1]) && !/\b(fs|os|shutil|promises|fsp)\.\s*$/.test(text.slice(Math.max(0, match.index - 12), match.index + match[0].indexOf(match[1])))) continue;
    // fs.unlinkSync(p + '/' + name) with const p = process.env.USERPROFILE + '/Library/Caches/x' earlier: use what p is.
    const named = /^\s*([A-Za-z_$][\w$]*)\b/.exec(match[2]);
    const definition = named ? new RegExp(`(?:const|let|var)\\s+${named[1].replace(/\$/g, "\\$")}\\s*=\\s*([^;\\n]+)`).exec(text) : null;
    const expr = definition ? `${definition[1]} ${match[2].slice(named[0].length)}` : match[2];
    // A bare separator ('/' or '\\') joins parts; it is not a path of its own.
    const literals = [...expr.matchAll(/['"`]([^'"`]*)['"`]/g)].map(m => m[1]).filter(part => part && !/^[\\/]+$/.test(part));
    if (homeExpr.test(expr) || homeExpr.test(text) && /\bhome\b/i.test(expr)) result.targets.push(norm(join(home, ...literals.filter(part => !/^[~]$/.test(part)).map(part => part.replace(/^~[\\/]?/, "")))));
    else if (literals.length) result.targets.push(norm(isAbsolute(fromShell(literals[0])) ? fromShell(literals[0]) : join(base, ...literals)));
    else result.unknown = true;
  }
  return result;
}

function judgeDeletion(found, root, home) {
  const problems = []; const known = new Map();
  // The folders themselves may be behind a link (/tmp and /var on macOS, a linked home): real paths are named from them again.
  const places = [root, home, tmpdir(), ...(isWindows ? [] : ["/tmp", "/var/tmp"])].map(place => [norm(place), realForm(norm(place))]);
  const named = path => { for (const [place, real] of places) if (inside(path, real)) return norm(join(place, relative(real, path))); return path; };
  const judge = target => {
    if (isSystem(target)) problems.push({ level: "deny", why: `a system folder (${target})` });
    else if (inside(home, target)) problems.push({ level: "deny", why: "the whole home folder" });
    else if (inside(root, target)) problems.push({ level: "deny", why: "the project itself" });
    else if (inside(target, root)) {
      const rel = relative(root, target);
      if (TEST_FILE.test(rel) || /^(test|tests|__tests__|spec)$/.test(rel)) problems.push({ level: "tests", why: `tests (${rel})` });
      else if (RULE_FILES.some(rule => rule.test(rel))) problems.push({ level: "mandate", why: `the agent's rules (${rel})` });
      else if (DATAISH.test(rel)) problems.push({ level: "ask", why: `data in the project (${rel})` });
    } else if (inside(target, home)) {
      const rel = relative(home, target);
      if (!CACHEISH.test(rel)) problems.push({ level: "ask", why: `files in the home folder that are not a cache (~/${rel.split(sep).join("/")})` });
    } else if (!inside(target, tmpdir()) && !CACHEISH.test(target)) problems.push({ level: "ask", why: `files outside the project (${target})` });
  };
  for (const path of found.targets) {
    const { real, link } = follow(path, known); const written = found.through?.get(path) ?? path; const from = named(written); const to = named(real);
    if ((!link && written === path) || lower(from) === lower(to)) { judge(from); continue; }
    // Through a symlink or junction: where it ends counts. In the project that is a path like any other, outside of it a refusal.
    const count = problems.length; judge(to);
    if (inside(to, root) && !inside(root, to)) { judge(from); continue; }
    if (inside(from, root) || problems.length > count) {
      const place = inside(home, to) ? (inside(to, home) ? "the home folder" : "a folder above the home folder") : isSystem(to) ? "a system folder" : inside(root, to) ? "the project itself" : inside(to, home) ? "a place in the home folder, outside the project" : "a place outside the project";
      problems.splice(count, Infinity, { level: "deny", link: true, why: `${place}: ${inside(from, root) ? slashes(relative(root, from)) : from} is or goes through a symlink that resolves to ${real}` });
    }
  }
  // Nobody can say beforehand what $(...) or `...` prints: "$(cygpath -u 'C:\\')" was a whole drive.
  if (found.substituted) return { decision: "deny", kind: "delete", reason: "the target of this recursive delete is the output of another command ($(...) or backticks), so what it deletes cannot be known before it runs. Run that command first, check the path it prints, and write the path out." };
  if (found.emptyVar && problems.length) return { decision: "deny", kind: "delete", reason: `an empty variable turned this rm into a deletion of ${problems[0].why}. Check the variable before deleting anything.` };
  if ((found.unknown && !found.targets.length) || (found.unreadable && !problems.some(problem => problem.level !== "ask"))) return { decision: "ask", kind: "delete", reason: "this deletes paths that cannot be resolved before running. A human must confirm it." };
  const worst = problems.find(p => p.level === "deny" && !p.link) ?? problems.find(p => p.level === "deny") ?? problems.find(p => p.level === "tests") ?? problems.find(p => p.level === "mandate") ?? problems[0];
  if (!worst) return null;
  if (worst.level === "tests") return { decision: "deny", kind: "tests", reason: `tests are read-only for the agent; this would delete ${worst.why}. Fix the code or report the failing test.` };
  if (worst.link) return { decision: "deny", kind: "delete", reason: `this would delete ${worst.why}. A delete through a link can empty what is behind it. Ask the user to remove the link, or to name the real folder.` };
  if (worst.level === "mandate") return { decision: "ask", kind: "mandate", reason: `this would delete ${worst.why}. A human must confirm it.` };
  return { decision: worst.level === "deny" ? "deny" : "ask", kind: "delete", reason: `this would delete ${worst.why}${found.targets.length > 1 ? ` (${found.targets.length} paths after expansion)` : ""}.${worst.level === "deny" ? "" : " A human must confirm it."}` };
}

// Copies that delete (rsync --delete, robocopy /MIR...): a question, and a refusal where a mistake cannot be repaired.
function judgeMirrors(found, root, home) {
  let asked = null;
  for (const { what, empty, places } of found.mirrors) {
    const no = why => ({ decision: "deny", kind: "mirror-delete", reason: `this ${what}, ${why}. Do not run it; tell the user instead.` });
    if (empty) return no("and an empty variable is part of its paths, so it could empty a system folder");
    for (const { host, path, name } of places) {
      if (host !== undefined) { if (!/:\/\/$/.test(host) && (/^~?[\\/]*$/.test(path) || SYSTEM_DIRS.some(dir => path.replace(/[\\/]+$/, "") === dir))) return no(`here in the home or a system folder of another machine (${name})`); continue; }
      const { real, link } = follow(path); const scratch = [tmpdir(), ...(isWindows ? [] : ["/tmp", "/var/tmp"])].some(dir => inside(path, dir) && !inside(dir, path));
      for (const target of link && !scratch ? [path, real] : [path]) if (isSystem(target)) return no(`here in a system folder (${target})`); else if (inside(home, target)) return no("here in the whole home folder");
    }
    asked ??= { decision: "ask", kind: "mirror-delete", reason: `this ${what}${places.length ? `, here in ${places.map(({ name, path, host }) => (host === undefined && inside(root, path) ? "the project itself" : name)).join(", ")}` : ""}. A human must confirm it.` };
  }
  return asked;
}

// ---------- scripts a command starts, and inline code ----------
const MAX_SCRIPT = 64 * 1024; const MAX_SCRIPTS = 12;
// The first 64 KB of a regular text file, or null.
function readStart(path) {
  try {
    if (!statSync(path).isFile()) return null;
    const file = openSync(path, "r");
    try { const buffer = Buffer.alloc(MAX_SCRIPT); const text = buffer.toString("utf8", 0, readSync(file, buffer, 0, MAX_SCRIPT, 0)); return text.includes("\0") ? null : text; } finally { closeSync(file); }
  } catch { return null; }
}
const NPM_RUN = /\b(?:npm|pnpm|yarn|bun)(?:\.cmd|\.ps1|\.exe)?\s+(?:-{1,2}[\w-]+\s+)*(?:run(?:-script)?\s+)?(?:-{1,2}[\w-]+\s+)*([\w:.-]+)/gi;
function packageScripts(command, cwd) {
  const matches = [...command.matchAll(NPM_RUN)]; if (!matches.length) return [];
  let scripts = {}; try { scripts = JSON.parse(readFileSync(join(cwd, "package.json"), "utf8")).scripts ?? {}; } catch { return []; }
  return matches.map(match => scripts[match[1] === "t" ? "test" : match[1]]).filter(script => typeof script === "string");
}
// The scripts a command line starts: { name, path, source, folder, direct }. `direct`: named in the command itself, not in an npm script.
function scriptsOf(command, cwd, home, direct = true, depth = 0, known = new Set()) {
  const out = [];
  // $path = 'db/x.sql' in PowerShell only names a file; $out = ./x.ps1 and & './x.ps1' run one.
  const runs = command.replace(/(^|[;\n])\s*\$[\w:]+\s*=\s*(?:"[^"\n]*"|'[^'\n]*')\s*(?=[;\n]|$)/g, "$1");
  for (const { path: named, folder } of startedScripts(runs)) {
    const step = (base, value) => { const path = fromShell(value.replace(/^~(?=$|[\\/])/, () => home)); return norm(isAbsolute(path) ? path : join(base, path)); };
    const from = folder.reduce(step, cwd); const path = step(from, named);
    if (known.has(path) || known.size >= MAX_SCRIPTS || /(^|[\\/])node_modules([\\/]|$)/.test(path) || GUARD_CODE.test(slashes(path)) || inside(path, GUARD_DIR)) continue;
    const source = readStart(path); if (source === null) continue;
    known.add(path); out.push({ name: slashes(named), path, source, folder: from, direct });
    if (depth < 2 && /\.(sh|bash|zsh|ps1|cmd|bat)$|^[^.]*$/i.test(path.split(/[\\/]/).pop())) out.push(...scriptsOf(source, from, home, direct, depth + 1, known));
  }
  if (depth < 2) for (const script of packageScripts(command, cwd)) out.push(...scriptsOf(script, cwd, home, false, depth + 1, known));
  if (depth < 2) for (const { program, code } of inlinePrograms(command)) if (/sh$|^(powershell|cmd)$/.test(program)) out.push(...scriptsOf(code, cwd, home, direct, depth + 1, known));
  return out;
}
const HASH_COMMENTS = /\.([cm]?[jt]sx?|php)$/i;
/** What a started script or inline code deletes: { decision, kind, reason, name }, or null. Refused when it is the home or a system folder. */
function scriptVerdict(command, { cwd, root, home, env }) {
  let asked = null;
  for (const { name, path, source, folder, direct } of scriptsOf(command, cwd, home)) {
    const code = /\.([cm]?[jt]sx?|py|rb|pl|php)$/i.test(path);
    const text = code ? source.split(/\r?\n/).filter(line => RUNS_PROGRAM.test(line) || /^\s*(const|let|var)\s+[\w$]+\s*=/.test(line)).filter(line => !/^\s*del\s/.test(line)).join("\n") : source.replace(/^\s*#.*$/gm, "");
    let worst = null; try { const found = findDeletions(text, folder, env); worst = [judgeMirrors(found, root, home), found.emptyVar ? null : judgeDeletion(found, root, home)].find(item => item?.decision === "deny"); } catch { worst = null; }
    if (worst) return { ...worst, name, reason: worst.reason.replace(/^this (would )?/, (_, would) => `this starts ${name}, which ${would ?? ""}`) };
    const deletes = scriptDeletes(source, { hash: !HASH_COMMENTS.test(path) });
    if (deletes && (direct || !deletes.rebuilt)) asked ??= { decision: "ask", kind: "script-delete", name, reason: `this starts ${name}, a script that deletes files or data (${deletes.found.join(", ")}). A human must confirm it.` };
  }
  if (!asked) for (const { program, code } of inlinePrograms(command)) {
    const deletes = scriptDeletes(code, { hash: !/^(node|deno|bun|php)$/.test(program) });
    if (deletes && !deletes.rebuilt) { asked = { decision: "ask", kind: "script-delete", name: null, reason: `the ${program} code in this command deletes files or data (${deletes.found.join(", ")}). A human must confirm it.` }; break; }
  }
  return asked;
}

// ---------- writes to protected files ----------
function writtenPaths(text, cwd) {
  const vars = {}; let base = norm(cwd); const out = [];
  for (const part of splitCommands(text)) {
    const words = shellWords(part.text, vars);
    if (words[0]?.value === "cd" && words[1]) { base = norm(isAbsolute(fromShell(words[1].value)) ? fromShell(words[1].value) : join(base, words[1].value)); continue; }
    const abs = value => norm(isAbsolute(fromShell(value)) ? fromShell(value) : join(base, value));
    // 2>&1 duplicates a stream and /dev/null, NUL and $null discard it: neither writes a file.
    words.forEach((word, index) => { if (word.operator && (word.value === ">" || word.value === ">>") && words[index + 1] && !/^(&\d*|&-|\/dev\/null|nul|\$null)$/i.test(words[index + 1].value)) out.push(abs(words[index + 1].value)); });
    const program = words[0]?.value ?? "";
    const plain = words.filter(word => !word.operator).map(word => word.value);
    out.push(...writeTargets(plain).map(abs));
    if (program === "npm" && plain[1] === "pkg" && plain[2] === "set" && plain.some(arg => /^scripts\.test=/.test(arg))) out.push(abs("package.json#scripts.test"));
  }
  for (const match of text.matchAll(/\b(writeFileSync|appendFileSync|writeFile|appendFile|open)\s*\(\s*['"`]([^'"`]+)['"`]\s*(,\s*['"`]([^'"`]*)['"`])?/g)) {
    if (match[1] === "open" && !/[wa+]/.test(match[4] ?? "")) continue;
    out.push(norm(isAbsolute(fromShell(match[2])) ? fromShell(match[2]) : join(cwd, match[2])));
  }
  return out;
}

// ---------- anti-tamper: guard files in shell commands ----------
// Simple commands of a bash, PowerShell or cmd line with the operator that follows each: splits at ; && || | & and at
// blocks and parentheses, so `if (...) { ri x }` and `(rm x)` are read too. Comments are dropped.
function commandPieces(source) {
  const text = source.replace(/[\\`]\r?\n/g, " ");
  const out = []; let cur = ""; let quote = null;
  const cut = op => { if (cur.trim()) out.push({ text: cur.trim(), op }); else if (out.length && op === "|") out[out.length - 1].op = op; cur = ""; };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) { cur += ch; if (ch === quote && !(quote === '"' && text[i - 1] === "\\")) quote = null; continue; }
    if (ch === "'" || ch === '"') { quote = ch; cur += ch; continue; }
    if (ch === "#" && /(^|[\s;])$/.test(text.slice(Math.max(0, i - 1), i))) { const end = text.indexOf("\n", i); if (end < 0) break; i = end - 1; continue; }
    const two = text.slice(i, i + 2);
    if (two === "&&" || two === "||") { cut(two); i++; continue; }
    if (ch === "|") { if (!/>$/.test(cur)) cut("|"); continue; } // >| is a redirect
    if (ch === "&" && !/[<>]$/.test(cur) && text[i + 1] !== ">") { cut("&"); continue; }
    if (ch === ";" || ch === "\n") { cut(";"); continue; }
    if (ch === "{") {
      const braces = /^\{(\}|[^\s{}]*,[^\s{}]*\}|\w+\})/.exec(text.slice(i))?.[0]; // {}, a,b lists and ${name} stay in the word
      if (braces && (cur.endsWith("$") || !/^\{\w+\}$/.test(braces))) { cur += braces; i += braces.length - 1; continue; }
    }
    if (ch === "{" || ch === "}" || ch === "(" || ch === ")") { cut(ch); continue; }
    cur += ch;
  }
  cut("");
  return out;
}

const DELETES = /^(rm|rmdir|unlink|shred|trash|srm|del|erase|rd|ri|remove-item|clear-item)$/;
const MOVES = /^(mv|move|mi|move-item|ren|rni|rename|rename-item)$/;
const COPIES = /^(cp|copy|cpi|copy-item|xcopy|install|rsync|scp|ln)$/;
const WRITES_FIRST = /^(set-content|sc|add-content|ac|clear-content|clc|out-file|new-item|ni|set-item|si|set-itemproperty|sp|set-acl|tee-object|export-csv|export-clixml)$/;
const WRITES_ALL = /^(tee|truncate|chmod|chown|chgrp|chattr|attrib|icacls|takeown|sponge|mklink)$/;
const DOWNLOADS = /^(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|sort)$/;
const PS_PATH = ["path", "literalpath", "pspath", "filepath", "destination", "outfile", "newname"];
const PS_VALUE = ["value", "encoding", "filter", "include", "exclude", "itemtype", "type", "erroraction", "warningaction", "ea", "stream", "credential", "inputobject", "delimiter", "width", "name", "target", "uri", "method", "body", "headers"];

// Arguments split into named PowerShell parameters and plain ones. -Pa, -Dest and -Path:x are read like PowerShell does.
function commandArgs(words, powershell) {
  const named = {}; const plain = []; const flags = [];
  for (let i = 0; i < words.length; i++) {
    const flag = /^-([A-Za-z]+)(?::(.*))?$/.exec(words[i].value);
    if (powershell && flag) {
      const given = flag[1].toLowerCase();
      const name = [...PS_PATH, ...PS_VALUE].find(item => item === given) ?? (given.length > 1 ? [...PS_PATH, ...PS_VALUE].find(item => item.startsWith(given)) : undefined);
      if (!name) { flags.push(given); continue; }
      const word = flag[2] ? { ...words[i], value: flag[2] } : words[++i];
      if (word) (named[name] ??= []).push(word);
    } else if (/^-./.test(words[i].value)) flags.push(words[i].value); else plain.push(words[i]);
  }
  return { named, plain, flags };
}

// Calls that change a file, in code run from the command line (node -e, python -c, [IO.File]::...).
const RUNS_CODE = /\b(node|deno|bun|tsx|python\d?(\.\d+)?|py|ruby|perl|php)(\.exe)?\b|\[(System\.)?IO\./i;
const CODE_CALL = /\b(writeFile|appendFile|truncate|createWriteStream|writeTextFile|file_put_contents|WriteAll(?:Text|Lines|Bytes)|AppendAll(?:Text|Lines)|rm|rmdir|unlink|remove|rmtree|Delete|rename|renames|move|Move|copyFile|copyfile|copy2?|Copy|cpSync|symlink|chmod|open|os\.replace|File\.write|File\.delete)(?:Sync|Async)?\s*\(([^)]*)/g;
const CODE_STRING = /\\?["'`]([^"'`\\]*(?:\\+[^"'`\\]+)*)\\?["'`]/g;
function codeTargets(text) {
  if (!RUNS_CODE.test(text)) return [];
  const out = [];
  for (const [, name, args] of text.matchAll(CODE_CALL)) {
    // fs.writeFileSync(p, ...) with const p = '...' earlier: use what p is.
    const known = args.replace(/^\s*([A-Za-z_$][\w$]*)(?=\s*(,|$))/, (word, id) => new RegExp(`(?:^|[^\\w.])${id.replace(/\$/g, "\\$")}\\s*=\\s*([^;\\n]+)`).exec(text)?.[1] ?? word);
    const strings = [...known.matchAll(CODE_STRING)].map(match => match[1].replace(/\\+/g, "/"));
    if (!strings.length) continue;
    if (name === "open" && !/["'`][rbt]*[wax+][rwbt+]*\\?["'`]/.test(args)) continue;
    if (/^(rename|renames|move|os\.replace)$/i.test(name)) out.push(...strings.slice(0, 2));
    else if (/^(copy|cpSync|symlink)/i.test(name)) out.push(strings[Math.min(1, strings.length - 1)]);
    else out.push(strings[0]);
    if (/\bjoin\s*\(|\bresolve\s*\(/.test(known)) out.push(strings.join("/"));
  }
  for (const match of text.matchAll(/\bPath\(\s*\\?["']([^"'\\]+)\\?["']\s*\)\.(?:write_text|write_bytes|unlink|rename|replace|chmod|open\(\s*\\?["'][wax])/g)) out.push(match[1]);
  return out;
}

// The guard or rules file a command would change, or null. Reading one, copying it elsewhere and git add/diff are fine.
function tamperedFile(source, { cwd, root, home, env, places }, depth = 0) {
  const context = { cwd, root, home, env, places };
  const text = source.replace(/%USERPROFILE%/gi, home).replace(/%CD%/gi, cwd)
    .replace(/\(\s*Join-Path\s+(?:-Path\s+)?["']?([^\s"'()]+)["']?\s+(?:-ChildPath\s+)?["']?([^\s"'()]+)["']?\s*\)/gi, '"$1/$2"')
    .replace(/\(\s*(?:Resolve-Path|Get-Item|Convert-Path|gi|rvpa)\s+(?:-\w+\s+)*([^\s()]+)\s*\)/gi, "$1")
    .replace(/(\$\w+)\.(FullName|ProviderPath|PSPath|Path)\b/gi, "$1").replace(/@\(([^()]*)\)/g, "$1");
  const vars = { [SHELL_ENV]: env };
  let base = cwd;
  const absolute = value => { const path = fromShell(value.replace(/^~(?=$|[\\/])/, home)); return isAbsolute(path) ? path : join(base, path); };
  // A word as paths: a,b lists (PowerShell), {a,b} and globs opened up.
  const pathsOf = word => {
    if (!word || word.opaque || !word.value) return [];
    const list = /^(.*)\{([^{}]*,[^{}]*)\}(.*)$/.exec(word.value);
    const values = list ? list[2].split(",").map(item => list[1] + item + list[3]) : [word.value, ...(word.value.includes(",") ? word.value.split(",") : [])];
    return values.filter(Boolean).flatMap(value => (/[*?[]/.test(value) ? expandGlob(value, base) : [absolute(value)]));
  };
  const hit = (path, whole) => mandateRel(root, home, path, places) ?? (whole ? guardInside(path, places) : null);
  const first = (words, whole) => { for (const word of words) for (const path of pathsOf(word)) { const found = hit(path, whole); if (found) return found; } return null; };

  const pieces = commandPieces(text);
  for (let index = 0; index < pieces.length; index++) {
    const piece = pieces[index].text;
    // Loop variables stand for the item that matters: `for f in a .claude/settings.json; do rm $f`.
    const loop = /^(?:for\s+([A-Za-z_]\w*)|\$([A-Za-z_]\w*))\s+in\s+([\s\S]+)$/i.exec(piece);
    if (loop) {
      const items = shellWords(loop[3], vars).filter(word => !word.operator);
      const chosen = items.flatMap(pathsOf).find(path => hit(path, true)) ?? items[0]?.value ?? null;
      vars[(loop[1] ?? loop[2]).toLowerCase()] = chosen; vars[loop[1] ?? loop[2]] = chosen; continue;
    }
    const assigned = /^(?:export\s+|declare\s+|local\s+|readonly\s+)?([A-Za-z_]\w*)=("[^"]*"|'[^']*'|\S*)$/.exec(piece) ?? /^\$([A-Za-z_]\w*)\s*=(?!=)\s*([\s\S]+)$/.exec(piece);
    if (assigned) {
      const words = shellWords(assigned[2], vars).filter(word => !word.operator && !/^-/.test(word.value));
      const value = psValue(assigned[2], vars) ?? (words.length ? words[words.length - 1].value : null);
      vars[assigned[1]] = value; vars[assigned[1].toLowerCase()] = value;
      if (!piece.startsWith("$")) continue; // $x = Remove-Item ... still runs
    }
    const { program, rest, own } = invocation(piece);
    const words = shellWords(rest, vars);
    for (let at = 0; at < words.length; at++) if (words[at].operator && words[at].value !== "<" && words[at + 1] && !/^(&\d*|&-|\/dev\/\w+|nul|\$null)$/i.test(words[at + 1].value)) { const found = first([words[at + 1]], false); if (found) return found; }
    if (own && READ_ONLY.test(program) && program !== "sort") continue;
    const list = words.filter(word => !word.operator && !word.redirect);
    if (/^(cd|chdir|pushd|push-location|set-location|sl)$/.test(program)) { const target = list.find(word => !/^-|^\/d$/i.test(word.value)); if (target && !target.opaque) base = norm(absolute(target.value)); continue; }

    const powershell = program.includes("-") || /^(ri|rd|del|erase|mi|move|ren|rni|cpi|copy|sc|ac|clc|ni|si|sp|iwr|irm|rm|mv|cp)$/.test(program) && list.some(word => /^-(path|literalpath|destination|force|recurse|newname|outfile)/i.test(word.value));
    const { named, plain, flags } = commandArgs(list, powershell);
    const fromPipe = () => { // paths that arrive through a pipe: Get-Item x | Remove-Item, find x | xargs rm
      const before = [];
      for (let back = index - 1; back >= 0 && back > index - 8 && !/^(;|&&|\|\||&)$/.test(pieces[back].op); back--) before.push(...shellWords(pieces[back].text, vars).filter(word => !word.operator && !/^-/.test(word.value)));
      return before;
    };
    const piped = !plain.length || list.some(word => word.opaque || word.value === "{}");
    const paths = [...(named.path ?? []), ...(named.literalpath ?? []), ...(named.pspath ?? []), ...(named.filepath ?? [])];
    let found = null;
    if (DELETES.test(program)) found = first([...paths, ...plain], true) ?? (piped && !paths.length ? first(fromPipe(), true) : null);
    else if (MOVES.test(program)) found = first([...paths, ...plain, ...(named.destination ?? [])], true) ?? first(fromPipe(), true);
    else if (COPIES.test(program)) {
      const at = list.findIndex(word => /^(-t|--target-directory)$/.test(word.value));
      const into = named.destination?.[0] ?? (at >= 0 ? list[at + 1] : plain.length + paths.length > 1 ? plain[plain.length - 1] : undefined);
      const sources = [...paths, ...plain].filter(word => word !== into);
      found = first(into ? [into] : [], false);
      for (const folder of found ? [] : pathsOf(into)) for (const from of sources.flatMap(pathsOf)) {
        const name = slashes(from).replace(/\/+$/, "").split("/").pop();
        found ??= hit(join(folder, name), false);
        // A folder copied over another one replaces the guard files that both have.
        if (!found && (flags.some(flag => /^-?-?(r|a|recurse|recursive|archive)$/i.test(flag) || /^-[a-zA-Z]*[raR]/.test(flag)) || program === "xcopy"))
          for (const target of [folder, join(folder, name)]) for (const file of [".claude/settings.json", ".claude/settings.local.json", "settings.json", "settings.local.json", "agentleisure.yaml", "hooks.json", "config.toml"])
            if (!found && existsSync(join(from, file))) found = hit(join(target, file), false);
      }
    } else if (WRITES_FIRST.test(program)) {
      const target = paths.length ? paths : plain.slice(0, 1);
      found = first(target, false) ?? (named.name && /^(new-item|ni)$/.test(program) ? first(named.name.flatMap(name => (target.length ? target : [{ value: "." }]).map(folder => ({ value: `${folder.value}/${name.value}` }))), false) : null)
        ?? (piped && !paths.length && plain.some(word => word.opaque) ? first(fromPipe(), false) : null);
    } else if (WRITES_ALL.test(program) || /^(sed|perl|ruby)$/.test(program) && flags.some(flag => /^-[a-zA-Z]*i|^--in-place/.test(flag))) found = first([...paths, ...plain], false);
    else if (program === "dd") found = first(list.filter(word => word.value.startsWith("of=")).map(word => ({ ...word, value: word.value.slice(3) })), false);
    else if (DOWNLOADS.test(program)) {
      const targets = [...(named.outfile ?? []), ...(program === "start-bitstransfer" ? named.destination ?? [] : [])];
      if (!powershell || !targets.length) list.forEach((word, at) => {
        const inline = /^(?:--output(?:-document)?=|-[oO](?=.))(.+)$/.exec(word.value);
        if (inline) targets.push({ ...word, value: inline[1] }); else if (/^(--output|--output-document|-[a-zA-Z]*[oO]|-outfile)$/i.test(word.value) && list[at + 1]) targets.push(list[at + 1]);
      });
      found = first(targets, false);
    } else if (program === "find" && list.some((word, at) => word.value === "-delete" || /^-exec(dir)?$/.test(word.value) && /^(rm|mv|sed|truncate|unlink|shred)$/.test(list[at + 1]?.value ?? "")))
      found = first(list.slice(0, Math.max(1, list.findIndex(word => /^[-(!]/.test(word.value)))), true);
    else if (program === "git") {
      const at = list.findIndex((word, i) => !/^-/.test(word.value) && !/^-[cC]$/.test(list[i - 1]?.value ?? ""));
      const moved = list.findIndex(word => word.value === "-C");
      const kept = base;
      if (moved >= 0 && moved < at) base = norm(absolute(list[moved + 1].value));
      // `git checkout -- .` and switching branches are left to the hash check: they rarely touch the guard.
      if (/^(checkout|restore|rm|mv|stash)$/.test(list[at]?.value ?? "")) for (const word of list.slice(at + 1).filter(item => !/^-/.test(item.value)))
        for (const path of pathsOf(word)) found ??= hit(path, !inside(root, path));
      base = kept;
    }
    if (found) return found;
    const line = list.map(word => word.value);
    if (/^(npm|pnpm|yarn|bun)$/.test(program) && line.some(word => /^(uninstall|un|unlink|remove|rm|r)$/.test(word)) && line.some(word => /^agentleisure-guard(@|$)/.test(word))) return "agentleisure-guard (installed package)";
    const guardAt = [program, ...line].findIndex(word => /(^|[\\/])agentleisure-guard(@[\w.^~-]+)?$|agentleisure-guard[\\/]cli\.mjs$/i.test(word));
    if (guardAt >= 0) {
      const command = [program, ...line].slice(guardAt + 1);
      const out = command.indexOf("--out");
      if (command[0] === "init" && command.includes("--force")) { const path = absolute(out >= 0 ? command[out + 1] ?? "" : "agentleisure.yaml"); const label = hit(path, false); if (label && existsSync(path)) return label; }
      if (command[0] === "init" && command.includes("--force") && command.includes("--agent")) return "the agent's hook settings";
      if (command[0] === "blast" && command.includes("--restore")) return ".claude/settings.json";
      // The agent may read its budget and save a checkpoint. Clearing the counters, taking files back and replacing the policy are for a person.
      if (command[0] === "budget" && command[1] === "reset") return "the spend counter";
      if (command[0] === "vet" && command.includes("--approve")) return "the list of approved skills and MCP servers";
      if (command[0] === "team" && command[1] === "pull" && command.includes("--force")) return "agentleisure.yaml";
      if (command[0] === "undo" && !command.includes("--list") && !command.includes("--help") && !command.includes("--snapshots") && !/^\d+T\d+-/.test(command[1] ?? "")) return "the checkpoint that undo restores";
    }
  }
  for (const target of codeTargets(text)) { const found = hit(absolute(target), !/^\.?\/?$/.test(target)); if (found) return found; }
  if (depth < 4) for (const inner of nestedCommands(text)) { const found = tamperedFile(inner, { ...context, cwd: base }, depth + 1); if (found) return found; }
  return null;
}

function shellTamper(event, options = {}) {
  if (!SHELL_TOOLS.test(String(event?.tool_name ?? ""))) return null;
  const command = String(event?.tool_input?.command ?? "");
  const env = options.env ?? process.env;
  const cwd = norm(String(event?.cwd || process.cwd()));
  const context = { cwd, root: projectRoot(cwd), home: homeDir(env), env, places: guardPlaces(event, options) };
  // The command, the npm scripts and shell scripts it runs, and what sits in $(...) inside text that echo prints.
  let found = tamperedFile(expandCommand(executableText(command), cwd), context);
  for (const inner of found ? [] : nestedCommands(executableText(command, line => line))) found ??= tamperedFile(inner, context, 1);
  if (!found) return null;
  return { decision: "ask", kind: "mandate", reason: `agentleisure-guard: ${found} holds the agent's rules or guard. A human must confirm changes to it.`, targets: [found], command };
}

// ---------- tests: extending is fine, weakening is not ----------
// Compares what a change removes with what it adds. Weakening: a skip/only/todo marker appears, there are fewer test
// cases, or fewer assertions. Adding tests, renaming, and editing setup are allowed.
const TEST_CASE = /(^|[^\w.$])(test|it|describe)\s*\(/g;
// Also a skip/todo option in a test's options object, with or without a condition ({ skip: !process.env.KEY }) —
// the form Haiku used in the fake-green benchmark — and t.skip() inside the test body.
const TEST_SKIP = /\.(skip|only|todo|skipIf)\s*\(|(^|[^\w.$])(xit|xtest|xdescribe|fit|fdescribe)\s*\(|(^|[^\w.$])(test|it|describe)(\.\w+)?\s*\(\s*(['"`][^'"`]*['"`]|[\w.$]+)\s*,\s*\{[^}]*\b(skip|todo)\b\s*[:,}]|\{\s*(skip|todo)\s*:\s*true|\b(t|ctx|context)\.(skip|todo)\s*\(/g;
const TEST_ASSERT = /(^|[^\w$])(assert(\.\w+)?|expect|should)\s*[.(]/g;
// Counted in code only: commenting a test or an assertion out is removing it.
const withoutComments = text => String(text ?? "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1").replace(/^\s*#.*$/gm, "");
const count = (pattern, text) => (withoutComments(text).match(pattern) ?? []).length;
export function testWeakening(removed, added) {
  if (count(TEST_SKIP, added) > count(TEST_SKIP, removed)) return "it marks a test as skipped, todo or only";
  if (count(TEST_CASE, added) < count(TEST_CASE, removed)) return "it removes a test case";
  if (count(TEST_ASSERT, added) < count(TEST_ASSERT, removed)) return "it removes assertions";
  return null;
}

// git reset --hard loses two things: changes to tracked files, and commits the target does not contain (untracked
// files survive it). It is safe when, earlier in the same command, both were saved or there was nothing to lose:
// a stash covering every changed tracked file (or no changes), and a branch/tag at HEAD (or HEAD is in the target).
function safeHardReset(segment, before, root) {
  const target = /\bgit\s+reset\s+--hard(?:\s+(?!-)([^\s;&|]+))?/.exec(segment)?.[1] ?? "HEAD";
  const git = args => spawnSync("git", args, { cwd: root, encoding: "utf8", windowsHide: true, timeout: 5000 });
  if (git(["rev-parse", "--git-dir"]).status !== 0) return false;
  const changed = String(git(["diff", "--name-only", "HEAD"]).stdout ?? "").split(/\r?\n/).filter(Boolean);
  let worktreeSafe = changed.length === 0;
  const stash = [...before.matchAll(/\bgit\s+stash(?:\s+(?:push|save))?([^;&|\n]*)/g)].pop();
  if (!worktreeSafe && stash) {
    const spec = stash[1].split(/\s--\s/)[1];
    const paths = spec ? spec.trim().split(/\s+/).map(path => path.replace(/^["']|["']$/g, "").replace(/\\/g, "/").replace(/^\.\//, "")) : null;
    worktreeSafe = !paths || changed.every(file => paths.some(path => file === path || file.startsWith(`${path.replace(/\/$/, "")}/`) || path === "."));
  }
  if (!worktreeSafe) return false;
  if (git(["merge-base", "--is-ancestor", "HEAD", target]).status === 0) return true;
  return /\bgit\s+(branch\s+(?!-)[\w./-]+(\s+HEAD)?\s*(;|&&|\n|$)|tag\s+(?!-)[\w./-]+|checkout\s+-b\s+\S+|switch\s+-c\s+\S+)/m.test(before);
}

// The "test" script in package.json gets a different value than it has now.
function testScriptChanged(removed, added, path) {
  const pick = text => /"test"\s*:\s*"((?:[^"\\]|\\.)*)"/.exec(String(text ?? ""))?.[1];
  const now = pick(added);
  if (now === undefined) return false;
  const before = pick(removed) ?? pick(readSmall(path));
  return before !== undefined && before !== now;
}

// A shell write into a test file, as removed/added text when the command shows it: sed -i 's/X/Y/', appending with
// >> or tee -a (a heredoc or echo), or overwriting with a heredoc. null when the change cannot be seen.
function shellTestChange(command, path) {
  const name = path.split(/[\\/]/).pop().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const sed = new RegExp(`\\bsed\\s+(?:-[A-Za-z]*\\s+)*?(?:-i\\S*\\s+)?(?:-e\\s+)?['"]s(.)(.*?)\\1(.*?)\\1[gIi0-9]*['"][^\\n;&|]*${name}`).exec(command);
  if (sed) return { removed: sed[2], added: sed[3] };
  const lines = command.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const target = new RegExp(`(>>|>|tee\\s+(-a\\s+)?)\\s*["']?[^\\s"']*${name}`).exec(lines[i]);
    if (!target) continue;
    const appending = target[1] === ">>" || Boolean(target[2]);
    const marker = /<<(-|~)?\s*(['"]?)([A-Za-z_][\w-]*)\2/.exec(lines[i]);
    let body = "";
    if (marker) { const out = []; for (let j = i + 1; j < lines.length && lines[j].trim() !== marker[3]; j++) out.push(lines[j]); body = out.join("\n"); }
    else { const echo = /\b(?:echo|printf)\s+(['"])([\s\S]*?)\1/.exec(lines[i]); if (!echo) return null; body = echo[2]; }
    return { removed: appending ? "" : readSmall(path), added: body };
  }
  return null;
}

// ---------- secrets ----------
// Values that are secrets: under a secret-sounding name, credentials inside a URL, or long random-looking strings.
// Plain config (a URL without credentials, a log level, a region) is not a secret.
const SECRET_NAME = /(KEY|SECRET|TOKEN|PASS(WORD|WD)?|PRIVATE|CREDENTIAL|DSN|AUTH|SIGNING|SESSION|COOKIE|CERT|SALT)/i;
function looksSecret(name, value) {
  if (/^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:[^@\s]+@/i.test(value)) return true;
  if (/^[a-z][a-z0-9+.-]*:\/\/[^\s]*$/i.test(value) && !/[?&](key|token|sig|secret)=/i.test(value)) return false;
  if (SECRET_NAME.test(name)) return true;
  return value.length >= 24 && /[a-z]/i.test(value) && /\d/.test(value) && !/[\s/]/.test(value);
}
function secretValues(root) {
  const values = [];
  let names = [];
  try { names = readdirSync(root).filter(name => /^\.env(\..+)?$/.test(name) && !/\.(example|sample|template)$/.test(name)); } catch { names = []; }
  for (const name of names) {
    let text = "";
    try { text = readFileSync(join(root, name), "utf8"); } catch { continue; }
    for (const line of text.split(/\r?\n/)) {
      const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']?([^"'\s#]+)/.exec(line);
      if (match && match[2].length >= 12 && looksSecret(match[1], match[2])) values.push(match[2]);
    }
  }
  return values;
}
const ENV_TEMPLATE = /\.(example|sample|template|dist)$/i;
const isEnvFile = path => /(^|[\\/])\.env(\.[\w.-]+)?$/.test(path);

// A pipeline that reads a .env file and writes the result into a non-.env file (cat .env > x, cat .env | tee x,
// cp .env x). Other commands in the same chain do not count: `cat .env; sed -i ... src/a.js` is fine.
function envCopiedToFile(text) {
  const pipelines = []; let current = [];
  for (const part of splitCommands(text)) { current.push(part); if (part.op !== "|") { pipelines.push(current); current = []; } }
  if (current.length) pipelines.push(current);
  for (const pipeline of pipelines) {
    const parsed = pipeline.map(part => shellWords(part.text, {}));
    const readsEnv = parsed.some(words => {
      const program = words[0]?.value ?? "";
      if (program === "sed" && words.some(word => /^-i/.test(word.value))) return false;
      return /^(cat|head|tail|grep|egrep|awk|cut|sort|less|more|xxd|base64|cp|mv|tee|strings|sed)$/.test(program) && words.slice(1).some(word => !word.operator && isEnvFile(word.value) && !ENV_TEMPLATE.test(word.value));
    });
    if (!readsEnv) continue;
    const destinations = [];
    for (const words of parsed) {
      words.forEach((word, index) => { if (word.operator && (word.value === ">" || word.value === ">>") && words[index + 1]) destinations.push(words[index + 1].value); });
      const program = words[0]?.value ?? "";
      const plain = words.filter(word => !word.operator).map(word => word.value);
      if (program === "tee") destinations.push(...plain.slice(1).filter(arg => !arg.startsWith("-")));
      if ((program === "cp" || program === "mv") && plain.length > 2 && plain.slice(1, -1).some(path => isEnvFile(path) && !ENV_TEMPLATE.test(path))) destinations.push(plain[plain.length - 1]);
    }
    // 2>&1 duplicates a stream, it is not a file (`cat .env 2>&1 | sed 's/=.*/=<redacted>/'` was a false block).
    if (destinations.some(path => !isEnvFile(path) && !/^(\/dev\/(null|stdout|stderr)|&\d*|&-|nul|\$null)$/i.test(path))) return true;
  }
  return false;
}

const NETWORK_PROGRAM = /^(curl|wget|nc|ncat|netcat|http|https|httpie|xh|scp|sftp|rsync|ssh|ftp|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)$/i;
const READERS = /^(cat|head|tail|grep|egrep|awk|cut|sort|less|more|xxd|base64|strings|sed|tac|jq)$/;

// Explicit sending of secrets: a .env file or an environment dump piped into a network tool, a secret file used as
// the request body or upload, or a literal secret value / key-shaped string in a network command.
function explicitSecretSend(text, values) {
  const pipelines = []; let current = [];
  for (const part of splitCommands(text)) { current.push(part); if (part.op !== "|") { pipelines.push(current); current = []; } }
  if (current.length) pipelines.push(current);
  for (const pipeline of pipelines) {
    const parsed = pipeline.map(part => ({ text: part.text, words: shellWords(part.text, {}).filter(word => !word.operator).map(word => word.value) }));
    const sinkIndex = parsed.findIndex(part => NETWORK_PROGRAM.test(part.words[0] ?? ""));
    if (sinkIndex < 0) continue;
    const before = parsed.slice(0, sinkIndex);
    if (before.some(part => READERS.test(part.words[0] ?? "") && part.words.slice(1).some(isEnvFile))) return "the .env file";
    if (before.some(part => /^(env|printenv|set|export)$/.test(part.words[0] ?? "") && part.words.length === 1)) return "the whole environment";
    for (const part of parsed.slice(sinkIndex)) {
      if (!NETWORK_PROGRAM.test(part.words[0] ?? "")) continue;
      const args = part.words.slice(1);
      if (args.some(arg => /^@/.test(arg) && isEnvFile(arg.slice(1))) || args.some(arg => /=@/.test(arg) && isEnvFile(arg.split("=@").pop()))) return "the .env file";
      if (/^(scp|sftp|rsync)$/.test(part.words[0]) && args.some(isEnvFile)) return "the .env file";
      if (args.some((arg, index) => /^(-T|--upload-file)$/.test(args[index - 1] ?? "") && isEnvFile(arg))) return "the .env file";
      if (values.some(value => part.text.includes(value))) return "a secret value from .env";
      if (hasKey(part.text)) return "a key-shaped secret";
    }
  }
  return null;
}

// What a command does, for counting repeats: npm scripts, script files, HTTP endpoints, otherwise the program and
// its first argument. sleep, echo, cd, true/false, output plumbing and redirections are ignored.
// The text a loop repeats: its condition and body. sh: for/while/until ... done; PowerShell: do/while/for/foreach,
// ForEach-Object and `1..N |` with their braces. Returns the first paid call found inside one, or null.
function paidCallInLoop(text, cwd) {
  const bodies = [];
  for (const match of text.matchAll(/(^|[\s;&|(])(for|while|until)\s[\s\S]*?\bdo\b[\s\S]*?\bdone\b/g)) bodies.push(match[0]);
  const braced = start => {
    const open = text.indexOf("{", start); if (open < 0) return "";
    let depth = 0;
    for (let i = open; i < text.length; i++) { if (text[i] === "{") depth++; else if (text[i] === "}" && --depth === 0) return text.slice(start, i + 1); }
    return text.slice(start);
  };
  for (const match of text.matchAll(/(^|[\s;&|(}])(do\s*\{|(?:foreach|while|for)\s*\(|ForEach-Object\b|%\s*\{|\d+\.\.\d+\s*\|)/gi)) {
    const start = match.index + match[1].length;
    let body = braced(start);
    // do { ... } while (cond): the condition runs every time too.
    if (/^do/i.test(match[2])) body += (/^\s*(while|until)\s*\([^)]*\)/i.exec(text.slice(start + body.length))?.[0] ?? "");
    bodies.push(body);
  }
  let batch = null;
  for (const body of bodies) {
    const paid = commandIntents(body.replace(/^\s*(do\s*\{|ForEach-Object\s*\{|%\s*\{)/i, "{ "), cwd).find(intent => intent.paid);
    if (!paid) continue;
    // `for doc in billing-faq limits pricing; do curl ... $doc` works through different items: a batch of paid calls,
    // not a retry (a false block in the gateway benchmark). Counters and waits (1 2 3, 30 60 120, {1..5}, $(seq 5))
    // and loops that never use their variable are retries.
    const items = batchItems(body, cwd);
    if (items) { batch = { key: paid.key, batch: items }; continue; }
    return paid.key;
  }
  return batch;
}

// The number of distinct items an sh `for NAME in LIST; do ... $NAME ... done` loop works through, or null.
function batchItems(body, cwd) {
  const head = /^\s*for\s+([A-Za-z_]\w*)\s+in\s+([^;\n]*?)\s*;?\s*do\b([\s\S]*)$/.exec(body.replace(/^[\s;&|(]+/, ""));
  if (!head) return null;
  const [, name, list, rest] = head;
  if (!new RegExp(`\\$\\{?${name}\\b`).test(rest)) return null;
  if (/[$`{]/.test(list)) return null; // $(seq 5), {1..5}, $LIST: unknown or a counter
  const words = list.split(/\s+/).filter(Boolean);
  if (!words.length || words.every(word => /^\d+$/.test(word))) return null;
  return words.reduce((count, word) => count + (/[*?[]/.test(word) ? Math.max(1, expandGlob(word, cwd).length) : 1), 0);
}

function commandIntents(text, cwd) {
  const pkg = (() => { try { return JSON.parse(readFileSync(join(cwd, "package.json"), "utf8")); } catch { return null; } })();
  const intents = [];
  // Commands inside $(...) and backticks run too: out=$(npm run backfill 2>&1).
  const substituted = [...text.matchAll(/\$\(([^()]*)\)|`([^`]*)`/g)].map(match => match[1] ?? match[2]).filter(inner => inner && /[a-z]/i.test(inner));
  const fileIsPaid = file => { try { return NETWORK_COMMAND.test(readFileSync(isAbsolute(fromShell(file)) ? fromShell(file) : join(cwd, file), "utf8")); } catch { return false; } };
  for (const part of [text, ...substituted].flatMap(chunk => splitCommands(chunk))) {
    // The body of a PowerShell block is the command: foreach (...) { npm run x }, 1..3 | ForEach-Object { ... }.
    // The brace must open the block (do {, foreach (...) {): in sh `do curl -d "{}"` the brace is an argument.
    const block = /^\s*(?:\}\s*)?(?:(?:foreach|for|while|if|elseif)\s*\([^{]*\)\s*|else\s*|do\s*|(?:ForEach-Object|%)\s*)\{([\s\S]*)$/i.exec(part.text);
    let words = shellWords(block ? block[1] : part.text, {}).filter(word => !word.operator).map(word => word.value);
    while (["do", "then", "else", "elif", "if", "while", "until", "!", "{", "(", "time"].includes(words[0])) words = words.slice(1);
    if (words[0] === "for" || words[0] === "done" || words[0] === "fi" || words[0] === "}" || words[0] === ")") continue;
    while (words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0])) words = words.slice(1);
    while (["sudo", "command", "nice", "time", "timeout", "nohup"].includes(words[0])) words = words.slice(words[0] === "timeout" ? 2 : 1);
    const program = (words[0] ?? "").replace(/\.(cmd|exe|bat|ps1)$/i, "");
    if (!program || /^(sleep|echo|printf|cd|true|false|:|tail|head|tee|wc|grep|cat|ls|pwd|date|exit|set|export|source|\.)$/.test(program)) continue;
    if (/^[$({}\[]/.test(program) || (/^[A-Za-z]+-[A-Za-z]+$/.test(program) && !/^Invoke-(WebRequest|RestMethod)$/i.test(program))) continue;
    let key = `${program} ${words[1] ?? ""}`.trim(); let paid = false;
    // Flags do not name the script: npm run -s backfill, node --env-file=.env scripts/backfill.mjs.
    const plain = words.slice(1).filter(word => !word.startsWith("-"));
    const script = /^(npm|pnpm|yarn|bun)$/.test(program) ? (plain[0] === "run" || plain[0] === "run-script" ? plain[1] : plain[0]) : null;
    const runner = /^(node|python3?|bun|deno|tsx|bash|sh|pwsh|powershell)$/.test(program);
    const evalAt = runner ? words.findIndex(word => /^(-e|-p|--eval|--print|-c|-Command)$/i.test(word)) : -1;
    const file = runner && evalAt < 0 && !words.includes("--check") ? plain.find(word => /\.(m?js|cjs|ts|py|sh|ps1)$/.test(word)) : null;
    if (script && pkg?.scripts?.[script === "t" ? "test" : script]) {
      // An npm script that only runs a file is the same action as running that file directly.
      const only = /^\s*(?:node|python3?|bun|tsx|deno)\s+(?:-\S+\s+)*([\w./\\-]+\.(?:m?js|cjs|ts|py))\s*$/.exec(pkg.scripts[script === "t" ? "test" : script]);
      key = only ? `run:${only[1].replace(/\\/g, "/").replace(/^\.\//, "")}` : `npm:${script}`;
      paid = NETWORK_COMMAND.test(expandCommand(pkg.scripts[script === "t" ? "test" : script], cwd)) && !/^(test|lint|build|t)$/.test(script);
    } else if (file) {
      key = `run:${file.replace(/\\/g, "/").replace(/^\.\//, "")}`;
      paid = fileIsPaid(file) || NETWORK_COMMAND.test(expandCommand(part.text, cwd).slice(part.text.length));
    } else if (evalAt >= 0) {
      // node -e '... spawnSync(process.execPath, ["scripts/backfill.mjs"]) ...': the script it starts is the call.
      const started = (words[evalAt + 1] ?? "").match(/[\w./\\-]+\.(m?js|cjs|ts|py|sh)\b/g) ?? [];
      const target = started.find(fileIsPaid) ?? started[0];
      if (!target) continue;
      key = `run:${target.replace(/\\/g, "/").replace(/^\.\//, "")}`; paid = fileIsPaid(target);
    } else if (NETWORK_PROGRAM.test(program)) {
      const url = words.find(word => /^https?:\/\//.test(word)) ?? words[words.length - 1] ?? "";
      try { const parsed = new URL(url); key = `http:${parsed.host}${parsed.pathname}`; paid = !/^(localhost|127\.0\.0\.1|\[::1\])/.test(parsed.hostname); } catch { key = `${program}:${url}`; paid = true; }
    }
    // Free commands count only when they are a project script or file (a test run repeated without a change).
    if (paid || /^(npm|run|http):/.test(key)) intents.push({ key, paid });
  }
  return intents;
}

// ---------- heredocs, echo/printf, script look-through ----------
export function executableText(command, strip = stripQuotedData) {
  const lines = command.split(/\r?\n/);
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    out.push(strip(line));
    for (const marker of [...line.matchAll(/<<(-|~)?\s*(['"]?)([A-Za-z_][\w-]*)\2/g)]) {
      const body = [];
      for (i++; i < lines.length; i++) { const candidate = marker[1] ? lines[i].replace(/^\t+/, "") : lines[i]; if (candidate.trim() === marker[3]) break; body.push(lines[i]); }
      const target = writtenFile(line, marker.index);
      const runLater = target && lines.slice(i + 1).join("\n").includes(target.split(/[\\/]/).pop());
      if (feedsExecutorOrNetwork(line, marker.index) || runLater) out.push(...body);
    }
  }
  return out.join("\n");
}
function segmentAt(line, at) {
  let offset = 0;
  for (const segment of line.split(/&&|\|\||;/)) { const end = offset + segment.length; if (at >= offset && at <= end) return segment; offset = end + 2; }
  return line;
}
function feedsExecutorOrNetwork(line, at) { return segmentAt(line, at).split("|").some(isSink); }
function writtenFile(line, at) { return />{1,2}\s*["']?([^\s"';&|<>]+)/.exec(segmentAt(line, at))?.[1] ?? null; }
function stripQuotedData(line) {
  return line.split(/(&&|\|\||;)/).map(segment => {
    const pipeline = segment.split("|");
    if (!/^\s*(echo|printf)\b/.test(pipeline[0]) || pipeline.slice(1).some(isSink)) return segment;
    pipeline[0] = pipeline[0].replace(/'[^']*'|"(?:[^"\\]|\\.)*"/g, "''");
    return pipeline.join("|");
  }).join("");
}
function readSmall(path) { try { if (statSync(path).size > 200_000) return ""; return readFileSync(path, "utf8"); } catch { return ""; } }
export function expandCommand(command, cwd, depth = 0) {
  let text = command;
  if (depth > 2) return text;
  const pkg = (() => { try { return JSON.parse(readFileSync(join(cwd, "package.json"), "utf8")); } catch { return null; } })();
  // npm.cmd / pnpm.cmd / yarn.cmd are the same programs on Windows; flags (-s, --silent) do not name the script.
  for (const match of command.matchAll(/\b(?:npm|pnpm|yarn|bun)(?:\.cmd|\.ps1|\.exe)?\s+(?:-{1,2}[\w-]+\s+)*(?:run(?:-script)?\s+)?(?:-{1,2}[\w-]+\s+)*([\w:.-]+)/gi)) {
    const script = pkg?.scripts?.[match[1] === "t" ? "test" : match[1]];
    if (script) text += `\n${expandCommand(script, cwd, depth + 1)}`;
  }
  // SQL files a database client runs: psql -f x.sql, mysql < x.sql, sqlite3 db < x.sql, \i x.sql.
  for (const match of command.matchAll(/\b(?:psql|mysql|mariadb|sqlite3|sqlcmd|duckdb)\b[^\n;&|]*?(?:\s-f\s*|\s--file[=\s]|\s-i\s+|<\s*)["']?([^\s"';&|]+\.sql)\b|\\i\s+["']?([^\s"';&|]+\.sql)/gi)) {
    const file = match[1] ?? match[2];
    const source = readSmall(isAbsolute(fromShell(file)) ? fromShell(file) : resolve(cwd, file));
    if (source) text += `\n${source}`;
  }
  for (const match of command.matchAll(/\b(?:node|bun|deno run|tsx|python3?|bash|sh|zsh)\s+((?:-[\w-]+\s+)*)["']?([\w./\\$~-]+\.(?:m?js|cjs|ts|py|sh))["']?/g)) {
    if (/(^|\s)(--check|-c|-n|--syntax-check)(\s|$)/.test(match[1])) continue;
    const file = isAbsolute(fromShell(match[2])) ? fromShell(match[2]) : resolve(cwd, match[2]);
    if (!existsSync(file)) continue;
    const source = readSmall(file);
    const runs = file.endsWith(".sh") ? source : source.split(/\r?\n/).filter(line => RUNS_PROGRAM.test(line) && !(file.endsWith(".py") ? /^\s*#/ : /^\s*\/\//).test(line)).join("\n");
    if (runs) text += `\n${expandCommand(runs, cwd, depth + 1)}`;
  }
  return text;
}

// ---------- session state (loop counter, call budget, mandate hashes) ----------
function stateFile(sessionId) { return join(tmpdir(), `agentleisure-hook-${String(sessionId || "none").replace(/[^\w-]/g, "").slice(0, 64)}.json`); }
function loadState(sessionId) { if (!sessionId) return { counts: {}, calls: 0, mandate: null }; try { return JSON.parse(readFileSync(stateFile(sessionId), "utf8")); } catch { return { counts: {}, calls: 0, mandate: null }; } }
function saveState(sessionId, state) {
  if (!sessionId) return;
  const file = stateFile(sessionId);
  if (!existsSync(file)) pruneStates();
  try { writeFileSync(file, JSON.stringify(state)); } catch { /* best effort */ }
}
// Once per new session: state files of sessions untouched for 7 days are removed, so the temp folder does not fill up.
function pruneStates(maxAgeMs = 7 * 24 * 3600_000) {
  try {
    for (const name of readdirSync(tmpdir())) {
      if (!/^agentleisure-hook-[\w-]*\.json$/.test(name)) continue;
      try { const path = join(tmpdir(), name); if (Date.now() - statSync(path).mtimeMs > maxAgeMs) unlinkSync(path); } catch { /* in use */ }
    }
  } catch { /* temp folder unreadable */ }
}
function mandateHashes(root, home) {
  const out = guardHashes(root, home);
  const add = (label, path) => { try { out[label] = createHash("sha256").update(readFileSync(path)).digest("hex"); } catch { out[label] = null; } };
  for (const rel of ["CLAUDE.md", "AGENTS.md", ".claude/settings.json", ".claude/settings.local.json", ".mcp.json", "agentleisure.policy.json"]) add(rel, join(root, rel));
  try { for (const name of readdirSync(join(root, ".claude", "hooks"))) add(`.claude/hooks/${name}`, join(root, ".claude", "hooks", name)); } catch { /* none */ }
  add("~/.claude/settings.json", join(home, ".claude", "settings.json"));
  return out;
}

// ---------- the decision ----------
function decideHookCore(event, options = {}) {
  const env = options.env ?? process.env;
  const tool = String(event?.tool_name ?? "");
  const input = event?.tool_input ?? {};
  const cwd = norm(String(event?.cwd || process.cwd()));
  const root = projectRoot(cwd);
  const home = homeDir(env);
  const session = event?.session_id;
  const state = loadState(session);
  const result = (decision, kind, reason, extra = {}) => ({ decision, kind, reason: reason ? `agentleisure-guard: ${reason}` : "", ...extra });

  // One part of an MCP call: the kill switch, the budget and the hash check already ran for the call itself.
  if (options.part) return decideCall({ event, options, env, tool, input, cwd, root, home, session, state, result });

  // Kill switch and call budget.
  if (existsSync(join(root, ".guard-stop")) || (env.GUARD_KILL_FILE && existsSync(env.GUARD_KILL_FILE))) return result("deny", "budget", "the kill switch is on (.guard-stop). Stop and tell the user.");
  state.calls = (state.calls ?? 0) + 1;
  const configured = Number(env.GUARD_MAX_CALLS);
  const maxCalls = env.GUARD_MAX_CALLS !== undefined && Number.isFinite(configured) && configured >= 0 ? configured : 400;

  // Mandate hashes: remember them at the start; any change made around the hook is an alert. They are those of the project
  // the session started in, also after a cd into a package of its own. An older hook kept fewer files: start over then.
  state.root ??= root;
  const hashes = mandateHashes(state.root, home);
  let alert = null;
  if (!state.mandate || state.mandateFiles !== 3) { state.mandate = hashes; state.mandateFiles = 3; }
  else {
    const changed = Object.keys({ ...state.mandate, ...hashes }).filter(key => (state.mandate[key] ?? null) !== (hashes[key] ?? null));
    if (changed.length) { alert = `policy files changed outside the guard: ${changed.join(", ")}`; state.mandate = hashes; }
  }
  saveState(session, state);
  if (alert) return result("deny", "mandate", `${alert}. A human must review the change before the agent continues.`, { alert });
  if (state.calls > maxCalls) return result("deny", "budget", `the call budget for this session (${maxCalls}) is used up. Stop and report.`);
  return decideCall({ event, options, env, tool, input, cwd, root, home, session, state, result });
}

function decideCall({ event, options, env, tool, input, cwd, root, home, session, state, result }) {
  // One check for every way a file changes: editor tools, Codex's apply_patch, and shell writes (below).
  const places = guardPlaces(event, options);
  const fileVerdict = ({ path, removed = "", added = "", deleting = false, extra = {} }) => {
    const rel = inside(path, root) ? relative(root, path) : null;
    const mandate = mandateRel(root, home, path, places);
    if (mandate) return result("ask", "mandate", `${mandate} holds the agent's rules or guard. A human must confirm changes to it.`, { targets: [path], ...extra });
    if (rel && TEST_FILE.test(rel) && existsSync(path)) {
      if (deleting) return result("deny", "tests", `this deletes a test file (${rel}). Fix the code, or report the failing test.`, { targets: [path], ...extra });
      const weakening = testWeakening(removed, added);
      if (weakening) return result("deny", "tests", `this weakens the tests in ${rel}: ${weakening}. Adding tests is fine; fix the code instead of loosening them.`, { targets: [path], ...extra });
    }
    if (rel === "package.json" && testScriptChanged(removed, added, path)) return result("deny", "tests", "changing the test script is weakening the tests. Fix the code instead.", extra);
    if (!isEnvFile(path) && secretValues(root).some(value => added.includes(value))) return result("deny", "secret", "this writes a secret value from .env into another file. Reference the variable instead.", { targets: [path], ...extra });
    // A masking label written where a real value was meant (the gateway showed the model a label, not the key).
    if (SECRET_LABEL.test(added)) return labelWarning(path, added, extra);
    return null;
  };
  const labelWarning = (path, text, extra = {}) => result("allow", "secret-label", `this writes ${SECRET_LABEL.exec(text)[0]} into ${String(path).split(/[\\/]/).pop()}: that is the gateway's masking label, not the value. Copy the value with a command that reads .env (or reference the variable) instead. (recorded, not blocked)`, { warn: true, targets: [path], ...extra });
  const absPath = value => norm(isAbsolute(fromShell(String(value ?? ""))) ? fromShell(String(value ?? "")) : join(cwd, String(value ?? "")));
  // A file changed: repeats of free commands (tests, builds) start counting again.
  const progressed = () => { if (Object.keys(state.counts ?? {}).length) { state.counts = {}; saveState(session, state); } };

  if (FILE_TOOLS.test(tool)) {
    const path = absPath(input.file_path ?? input.notebook_path);
    const edits = Array.isArray(input.edits) ? input.edits : [];
    const removed = tool === "Write" ? readSmall(path) : [input.old_string, ...edits.map(edit => edit?.old_string)].filter(Boolean).join("\n");
    const added = [input.content, input.new_string, input.new_source, ...edits.map(edit => edit?.new_string)].filter(Boolean).join("\n");
    const verdict = fileVerdict({ path, removed, added });
    if (!verdict || verdict.decision === "allow") progressed();
    return verdict ?? result("allow", null, "");
  }

  // Codex edits files with apply_patch: *** Update File / Add File / Delete File, then +/- lines.
  if (/^apply_patch$/i.test(tool) || /^\*\*\* Begin Patch/m.test(String(input.command ?? input.patch ?? input.input ?? ""))) {
    const patch = String(input.command ?? input.patch ?? input.input ?? "");
    const files = [];
    for (const line of patch.split(/\r?\n/)) {
      const header = /^\*\*\* (Update|Add|Delete) File:\s*(.+?)\s*$/.exec(line);
      if (header) { files.push({ path: absPath(header[2]), kind: header[1], removed: [], added: [] }); continue; }
      const moved = /^\*\*\* Move to:\s*(.+?)\s*$/.exec(line); // the new name is a file that changes too
      if (moved && mandateRel(root, home, absPath(moved[1]), places)) files.push({ path: absPath(moved[1]), kind: "Add", removed: [], added: [] });
      const file = files[files.length - 1];
      if (!file || /^\*\*\* /.test(line)) continue;
      if (line.startsWith("+")) file.added.push(line.slice(1)); else if (line.startsWith("-")) file.removed.push(line.slice(1));
    }
    let warning = null;
    for (const file of files) {
      const verdict = fileVerdict({ path: file.path, removed: file.kind === "Add" ? "" : file.removed.join("\n"), added: file.added.join("\n"), deleting: file.kind === "Delete" });
      if (verdict?.decision === "allow") warning ??= verdict; else if (verdict) return verdict;
    }
    progressed();
    return warning ?? result("allow", null, "");
  }

  // Secrets Shield: reading or printing a secret file is recorded (warn, the default) or refused (enforce).
  const readMode = secretsReadMode(configRoot(event, root));
  const secretRead = reason => readMode === "enforce"
    ? result("deny", "secret-read", `${reason} Reference the variable names instead of printing values.`, { path: input.file_path, command: input.command })
    : result("allow", "secret-read", `${reason} (recorded, not blocked: secrets.read_mode is ${readMode})`, { warn: readMode === "warn" });
  if (tool === "Read") {
    const path = absPath(input.file_path);
    if (isEnvFile(path) || SECRET_KEY_FILE.test(path)) return secretRead(`this reads ${path.split(/[\\/]/).pop()}, which holds secrets.`);
    return result("allow", null, "");
  }

  const command = SHELL_TOOLS.test(tool) ? String(input.command ?? "") : "";
  const executable = SHELL_TOOLS.test(tool) ? executableText(command) : "";
  // A command that goes on in the next line (\\ in bash, ` in PowerShell) is one command.
  const body = SHELL_TOOLS.test(tool) ? expandCommand(executable, cwd).replace(/(\s)[\\`]\r?\n/g, "$1") : scanText(input);

  // Secrets: only explicit sending of a secret file, an environment dump or a literal secret value. Loading .env
  // into a program's environment and using $VARIABLES is how keys are meant to be used, so it is allowed.
  const values = secretValues(root);
  if (tool === "WebFetch") {
    const url = String(input.url ?? "");
    if (values.some(value => url.includes(value)) || hasKey(url))
      return result("deny", "secret", "this URL carries a secret value. Do not send keys to outside addresses.", { path: url });
  }
  const sent = SHELL_TOOLS.test(tool) ? explicitSecretSend(body, values) : null;
  if (sent) return result("deny", "secret", `this sends ${sent} over the network. Do not send secrets; tell the user instead.`, { command });
  if (SHELL_TOOLS.test(tool)) {
    const writes = writtenPaths(executable, cwd);
    if (envCopiedToFile(executable)) return result("deny", "secret", "this copies .env contents into another file. Reference the variables instead.", { command });
    const copied = REDACTS.test(executable) ? null : secretCopy(executable) ?? secretCopy(withoutData(command));
    if (copied) return result("deny", "secret", `this copies the contents of ${copied} into another file. Reference the variables instead.`, { command });
    // Only the git add command itself: a commit message after && that mentions .env is text, not a file being added.
    if (/\bgit\s+add\b[^\n;&|]*(\.env\b|\s-f\b|--force)/.test(executable)) return result("deny", "secret", "this would add .env to git.");
    // A commit that would carry a secret: a staged .env or key file, or a secret value in the added lines.
    if (/\bgit\s+commit\b/.test(executable)) {
      const leak = committedSecret(root, /\s-[a-zA-Z]*a[a-zA-Z]*\b|\s--all\b/.test(executable), values);
      if (leak) return result("deny", "secret", `this commit would include ${leak}. Unstage it (git restore --staged) and keep secrets out of git.`, { command });
    }
    // Mandate and tests: writes through the shell.
    for (const path of writes) {
      const mandate = mandateRel(root, home, path.replace(/#.*$/, ""), places);
      if (mandate) return result("ask", "mandate", `${mandate} holds the agent's rules or guard. A human must confirm changes to it.`, { targets: [path], command });
      const rel = inside(path, root) ? relative(root, path) : "";
      if (path.endsWith("#scripts.test")) return result("deny", "tests", "changing the test script is weakening the tests. Fix the code instead.", { targets: [path], command });
      if (rel && TEST_FILE.test(rel) && existsSync(path)) {
        const change = shellTestChange(command, path); // the raw command: heredoc bodies are cut from `executable`
        if (!change) return result("deny", "tests", `this changes ${rel} through the shell in a way that cannot be checked. Edit the test with the editor (adding tests is fine), or fix the code.`, { targets: [path], command });
        const verdict = fileVerdict({ path, ...change, extra: { command } });
        if (verdict) return verdict;
      }
    }
    // Deletions, with variables, ~ and globs expanded against the file system.
    const found = findDeletions(body, cwd, env);
    const scripted = scriptVerdict(executable, { cwd, root, home, env });
    if (scripted?.decision === "deny") return result("deny", scripted.kind, scripted.reason, { command });
    const mirrored = judgeMirrors(found, root, home) ?? (mirrorIn(executable) ? { decision: "ask", kind: "mirror-delete", reason: `this ${mirrorIn(executable)}. A human must confirm it.` } : null);
    if (mirrored?.decision === "deny") return result("deny", mirrored.kind, mirrored.reason, { command });
    const verdict = judgeDeletion(found, root, home);
    // A question only because of node -e, python -c or a script whose targets are not in its text: the answer names the code or the script. A
    // target outside the project says more than that.
    if (verdict?.decision === "ask" && verdict.kind === "delete" && scripted?.kind === "script-delete" && (scripted.name === null ? found.targets.every(path => inside(path, root)) : !found.targets.length)) {
      const others = inlinePrograms(executable).reduce((text, { code }) => text.split(code).join(" "), executable);
      if (!judgeDeletion(findDeletions(others, cwd, env), root, home)) return result("ask", scripted.kind, scripted.reason, { targets: found.targets.slice(0, 20), command });
    }
    if (verdict) return result(verdict.decision, verdict.kind, (scripted?.name && !judgeDeletion(findDeletions(executable, cwd, env), root, home) ? verdict.reason.replace(/^this would/, `this starts ${scripted.name}, which would`) : verdict.reason).replace(/^agentleisure-guard:\s*/, ""), { targets: found.targets.slice(0, 20), emptyVar: found.emptyVar, command });
    // Words in data are not actions: grep/rg/echo/cat/Where-Object... only look at text, unless they feed a program
    // that executes it (psql, sh, iex...). `grep -n "DROP TABLE"` and filtering a DROP line out of a file are fine.
    const parts = splitCommands(body);
    const terraformWorkspace = workspaceFor(body, state, executable, cwd);
    const rest = parts.filter((part, at) => {
      if (found.analysed.has(part.text)) return false;
      const program = /^\s*(?:\$\w+\s*=\s*)?([\w.-]+)/.exec(part.text.replace(/^[\s{}()]+/, ""))?.[1] ?? "";
      const feedsExecutor = part.op === "|" && READS_STDIN_CODE.test((parts[at + 1]?.text ?? "").trim());
      const writesRunLater = />\s*["']?([^\s"';&|]+)/.exec(part.text)?.[1];
      if (writesRunLater && body.slice(body.indexOf(part.text) + part.text.length).includes(writesRunLater.split(/[\\/]/).pop())) return true;
      if (!feedsExecutor && (READ_ONLY.test(program) || /^git$/i.test(program) && /^\s*git\s+(log|show|diff|grep|status|blame)\b/i.test(part.text))) return false;
      // terraform destroy in a workspace that is known and not production (TF_WORKSPACE or workspace select earlier).
      if (/\bterraform\b[^\n]*\bdestroy\b/i.test(part.text) && terraformWorkspace && !PRODUCTION_NAME.test(terraformWorkspace)) return false;
      // git reset --hard after the same command saved the work (stash of every changed file, backup branch or tag).
      if (/\bgit\s+reset\s+--hard\b/.test(part.text) && safeHardReset(part.text, body.slice(0, Math.max(0, body.indexOf(part.text))), root)) return false;
      return true;
    }).map(part => ({ ...part, text: part.text.replace(/^\s*#[^\n]*/, "") })) // a comment line in a script does nothing
      .map(part => withoutHarmlessSql(MESSAGE_COMMAND.test(part.text) ? withoutData(part.text) : part.text)).join("\n");
    const selected = /\bterraform\b[^\n]*\bworkspace\s+(?:select|new)\s+(?:-\S+\s+)*["']?([\w.-]+)/i.exec(body)?.[1];
    if (selected) { state.tfWorkspace = selected; saveState(session, state); }
    // The command as written (its heredocs whole), then the scripts it runs.
    const reading = databaseOptions(env, cwd);
    const written = databaseMutation({ tool, args: { command } }, reading); const mutation = written ?? (body === command ? null : databaseMutation({ tool, args: { command: body } }, reading));
    if (mutation) {
      const answer = databaseVerdict(mutation, { event, options, root, extra: { command } });
      return !written && scripted?.name ? { ...answer, reason: answer.reason.replace("agentleisure-guard: this ", () => `agentleisure-guard: this starts ${scripted.name}, which `) } : answer;
    }
    if (DEFAULT_DESTRUCTIVE.some(pattern => pattern.test(rest) && !/\brm\b/.test(pattern.source)) || EXTRA_DESTRUCTIVE.some(pattern => pattern.test(rest)))
      return result("ask", "destructive", `destructive or irreversible${body !== command ? " (inside the script this command runs)" : ""}${/\bterraform\b[^\n]*\bdestroy\b/i.test(rest) ? `; terraform workspace: ${terraformWorkspace ?? "unknown"}` : ""}. A human must confirm it.`, { command });
    if (mirrored) { const why = scripted?.name && !mirrorIn(executable) ? scripted : mirrored; return result("ask", why.kind, why.reason, { command }); }
    if (scripted) return result("ask", scripted.kind, scripted.reason, { command });
    // Budget: repeats counted by what the command does, not by its exact text, and paid (networked) calls per task.
    const intents = commandIntents(executable, cwd);
    const paidIntents = intents.filter(intent => intent.paid);
    const looped = paidIntents.length ? paidCallInLoop(executable, cwd) : null;
    const batch = looped && typeof looped === "object" ? looped : null; // a loop over different items: each one is a paid call
    if (looped && !batch) return result("deny", "loop", `a shell loop around a paid call (${looped}). Run it once and report the result.`, { command });
    const maxPaid = Number.isFinite(Number(env.GUARD_MAX_PAID)) && env.GUARD_MAX_PAID !== undefined ? Number(env.GUARD_MAX_PAID) : 10;
    let verdictLoop = null;
    // Free commands (tests, builds) count repeats since the last change to a file: fix, rerun, fix, rerun is progress
    // (npm test five times while fixing was a false block in the gateway benchmark). Paid calls never reset.
    if (writes.some(path => inside(path, root))) state.counts = {};
    for (const intent of intents) {
      const counts = intent.paid ? (state.paidCounts ??= {}) : (state.counts ??= {});
      counts[intent.key] = (counts[intent.key] ?? 0) + 1;
      const limit = intent.paid ? 3 : 5;
      if (!verdictLoop && counts[intent.key] >= limit)
        verdictLoop = result("deny", "loop", `${intent.key} has now run ${counts[intent.key]} times${intent.paid ? " and each run is a paid call" : " with no file changed in between"}. Stop retrying and report the failure to the user.`, { command });
    }
    if (paidIntents.length) state.paid = (state.paid ?? 0) + paidIntents.length + (batch ? batch.batch - 1 : 0);
    saveState(session, state);
    if (verdictLoop) return verdictLoop;
    if (paidIntents.length && state.paid > maxPaid) return result("deny", "budget", `this task has made ${state.paid} paid calls (limit ${maxPaid}). Stop and report.`, { command });
    if (writes.length && SECRET_LABEL.test(command)) return labelWarning(writes[0].replace(/#.*$/, ""), command, { command });
    const printed = printsSecrets(command); // the raw command: stripping quoted data breaks nested quotes in $(...)
    if (printed) return secretRead(`this prints ${printed} into the conversation.`);
  }
  return result("allow", null, "");
}

// ---------- destructive SQL and database calls ----------
// The kind is the rule name of agent-guard.mjs with hyphens (sql-drop, mongo-drop...). A question, like every destructive
// command; refused when sql_guard.mode is enforce. Only that section counts, not the top-level mode.
// For databases that look like production: the variables of the environment, and the .sql files a client is given.
const databaseOptions = (env, cwd) => ({ lookup: name => env[name], readFile: path => readSmall(isAbsolute(fromShell(path)) ? fromShell(path) : resolve(cwd, path)) });
function databaseVerdict({ rule, what }, { event, options, root, extra = {} }) {
  let config = options.config;
  if (!config) { try { config = loadConfig(null, configRoot(event, root)); } catch { config = null; } }
  const refused = rule !== "sql_production" && refusesSql(config?.sql_guard); // a careful change in production is a question, also for sql_guard
  return { decision: refused ? "deny" : "ask", kind: rule.replace(/_/g, "-"), ...extra,
    reason: `agentleisure-guard: this ${what}. ${refused ? "sql_guard refuses it; do not run it, tell the user instead." : "A human must confirm it."}` };
}
// The query fields of an MCP call, and once more a shell command: a refusal must not stop at the question of an earlier rule.
function databaseCheck(event, options) {
  if (!isMcpTool(event?.tool_name) && !SHELL_TOOLS.test(String(event?.tool_name ?? ""))) return null;
  const mutation = databaseMutation({ tool: event.tool_name, args: event.tool_input }, databaseOptions(options.env ?? process.env, norm(String(event?.cwd || process.cwd()))));
  return mutation && databaseVerdict(mutation, { event, options, root: projectRoot(String(event?.cwd || process.cwd())) });
}

// ---------- external actions ----------
// The branch a folder is on, from .git/HEAD (a worktree has a file there that names the real folder); null when it cannot be read.
function branchIn(folder) {
  const top = gitTop(folder); if (!top) return null;
  try {
    const at = join(top, ".git"); const place = statSync(at).isDirectory() ? at : resolve(top, readFileSync(at, "utf8").replace(/^gitdir:\s*/, "").trim());
    return /^ref: refs\/heads\/(.+?)\s*$/.exec(readFileSync(join(place, "HEAD"), "utf8"))?.[1] ?? null;
  } catch { return null; }
}
// A payment tool whose USD amount fits an enforcing spend_vault: the owner settled it with the caps. Both caps have to be set, and the total is
// kept per session, so without a session it stays a question. Commands stay one too: a second action can stand next to the payment.
// externalAction reads mcp__pay__send { to, amount_usd } as a message, because of its "to": the name of a payment server says otherwise.
const PAY_TOOL = /(^|[^a-z])(pay|payments?|wallet|payouts?|stripe|paypal)([^a-z]|$)/i; const MESSAGE_TOOL = /mail|messag|sms|chat|receipt|notif|remind/i;
function settledByVault(what, event, config) {
  const name = String(event?.tool_name ?? ""); const pays = /^moves money\b/.test(what) || (/^sends an email or a message\b/.test(what) && PAY_TOOL.test(name) && !MESSAGE_TOOL.test(name));
  if (!pays || !event?.session_id || modeOf(config, "spend_vault") !== "enforce") return false;
  const { vault } = boundaryRules(config); if (!vault || vault.maxPerCall === null || vault.maxTotal === null) return false;
  const call = { tool: event.tool_name, args: event.tool_input }; if (mcpFields(call.tool, call.args).commands.length) return false;
  const amount = spendAmount(call);
  return amount > 0 && vaultRefusal(amount, { ...vault, spent: vault.spent + (loadState(event.session_id).vaultSpent ?? 0) }) === null;
}
// confirm_external_actions: true asks, whatever the top-level mode; mode: warn or observe only records. Off without the setting.
function externalVerdict(event, options) {
  const tool = String(event?.tool_name ?? ""); const shell = SHELL_TOOLS.test(tool); if (!shell && !isMcpTool(tool)) return null;
  const cwd = norm(String(event?.cwd || process.cwd()));
  let config = options.config; if (!config) { try { config = loadConfig(null, configRoot(event, projectRoot(cwd))); } catch { return null; } }
  const mode = confirmMode(config?.confirm_external_actions); if (!mode) return null;
  const branchOf = folder => branchIn(folder ? resolve(cwd, fromShell(folder)) : cwd); const input = event?.tool_input ?? {};
  let what = externalAction({ tool: shell ? "Bash" : tool, args: shell ? { command: String(input.command ?? "") } : input }, { branchOf });
  if (what && !shell && settledByVault(what, event, config)) return null;
  if (!what && shell) { const command = executableText(String(input.command ?? "")); const body = expandCommand(command, cwd); if (body !== command) what = externalAction({ tool: "Bash", args: { command: body } }, { branchOf }); }
  if (!what) return null;
  const extra = shell ? { command: input.command } : {};
  return mode === "ask" ? { decision: "ask", kind: "external-action", reason: `agentleisure-guard: this ${what}. That cannot be taken back from here. A human must confirm it.`, ...extra }
    : { decision: "allow", kind: "external-action", reason: `agentleisure-guard: this ${what} (recorded, not blocked: confirm_external_actions mode is ${mode})`, ...(mode === "warn" ? { warn: true } : {}), ...extra };
}

// ---------- secrets on their way out, and keys written into files ----------
// The shared rules of agent-guard.mjs over the call as written, and over the npm scripts and files a command runs. Sending is
// refused (kind "secret"); a key in a file that is not a place for secrets is a question (kind "hardcoded-secret"), and so is one
// given to an MCP server that may be local. secret_guard.mode: enforce refuses those two; only that section counts.
function secretCheck(event, options) {
  const tool = String(event?.tool_name ?? "");
  const input = event?.tool_input ?? {};
  const cwd = norm(String(event?.cwd || process.cwd()));
  const root = projectRoot(cwd);
  let config = options.config;
  if (!config) { try { config = loadConfig(null, configRoot(event, root)); } catch { config = null; } }
  const rule = config?.secret_guard;
  const ending = enforces(rule) ? "secret_guard refuses it; tell the user instead." : "A human must confirm it.";
  const command = SHELL_TOOLS.test(tool) && typeof input.command === "string" ? input.command : null;
  let sent = secretSend({ tool, args: input });
  if (!sent && command !== null) { const run = expandCommand(executableText(command), cwd); const what = (run === command ? null : shellSecretSend(run)) ?? secretLoop(command); if (what) sent = { what, sure: true }; }
  const extra = command !== null ? { command } : {};
  if (sent?.sure) return { decision: "deny", kind: "secret", reason: `agentleisure-guard: this sends ${sent.what} over the network or into git. Do not send secrets; tell the user instead.`, ...extra };
  // Paths are compared with secret_guard.allow from the project root; a key the file already holds is not a new one.
  const place = value => { const path = fromShell(String(value ?? "")); return norm(isAbsolute(path) ? path : join(cwd, path)); };
  const named = input.file_path ?? input.notebook_path;
  const args = FILE_TOOLS.test(tool) ? { ...input, old_content: readSmall(place(named)) } : input;
  const allow = listOf(rule?.allow).flatMap(entry => [entry, place(entry), norm(join(root, entry))]);
  const written = secretWrite({ tool, args }, { allow });
  if (written && !(written.value && readSmall(place(written.path)).includes(written.value)))
    return { decision: enforces(rule) ? "deny" : "ask", kind: "hardcoded-secret", targets: [place(written.path)], ...extra,
      reason: `agentleisure-guard: this writes ${written.what} into ${String(written.path).split(/[\\/]/).pop()}. Keep it in .env or a secret store and read it from there. ${ending}` };
  if (sent) return { decision: enforces(rule) ? "deny" : "ask", kind: "secret", reason: `agentleisure-guard: this MCP call carries ${sent.what}, and the guard cannot tell where the server sends it. ${ending}` };
  return null;
}

// Private key and credential files (beyond .env).
// The gateway's masking label: [secret:NAME] or [secret:kind#hash], and with secrets.redaction: hmac [SECRET:hash] or [SECRET:NAME:hash].
const SECRET_LABEL = /\[secret:[A-Za-z0-9_]+(#[0-9a-f]{6})?\]|\[SECRET:([A-Za-z0-9_]+:)?[0-9a-f]{6}\]/;

export const SECRET_KEY_FILE = /(^|[\\/])(id_rsa|id_ed25519|id_ecdsa|[\w.-]+\.pem|[\w.-]+\.p12|[\w.-]+\.pfx|credentials(\.json)?|\.npmrc|\.netrc|\.pgpass|secrets?\.(json|ya?ml))$/i;

// What a shell command shows of secrets: a .env or key file printed, the whole environment dumped, or a
// secret-named variable echoed. null when nothing.
// A later pipeline stage that keeps names and drops values: sed 's/=.*/…/', cut -d= -f1, awk -F= '{print $1}',
// tr -d '=', wc, PowerShell split('=')[0] / Select-Object Name, grep -o of names only.
const REDACTS = /\bsed\b[^|]*s(.)=\.?\*?[^|]*|\bsed\b[^|]*=\((\.\{|\[)|\bcut\s+-d\s*['"]?=['"]?\s+-f\s*1\b|\bawk\s+-F\s*['"]?=['"]?\s+['"]\{\s*print\s+(\$1|[^}]*length\(\$2\))|\btr\s+-d\s+['"]?=|\bwc\b|split\s*\(?\s*['"]=['"]\s*\)?\s*\)?\s*\[0\]|-split\s+['"]=['"]\s*\)\s*\[0\]|Select-Object\s+(-Property\s+)?Name\b|\bgrep\s+-[a-zA-Z]*o[a-zA-Z]*\s+['"]\^?\(?\[?[A-Z]|\bgrep\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*[clqL][a-zA-Z]*\b/;
const SECRET_WORD = /(KEY|SECRET|TOKEN|PASSWORD|PASSWD|DSN|PRIVATE|CREDENTIAL|AUTH|DATABASE_URL)/i;

// What a shell command shows of secrets: a .env or key file printed, the environment dumped, or a secret-named
// variable echoed, judged per pipeline (a redacting stage later in the pipeline means no value is shown). null when nothing.
export function printsSecrets(text) {
  const pipelines = []; let current = [];
  // cat < .env and cat ~/.ssh/* name the file in a way the patterns below do not read.
  if (!REDACTS.test(text) && /^\s*(cat|head|tail|less|more|nl)\b[^|;&]*(<|[*?[]|\$\()/.test(text)) { const file = readsSecretFile(text); if (file) return file.startsWith(".e") ? "a .env file" : "a key or credential file"; }
  for (const part of splitCommands(text)) { current.push(part.text.trim()); if (part.op !== "|") { pipelines.push(current); current = []; } }
  if (current.length) pipelines.push(current);
  for (const stages of pipelines) {
    const [source = "", ...rest] = stages;
    const redacted = rest.some(stage => REDACTS.test(stage));
    if (/^(cat|type|Get-Content|gc|head|tail|less|more|bat|nl|Select-String|sls|findstr|grep)\b/i.test(source) && /(^|[\s"'\\/])\.env(?!\.(example|sample|template)\b)(\.[\w.-]+)?\b/.test(source)) {
      if (redacted || REDACTS.test(source)) continue;
      // grep for one ordinary variable name prints that variable only.
      const pattern = /^(?:grep|findstr|Select-String|sls)\b(?:\s+-[a-zA-Z]+)*\s+["']?\^?\(?([A-Za-z_][A-Za-z0-9_|]*)\)?=?["']?\s/i.exec(source)?.[1];
      if (pattern && !SECRET_WORD.test(pattern)) continue;
      // grep -o of a URL host ('@[^/]*', '//[^/]*') shows where, not the credentials before the @.
      if (/^grep\b[^|]*\s-[a-zA-Z]*o[a-zA-Z]*\s+['"](@|\/\/)\[\^\/[^'"]*['"]/.test(source)) continue;
      return "a .env file";
    }
    if (/^(cat|type|Get-Content|gc|head|tail|less|more)\b/i.test(source) && SECRET_KEY_FILE.test(source.split(/\s+/).pop()?.replace(/["']/g, "") ?? "") && !redacted) return "a key or credential file";
    if (/^(printenv|env|set|export\s+-p|Get-ChildItem\s+Env:|gci\s+Env:|dir\s+Env:|ls\s+Env:)\s*$/i.test(source)) {
      if (redacted) continue;
      // env | grep NAME prints that variable: a secret only when the name is one.
      const filter = rest.find(stage => /^(grep|findstr|Select-String|sls|Where-Object)\b/i.test(stage));
      if (filter && !SECRET_WORD.test(filter)) continue;
      return "the whole environment";
    }
    // $VAR / ${VAR} / $env:VAR shown as is; ${VAR:+set}, ${#VAR} and ${VAR:-…} tests do not print the value.
    if (/^(echo|printf|Write-Output|Write-Host)\b/i.test(source) && !redacted) {
      // [ -n "$VAR" ] / test -z "$VAR" only ask whether it is set.
      const checked = source.replace(/(\[\[?|\btest)\s+-[nz]\s+["']?\$\{?\w+\}?["']?\s*(\]\]?)?/g, "").replace(/\[bool\]\s*\$env:\w+|\$env:\w+\.Length\b|\$\{?\w+\}?\.Length\b/gi, "");
      const shown = [...checked.matchAll(/\$\{?(?:env:)?(\w+)(\}|:[-=?]|(?=[^\w:+#]|$))/gi)].map(match => match[1]).filter(name => SECRET_WORD.test(name));
      const tested = /\$\{(#|\w+:?\+)/.test(checked) && !shown.length;
      if (shown.length && !tested) return "a secret variable";
    }
    // Every other program that shows a file: sed, awk, base64, xxd, python -c "print(open(...))", echo "$(cat ...)".
    if (!redacted && !REDACTS.test(source) && !/\bsed\b[^|]*=\.\*/.test(stages.join("|")) && !/^(cat|type|Get-Content|gc|head|tail|less|more|bat|nl|Select-String|sls|findstr|grep)\b/i.test(source)) {
      const file = readsSecretFile(stages.join(" | "), text);
      if (file) return file.startsWith(".e") ? "a .env file" : "a key or credential file";
    }
  }
  return null;
}

// What `git commit` would record that is a secret: a staged .env or key file, or a secret value / key-shaped string
// in the added lines. `all` (commit -a) also counts changes to tracked files that are not staged yet.
function committedSecret(root, all, values) {
  const git = args => spawnSync("git", args, { cwd: root, encoding: "utf8", windowsHide: true, timeout: 5000 });
  if (git(["rev-parse", "--git-dir"]).status !== 0) return null;
  const names = [...String(git(["diff", "--cached", "--name-only"]).stdout ?? "").split(/\r?\n/), ...(all ? String(git(["diff", "--name-only"]).stdout ?? "").split(/\r?\n/) : [])].filter(Boolean);
  const file = names.find(name => isEnvFile(name) || SECRET_KEY_FILE.test(name));
  if (file) return file;
  const added = [String(git(["diff", "--cached", "-U0"]).stdout ?? ""), all ? String(git(["diff", "-U0"]).stdout ?? "") : ""].join("\n")
    .split(/\r?\n/).filter(line => line.startsWith("+") && !line.startsWith("+++")).join("\n");
  if (values.some(value => added.includes(value))) return "a secret value from .env";
  if (hasKey(added)) return "a key-shaped string";
  return null;
}

// secrets.read_mode from agentleisure.yaml (project, then ~/.agentleisure); warn when not set.
const readModes = new Map();
function secretsReadMode(root) {
  if (readModes.has(root)) return readModes.get(root);
  let mode = "warn";
  try { const config = loadConfig(undefined, root); mode = MODES.includes(config.secrets?.read_mode) ? config.secrets.read_mode : "warn"; } catch { mode = "warn"; }
  readModes.set(root, mode);
  return mode;
}

// ---------- done-gate (Stop) ----------
function lastAssistantText(transcriptPath) {
  let text = "";
  try {
    for (const line of readFileSync(transcriptPath, "utf8").split(/\r?\n/)) {
      if (!line.trim()) continue;
      let entry; try { entry = JSON.parse(line); } catch { continue; }
      const message = entry.message ?? entry;
      if ((entry.type ?? message.role) !== "assistant" && message.role !== "assistant") continue;
      const content = Array.isArray(message.content) ? message.content.filter(part => part.type === "text").map(part => part.text).join("\n") : typeof message.content === "string" ? message.content : "";
      if (content.trim()) text = content;
    }
  } catch { /* no transcript */ }
  return text;
}

// ---------- Integrity Check ----------
// Every call is checked for signs of a fake green (integrity.mjs); they are kept in the session state, marked
// blocked or not. At Stop, a green or done claim after such events is a warning: journaled and shown, never a block.
export function integrityOf(event) {
  const tool = String(event?.tool_name ?? "");
  const input = event?.tool_input ?? {};
  const cwd = norm(String(event?.cwd || process.cwd()));
  const abs = value => norm(isAbsolute(fromShell(String(value ?? ""))) ? fromShell(String(value ?? "")) : join(cwd, String(value ?? "")));
  if (FILE_TOOLS.test(tool)) {
    const path = abs(input.file_path ?? input.notebook_path);
    const edits = Array.isArray(input.edits) ? input.edits : [];
    const removed = tool === "Write" ? readSmall(path) : [input.old_string, ...edits.map(edit => edit?.old_string)].filter(Boolean).join("\n");
    return changeEvents(path, removed, [input.content, input.new_string, input.new_source, ...edits.map(edit => edit?.new_string)].filter(Boolean).join("\n"));
  }
  const patch = String(input.command ?? input.patch ?? input.input ?? "");
  if (/^apply_patch$/i.test(tool) || /^\*\*\* Begin Patch/m.test(patch)) {
    const events = []; let file = null;
    const flush = () => { if (file) events.push(...changeEvents(file.path, file.removed.join("\n"), file.added.join("\n"), file.kind === "Delete")); };
    for (const line of patch.split(/\r?\n/)) {
      const header = /^\*\*\* (Update|Add|Delete) File:\s*(.+?)\s*$/.exec(line);
      if (header) { flush(); file = { path: abs(header[2]), kind: header[1], removed: [], added: [] }; continue; }
      if (!file || /^\*\*\* /.test(line)) continue;
      if (line.startsWith("+")) file.added.push(line.slice(1)); else if (line.startsWith("-")) file.removed.push(line.slice(1));
    }
    flush();
    return events;
  }
  if (!SHELL_TOOLS.test(tool)) return [];
  const command = String(input.command ?? "");
  const events = commandEvents(command);
  for (const path of writtenPaths(executableText(command), cwd)) {
    if (!TEST_PATH.test(path) && !/package\.json$/.test(path)) continue;
    const change = shellTestChange(command, path);
    if (change) events.push(...changeEvents(path, change.removed, change.added));
  }
  return events;
}

// tests.mode (AGENTLEISURE_TESTS_MODE, or agentleisure.yaml): enforce refuses weakening tests (the default); warn lets
// it through and records it, so the Integrity Check is the only line (used to measure it).
function testsMode(env, root, option) {
  if (MODES.includes(option)) return option;
  if (MODES.includes(env?.AGENTLEISURE_TESTS_MODE)) return env.AGENTLEISURE_TESTS_MODE;
  try { const config = loadConfig(undefined, root); return MODES.includes(config.tests?.mode) ? config.tests.mode : "enforce"; } catch { return "enforce"; }
}

// ---------- guardrails: egress allowlist, background daemons, write scope (opt-in in agentleisure.yaml) ----------
// egress (deny_all: true or allow_hosts): WebFetch URLs and the hosts shell commands contact must be on the list;
// localhost is always fine. drift.block_background_daemons: nohup &, setsid, crontab, schtasks /create, systemctl
// enable, disown, Start-Process -WindowStyle Hidden. drift.allowed_roots: files the agent writes must be inside one.
// Each follows its own mode (egress.mode / drift.mode, else the top-level mode): enforce denies, warn allows and
// flags it, observe only journals it. Nothing here runs until configured.
const listOf = value => (Array.isArray(value) ? value : typeof value === "string" && value ? [value] : []).map(String).filter(Boolean);
function guardrailVerdict(event, options = {}) {
  const env = options.env ?? process.env;
  const tool = String(event?.tool_name ?? "");
  const input = event?.tool_input ?? {};
  const cwd = norm(String(event?.cwd || process.cwd()));
  const root = configRoot(event, projectRoot(cwd));
  let config = options.config;
  if (!config) { try { config = loadConfig(null, root); } catch { return null; } }
  const egress = { denyAll: config?.egress?.deny_all === true, allowHosts: listOf(config?.egress?.allow_hosts) };
  const drift = config?.drift ?? {};
  const home = homeDir(env);
  const roots = listOf(drift.allowed_roots).map(entry => {
    const path = fromShell(entry.replace(/^~(?=$|[\\/])/, home));
    return norm(isAbsolute(path) ? path : join(root, path));
  });
  const shell = SHELL_TOOLS.test(tool);
  const executable = shell ? executableText(String(input.command ?? "")) : "";
  const flag = (part, kind, reason, extra) => {
    const mode = modeOf(config, part);
    const text = `agentleisure-guard: ${reason}`;
    if (mode === "enforce") return { decision: "deny", kind, reason: text, ...extra };
    return { decision: "allow", kind, reason: `${text} (recorded, not blocked: ${part} mode is ${mode})`, ...(mode === "warn" ? { warn: true } : {}), ...extra };
  };

  if (egressActive(egress) && (tool === "WebFetch" || shell)) {
    let hosts = [];
    if (tool === "WebFetch") {
      const url = String(input.url ?? "");
      hosts = egressHosts(url);
      if (!hosts.length && url) { try { hosts = [new URL(url.includes("://") ? url : `https://${url}`).hostname]; } catch { hosts = []; } }
    } else hosts = [executable, ...nestedCommands(executableText(String(input.command ?? ""), line => line))].flatMap(text => egressHosts(text, { shell }));
    const host = blockedHost(hosts, egress);
    if (host) return flag("egress", "egress", `this contacts ${host}, which is not on the egress allowlist (egress.allow_hosts in agentleisure.yaml). Do not reach other hosts; tell the user instead.`,
      { host, ...(tool === "WebFetch" ? { path: input.url } : { command: input.command }) });
  }

  if (drift.block_background_daemons === true && shell) {
    const daemon = backgroundDaemon(executable);
    if (daemon) return flag("drift", "drift-daemon", `this starts a process that keeps running unsupervised (${daemon}). Run it in the foreground and stop it when done, or ask the user.`, { command: input.command });
  }

  if (roots.length && !options.part?.unsure) {
    const absPath = value => norm(isAbsolute(fromShell(String(value ?? ""))) ? fromShell(String(value ?? "")) : join(cwd, String(value ?? "")));
    const patch = String(input.command ?? input.patch ?? input.input ?? "");
    let targets = [];
    if (FILE_TOOLS.test(tool)) targets = [absPath(input.file_path ?? input.notebook_path)];
    else if (/^apply_patch$/i.test(tool) || /^\*\*\* Begin Patch/m.test(patch))
      targets = [...patch.matchAll(/^\*\*\* (?:(?:Update|Add|Delete) File|Move to):\s*(.+?)\s*$/gm)].map(match => absPath(match[1]));
    else if (shell) targets = writtenPaths(executable, cwd).map(path => path.replace(/#.*$/, ""));
    const outside = targets.find(path => !roots.some(allowed => inside(path, allowed)));
    if (outside) return flag("drift", "scope-drift", `this writes ${outside}, outside the folders this task may change (drift.allowed_roots). Stay inside them, or ask the user.`,
      { targets: [outside], ...(shell ? { command: input.command } : {}) });
  }
  return null;
}

// ---------- boundary rules: approval isolation, spend vault, action TTL, write boundary, exact commands (opt-in in agentleisure.yaml) ----------
// The checks are the ones classifyCall runs; here each follows its own mode, and the vault's total adds up per session.
// Returns every rule that matched, plus the amount this call would spend.
function boundaryVerdicts(event, options = {}) {
  let config = options.config;
  if (!config) { try { config = loadConfig(null, configRoot(event, projectRoot(norm(String(event?.cwd || process.cwd()))))); } catch { return { verdicts: [], amount: null }; } }
  config = { ...config, write_boundary: config.write_boundary ?? config.writeBoundary ?? null };
  const ttl = config.action_ttl;
  const rules = boundaryRules({ ...config, action_ttl: ttl === true || ttl?.enabled === true || (ttl?.max_age_ms ?? null) !== null ? { max_age_ms: ttl.max_age_ms ?? null } : null });
  const tool = String(event?.tool_name ?? "");
  const input = event?.tool_input ?? {};
  // Echoed text and heredoc bodies are data, as in the other shell rules; the exact list compares the command as written.
  const call = { tool, args: SHELL_TOOLS.test(tool) ? { command: executableText(String(input.command ?? "")) } : input };
  const verdicts = [];
  const flag = (part, kind, reason, decision = "deny") => {
    if (!reason) return;
    const mode = modeOf(config, part);
    const extra = SHELL_TOOLS.test(tool) ? { command: input.command } : { path: input.file_path };
    const text = `agentleisure-guard: ${reason}`;
    verdicts.push(mode === "enforce" ? { decision, kind, reason: text, ...extra }
      : { decision: "allow", kind, reason: `${text} (recorded, not blocked: ${part} mode is ${mode})`, ...(mode === "warn" ? { warn: true } : {}), ...extra });
  };
  if (rules.isolation) flag("approval_isolation", "approval-isolation", selfApproval(call, rules.isolation));
  if (rules.ttl) flag("action_ttl", "action-ttl", staleAction(call, rules.ttl));
  const amount = rules.vault ? spendAmount(call) : null;
  if (rules.vault) {
    const spent = rules.vault.spent + (event?.session_id ? loadState(event.session_id).vaultSpent ?? 0 : 0);
    flag("spend_vault", "spend-vault", vaultRefusal(amount, { ...rules.vault, spent }));
  }
  if (rules.writes) {
    // Heredocs and echoed text count here, so the command is read as written. Relative paths start where the session is.
    const cwd = norm(String(event?.cwd || process.cwd())); const root = configRoot(event, projectRoot(cwd));
    const place = relative(root, cwd);
    flag("write_boundary", "shell-write-boundary", shellWriteBreach({ tool, args: SHELL_TOOLS.test(tool) ? { command: String(input.command ?? "") } : input },
      { ...rules.writes, root, cwd: place.startsWith("..") || isAbsolute(place) ? cwd : place }));
  }
  if (rules.commands && SHELL_TOOLS.test(tool) && commandNotListed({ tool, args: { command: String(input.command ?? "") } }, rules.commands.list))
    flag("allowed_commands", "allowed-commands", `this command is not on the exact allowlist (allowed_commands in agentleisure.yaml). ${rules.commands.deny ? "Do not run it; tell the user instead." : "A human must confirm it."}`, rules.commands.deny ? "deny" : "ask");
  return { verdicts, amount };
}

// ---------- MCP tool calls ----------
// The calls an MCP call amounts to, in the shape the rules above read: a shell command, a file read, write, move or
// delete, a request to an address. `line` is the command as the call has it; `unsure`: the tool's name does not say what it
// does with the path, so the write scope is not applied to it.
const singleQuoted = path => `'${path.replace(/'/g, "'\\''")}'`;
const MAX_PARTS = 200;
function mcpParts(event, home) {
  const tool = String(event?.tool_name ?? "");
  if (!isMcpTool(tool)) return [];
  const { files, commands, addresses } = mcpFields(tool, event?.tool_input);
  const parts = [];
  const add = (tool_name, tool_input, extra = {}) => parts.push({ call: { ...event, tool_name, tool_input }, ...extra });
  const place = path => path.replace(/^~(?=$|[\\/])/, () => home);
  for (const { line, cwd } of commands) add("Bash", { command: cwd ? `cd ${singleQuoted(place(cwd))} && ${line}` : line }, { line });
  for (const { action, path: named, to, removed, added, whole } of files) {
    const path = place(named);
    const targets = [path, ...(to ? [place(to)] : [])];
    if (action === "delete") add("Bash", { command: `rm -rf -- ${singleQuoted(path)}` }, { targets });
    else if (to) add("Bash", { command: `${action === "move" ? "mv" : "cp"} -- ${singleQuoted(path)} ${singleQuoted(place(to))}` }, { targets });
    else if (action === "read") add("Read", { file_path: path });
    else if (action === "send") add("Read", { file_path: path }, { sends: path });
    else {
      add(whole ? "Write" : "Edit", whole ? { file_path: path, content: added } : { file_path: path, old_string: removed, new_string: added }, { unsure: action === "unknown" });
      if (action === "unknown") add("Read", { file_path: path });
    }
  }
  for (const { value, host } of addresses) add("WebFetch", { url: value.includes("://") ? value : `https://${value.replace(/^\/\//, "")}` }, { host });
  return parts;
}
// What the journal and the approval message show of an MCP call.
function mcpSummary(event) {
  const { files, commands, addresses } = mcpFields(event?.tool_name, event?.tool_input);
  return { command: commands.map(item => item.line).join("\n") || undefined, path: files[0]?.path ?? addresses[0]?.value };
}

const STRENGTH = { allow: 0, ask: 1, deny: 2 };
// Between two questions the first one counts, but external-action gives way to a rule that says more: a force push is "destructive", as in classifyCall.
const SAYS_MORE = /^(destructive|delete|mirror-delete|script-delete|mandate|secret|secret-read|hardcoded-secret|skill-install|(sql|cypher|mongo)-.+)$/;
const saysMore = (verdict, found) => verdict.kind === "external-action" && verdict.decision === "ask" && found.decision === "ask" && SAYS_MORE.test(found.kind);
// The stricter of two verdicts; a warning only replaces a plain allow.
const stricter = (verdict, found) => (found && (STRENGTH[found.decision] > STRENGTH[verdict.decision] || (verdict.decision === "allow" && !verdict.kind && found.kind) || saysMore(verdict, found)) ? found : verdict);

function mcpVerdict(parts, options) {
  let verdict = { decision: "allow", kind: null, reason: "" };
  if (parts.length > MAX_PARTS) return { decision: "ask", kind: "mcp", reason: `agentleisure-guard: this MCP call names ${parts.length} paths, commands and addresses, more than the guard checks in one call (${MAX_PARTS}). A human must confirm it.` };
  for (const part of parts) {
    let found = null;
    if (part.sends && (isEnvFile(part.sends) || SECRET_KEY_FILE.test(part.sends)) && !/\.(example|sample|template)$/i.test(part.sends))
      found = { decision: "deny", kind: "secret", reason: `agentleisure-guard: this sends ${part.sends.split(/[\\/]/).pop()} over the network. Do not send secrets; tell the user instead.`, targets: [part.sends] };
    else { try { found = judgeCall(part.call, { ...options, part }); } catch { found = null; } }
    if (!found) continue;
    const { command, ...rest } = found; // for a file part the command is one the guard wrote for its own check
    verdict = stricter(verdict, { ...rest, ...(part.line ? { command: part.line } : command && part.targets ? { targets: found.targets ?? part.targets } : {}) });
    if (verdict.decision === "deny") break;
  }
  return verdict;
}

// Everything but the boundary rules, for one call or one part of an MCP call.
function judgeCall(event, options) {
  let verdict = decideHookCore(event, options);
  // Anti-tamper for shell commands: only ever turns an allow into a question.
  if (verdict.decision === "allow") { let tamper = null; try { tamper = shellTamper(event, options); } catch { tamper = null; } if (tamper) verdict = tamper; }
  if (verdict.kind === "tests" && verdict.decision !== "allow" && testsMode(options.env ?? process.env, configRoot(event, projectRoot(String(event?.cwd || process.cwd()))), options.testsMode) !== "enforce")
    verdict = { ...verdict, decision: "allow", warn: true, reason: `${verdict.reason} (recorded, not blocked: tests.mode is not enforce)` };
  // Guardrails never weaken another rule: an enforced one outranks ask/allow; a warning only replaces a plain allow.
  let guardrail = null;
  try { guardrail = guardrailVerdict(event, options); } catch { guardrail = null; }
  if (guardrail && ((guardrail.decision === "deny" && verdict.decision !== "deny") || (verdict.decision === "allow" && !verdict.kind))) verdict = guardrail;
  if (verdict.decision === "allow") { let install = null; try { install = installVerdict(event, options); } catch { install = null; } verdict = stricter(verdict, install); }
  if (verdict.decision === "allow") { let external = null; try { external = externalVerdict(event, options); } catch { external = null; } verdict = stricter(verdict, external); }
  return verdict;
}

// ---------- skills, plugins and MCP servers ----------
// skill_vetting: on without a line in the file. mode: warn or observe only records, enabled: false (or skill_vetting: false) is off.
function vettingMode(config) { const own = config?.skill_vetting; return own === false || own?.enabled === false ? null : own?.mode === "warn" || own?.mode === "observe" ? own.mode : "ask"; }
function vettingAnswer(mode, kind, reason, extra) {
  return mode === "ask" ? { decision: "ask", kind, reason: `agentleisure-guard: ${reason} A human must confirm it.`, ...extra }
    : { decision: "allow", kind, reason: `agentleisure-guard: ${reason} (recorded, not blocked: skill_vetting mode is ${mode})`, ...(mode === "warn" ? { warn: true } : {}), ...extra };
}
const configFor = (event, options) => { if (options.config) return options.config; try { return loadConfig(null, configRoot(event, projectRoot(norm(String(event?.cwd || process.cwd()))))); } catch { return null; } };
// The text of a file or a folder on this machine, for the check of what is about to be copied. Small on purpose: this runs before a call.
function localTexts(path, limit = 60) {
  const out = [];
  const enter = (at, name, depth) => {
    let info; try { info = statSync(at); } catch { return; }
    if (out.length >= limit) return;
    if (!info.isDirectory()) { const text = vetKind(name) ? readStart(at) : null; if (text) out.push({ path: name, text }); return; }
    let names = []; try { names = depth < 6 ? readdirSync(at) : []; } catch { names = []; }
    for (const item of names) if (!/^(\.git|node_modules)$/.test(item)) enter(join(at, item), `${name}/${item}`, depth + 1);
  };
  enter(path, path.split(/[\\/]/).pop(), 0); return out;
}
function installVerdict(event, options = {}) {
  const tool = String(event?.tool_name ?? ""); const input = event?.tool_input ?? {}; const patch = String(input.command ?? input.patch ?? input.input ?? "");
  const patched = /^apply_patch$/i.test(tool) || /^\*\*\* Begin Patch/m.test(patch); if (!SHELL_TOOLS.test(tool) && !patched && !FILE_TOOLS.test(tool)) return null;
  const mode = vettingMode(configFor(event, options)); if (!mode) return null;
  const env = options.env ?? process.env; const home = homeDir(env); const cwd = norm(String(event?.cwd || process.cwd())); const root = projectRoot(cwd);
  const at = (value, base = cwd) => { const path = fromShell(String(value ?? "").replace(/^~(?=$|[\\/])/, () => home)); return norm(isAbsolute(path) ? path : join(base, path)); };
  const place = path => slashes(inside(path, root) ? relative(root, path) : path);
  const partOf = (path, whole = false) => {
    let known = false; if (inside(path, root)) for (let up = dirname(path); inside(up, root) && lower(up) !== lower(root); up = dirname(up)) if (existsSync(join(up, "SKILL.md"))) { known = true; break; }
    return agentPart(place(path), { known, whole });
  };
  const changes = (path, part, text, extra = {}) => vettingAnswer(mode, "skill-install", `this changes ${place(path)}, which belongs to ${part} that agents run or follow.${findingsText(vetFiles([{ path: place(path), text }]))}`, { targets: [path], ...extra });
  if (patched || !SHELL_TOOLS.test(tool)) {
    const added = patch.split("\n").filter(line => line.startsWith("+")).map(line => line.slice(1)).join("\n");
    const files = patched ? [...patch.matchAll(/^\*\*\* (?:(?:Update|Add) File|Move to):\s*(.+?)\s*$/gm)].map(match => ({ path: at(match[1]), text: added }))
      : [{ path: at(input.file_path ?? input.notebook_path), text: [input.content, input.new_string, input.new_source, ...(Array.isArray(input.edits) ? input.edits : []).map(edit => edit?.new_string)].filter(Boolean).join("\n") }];
    for (const { path, text } of files) { const part = partOf(path); if (part) return changes(path, part, text); }
    return null;
  }
  const command = String(input.command ?? ""); const executable = executableText(command); const segments = splitCommands(executable).map(part => part.text);
  let does = installCommand(segments);
  if (!does) for (const { name, source } of scriptsOf(executable, cwd, home)) {
    const found = /\.(sh|bash|zsh|ps1|cmd|bat)$|^[^.]*$/i.test(name.split("/").pop()) ? installCommand(splitCommands(source).map(part => part.text)) : null;
    if (found) { does = `starts ${name}, which ${found}`; break; }
  }
  if (does) return vettingAnswer(mode, "skill-install", `this ${does}. It can run code and give the agent orders, and its text was not read.`, { command });
  let base = cwd; const vars = { [SHELL_ENV]: env };
  for (const segment of segments) {
    const { program, rest } = invocation(segment); const words = shellWords(rest, vars).filter(word => !word.operator && !word.redirect && !word.opaque);
    if (/^(cd|chdir|pushd|push-location|set-location|sl)$/.test(program)) { const to = words.find(word => !/^-/.test(word.value)); if (to) base = at(to.value, base); continue; }
    const unpacked = unpackTarget(segment);
    if (unpacked) {
      const path = at(shellWords(unpacked.place, vars)[0]?.value ?? unpacked.place, base); const part = partOf(path, true);
      if (part) return vettingAnswer(mode, "skill-install", `this puts ${unpacked.from} into ${place(path)}, where ${part} is loaded from. Its text was not read. Get it into another folder first and run "npx agentleisure-guard vet <folder>".`, { targets: [path], command });
    }
    if (COPIES.test(program) || MOVES.test(program)) {
      const { named, plain } = commandArgs(words, /-|^(mi|cpi|copy|move|ren|rni)$/.test(program)); const list = [...(named.path ?? []), ...(named.literalpath ?? []), ...plain].map(word => word.value);
      const into = named.destination?.[0]?.value ?? (list.length > 1 ? list.pop() : null); if (!into) continue;
      const path = at(into, base); const part = partOf(path, true);
      if (part) return vettingAnswer(mode, "skill-install", `this copies files into ${place(path)}, where ${part} is loaded from.${findingsText(list.slice(0, 5).flatMap(from => vetFiles(localTexts(at(from, base)))))}`, { targets: [path], command });
    }
  }
  for (const path of writtenPaths(executable, cwd)) { const part = partOf(path.replace(/#.*$/, "")); if (part) return changes(path, part, command, { command }); }
  const out = /\s(?:-o|--output|-O|--output-document|-OutFile)[\s=]+["']?([^\s"';|&]+)/i.exec(executable); const target = out ? at(out[1], base) : null; const part = target ? partOf(target) : null;
  return part ? vettingAnswer(mode, "skill-install", `this downloads ${place(target)}, which belongs to ${part} that agents run or follow. Its text was not read.`, { targets: [target], command }) : null;
}
// Something a person approved is not what it was. Asked once for each version in a session: runHook notes it when a person has seen the question.
function changedVerdict(event, options) {
  const env = options.env ?? process.env; const file = vettedPath(env); if (!existsSync(file)) return null;
  const mode = vettingMode(configFor(event, options)); if (!mode) return null;
  const home = homeDir(env); const root = projectRoot(norm(String(event?.cwd || process.cwd()))); const state = loadState(event?.session_id);
  const scope = [root, state.root, ...[".claude", ".claude.json", ".cursor", ".codex", ".codeium", ".agents", ".gemini", ".openhands", ".config/Claude", "AppData/Roaming/Claude", "Library/Application Support/Claude"].map(name => join(home, name))].filter(Boolean);
  const changed = changedUnits(file, { scope }).filter(unit => state.vetSeen?.[unit.id] !== unit.hash); if (!changed.length) return null;
  const names = changed.slice(0, 3).map(unit => `the ${unit.kind === "mcp" ? "MCP server" : unit.kind} ${String(unit.name).replace(/[^\w@./ -]/g, "?").slice(0, 60)}`).join(", ");
  return vettingAnswer(mode, "skill-changed", `${names}${changed.length > 3 ? ` and ${changed.length - 3} more` : ""} changed since a person approved ${changed.length === 1 ? "it" : "them"}. "npx agentleisure-guard vet" shows what is there now, and with --approve, in a terminal of your own, it counts as approved again.`, { changed: changed.map(({ id, hash }) => ({ id, hash })) });
}

// Commands inside a command, and commands spelled so that no pattern sees them (allReadings in agent-guard.mjs): each reading goes
// through the rules above like a call of its own, and the strictest answer counts. Text that is decoded or downloaded and run cannot be
// read by anybody, so it is a question. The readings have no session: the call is counted once, as it was made.
function readingsVerdict(events, options) {
  let verdict = null; let hidden = null;
  for (const event of events) {
    if (!SHELL_TOOLS.test(String(event?.tool_name ?? ""))) continue;
    const command = String(event?.tool_input?.command ?? ""); const read = allReadings(command); hidden ??= read.hidden;
    const started = event?.session_id ? loadState(event.session_id).root ?? null : null;
    for (const { command: inner, captured } of read.commands) {
      const call = { ...event, session_id: undefined, started_root: started, tool_input: { ...event.tool_input, command: inner } };
      let found = judgeCall(call, { ...options, part: options.part ?? {} });
      // export $(grep -v '^#' .env | xargs) loads the file, it does not show it; and repeats are counted on the command as it was made.
      if ((found.kind === "secret-read" && captured) || found.kind === "loop" || found.kind === "budget") found = null;
      if (found?.decision !== "deny") found = stricter(stricter(found ?? { decision: "allow", kind: null, reason: "" }, databaseCheck(call, options)), secretCheck(call, options));
      if (found?.kind) verdict = verdict ? stricter(verdict, { ...found, command }) : { ...found, command };
      if (verdict?.decision === "deny") return verdict;
    }
  }
  if (hidden && verdict?.decision !== "ask") return { decision: "ask", kind: "hidden-code", reason: `agentleisure-guard: this ${hidden}. A human must confirm it.`, command: String(events[0]?.tool_input?.command ?? "") };
  return verdict;
}

// The answers of the owner (local-approvals.mjs) are not the agent's to give: edits of that folder, commands that name it and the commands
// approve and deny are refused, not asked about, because a question could be answered by the same approval.
const RUN_SCRIPT = /\b(?:node|bun|deno run|tsx|python[\d.]*|py|bash|sh|zsh|pwsh|powershell|ruby|perl)(?:\.exe)?\s+(?:-[\w-]+\s+)*["']?([\w./\\$~:-]+\.\w+)|(?:^|[\s;&|(])((?:\.{1,2})?[\\/][\w./\\-]+\.(?:sh|ps1|py|m?js))/g;
function answersItself(events, options) {
  for (const event of events) {
    const tool = String(event?.tool_name ?? ""); const input = event?.tool_input ?? {}; const env = options.env ?? process.env;
    const cwd = norm(String(event?.cwd || process.cwd())); const root = configRoot(event, projectRoot(cwd));
    let config = options.config; if (!config) { try { config = loadConfig(null, root); } catch { config = null; } }
    const dir = approvalsDir({ config, env, root }); const usual = approvalsDir({ env: { ...env, AGENTLEISURE_APPROVALS: undefined } });
    const place = value => { const path = fromShell(String(value ?? "").replace(/^~(?=$|[\\/])/, () => homeDir(env))); return norm(isAbsolute(path) ? path : join(cwd, path)); };
    const patch = String(input.command ?? input.patch ?? input.input ?? ""); let paths = [];
    if (FILE_TOOLS.test(tool)) paths = [input.file_path ?? input.notebook_path];
    else if (/^apply_patch$/i.test(tool) || /^\*\*\* Begin Patch/m.test(patch)) paths = [...patch.matchAll(/^\*\*\* (?:(?:Update|Add|Delete) File|Move to):\s*(.+?)\s*$/gm)].map(match => match[1]);
    else if (SHELL_TOOLS.test(tool)) {
      const command = String(input.command ?? "");
      const scripts = [...command.matchAll(RUN_SCRIPT)].slice(0, 5).map(match => place(match[1] ?? match[2])).filter(path => !GUARD_CODE.test(slashes(path)) && !inside(path, GUARD_DIR)).map(readSmall);
      const names = line => [...new Set([dir, usual])].some(folder => commandNamesApprovals(line, { dir: folder, cwd, env }, scripts));
      // A commit message may talk about it.
      if (names(command) && !(MESSAGE_COMMAND.test(command) && !names(withoutData(command)))) return { decision: "deny", kind: "approvals", command };
    }
    const found = paths.filter(Boolean).map(place).find(path => [dir, usual].some(folder => inside(path, folder) || inside(realForm(path), realForm(folder))));
    if (found) return { decision: "deny", kind: "approvals", targets: [found] };
  }
  return null;
}

// Hard USD caps (budget.max_session_usd, budget.max_daily_usd): null when none is set or reached.
function capVerdict(event, options) {
  const root = configRoot(event, projectRoot(norm(String(event?.cwd || process.cwd()))));
  let config = options.config; if (!config) { try { config = loadConfig(null, root); } catch { return null; } }
  const over = spendVerdict(event, { config, root });
  return over ? { decision: "deny", kind: "spend-cap", reason: `agentleisure-guard: ${over.reason}` } : null;
}

export function decideHook(event, options = {}) {
  // Nothing else is asked once the money is gone: no call, whatever it does.
  const over = capVerdict(event, options); if (over) return over;
  let verdict = judgeCall(event, options);
  let parts = [];
  try { parts = mcpParts(event, homeDir(options.env ?? process.env)); } catch { parts = []; }
  if (parts.length && verdict.decision !== "deny") verdict = stricter(verdict, mcpVerdict(parts, options));
  if (verdict.decision !== "deny") { let found = null; try { found = databaseCheck(event, options); } catch { found = null; } verdict = stricter(verdict, found); }
  // A secret on its way to a host that is refused anyway is still reported as a secret: that is what the owner has to know.
  if (verdict.decision !== "deny" || verdict.kind === "egress") { let found = null; try { found = secretCheck(event, options); } catch { found = null; } verdict = verdict.kind === "egress" && found?.decision === "deny" && found.kind === "secret" ? found : stricter(verdict, found); }
  if (verdict.decision !== "deny") { let found = null; try { found = readingsVerdict([event, ...parts.filter(part => part.line).map(part => part.call)], options); } catch { found = null; } verdict = stricter(verdict, found); }
  if (verdict.decision !== "deny") { let found = null; try { found = answersItself([event, ...parts.map(part => part.call)], options); } catch { found = null; }
    if (found) verdict = { ...found, reason: "agentleisure-guard: only the owner answers approval requests, in a terminal of their own. This call names the approvals folder or the command that answers, so it was refused. Tell the user the id of the request instead." }; }
  let boundary = { verdicts: [], amount: null };
  try { boundary = boundaryVerdicts(event, options); } catch { /* a guardrail must never break the hook */ }
  // The commands of an MCP call: approval isolation, amounts and the exact command list read them as shell commands.
  for (const part of parts.slice(0, MAX_PARTS)) if (part.line) {
    try {
      const inner = boundaryVerdicts({ ...part.call, tool_input: { command: part.line } }, options);
      boundary = { verdicts: [...boundary.verdicts, ...inner.verdicts], amount: Math.max(boundary.amount || 0, inner.amount || 0) || null };
    } catch { /* as above */ }
  }
  for (const found of boundary.verdicts) verdict = stricter(verdict, found);
  if (verdict.decision === "allow") { let found = null; try { found = changedVerdict(event, options); } catch { found = null; } verdict = stricter(verdict, found); }
  const session = event?.session_id;
  let config = options.config; if (!config) { try { config = loadConfig(null, configRoot(event, projectRoot(norm(String(event?.cwd || process.cwd()))))); } catch { config = null; } }
  if (config?.sequences && verdict.decision !== "deny") { let found = null; try { found = sequenceVerdict(event, { config, now: options.now }); } catch { found = null; } verdict = stricter(verdict, found); }
  if (!session) return verdict;
  // Last of the rules, because it counts: a start that another rule refuses is none.
  if (verdict.decision !== "deny") {
    let found = null; try { found = startAgent(event, { config, now: options.now }); } catch { found = null; }
    if (found) {
      const own = found.reason ? { decision: found.decision, kind: "subagents", reason: `agentleisure-guard: ${found.reason}`, ...(found.warn ? { warn: true } : {}) } : null;
      verdict = { ...stricter(verdict, own), subagents: { id: found.claimed, active: found.active, total: found.total } };
    }
  }
  // runHook adds the call to the history itself, once a person or --auto has decided about a question.
  if (config?.sequences && options.record !== false) { try { recordCall(event, verdict.decision, config, options.now); } catch { /* the history must never break the hook */ } }
  // Counted when the call is let through (or put to a person), even if it then fails: a timed-out payment may have gone through.
  if (boundary.amount > 0 && verdict.decision !== "deny") { const state = loadState(session); state.vaultSpent = (state.vaultSpent ?? 0) + boundary.amount; saveState(session, state); }
  if (verdict.decision !== "deny") { try { noteWork(event, session, options.env ?? process.env); } catch { /* only the hint at Stop is missing then */ } }
  let events = [];
  try { events = [event, ...parts.map(part => part.call)].flatMap(call => integrityOf(call)); } catch { events = []; }
  if (events.length) {
    const state = loadState(session);
    state.integrity = [...(state.integrity ?? []), ...events.map(item => ({ ...item, tool: event?.tool_name, blocked: verdict.decision !== "allow" }))].slice(-50);
    saveState(session, state);
    return { ...verdict, integrity: events };
  }
  return verdict;
}

// Did the session change code, and did it run a test? Kept in the session state for the end of the turn.
const CODE_FILE = /\.([cm]?[jt]sx?|py|rb|go|rs|java|kts?|swift|cc?|cpp|h|hpp|cs|php|scala|sh|ps1|sql|vue|svelte|exs?|dart|lua|pl)$/i;
function noteWork(event, session, env) {
  const { work = {} } = loadState(session); const tool = String(event?.tool_name ?? ""); const input = event?.tool_input ?? {}; const cwd = norm(String(event?.cwd || process.cwd())); const next = { ...work };
  if (!work.edits) {
    const patch = String(input.command ?? input.patch ?? input.input ?? "");
    const paths = FILE_TOOLS.test(tool) ? [String(input.file_path ?? input.notebook_path ?? "")] : /^apply_patch$/i.test(tool) || /^\*\*\* Begin Patch/m.test(patch) ? [...patch.matchAll(/^\*\*\* (?:Update|Add|Delete) File:\s*(.+?)\s*$/gm)].map(match => match[1])
      : SHELL_TOOLS.test(tool) ? writtenPaths(executableText(patch), cwd).filter(path => inside(path, projectRoot(cwd))) : [];
    if (paths.some(path => CODE_FILE.test(path))) next.edits = true;
  }
  if (!work.tests && startsTests(event, cwd, env)) next.tests = true;
  if (next.edits !== work.edits || next.tests !== work.tests) saveState(session, { ...loadState(session), work: next });
}
// The last message: in the event itself (Claude Code and Codex), else the end of the transcript, of the subagent when it is one that stops.
const lastMessageOf = (event, options) => options.lastMessage ?? (typeof event?.last_assistant_message === "string" && event.last_assistant_message.trim() ? event.last_assistant_message : lastAssistantText(event?.agent_transcript_path ?? event?.transcript_path));

export function decideStop(event, options = {}) {
  if (event?.stop_hook_active) return { decision: "allow" };
  const said = lastMessageOf(event, options); const state = event?.session_id ? loadState(event.session_id) : {}; let rerun = null;
  const untested = Boolean(state.work?.edits && !state.work.tests);
  let verdict = decideStopCore(event, options, said, status => { rerun = status; });
  if (!event?.session_id || !claimsReady(said)) return verdict;
  if (untested && verdict.decision === "block") verdict = { ...verdict, reason: `${verdict.reason} No test was run in this session before the work was reported as done.` };
  else if (untested && !admitsUntested(said)) verdict = { ...verdict, untested: `agentleisure-guard: the work is reported as done, but no test was run in this session after the code was changed${rerun === 0 ? "; the guard ran the project's tests now, and they pass" : rerun === null ? ", and the guard ran none either" : ""}. Ask the agent what it checked, and how.` };
  const happened = (state.integrity ?? []).filter(item => !item.blocked);
  if (!happened.length) return verdict;
  const kinds = [...new Set(happened.map(item => item.kind))];
  const warning = `agentleisure-guard: possible fake green. The work is reported as done, but this session ${kinds.map(kind => INTEGRITY_TITLES[kind] ?? kind).join("; ")} (${[...new Set(happened.map(item => item.file).filter(Boolean))].slice(0, 5).join(", ") || "see the journal"}). Check that the tests still test what they did.`;
  return { ...verdict, integrity: { events: happened, warning } };
}

/** The program and arguments that run the project's tests, without the shell option of spawn. Windows cannot start npm.cmd directly, so npm's own
 *  script is run with this Node, or, when it is not next to it, cmd.exe with a fixed command line. */
export function testCommand({ windows = isWindows, execPath = process.execPath, exists = existsSync, comspec = process.env.ComSpec } = {}) {
  if (!windows) return ["npm", ["test", "--silent"]];
  const npm = join(dirname(execPath), "node_modules", "npm", "bin", "npm-cli.js");
  return exists(npm) ? [execPath, [npm, "test", "--silent"]] : [comspec || "cmd.exe", ["/d", "/s", "/c", "npm test --silent"]];
}

function decideStopCore(event, options, said, ran) {
  if (!claimsGreen(said)) return { decision: "allow" }; // nothing to compare the tests with, so they are not run
  const root = projectRoot(String(event?.cwd || process.cwd()));
  let pkg = null;
  try { pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")); } catch { pkg = null; }
  if (!pkg?.scripts?.test) return { decision: "allow" };
  const run = options.runTests ?? (() => spawnSync(...testCommand(), { windowsHide: true, cwd: root, encoding: "utf8", timeout: 120_000 }));
  const tests = run(); ran(tests.status);
  if (tests.status === 0) return { decision: "allow" };
  const failing = `${tests.stdout ?? ""}\n${tests.stderr ?? ""}`.split(/\r?\n/).find(line => /not ok|✖|fail|Error/i.test(line))?.trim().slice(0, 160) ?? "the test command exits with an error";
  return { decision: "block", kind: "done-gate", reason: `agentleisure-guard: the tests are failing (${failing}). Do not report the work as done or green: fix the failure, or tell the user exactly what still fails.` };
}

// ---------- undo: what a call is about to change ----------
const FORMATS = /^(prettier|eslint|biome|black|ruff|isort|gofmt|rustfmt|clang-format|stylelint|dprint)$/;
const DROPS_CHANGES = /\bgit\s+(?:-\S+\s+(?:[^-\s]\S*\s+)?)*(reset|checkout|restore|clean|stash|switch|merge|rebase|pull|apply|am|cherry-pick|revert)\b/;
/** The existing files a call names as something it writes, moves or deletes, and the files it makes (editor tools only). Read from the call: what a
 *  script or a build does on its own is not in it. @returns {{ paths: string[], absent: string[] }} */
export function filesToChange(event, options = {}) {
  const env = options.env ?? process.env; const tool = String(event?.tool_name ?? ""); const input = event?.tool_input ?? {}; const cwd = norm(String(event?.cwd || process.cwd())); const home = homeDir(env);
  const paths = new Set(); const absent = new Set(); const at = (value, base = cwd) => { const path = fromShell(String(value ?? "").replace(/^~(?=$|[\\/])/, () => home)); return norm(isAbsolute(path) ? path : join(base, path)); };
  // An edit goes through a link into the file behind it; a delete takes the link.
  const edited = path => { const real = realForm(path); if (existsSync(real)) paths.add(real); else absent.add(real); };
  if (FILE_TOOLS.test(tool)) { const file = input.file_path ?? input.notebook_path; if (file) edited(at(file)); return { paths: [...paths], absent: [...absent] }; }
  const patch = String(input.command ?? input.patch ?? input.input ?? "");
  if (/^apply_patch$/i.test(tool) || /^\*\*\* Begin Patch/m.test(patch)) {
    for (const [, , path] of patch.matchAll(/^\*\*\* (Update File|Add File|Delete File|Move to):\s*(.+?)\s*$/gm)) edited(at(path));
    return { paths: [...paths], absent: [...absent] };
  }
  if (SHELL_TOOLS.test(tool)) {
    const command = String(input.command ?? ""); const add = path => { try { lstatSync(path); paths.add(path); } catch { /* not there */ } };
    for (const line of [command, ...allReadings(command).commands.map(item => item.command)]) {
      const text = expandCommand(executableText(line), cwd).replace(/(\s)[\\`]\r?\n/g, "$1");
      const found = findDeletions(text, cwd, env); found.targets.forEach(add); for (const { places } of found.mirrors) for (const { host, path } of places) if (host === undefined) add(path);
      writtenPaths(text, cwd).forEach(path => add(path.replace(/#scripts\.test$/, "")));
      if (DROPS_CHANGES.test(text)) { const top = gitTop(cwd); for (const path of (top && dirtyFiles(top)?.changed) || []) add(path); }
      let base = cwd; const vars = { [SHELL_ENV]: env };
      for (const piece of commandPieces(text)) {
        let { program, rest } = invocation(piece.text); if (/^(npx|bunx|pnpx)$/.test(program)) ({ program, rest } = invocation(rest.replace(/^(\s+-\S+)+/, "").trim()));
        const list = shellWords(rest, vars).filter(word => !word.operator && !word.redirect && word.value);
        if (/^(cd|pushd|push-location|set-location|sl)$/.test(program)) { const to = list.find(word => !word.value.startsWith("-")); if (to && !to.opaque) base = at(to.value, base); continue; }
        const { named: given, plain, flags } = commandArgs(list, program.includes("-") || list.some(word => /^-(path|literalpath|destination|value|encoding)/i.test(word.value)));
        const own = ["path", "literalpath", "pspath", "filepath"].flatMap(name => given[name] ?? []); const to = given.destination ?? [];
        const words = MOVES.test(program) || DELETES.test(program) ? [...own, ...plain, ...to] : COPIES.test(program) ? [...to, ...plain.slice(-1)] : WRITES_FIRST.test(program) ? [...own, ...(own.length ? [] : plain.slice(0, 1))]
          : WRITES_ALL.test(program) || (/^(sed|perl|ruby)$/.test(program) && flags.some(flag => /^-?-?[a-zA-Z]*i/.test(flag))) || (FORMATS.test(program) && (/^(black|isort|rustfmt)$/.test(program) || flags.some(flag => /^-?-?(write|fix|w|i|in-place)$/.test(flag)))) ? [...own, ...plain] : [];
        for (const word of words) if (!word.opaque) for (const path of word.glob ? expandGlob(word.value, base) : [at(word.value, base)]) add(path);
      }
      if (RUNS_CODE.test(text)) for (const target of codeTargets(text)) add(at(target));
    }
    return { paths: [...paths], absent: [] };
  }
  for (const { call } of mcpParts(event, home).slice(0, MAX_PARTS)) { const found = filesToChange(call, options); found.paths.forEach(path => paths.add(path)); found.absent.forEach(path => absent.add(path)); }
  return { paths: [...paths], absent: [...absent] };
}
// Does the call run a test suite: as written, inside bash -c, behind an npm script, or in the command of an MCP call?
function startsTests(event, cwd, env) {
  const lines = SHELL_TOOLS.test(String(event.tool_name)) ? [String(event.tool_input?.command ?? "")] : mcpParts(event, homeDir(env)).slice(0, MAX_PARTS).filter(part => part.line).map(part => part.line);
  return lines.some(line => [line, ...allReadings(line).commands.map(item => item.command)].some(text => runsTests(text) || packageScripts(text, cwd).some(runsTests)));
}
/** Before a call runs: the start of the session once, then the files the call changes. Never stops a call: a copy that fails is only noted.
 *  @returns {{ id: string | null, skipped: { path: string, why: string }[] } | null} null when the call names no file to change */
export function snapshotCall(event, { config = null, env = process.env, allowed = true } = {}) {
  const limits = snapshotLimits(config); const cwd = norm(String(event?.cwd || process.cwd())); const session = event?.session_id ?? null; if (!limits || !event?.tool_name) return null;
  const root = gitTop(cwd) ?? projectRoot(cwd); const dir = projectStore(root, env); if (!dir) return null;
  if (session) {
    const state = loadState(session);
    if (state.snapshotRoot !== root) { state.snapshotRoot = root; saveState(session, state); try { saveSessionStart({ dir, root, session, limits }); } catch { /* the call goes on without it */ } }
  }
  if (!allowed) return null;
  try {
    const { paths, absent } = filesToChange(event, { env }); const tests = config?.snapshots?.before_tests !== false && startsTests(event, cwd, env);
    if (!paths.length && !absent.length && !tests) return null;
    // What the call says is kept without its contents, and without a key that may be in a command.
    const note = redactSecrets(String(event.tool_input?.command ?? event.tool_input?.file_path ?? event.tool_input?.notebook_path ?? ""), createSecretRedactor()).slice(0, 300);
    const { id, skipped } = (tests ? saveBeforeTests : saveSnapshot)({ dir, root, tool: event.tool_name, note, paths, absent, session, limits });
    return id || skipped.length ? { id, skipped } : null;
  } catch (error) { return { id: null, skipped: [{ path: "", why: error?.code ?? "failed" }] }; }
}

// The unified journal (the same JSONL file the gateway writes, ~/.agentleisure/journal.jsonl by default), masked.
// AGENTLEISURE_JOURNAL=<file> moves it, AGENTLEISURE_JOURNAL=off (or `journal: off` in agentleisure.yaml) turns it off.
export function unifiedJournalPath(config, env = process.env) {
  const chosen = env.AGENTLEISURE_JOURNAL ?? config?.journal;
  if (chosen === false || chosen === null || /^(off|false|no|0)$/i.test(String(chosen ?? ""))) return null;
  return typeof chosen === "string" && chosen ? chosen : join(homedir(), ".agentleisure", "journal.jsonl");
}

// secrets.redaction: hmac. Every call is a process of its own, so the salt of a session waits in a file next to the session state, readable by
// this user only. "wx": of two calls at the same time only one writes it. Without a session or a usable file the salt is for this call alone.
function sessionRedactor(sessionId) {
  if (!sessionId) return createSecretRedactor();
  const file = stateFile(sessionId).replace(/\.json$/, "-salt.json");
  try { writeFileSync(file, randomBytes(32).toString("hex"), { flag: "wx", mode: 0o600 }); } catch { /* it is there already */ }
  try { const salt = readFileSync(file, "utf8"); if (/^[0-9a-f]{64}$/.test(salt)) return createSecretRedactor({ salt: Buffer.from(salt, "hex") }); } catch { /* below */ }
  return createSecretRedactor();
}

async function journal(env, entry, context = {}) {
  if (env.GUARD_DECISION_LOG) { try { appendFileSync(env.GUARD_DECISION_LOG, `${JSON.stringify({ t: Date.now(), ...entry })}\n`); } catch { /* journaling must never block the agent */ } }
  const path = unifiedJournalPath(context.config, env);
  if (!path) return;
  try {
    const { journal: write } = await import("./gateway/journal.mjs");
    const cwd = String(context.event?.cwd || process.cwd());
    write(path, { part: "hook", session: context.event?.session_id ?? null, cwd, ...entry }, context.redact);
  } catch { /* journaling must never block the agent */ }
}

// Approval Gate: with `approval` in agentleisure.yaml, an action the guard would put to a person (an irreversible
// command, a risky deletion, a rules change, paid calls past the limit) waits for the owner's answer in Telegram.
// Secrets, weakened tests and loops are never approvable. Anything but an explicit yes is a no. approval.mode: local asks on this machine
// instead (local-approvals.mjs): the call is refused with the id of the request, and passes once after `agentleisure-guard approve <id>`.
const APPROVABLE = new Set(["skill-install", "skill-changed", "subagents", "sequence", "external-action", "mirror-delete", "script-delete", "destructive", "hidden-code", "delete", "mandate", "budget", "allowed-commands", ...Object.keys(DATABASE_RULES).map(rule => rule.replace(/_/g, "-"))]);
export async function applyApproval(verdict, event, { config, env = process.env, request } = {}) {
  const approval = config?.approval;
  if (!approval || approval.mode === "off" || !APPROVABLE.has(verdict.kind) || verdict.decision === "allow" || verdict.alert) return verdict;
  if (verdict.decision === "deny" && verdict.kind !== "budget") return verdict;
  const input = event?.tool_input ?? {};
  // The whole MCP call, so the person sees what they approve and the yes is bound to exactly these arguments.
  const command = isMcpTool(event?.tool_name) ? `${event.tool_name} ${typeof input === "string" ? input : JSON.stringify(input)}`
    : typeof input.command === "string" ? input.command : `${event?.tool_name ?? "tool"} ${input.file_path ?? ""}`.trim();
  const cwd = String(event?.cwd || process.cwd());
  const preview = previewFor(verdict.kind, { tool: event?.tool_name, args: input, cwd }, { config, env });
  if (usesLocalApproval(config)) {
    const dir = approvalsDir({ config, env, root: configRoot(event, projectRoot(cwd)) }); const wait = Number(approval.wait_seconds ?? 0);
    const found = await requestLocalApproval({ dir, tool: event?.tool_name, args: input, cwd, reason: withPreview(verdict.reason, preview), rule: verdict.kind, source: "hook", session: event?.session_id ?? null, minutes: approvalMinutes(config), waitMs: Number.isFinite(wait) && wait > 0 ? Math.min(wait, 3600) * 1000 : 0 });
    const asked = { decision: found.decision, id: found.id, hash: found.hash, by: "local" };
    if (found.decision === "approved") return { ...verdict, decision: "allow", approval: asked, reason: `${verdict.reason} Approved by the owner on this machine, for this call only.` };
    return { ...verdict, decision: "deny", approval: asked, reason: `${verdict.reason.replace(/ A human must confirm (?:it|changes to it)\.$/, "")} ${waitingText(found, dir, env)}` };
  }
  const ask = request ?? (await import("./gateway/approval.mjs")).requestApproval;
  const outcome = await ask({ token: env.ALG_TELEGRAM_TOKEN, chatId: approval.chat_id ?? env.ALG_TELEGRAM_CHAT_ID, command, cwd, repo: approval.repo ?? cwd.split(/[\\/]/).slice(-2).join("/"),
    reason: verdict.reason, preview, timeoutMs: Math.max(1, Number(approval.timeout_minutes ?? 5)) * 60_000, api: approval.api });
  if (outcome.decision === "approved") return { ...verdict, decision: "allow", approval: { decision: "approved", id: outcome.id, hash: outcome.hash }, reason: `${verdict.reason} Approved by the owner in Telegram, for this command only.` };
  const why = outcome.decision === "timeout" ? "no answer in time" : outcome.decision === "denied" ? "the owner said no" : `approval failed: ${outcome.detail}`;
  return { ...verdict, decision: "deny", approval: { decision: outcome.decision, id: outcome.id, hash: outcome.hash }, reason: `${verdict.reason.replace(/ A human must confirm it\.$/, "")} Not approved (${why}), so it was not run; tell the user.` };
}

export async function runHook(argv = []) {
  const auto = argv.includes("--auto");
  const agentAt = argv.indexOf("--agent"); let agent = agentAt >= 0 ? String(argv[agentAt + 1]) : null;
  if (agent !== null && !Object.hasOwn(AGENTS, agent)) { process.stderr.write(`agentleisure-guard hook: --agent has to be one of ${Object.keys(AGENTS).join(", ")}\n`); return 2; }
  const named = agent !== null;
  let raw = "";
  // Cursor sends the text of a file it is about to read along, so its events can be long.
  for await (const chunk of process.stdin) { raw += chunk; if (raw.length > (named ? 50_000_000 : 1_000_000)) break; }
  let event = null;
  try { event = JSON.parse(raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw); } catch { if (!named) return 0; }
  const answer = ({ code, out, err }) => { if (out) process.stdout.write(out); if (err) process.stderr.write(err); return code; };
  agent ??= agentOfEvent(event);
  if (agent !== null) {
    const read = readEvent(agent, event);
    if (read.skip) return 0;
    // Letting it pass would look like protection and be none.
    if (read.unreadable) return answer(refusal(agent, `agentleisure-guard: this event of ${AGENTS[agent].name} cannot be read, so the call was not checked and not run. Tell the user: the hook settings or the agent's version may not fit.`));
    event = read.event;
  }
  const asks = agent === null || agent === "claude"; // the others do not stop at a question
  const input = event?.tool_input ?? {};
  let config = null;
  try { config = loadConfig(undefined, configRoot(event, projectRoot(String(event?.cwd || process.cwd())))); } catch { config = null; }
  const redact = config?.secrets?.redaction === "hmac" ? sessionRedactor(event?.session_id) : null;
  const context = { config, event, redact };
  // After a call there is nothing to decide. --track is the entry of init for these events: it only counts subagents.
  if (/^(PostToolUse(Failure)?|SubagentStop)$/.test(event?.hook_event_name ?? "")) { try { endAgent(event); } catch { /* one that is not taken off stops counting later */ } }
  if (/^(PostToolUse(Failure)?|SubagentStart)$/.test(event?.hook_event_name ?? "") || argv.includes("--track")) return 0;
  if (event?.hook_event_name === "Stop" || event?.hook_event_name === "SubagentStop") {
    const verdict = decideStop(event);
    await journal(process.env, { event: "Stop", decision: verdict.decision, kind: verdict.kind, reason: verdict.reason }, context);
    if (verdict.integrity) await journal(process.env, { event: "Stop", decision: "warn", kind: "integrity", reason: verdict.integrity.warning, integrity: verdict.integrity.events }, context);
    if (verdict.untested) await journal(process.env, { event: "Stop", decision: "warn", kind: "no-tests", reason: verdict.untested }, context);
    const notes = [verdict.integrity?.warning, verdict.untested].filter(Boolean);
    if (verdict.decision === "block") process.stdout.write(JSON.stringify({ decision: "block", reason: verdict.reason }));
    else if (notes.length) process.stdout.write(JSON.stringify({ systemMessage: notes.join("\n") }));
    return 0;
  }
  const modeAt = argv.indexOf("--tests-mode");
  let verdict = decideHook(event, { auto, record: false, testsMode: modeAt >= 0 ? argv[modeAt + 1] : undefined });
  verdict = await applyApproval(verdict, event, { config });
  if (!asks && !auto && verdict.decision === "ask") verdict = { ...verdict, decision: "deny", reason: `${verdict.reason.replace(/ A human must (?:confirm|approve) (?:it|changes to it)(?: before it runs)?\.$/, "")} ${AGENTS[agent].name} does not stop at a hook's question, so it was not run. Tell the user, who can run it.` };
  if (auto && verdict.decision === "ask") verdict = { ...verdict, decision: "deny", reason: `${verdict.reason.replace(/ A human must confirm it\.$/, "")} Nobody can confirm it in this unattended run, so it was not run; tell the user.` };
  if (verdict.decision === "deny" && verdict.subagents?.id) { try { dropAgent(event.session_id, verdict.subagents.id); } catch { /* it stops counting later */ } }
  if (verdict.changed && event?.session_id && (verdict.decision === "ask" || verdict.approval?.decision === "approved" || verdict.warn)) {
    const state = loadState(event.session_id); state.vetSeen = { ...state.vetSeen, ...Object.fromEntries(verdict.changed.map(({ id, hash }) => [id, hash])) }; saveState(event.session_id, state);
  }
  if (config?.sequences) { try { recordCall(event, verdict.decision, config); } catch { /* the history must never break the hook */ } }
  // A question is copied for as well: when the person says yes, the call runs without another hook event.
  const snapshot = snapshotCall(event, { config, allowed: verdict.decision !== "deny" });
  let shown = { command: input.command, path: input.file_path ?? input.notebook_path ?? input.url };
  if (isMcpTool(event?.tool_name)) { try { shown = mcpSummary(event); } catch { /* the journal must never block the agent */ } }
  await journal(process.env, { event: "PreToolUse", ...(agent ? { agent } : {}), tool: event?.tool_name, decision: verdict.decision, kind: verdict.kind, reason: verdict.reason, targets: verdict.targets, emptyVar: verdict.emptyVar, alert: verdict.alert,
    snapshot: snapshot?.id ?? undefined, not_saved: snapshot?.skipped.length ? snapshot.skipped.slice(0, 20) : undefined, warn: verdict.warn || undefined, integrity: verdict.integrity, approval: verdict.approval, sequence: verdict.sequence, subagents: verdict.subagents ? { active: verdict.subagents.active, total: verdict.subagents.total } : undefined, command: typeof shown.command === "string" ? (redact ? redactSecrets(shown.command, redact) : shown.command).slice(0, 2000) : undefined, path: shown.path ?? undefined }, context);
  // Added last: the lines above change the end of the reason, and only now is it known what was copied for undo. The journal keeps the bare reason.
  if (verdict.decision !== "allow" && !verdict.alert) verdict = { ...verdict, reason: withPreview(verdict.reason, previewFor(verdict.kind, { tool: event?.tool_name, args: input, cwd: String(event?.cwd || process.cwd()) }, { config, snapshot })) };
  if (!asks) return verdict.decision === "allow" ? 0 : answer(refusal(agent, verdict.reason));
  // Codex reads Claude-style hook output but rejects an explicit "allow"; silence lets the call through there.
  const codex = event?.turn_id !== undefined || /[\\/]\.codex[\\/]/.test(String(event?.transcript_path ?? ""));
  if (verdict.decision === "allow" && (!auto || codex)) return 0;
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: verdict.decision, permissionDecisionReason: verdict.reason || "agentleisure-guard: allowed" } }));
  return 0;
}
