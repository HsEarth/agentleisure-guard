// What a call does, for the sequence rules (gateway/sequence-rules.mjs), and the short history of a session they look back at.
// It reads the text of a call, like every other rule: what a script does on its own is not seen, and an id for the session is needed.
//
// The history is one small file per session next to the hook's session state (the system's temp folder), one line per call that was let
// through or refused: time, tool, a masked line of what it was, and which rules it is the first half of. No arguments beyond that line.
import { appendFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { allReadings, egressHosts, hostAllowed, invocation, isCredentialFile, isMcpTool, mcpFields, scanText } from "./agent-guard.mjs";
import { modeOf } from "./gateway/config.mjs";
import { mask } from "./gateway/mask.mjs";
import { SEQUENCE_ACTIONS, completedSequence, firstHalves, readSequences } from "./gateway/sequence-rules.mjs";
// hook.mjs imports this file too. Its functions are only called later, so the circle does no harm.
import { SECRET_KEY_FILE, SHELL_TOOLS, executableText, printsSecrets, splitCommands } from "./hook.mjs";

export { SEQUENCE_ACTIONS, SEQUENCE_PRESETS, readSequences } from "./gateway/sequence-rules.mjs";

const FETCHES = /^(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|aria2c)$/;
const TRANSFERS = /^(scp|rsync|sftp|ftp|lftp|nc|ncat|netcat|telnet|ssh|http|https|httpie|xh)$/;
const RUNNERS = /^(sh|bash|zsh|dash|ksh|fish|source|\.|python[\d.]*|py|node|bun|deno|tsx|ruby|perl|php|pwsh|powershell|start-process|saps|start|open|msiexec|installer)$/;
const INSTALLS_FILE = /^(dpkg|rpm|apt|apt-get|dnf|yum|pip3?|npm|brew|winget)$/;
const PACKAGE_FILE = /\.(deb|rpm|whl|tgz|tar\.gz|msi|pkg|appimage)$/i;
const DATABASE = /^(psql|mysql|mariadb|sqlite3|duckdb|sqlcmd|mongosh|mongo|clickhouse-client|bq)$/;
const DUMPS = /^(pg_dump|pg_dumpall|mysqldump|mongodump|mongoexport)$/;
const READS_ROWS = /\bselect\b[\s\S]*\bfrom\b|\\copy\b|\bcopy\b[\s\S]*\bto\b|\btable\s+\w|\.(find|findOne|aggregate)\s*\(|\.dump\b/i;
const SENDS_WORD = /^(send|post|upload|publish|share|email|mail|reply|comment|notify|tweet|webhook|sms)$/;
const MAKES = /^(create|add|open|submit|write|update)$/; const PUBLIC_THING = /^(issue|gist|pull|pr|page|ticket|release|message|discussion)$/;
const isSecretPath = path => isCredentialFile(path) || (SECRET_KEY_FILE.test(String(path)) && !/\.(example|sample|template|pub)$/i.test(String(path)));

const nameOf = path => basename(String(path).replace(/\\/g, "/").replace(/\/+$/, "")).toLowerCase();
const unclear = word => /[$`]/.test(word);
const fileOf = word => (word === undefined || unclear(word) ? null : nameOf(word));
// The words of one simple command, quotes taken off.
const wordsOf = text => [...String(text).matchAll(/(?:"(?:[^"\\]|\\.)*"|'[^']*'|[^\s"'<>])+/g)].map(match => match[0].replace(/^["']|["']$/g, ""));
const urlFile = word => { const path = String(word).replace(/^[a-z]+:\/\/[^/]*/i, "").replace(/[?#].*$/, ""); return unclear(word) || !nameOf(path) ? null : nameOf(path); };
const step = (text, more = {}) => ({ text: text.slice(0, 10_000), actions: [], files: [], places: [], hosts: [], ...more });

// The file a fetch leaves on disk: its name, null when the command does not tell, undefined when it only prints.
function fetchedFile(program, words, text) {
  const value = pattern => { const at = words.findIndex(word => pattern.test(word)); return at < 0 ? undefined : words[at + 1] ?? null; };
  const redirect = /(?:^|[^\d&>])>{1,2}\s*["']?([^\s"'<>|;&]+)/.exec(text)?.[1];
  if (redirect && !/^(\/dev\/null|nul|\$null)$/i.test(redirect)) return fileOf(redirect);
  const url = words.find(word => /:\/\//.test(word)) ?? words.find(word => !word.startsWith("-"));
  if (program === "curl") {
    const joined = words.find(word => /^--output=/.test(word) || /^-o.+/.test(word));
    const to = value(/^(-[a-zA-Z]*o|--output)$/) ?? joined?.replace(/^(--output=|-o)/, "");
    if (to !== undefined) return to === null ? null : /^(-|\/dev\/null|nul)$/i.test(to) ? undefined : fileOf(to);
    if (words.some(word => /^--remote-header-name$/.test(word) || /^-[a-zA-Z]*J/.test(word))) return null;
    return words.some(word => /^(-[a-zA-Z]*O[a-zA-Z]*|--remote-name(-all)?)$/.test(word)) ? urlFile(url ?? "$") : undefined;
  }
  if (program === "wget") {
    if (words.includes("--spider")) return undefined;
    const to = value(/^(-[a-zA-Z]*O|--output-document)$/) ?? words.find(word => /^--output-document=/.test(word))?.split("=")[1];
    return to === undefined ? urlFile(url ?? "$") : to === "-" ? undefined : fileOf(to ?? undefined);
  }
  const to = value(/^-outf\w*$/i) ?? (program === "start-bitstransfer" ? value(/^-dest\w*$/i) ?? null : undefined);
  return to === undefined ? (program === "aria2c" ? null : undefined) : to === null ? null : fileOf(to);
}

// The file a command starts, or undefined. null: it runs one, but which one is not in the text.
function startedFile({ program, rest, own }, words, text) {
  if (!program) return /^\s*&?\s*["']?\$/.test(text) && !/^\s*\$[\w:]+\s*=/.test(text) ? null : undefined;
  if (!own) return wordsOf(text).map(word => word.replace(/^&/, "")).find(word => /[\\/]/.test(word)) ?? undefined;
  if (INSTALLS_FILE.test(program)) return words.find(word => PACKAGE_FILE.test(word) && !/:\/\//.test(word));
  if (/\.(sh|ps1|exe|bat|cmd|run|bin|appimage)$/i.test(program)) return program;
  if (!RUNNERS.test(program)) return undefined;
  if (/^(sh|bash|zsh|dash|ksh|python[\d.]*|py|node|bun|ruby|perl|php|pwsh|powershell)$/.test(program) && words.some(word => /^(-\w*c|-e|-p|-m|--eval|--print|-command|-encodedcommand|--test)$/i.test(word))) return undefined;
  const file = words.find((word, at) => !word.startsWith("-") && !/^\/[a-z]$/i.test(word) && !(program === "deno" && word === "run") && !(program === "bun" && word === "run") && !/^-(verb|argumentlist|workingdirectory|executionpolicy)$/i.test(words[at - 1] ?? ""));
  return file === undefined || /:\/\//.test(file) ? undefined : unclear(rest) && unclear(file) ? null : file;
}

function shellSteps(command, cwd) {
  const out = []; let folder = String(cwd ?? ""); let line = [];
  const parts = splitCommands(executableText(command));
  for (const [index, part] of parts.entries()) {
    const text = part.text.trim(); const call = invocation(text); const { program, own } = call; const words = wordsOf(call.rest);
    if (/^(cd|pushd|set-location|sl)$/.test(program) && words[0]) folder += `/${words[0]}`;
    const found = step(text); const add = action => { if (!found.actions.includes(action)) found.actions.push(action); };
    // What a pipeline shows is judged as a whole: a later stage may cut the values off.
    if (index === 0 || parts[index - 1].op !== "|") line = parts.slice(index, 1 + parts.findIndex((item, at) => at >= index && item.op !== "|")).map(item => item.text);
    if (line[0] === part.text && printsSecrets(line.join(" | "))) add("secret_read");

    const hosts = egressHosts(text, { shell: true }); found.hosts = hosts.filter(host => !hostAllowed(host));
    const fetches = own && FETCHES.test(program); const git = program === "git" ? /^(?:\s+-\S+(?:\s+[^-\s]\S*)?)*?\s+(push|pull|fetch|clone|ls-remote)\b/.exec(call.rest)?.[1] : null;
    // curl $URL: an address nobody can read is an outside one.
    const outside = found.hosts.length > 0 || (hosts.length === 0 && (((fetches || TRANSFERS.test(program)) && words.some(unclear)) || Boolean(git)));
    if (outside || program === "gh") add("network");
    const method = /(?:\s-X\s*|\s--request[=\s]\s*|\s-Method\s+|\s--method[=\s])["']?(\w+)/i.exec(text)?.[1] ?? "";
    const body = program === "curl" ? words.some(word => /^(-[a-zA-Z]*[dFT]|--data[\w-]*|--form[\w-]*|--json|--upload-file)(=|$)/.test(word) || /^-[dFT]./.test(word))
      : program === "wget" ? words.some(word => /^--(post|body)-/.test(word)) : fetches ? words.some(word => /^-(body|infile|form)$/i.test(word)) : false;
    const sends = body || /^(post|put|patch)$/i.test(method) || (fetches && /[$`]\(|`/.test(text)) || /^(scp|rsync|sftp|ftp|lftp|nc|ncat|netcat)$/.test(program)
      || (!fetches && /\brequests\.(post|put|patch)\s*\(|\bmethod\s*:\s*["'](post|put|patch)|urlopen\([^)]*data\s*=/i.test(text));
    if (outside && sends) add("external_post");
    if (git === "push") { add("git_push"); add("external_post"); }
    if (program === "gh" && (/^\s*(gist|issue|pr|release|discussion)\s+(create|comment|edit|upload|review)\b/.test(call.rest) || (/^\s*api\b/.test(call.rest) && (/^(post|put|patch)$/i.test(method) || /\s-[fF]\s/.test(call.rest))))) add("external_post");

    if (git === "clone") { add("download"); const at = words.indexOf("clone"); const plain = words.slice(at + 1).filter((word, i, all) => !word.startsWith("-") && !/^-(b|c|o|-depth|-branch|-origin|-config)$/.test(all[i - 1] ?? "")); const name = fileOf(plain[1] ?? plain[0]); found.files.push(name === null ? null : `${name.replace(/\.git$/, "")}/`); }
    else if (program === "gh" && /^\s*(release|run)\s+download\b/.test(call.rest)) { add("download"); found.files.push(null); }
    else if (outside && fetches) { const file = fetchedFile(program, words, text); if (file !== undefined) { add("download"); found.files.push(file); } }

    const started = startedFile(call, words, text);
    if (started !== undefined) { add("run_file"); if (!found.actions.includes("download")) found.files.push(started === null ? null : fileOf(started)); found.places = `${folder}/${started ?? ""}`.toLowerCase().split(/[\\/]+/).filter(Boolean); }
    if ((DATABASE.test(program) && READS_ROWS.test(text)) || DUMPS.test(program) || (DATABASE.test(words.find(word => DATABASE.test(word)) ?? "") && /^(docker|kubectl|podman|ssh|heroku|supabase)$/.test(program) && READS_ROWS.test(text))) add("database_read");
    out.push(found);
  }
  return out;
}

/** What a call does, as lists of steps in the order they run: one list for the call as it is written, more for the commands hidden inside
 *  it. A step is { text, actions, files, places, hosts }. @param {{ tool_name?: string, tool_input?: any, cwd?: string }} event */
export function stepsOf(event) {
  const tool = String(event?.tool_name ?? ""); const input = event?.tool_input ?? {}; const cwd = event?.cwd ?? "";
  const shell = line => [line, ...allReadings(line).commands.map(item => item.command)].map(item => shellSteps(item, cwd));
  const command = typeof input === "string" ? input : input.command;
  if (SHELL_TOOLS.test(tool)) return shell(String(command ?? ""));
  const found = step(`${tool}\n${scanText(input)}`); const add = action => { if (!found.actions.includes(action)) found.actions.push(action); };
  if (/^(Read|Grep)$/.test(tool)) { if ([input.file_path, input.path].some(path => typeof path === "string" && isSecretPath(path))) add("secret_read"); return [[found]]; }
  if (/^(Write|Edit|MultiEdit|NotebookEdit|apply_patch)$/i.test(tool)) return [[found]];
  if (tool === "WebSearch") { add("network"); return [[found]]; }
  if (tool === "WebFetch") { const url = String(input.url ?? ""); found.hosts = egressHosts(url.includes("://") ? url : `https://${url}`).filter(host => !hostAllowed(host)); if (found.hosts.length) add("network"); return [[found]]; }

  // Everything else, MCP tools and the tools of a framework alike: by the names of the tool and its fields.
  const { files, commands, addresses } = mcpFields(isMcpTool(tool) ? tool : `mcp__local__${tool}`, input);
  const verbs = (isMcpTool(tool) ? tool.split(/__|:/).slice(2).join("_") : tool).replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/);
  if (files.some(file => (file.action === "read" || file.action === "unknown") && isSecretPath(file.path))) add("secret_read");
  const texts = [...new Set([...addresses.map(item => item.host), ...egressHosts(scanText(input))])];
  found.hosts = texts.filter(host => !hostAllowed(host));
  const local = texts.length > 0 && !found.hosts.length;
  const sends = verbs.some(verb => SENDS_WORD.test(verb)) || (verbs.some(verb => MAKES.test(verb)) && verbs.some(verb => PUBLIC_THING.test(verb)));
  const posts = typeof input === "object" && /^(post|put|patch)$/i.test(String(input?.method ?? ""));
  if (addresses.some(item => !hostAllowed(item.host)) || (sends && !local) || (verbs.some(verb => /^(http|https|fetch|browse|curl|request)$/.test(verb)) && found.hosts.length)) add("network");
  if (!local && (sends || (posts && found.actions.includes("network")))) add("external_post");
  if (verbs.includes("push") && !verbs.includes("pull")) { add("git_push"); add("external_post"); add("network"); }
  if (verbs.includes("download")) { add("download"); found.files.push(...(files.length ? files.map(file => fileOf(file.to ?? file.path)) : [null])); }
  if (verbs.some(verb => /^(sql|query|database|db|postgres|mysql|sqlite|mongo|mongodb|bigquery|snowflake|supabase)$/.test(verb)) || typeof input?.query === "string" || typeof input?.sql === "string") {
    const text = typeof input === "string" ? input : [input.query, input.sql, input.statement, input.input].filter(item => typeof item === "string").join("\n");
    if (READS_ROWS.test(text) || verbs.some(verb => /^(find|aggregate|select)$/.test(verb))) add("database_read");
  }
  return [[found], ...commands.flatMap(item => shell(item.line))];
}

// ---------- the history of a session ----------
const MAX_TRAIL = 2_000_000;
const trailFile = session => join(tmpdir(), `agentleisure-hook-${String(session).replace(/[^\w-]/g, "").slice(0, 64)}-trail.json`);
export function readTrail(session) {
  if (!session) return [];
  let text; try { text = readFileSync(trailFile(session), "utf8").slice(-MAX_TRAIL); } catch { return []; }
  return text.split("\n").filter(Boolean).map(line => { try { return JSON.parse(line); } catch { return null; } }).filter(entry => entry && typeof entry.t === "number");
}
/** What the journal and a later refusal say about a call: masked, one line. */
export function lineOf(event) {
  const input = event?.tool_input ?? {};
  const text = typeof input === "string" ? input : input.command ?? input.file_path ?? input.notebook_path ?? input.url ?? scanText(input);
  return String(mask(String(text ?? ""))).replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim().slice(0, 160);
}
const rulesOf = config => { const { rules } = readSequences(config?.sequences); return rules; };

/** Adds a call to the history once it is decided. A refused call counts for the window, but never as a first half: it did not happen. */
export function recordCall(event, decision, config, now = Date.now()) {
  const session = event?.session_id; const rules = session ? rulesOf(config) : [];
  if (!rules.length) return;
  const tool = String(event.tool_name ?? ""); const first = decision === "deny" ? [] : firstHalves(rules, stepsOf(event), tool);
  try { appendFileSync(trailFile(session), `${JSON.stringify({ t: now, tool, ...(first.length ? { what: lineOf(event), first } : {}) })}\n`, { mode: 0o600 }); } catch { /* the history must never break the agent */ }
}

const count = n => (n === 1 ? "1 call earlier" : `${n} calls earlier`);
/** The verdict of the sequence rules on a call, or null. Follows sequences.mode, else the top-level mode, like the other opt-in rules.
 *  @param {{ config: any, now?: number }} options */
export function sequenceVerdict(event, { config, now = Date.now() }) {
  const session = event?.session_id; const rules = rulesOf(config);
  if (!rules.length) return null;
  const tool = String(event?.tool_name ?? ""); const what = lineOf(event);
  const found = completedSequence(rules, readTrail(session), stepsOf(event), { tool, what, now, allowed: hostAllowed });
  if (!found) return null;
  const { rule, action, host, after } = found;
  const words = (name, tense) => (Object.hasOwn(SEQUENCE_ACTIONS, name) ? SEQUENCE_ACTIONS[name][tense] : tense === "now" ? `is ${name.slice(5)}` : `used ${name.slice(5)}`);
  const time = new Date(after.t).toISOString();
  const earlier = after.calls_ago === 0 ? `an earlier part of the same command ${words(after.action, "past")}`
    : `${count(after.calls_ago)} this session ${words(after.action, "past")} (${after.tool}: ${after.what}, ${time.slice(11, 19)} UTC)`;
  const reason = `agentleisure-guard: this ${words(action, "now")}${host && /host/.test(words(action, "now")) ? ` (${host})` : ""}, and ${earlier}. Sequence rule "${rule.name}": `;
  const sequence = { rule: rule.name, then: action, after: { action: after.action, tool: after.tool, what: after.what, time, calls_ago: after.calls_ago } };
  const mode = modeOf(config, "sequences");
  if (mode === "enforce") return { decision: rule.decision, kind: "sequence", sequence, reason: `${reason}${rule.decision === "deny" ? "do not do that; tell the user instead." : "a person decides. A human must confirm it."}` };
  return { decision: "allow", kind: "sequence", sequence, ...(mode === "warn" ? { warn: true } : {}), reason: `${reason}would be ${rule.decision === "deny" ? "refused" : "put to a person"} (recorded, not blocked: sequences mode is ${mode})` };
}
