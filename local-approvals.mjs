// Local approvals: a call that needs a person waits as a file in ~/.agentleisure/approvals, and the person answers from a terminal of
// their own with `agentleisure-guard approve <id>` or `deny <id>`. No cloud key, no Telegram, nothing leaves the machine.
//  - a request is bound to one exact call: the hash covers the tool, all of its arguments and the folder;
//  - a yes counts once, for that call only, and runs out; no answer is a no;
//  - the agent must not answer for itself: the hook and the MCP gateway refuse calls that change or name this folder or run the two
//    commands, and the commands refuse to run in a shell that says it belongs to an agent.
// What this cannot stop: a program that runs with your account and writes the files on its own, for example a script the agent starts.
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import { allReadings, scanText } from "./agent-guard.mjs";
import { mask } from "./gateway/mask.mjs";

const ID = /^[0-9a-f]{12}$/; const FILE = /^([0-9a-f]{12})(\.answer|\.used)?\.json$/;
const SHOWN = 4000; const DAY = 86_400_000;
export const DEFAULT_TIMEOUT_MINUTES = 10;

const homeOf = env => env.HOME || env.USERPROFILE || homedir();
/** The folder of the requests: approval.dir in agentleisure.yaml, AGENTLEISURE_APPROVALS, or ~/.agentleisure/approvals. */
export function approvalsDir({ config = null, env = process.env, root = process.cwd() } = {}) {
  const chosen = config?.approval?.dir ?? env.AGENTLEISURE_APPROVALS;
  if (typeof chosen !== "string" || !chosen.trim()) return join(homeOf(env), ".agentleisure", "approvals");
  const path = chosen.replace(/^~(?=$|[\\/])/, () => homeOf(env));
  return isAbsolute(path) ? resolve(path) : resolve(root, path);
}
export const usesLocalApproval = config => config?.approval?.mode === "local";
/** How long a request, and later a yes, is good for. An unreadable number is the default, not "for ever". */
export function approvalMinutes(config) { const value = Number(config?.approval?.timeout_minutes ?? DEFAULT_TIMEOUT_MINUTES); return Number.isFinite(value) && value > 0 ? Math.min(value, 1440) : DEFAULT_TIMEOUT_MINUTES; }

const stable = value => JSON.stringify(value, (_, item) => (item !== null && typeof item === "object" && !Array.isArray(item) ? Object.fromEntries(Object.entries(item).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) : item));
/** @param {{ tool: string, args: unknown, cwd: string }} call */
export const callHash = ({ tool, args, cwd }) => createHash("sha256").update(stable({ tool: String(tool ?? ""), args: args ?? null, cwd: String(cwd ?? "") })).digest("hex");

const readJson = path => { try { const value = JSON.parse(readFileSync(path, "utf8")); return value && typeof value === "object" ? value : null; } catch { return null; } };
const files = dir => { try { return readdirSync(dir).filter(name => FILE.test(name)); } catch { return []; } };
const sameId = (value, id) => value !== null && value.id === id;

/** The requests in the folder, newest first, each with its state: pending, approved, denied, used or expired. */
export function listApprovals(dir, now = Date.now()) {
  const names = new Set(files(dir));
  return [...names].filter(name => ID.test(name.slice(0, -5))).map(name => {
    const id = name.slice(0, -5); const request = readJson(join(dir, name));
    if (!sameId(request, id) || typeof request.hash !== "string" || typeof request.expires !== "number") return null;
    if (names.has(`${id}.used.json`)) return { ...request, state: "used" };
    const answer = names.has(`${id}.answer.json`) ? readJson(join(dir, `${id}.answer.json`)) : null;
    if (!names.has(`${id}.answer.json`)) return { ...request, state: now < request.expires ? "pending" : "expired" };
    // An answer that is damaged or belongs to another call is no answer at all, and never a yes.
    const valid = sameId(answer, id) && answer.hash === request.hash && typeof answer.expires === "number" && ["approved", "denied"].includes(answer.decision);
    return { ...request, state: !valid || now >= answer.expires ? "expired" : answer.decision, answered: answer?.at ?? null };
  }).filter(Boolean).sort((a, b) => b.created - a.created);
}

// Requests nobody needs any more: a day after they ran out. Only files this module names itself.
function prune(dir, now) {
  for (const item of listApprovals(dir, now)) if (now - item.expires > DAY && item.state !== "pending" && item.state !== "approved")
    for (const end of ["", ".answer", ".used"]) { try { unlinkSync(join(dir, `${item.id}${end}.json`)); } catch { /* not there, or in use */ } }
}

/** One look at a call: takes the yes when there is one, else finds or makes the request.
 *  @returns {{ decision: "approved" | "denied" | "pending" | "error", id: string | null, hash: string, expires?: number, detail?: string }} */
export function checkApproval({ dir, tool, args, cwd, reason = "", rule = null, source = "hook", session = null, minutes = DEFAULT_TIMEOUT_MINUTES, now = Date.now() }) {
  const hash = callHash({ tool, args, cwd });
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const own = listApprovals(dir, now).filter(item => item.hash === hash);
    for (const item of own.filter(entry => entry.state === "approved")) {
      // The rename is the taking: of two equal calls at the same time only one gets it.
      try { renameSync(join(dir, `${item.id}.answer.json`), join(dir, `${item.id}.used.json`)); return { decision: "approved", id: item.id, hash }; } catch { /* taken */ }
    }
    const last = own.find(item => item.state === "denied" || item.state === "pending");
    if (last) return { decision: last.state, id: last.id, hash, expires: last.expires, again: true };
    prune(dir, now);
    const id = randomBytes(6).toString("hex"); const text = scanText(args); const expires = now + minutes * 60_000;
    const request = { id, hash, tool: String(tool ?? ""), call: String(mask(text)).slice(0, SHOWN), more: Math.max(0, text.length - SHOWN), cwd: String(cwd ?? ""), rule, reason: String(mask(String(reason))).slice(0, 1000), source, session, minutes, created: now, expires };
    writeFileSync(join(dir, `${id}.json`), `${JSON.stringify(request, null, 2)}\n`, { flag: "wx", mode: 0o600 });
    return { decision: "pending", id, hash, expires };
  } catch (error) { return { decision: "error", id: null, hash, detail: `the approvals folder cannot be used (${error?.code ?? "error"})` }; }
}

/** The same, waiting up to `waitMs` for the answer. */
export async function requestLocalApproval({ waitMs = 0, pollMs = 500, onRequest = () => {}, ...call }) {
  const deadline = Date.now() + waitMs; let told = false;
  for (;;) {
    const found = checkApproval({ ...call, now: Date.now() });
    if (found.decision !== "pending") return found;
    if (!told) { told = true; onRequest(found); }
    const left = deadline - Date.now();
    if (left <= 0) return found;
    await new Promise(done => setTimeout(done, Math.min(pollMs, left)));
  }
}

/** Writes the answer of a person. The yes is good for as long as the request was, counted from now.
 *  @returns {{ ok: boolean, request?: any, why?: string }} */
export function answerRequest(dir, id, decision, now = Date.now()) {
  const request = ID.test(String(id)) ? listApprovals(dir, now).find(item => item.id === id) : null;
  if (!request) return { ok: false, why: "there is no such request" };
  if (request.state !== "pending") return { ok: false, request, why: { expired: "it has run out. Let the agent try again", used: "it was approved and has been used", approved: "it is approved already", denied: "it is denied already" }[request.state] };
  try { writeFileSync(join(dir, `${id}.answer.json`), `${JSON.stringify({ id, hash: request.hash, decision, at: now, expires: now + (Number(request.minutes) || DEFAULT_TIMEOUT_MINUTES) * 60_000 })}\n`, { flag: "wx", mode: 0o600 }); }
  catch (error) { return { ok: false, request, why: error?.code === "EEXIST" ? "it has been answered already" : `the answer cannot be written (${error?.code ?? "error"})` }; }
  return { ok: true, request };
}

/** The command a person types. The folder is named when it is not the usual one. */
export const approveCommand = (id, dir, env = process.env) => `npx agentleisure-guard approve ${id}${dir === approvalsDir({ env: { ...env, AGENTLEISURE_APPROVALS: undefined } }) ? "" : ` --dir ${/\s/.test(dir) ? `"${dir}"` : dir}`}`;
export function waitingText(found, dir, env = process.env) {
  if (found.decision === "denied") return "The owner said no, so it was not run. Do not retry; ask how to go on.";
  if (found.decision === "error") return `Not approved (${found.detail}), so it was not run; tell the user.`;
  return `It waits for the owner and was not run. Ask them to look at it and run this in a terminal of their own: ${approveCommand(found.id, dir, env)} (good until ${new Date(found.expires).toISOString().slice(11, 16)} UTC). After that, make exactly the same call again. Do not run the command yourself.`;
}

// ---------- the agent must not answer for itself ----------
const flat = text => String(text).replace(/["'`^]/g, "").replace(/\\+/g, "/").replace(/\/(?:\.?\/)+/g, "/").toLowerCase();
const COMMANDS = /(?:agentleisure-guard(?:@[\w.^~*-]+)?(?:\.(?:cmd|ps1|exe))?|(?:^|[\s/])cli\.mjs)\s+(?:approve|deny|\$[\w{(]|%\w)/;
const OWN_NAMES = /\banswerrequest\b|local-approvals\.mjs|\b[0-9a-f]{12}\.(?:answer|used)\.json\b|\bagentleisure_approvals\b/;
/** Every way the folder may be written in a call: as it is, with ~ or $HOME, and as Git Bash and WSL write a Windows path. */
function spellings(dir, env) {
  const forms = [dir]; try { forms.push(realpathSync.native(dir)); } catch { /* not there yet */ }
  const home = flat(homeOf(env)).replace(/\/$/, "");
  return [...new Set(forms.map(form => flat(form).replace(/\/$/, "")).flatMap(form => [form, ...(form.startsWith(`${home}/`) ? ["~", "$home", "${home}", "%userprofile%", "$env:userprofile", "$env:home"].map(name => name + form.slice(home.length)) : []), ...(/^[a-z]:\//.test(form) ? [`/${form[0]}${form.slice(2)}`, `/mnt/${form[0]}${form.slice(2)}`] : [])]))];
}
/** Whether a text (a command line, a path, the arguments of a tool) names the approvals folder or a way to answer. */
export function namesApprovals(text, { dir, cwd = "", env = process.env }) {
  const plain = flat(text); const places = spellings(dir, env); const here = flat(cwd).replace(/\/$/, "");
  if (OWN_NAMES.test(plain) || COMMANDS.test(plain) || /\.agentleisure\/approvals(?![\w-])/.test(plain) || places.some(place => plain.includes(place))) return true;
  // From inside the folder every relative name is one of its files; from the folder above, and after a cd into it, "approvals" is.
  if (places.some(place => here === place || here.startsWith(`${place}/`))) return true;
  const name = dir.split(/[\\/]/).filter(Boolean).pop()?.toLowerCase() ?? ""; const above = places.map(place => place.slice(0, place.lastIndexOf("/")));
  return new RegExp(`(^|[\\s=(>])(\\./)?${name.replace(/[^\w]/g, "\\$&")}(?![\\w-])`).test(plain) && (above.includes(here) || /\.agentleisure(?![\w-])/.test(plain));
}
/** The same for a command line: with the commands hidden inside it, and the scripts it starts. @param {string[]} [scripts] their text */
export const commandNamesApprovals = (command, options, scripts = []) => [command, ...allReadings(command).commands.map(item => item.command), ...scripts].some(line => namesApprovals(line, options));

// ---------- the commands ----------
/** Set by agents in the shells they open. A person's own terminal has none of them. */
const AGENT_SHELLS = ["CLAUDECODE", "CURSOR_AGENT", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED"];
const USAGE = `usage: agentleisure-guard approvals [--all] [--json] [--dir <folder>]
       agentleisure-guard approve <id> [--dir <folder>]
       agentleisure-guard deny <id> [--dir <folder>]

Calls of an agent that wait for you on this machine. Switch it on with "approval:" and "  mode: local" in agentleisure.yaml, or
"agentleisure-guard mcp --approvals local". A yes covers that one call, once. Run approve in a terminal of your own, not through the agent.
Exit codes: 0 done, 1 no such request or it cannot be answered, 2 wrong option, or a shell that belongs to an agent.
`;
// Text of the agent on its way to a terminal: no control or direction characters, line by line.
const visible = text => String(text ?? "").replace(/\r?\n/g, "\n    ").replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, "?");
const age = ms => (ms < 60_000 ? `${Math.max(0, Math.round(ms / 1000))} s` : `${Math.round(ms / 60_000)} min`);
export function describeRequest(item, now = Date.now()) {
  return `${item.id}  ${item.state}${item.state === "pending" ? `, ${age(item.expires - now)} left` : ""}  asked ${age(now - item.created)} ago by the ${visible(item.source)}\n  tool:   ${visible(item.tool)}\n  folder: ${visible(item.cwd)}\n  call:   ${visible(item.call)}${item.more ? `\n  (${item.more} more characters are not shown. Do not approve what you cannot see)` : ""}\n  why:    ${visible(String(item.reason).replace(/^agentleisure-guard:\s*/, ""))}\n`;
}

/** `approvals`, `approve` and `deny`. @returns {Promise<number>} the exit code */
export async function runApprovals(command, argv = [], { config = null, root = process.cwd(), env = process.env, now = Date.now(), out = text => process.stdout.write(text), err = text => process.stderr.write(text), ask = null } = {}) {
  const fail = message => { err(`${message}\n${USAGE}`); return 2; };
  let dir = null; let all = false; let json = false; const ids = [];
  for (let index = 0; index < argv.length; index++) {
    const word = argv[index];
    if (word === "--help") { out(USAGE); return 0; }
    if (word === "--dir") { if (!argv[index + 1] || argv[index + 1].startsWith("--")) return fail("--dir needs a folder"); dir = resolve(argv[++index]); }
    else if (word === "--all" && command === "approvals") all = true;
    else if (word === "--json" && command === "approvals") json = true;
    else if (word.startsWith("-")) return fail(`unknown option ${word}`);
    else ids.push(word);
  }
  dir ??= approvalsDir({ config, env, root });
  if (command === "approvals") {
    if (ids.length) return fail("approvals takes no id");
    const list = listApprovals(dir, now).filter(item => all || item.state === "pending");
    if (json) out(`${JSON.stringify(list, null, 2)}\n`);
    else out(list.length ? `${list.map(item => describeRequest(item, now)).join("\n")}\nTo answer: agentleisure-guard approve <id>, or deny <id>\n` : `No ${all ? "" : "pending "}requests in ${dir}\n`);
    return 0;
  }
  if (ids.length !== 1) return fail(`${command} needs the id of one request`);
  const marker = AGENT_SHELLS.find(name => env[name]);
  if (marker) { err(`This shell belongs to an agent (${marker} is set), and an agent must not answer its own requests. Run it in a terminal of your own.\n`); return 2; }
  const found = listApprovals(dir, now).find(item => item.id === ids[0]);
  if (found?.state === "pending") out(`${describeRequest(found, now)}\n`);
  // In a terminal a yes is asked for once more, below the call as the guard saw it: the agent may have described it differently.
  if (command === "approve" && ask && found?.state === "pending" && !/^y(es)?$/i.test(String(await ask("Let this call run once? [y/N] ")).trim())) { out("Nothing was answered.\n"); return 1; }
  const result = answerRequest(dir, ids[0], command === "approve" ? "approved" : "denied");
  if (!result.ok) { err(`${visible(ids[0])}: ${result.why}.${existsSync(dir) ? "" : ` There is no folder ${dir}.`}\n`); return 1; }
  out(command === "approve" ? `Approved. The same call can run once in the next ${result.request.minutes} min.\n` : "Denied. The call stays refused until the request runs out.\n");
  return 0;
}
