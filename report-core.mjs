// The security summary and the SARIF log of a guard journal, as pure functions: no files, no network, no environment.
// `agentleisure-guard report` (report.mjs) prints them, and agentleisure.com/safety/journal runs this same file in the browser.
import { createHash } from "node:crypto";
import { DATABASE_RULES, isMcpTool } from "./agent-guard.mjs";
import { bloatLines, contextBloat } from "./gateway/context.mjs";
import { mask } from "./gateway/mask.mjs";

export const timeOf = entry => (typeof entry?.t === "number" ? entry.t : Date.parse(entry?.t ?? "") || 0);
export const partOf = entry => entry.part ?? "hook"; // GUARD_DECISION_LOG lines (older hook journal) carry no part
// A call the hook saw, or one a framework asked the local gateway about (gateway/decide.mjs).
export const isAction = entry => partOf(entry) === "decide" || (partOf(entry) === "hook" && (entry.event === "PreToolUse" || (!entry.event && Boolean(entry.tool))));
export const what = entry => entry.command ?? entry.path ?? "";
export const clip = (text, n = 400) => { const value = String(mask(String(text ?? ""))); return value.length > n ? `${value.slice(0, n)}…` : value; };

const UNITS = { s: 1000, m: 60_000, h: 3600_000, d: 24 * 3600_000, w: 7 * 24 * 3600_000 };
/** "30m", "24h", "7d", "2w" or an ISO time, as milliseconds since 1970. null when it is neither. */
export function parseSince(value, now = Date.now()) {
  const span = /^(\d+(?:\.\d+)?)([smhdw])$/i.exec(String(value ?? "").trim());
  if (span) return now - Number(span[1]) * UNITS[span[2].toLowerCase()];
  const time = /^\d{4}-\d\d-\d\d([T ]|$)/.test(String(value ?? "")) ? Date.parse(value) : NaN;
  return Number.isNaN(time) ? null : time;
}

// One inspected call, whichever part of the guard wrote the line: the hook, or the hash-chained journal of the MCP gateway
// and createGuard ({ seq, ts, tool, args, outcome, code }). null for lines that are not a decision on a call.
const OUTCOMES = { refused: ["deny"], forwarded: ["allow"], ok: ["allow"], error: ["allow"], approved: ["allow", "approved"], approved_recently: ["allow", "approved"], ok_approved: ["allow", "approved"],
  forwarded_unapproved: ["allow", "warn"], observed_ask: ["allow", "warn"], observed_deny: ["allow", "warn"] };
function decisionOf(entry) {
  if (entry.seq === undefined && isAction(entry)) { // a gateway line has no part either, but it has a number
    if (!["allow", "ask", "deny"].includes(entry.decision)) return null;
    const targets = Array.isArray(entry.targets) && entry.targets.length ? entry.targets : [what(entry) || entry.tool];
    return { t: timeOf(entry), session: entry.session ?? null, tool: String(entry.tool ?? "unknown"), decision: entry.decision, rule: entry.kind ?? null, warned: Boolean(entry.warn), approved: entry.approval?.decision === "approved", targets, reason: entry.reason ?? "", sequence: entry.sequence ?? null,
      cwd: entry.cwd ?? null, paths: [entry.path, ...(Array.isArray(entry.targets) ? entry.targets : [])] };
  }
  const outcome = entry.seq !== undefined && entry.tool && Object.hasOwn(OUTCOMES, entry.outcome) ? OUTCOMES[entry.outcome] : null;
  return outcome && { t: timeOf({ t: entry.ts }), session: null, tool: String(entry.tool), decision: outcome[0], rule: entry.code ?? null, warned: outcome[1] === "warn", approved: outcome[1] === "approved", targets: [entry.args || entry.tool], reason: "", cwd: null, paths: [] };
}

// The journal masks key-shaped strings. A summary is made to be passed on, so passwords in addresses, assignments and flags go too.
// A tag of secrets.redaction: hmac holds nothing of the secret, so it stays: it tells which calls had the same one.
const TAG = /^["']?\[SECRET:(?:\w+:)?[0-9a-f]{6}\]["']?$/;
const hide = (match, before, value) => (value === undefined || TAG.test(value) ? match : `${before}[masked]`);
const scrub = text => text.replace(/\b([a-z][a-z0-9+.-]*:\/\/[^\s:@/]*:)([^\s@/]+)(?=@)/gi, hide)
  .replace(/\[SECRET:(?:\w+:)?[0-9a-f]{6}\]|\b(\w*(?:password|passwd|pwd|secret|token|api_?key|private_?key|credentials?)["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s"'&;,)}]+)/gi, hide)
  .replace(/(--?(?:password|passwd|pass|token|secret|api-?key)\s+)("[^"]*"|'[^']*'|[^\s"'-][^\s"']*)/gi, hide)
  .replace(/\b((?:mysql|mariadb)\b[^|;&]*?\s-p)(?=[^\s])("[^"]*"|'[^']*'|[^\s"']+)/gi, hide);
// Journal text comes from the agent: no control characters (they could redraw the terminal), one line, masked, cut.
export const plain = (value, n = 160) => clip(scrub(String(value ?? "")).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]+/g, " ").trim(), n);
const share = (part, total) => (total ? Math.round((part / total) * 1000) / 10 : 0);

// What each rule stands for, in one sentence: for a reader who sees only its name, and for the lines of the MCP gateway, which have no reason.
const RULE_TEXT = { ...Object.fromEntries(Object.entries(DATABASE_RULES).map(([rule, what]) => [rule.replace(/_/g, "-"), `This call ${what}.`])),
  destructive: "A destructive or irreversible command.", delete: "A deletion outside what the agent may delete.", mandate: "A change to the agent's rules, its hook settings or the guard.",
  tests: "A change that weakens or deletes tests.", "hardcoded-secret": "A key or token would be written into a file.", "secret-exfiltration": "Secrets would leave the machine.", secret: "Secrets would leave the machine or be copied.", "secret-read": "A file with secrets is read or printed.",
  egress: "A host outside the egress allowlist.", "drift-daemon": "A process that keeps running unsupervised.", "scope-drift": "A write outside the folders of the task.",
  "approval-isolation": "The agent reaches for its own approvals or caps.", "spend-vault": "An amount over the spending cap.", "action-ttl": "An expired action.", "allowed-commands": "A command outside the exact list.", "shell-write-boundary": "A shell command that changes files around the edit tools.",
  loop: "The same call again and again.", budget: "A call past the budget, or the kill switch.",
  "external-action": "A push, publication, deployment, mail or payment: it changes something outside this machine.", external_action: "A push, publication, deployment, mail or payment: it changes something outside this machine.",
  "skill-install": "An agent skill, a plugin or an MCP server would be installed or changed.", "skill-changed": "A skill, a plugin or an MCP server is not what a person approved.", subagents: "More subagents than the limit.",
  integrity: "The work was reported as done after changes that can hide a failing test.", "done-gate": "The work was reported as done while the tests fail.", "no-tests": "The work was reported as done, and no test was run.",
  "mirror-delete": "A copy that also deletes, such as rsync --delete.", mirror_delete: "A copy that also deletes, such as rsync --delete.", "script-delete": "A script or inline code that deletes files or data.",
  sequence: "Harmless alone, but not after an earlier call of the same session.", approvals: "The agent reaches for the answers to its own approval requests.", "hidden-code": "Code that nobody can read before it runs.", "spend-cap": "The spending cap of the session or the day is reached.",
  "secret-access": "A credential file is opened.", "unresolved-delete": "A recursive delete whose target is not in the command.", "background-daemon": "A process that keeps running unsupervised.", "anti-tamper": "A change to the agent's rules or the guard.",
  "loop-detected": "The same call again and again.", "approval-denied": "A person was asked and did not say yes.", "tainted-after-injection": "An outbound call after a result that tried to instruct the agent." };
export const ruleText = rule => { const name = String(rule ?? "").replace(/_/g, "-"); return Object.hasOwn(RULE_TEXT, name) ? RULE_TEXT[name] : ""; };
/** The earlier call that made a sequence rule fire, as one line, or "". @param {any} sequence the field of a journal entry */
export function earlierCall(sequence) {
  const after = sequence?.after; if (!after || typeof after !== "object") return "";
  const ago = Number(after.calls_ago);
  return ago === 0 ? "an earlier part of the same command" : `${plain(after.tool, 60)}: ${plain(after.what)} (${ago} call${ago === 1 ? "" : "s"} before, ${plain(String(after.time ?? "").slice(0, 19).replace("T", " "), 20)} UTC)`;
}

/** The inspected calls of a journal, oldest first, whichever part of the guard wrote them. Raw text: pass what is shown through plain(). */
export const callsIn = (entries, { since = null, session = null } = {}) => entries.map(decisionOf)
  .filter(call => call && (since === null || (call.t && call.t >= since)) && (session === null || call.session === session)).sort((a, b) => a.t - b.t);

/** The summary as data (what --json prints). Counts are calls, decisions as they were finally given: with --auto a question is a refusal. */
export function securitySummary(entries, { since = null, session = null, top = 10, recent = 10 } = {}) {
  const calls = callsIn(entries, { since, session });
  const count = decision => calls.filter(call => call.decision === decision).length;
  const rules = new Map(); const targets = new Map();
  for (const call of calls) {
    if (call.rule && (call.decision !== "allow" || call.warned)) {
      const rule = rules.get(call.rule) ?? { rule: plain(call.rule, 60), deny: 0, ask: 0, recorded: 0, total: 0 };
      rule[call.decision === "allow" ? "recorded" : call.decision]++; rule.total++; rules.set(call.rule, rule);
    }
    if (call.decision === "allow") continue;
    for (const name of new Set(call.targets.map(target => plain(target)))) {
      const target = targets.get(name) ?? { target: name, deny: 0, ask: 0 };
      target[call.decision]++; targets.set(name, target);
    }
  }
  const decisions = Object.fromEntries(["allow", "ask", "deny"].map(decision => [decision, { count: count(decision), percent: share(count(decision), calls.length) }]));
  const times = calls.map(call => call.t).filter(Boolean);
  const bloat = contextBloat([...entries].sort((a, b) => timeOf(a) - timeOf(b)), entry => (since === null || timeOf(entry) >= since) && (session === null || entry.session === session));
  const iso = time => (time ? new Date(time).toISOString() : null);
  return {
    since: iso(since), from: iso(times[0]), to: iso(times.at(-1)),
    calls: calls.length, sessions: new Set(calls.map(call => call.session).filter(Boolean)).size, mcp_calls: calls.filter(call => isMcpTool(call.tool)).length,
    decisions, recorded: calls.filter(call => call.decision === "allow" && call.warned).length, approved: calls.filter(call => call.approved).length,
    // From the token usage of the model calls that went through the gateway; null when there are none.
    replayRatio: bloat?.ratio ?? null, contextBloat: bloat,
    rules: [...rules.values()].sort((a, b) => b.total - a.total || a.rule.localeCompare(b.rule)).slice(0, top),
    targets_total: targets.size, targets: [...targets.values()].sort((a, b) => b.deny + b.ask - a.deny - a.ask).slice(0, top),
    recent: calls.filter(call => call.decision !== "allow").slice(-recent).reverse()
      .map(call => ({ time: iso(call.t), tool: plain(call.tool, 60), decision: call.decision, rule: call.rule ? plain(call.rule, 60) : null, target: plain(call.targets[0]), reason: plain(String(call.reason).replace(/^agentleisure-guard:\s*/, ""), 600),
        meaning: ruleText(call.rule), ...(call.sequence ? { sequence_rule: plain(call.sequence.rule, 60), earlier: earlierCall(call.sequence) } : {}) })),
  };
}

const stamp = iso => (iso ? iso.slice(0, 16).replace("T", " ") : "unknown time");
const range = s => (s.from ? `${stamp(s.from)} to ${stamp(s.to)} UTC` : "no dated calls");
const facts = s => [`${s.sessions} session${s.sessions === 1 ? "" : "s"}`, `${s.mcp_calls} MCP call${s.mcp_calls === 1 ? "" : "s"}`, `${s.recorded} recorded only (warn mode)`, `${s.approved} approved by a person`].join(", ");
const LABELS = [["allow", "Allowed"], ["ask", "Asked"], ["deny", "Denied"]];

export function renderSummaryText(s) {
  const context = s.contextBloat ? ["Context replay", ...bloatLines(s.contextBloat).map(line => `  ${line}`), ""] : [];
  if (!s.calls) return [`Guard summary: no inspected calls${s.since ? ` since ${stamp(s.since)} UTC` : ""}.`, ...(context.length ? ["", ...context] : [""])].join("\n");
  const width = Math.max(...s.rules.map(rule => rule.rule.length), 4);
  return [`Guard summary, ${range(s)}`, "", `${s.calls} inspected call${s.calls === 1 ? "" : "s"}`,
    ...LABELS.map(([key, label]) => `  ${label.padEnd(8)} ${String(s.decisions[key].count).padStart(6)}  ${s.decisions[key].percent.toFixed(1).padStart(5)}%`), `  ${facts(s)}`,
    "", "Top rules", ...(s.rules.length ? s.rules.map(rule => `  ${rule.rule.padEnd(width)}  ${[["denied", rule.deny], ["asked", rule.ask], ["recorded", rule.recorded]].filter(([, n]) => n).map(([label, n]) => `${n} ${label}`).join(", ")}`) : ["  none"]),
    "", `Denied or asked targets (${s.targets.length} of ${s.targets_total})`, ...(s.targets.length ? s.targets.map(item => `  ${item.deny + item.ask}x  ${item.target}`) : ["  none"]),
    "", "Latest denied and asked calls", ...(s.recent.length ? s.recent.flatMap(call => [`  ${stamp(call.time)}  ${call.decision.padEnd(4)}  ${call.rule ?? "-"}  ${call.tool}: ${call.target}`, ...(call.reason ? [`      ${call.reason}`] : call.meaning ? [`      ${call.meaning}`] : []), ...(call.earlier ? [`      because of: ${call.earlier}`] : [])]) : ["  none"]), "", ...context].join("\n");
}

export function renderSummaryMarkdown(s) {
  const cell = value => `\`${String(value ?? "-").replace(/`/g, "'").replace(/\|/g, "\\|") || "-"}\``;
  const rows = (head, list) => [`| ${head.join(" | ")} |`, `|${head.map(() => " --- ").join("|")}|`, ...list.map(row => `| ${row.join(" | ")} |`)];
  const context = s.contextBloat ? ["", "### Context replay", "", ...bloatLines(s.contextBloat).map(line => `- ${line.replace(/agentleisure-guard defrag .*$/, "`$&`")}`)] : [];
  if (!s.calls) return ["## Guard summary", "", `No inspected calls${s.since ? ` since ${stamp(s.since)} UTC` : ""}.`, ...context, ""].join("\n");
  return ["## Guard summary", "", `${range(s)}. ${s.calls} inspected call${s.calls === 1 ? "" : "s"}, ${facts(s)}.`, "",
    ...rows(["Decision", "Calls", "Share"], LABELS.map(([key, label]) => [label, s.decisions[key].count, `${s.decisions[key].percent.toFixed(1)}%`])),
    "", "### Top rules", "", ...(s.rules.length ? rows(["Rule", "Denied", "Asked", "Recorded"], s.rules.map(rule => [cell(rule.rule), rule.deny, rule.ask, rule.recorded])) : ["None."]),
    "", `### Denied or asked targets (${s.targets.length} of ${s.targets_total})`, "", ...(s.targets.length ? rows(["Target", "Denied", "Asked"], s.targets.map(item => [cell(item.target), item.deny, item.ask])) : ["None."]),
    "", "### Latest denied and asked calls", "", ...(s.recent.length ? rows(["Time (UTC)", "Decision", "Rule", "Tool", "Target", "Why"], s.recent.map(call => [stamp(call.time), call.decision, cell(call.rule), cell(call.tool), cell(call.target), cell([call.reason || call.meaning, call.earlier && `Because of: ${call.earlier}`].filter(Boolean).join(" "))])) : ["None."]), ...context, ""].join("\n");
}

// ---------- SARIF 2.1.0, for GitHub Code Scanning (github/codeql-action/upload-sarif) ----------
const HOME_PAGE = "https://github.com/HsEarth/agentleisure-guard";
const MAX_RESULTS = 5000; // GitHub shows no more per run
const ruleId = call => plain(call.rule ?? "unnamed", 60).replace(/_/g, "-").replace(/[^\w.-]+/g, "-");

// The project file a call names, as a relative URI. An address, a file elsewhere or a label is not one.
function projectFile({ cwd, paths }) {
  const root = cwd ? `${String(cwd).replace(/\\/g, "/").replace(/\/+$/, "")}/` : null;
  for (const path of paths) {
    if (typeof path !== "string" || !path || path.length > 500 || /:\/\/|[\u0000-\u001f*?"<>|]/.test(path)) continue;
    let file = path.replace(/\\/g, "/");
    if (/^([a-z]:)?\//i.test(file)) { if (!root || !file.toLowerCase().startsWith(root.toLowerCase())) continue; file = file.slice(root.length); }
    else if (/\s|^~|:/.test(file)) continue;
    const parts = plain(file, 500).split("/").filter(part => part && part !== ".");
    if (parts.length && !parts.includes("..")) return parts.map(encodeURIComponent).join("/");
  }
  return null;
}

/** The denied (error) and asked (warning) calls of a journal as a SARIF 2.1.0 log. The newest 5,000; properties say how many there were.
 *  `version` is the version of the guard to name. A result has to stand in a file: the project file the call names, or agentleisure.yaml, the policy, when it names none.
 *  @param {object[]} entries @param {{ since?: number | null, session?: string | null, version?: string }} [options] */
export function securitySarif(entries, { since = null, session = null, version } = {}) {
  const stopped = callsIn(entries, { since, session }).filter(call => call.decision !== "allow");
  const shown = stopped.slice(-MAX_RESULTS);
  const rules = [...new Set(shown.map(ruleId))];
  const seen = new Map();
  const results = shown.map(call => {
    const rule = ruleId(call); const uri = projectFile(call); const target = plain(call.targets[0], 300);
    const reason = plain(String(call.reason).replace(/^agentleisure-guard:\s*/, ""), 400);
    // The same call gets the same fingerprint in every upload, so it stays one alert; repeats in one run are numbered.
    const print = createHash("sha256").update(JSON.stringify([rule, call.decision, call.tool, target, uri])).digest("hex").slice(0, 16);
    seen.set(print, (seen.get(print) ?? 0) + 1);
    return {
      ruleId: rule, ruleIndex: rules.indexOf(rule), level: call.decision === "deny" ? "error" : "warning",
      message: { text: `${call.decision === "deny" ? "Denied" : "Put to a person"}: ${plain(call.tool, 60)}: ${target}${reason ? `\n${reason}` : ""}` },
      locations: [{ physicalLocation: { artifactLocation: { uri: uri ?? "agentleisure.yaml", uriBaseId: "%SRCROOT%" }, region: { startLine: 1 } } }],
      partialFingerprints: { primaryLocationLineHash: `${print}:${seen.get(print)}` },
      properties: { decision: call.decision, tool: plain(call.tool, 60), time: call.t ? new Date(call.t).toISOString() : null, names_project_file: uri !== null },
    };
  });
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
    runs: [{
      tool: { driver: { name: "agentleisure-guard", version, informationUri: HOME_PAGE,
        rules: rules.map(id => {
          const text = ruleText(id) || `Guard rule ${id}.`;
          return { id, shortDescription: { text }, fullDescription: { text: `${text} The guard stopped the call or put it to a person before it ran.` }, helpUri: `${HOME_PAGE}#readme`,
            help: { text: "From the local journal of agentleisure-guard: a call an AI agent proposed, not a line of code. Look at what the agent was doing; the rules are in agentleisure.yaml." }, defaultConfiguration: { level: "warning" }, properties: { tags: ["security", "ai-agent"] } };
        }) } },
      columnKind: "utf16CodeUnits", results, properties: { results_total: stopped.length, results_included: results.length },
    }],
  };
}
