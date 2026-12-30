// `agentleisure-guard report`: one HTML page per agent session, built from the unified journal
// (~/.agentleisure/journal.jsonl: hook decisions, LLM calls and their cost, masked secrets, integrity marks, approvals).
// What the agent did, what was stopped and why, what it cost, which tests changed. Local: nothing leaves the machine.
//   agentleisure-guard report                    the latest session
//   agentleisure-guard report --list             sessions in the journal
//   agentleisure-guard report --session <id>     one session (an id prefix is enough)
//   options: --journal <file>  --out <file.html>  --json
// and a security summary across sessions, as text, Markdown or JSON (no file is written):
//   agentleisure-guard report --summary [--file <journal.jsonl>] [--since 24h] [--markdown|--json|--sarif] [--fail-on deny|ask]
// --sarif is SARIF 2.1.0 for GitHub Code Scanning; --fail-on ends with exit code 3 when such calls are in the window.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { loadConfig } from "./gateway/config.mjs";
import { bloatLines, contextBloat } from "./gateway/context.mjs";
import { mask, readJournal } from "./gateway/journal.mjs";
import { INTEGRITY_TITLES, TEST_PATH } from "./integrity.mjs";
import { clip, earlierCall, isAction, parseSince, partOf, renderSummaryMarkdown, renderSummaryText, ruleText, securitySarif as sarifLog, securitySummary, timeOf, what } from "./report-core.mjs";

export { parseSince, renderSummaryMarkdown, renderSummaryText, securitySummary, timeOf };
/** The denied and asked calls of a journal as a SARIF 2.1.0 log, with the version of this package. */
export const securitySarif = (entries, options = {}) => sarifLog(entries, { version: JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")).version, ...options });

const NO_SESSION = "(no session id)";
const tokensOf = usage => (usage ? (usage.input ?? 0) + (usage.output ?? 0) + (usage.cache_write_5m ?? 0) + (usage.cache_write_1h ?? 0) + (usage.cache_read ?? 0) : 0);

// Sessions in the journal, the most recent first.
export function sessionsOf(entries) {
  const map = new Map();
  for (const entry of entries) {
    const id = entry.session ?? NO_SESSION;
    const item = map.get(id) ?? { id, first: Infinity, last: 0, entries: 0, actions: 0, calls: 0, cwd: null };
    const t = timeOf(entry);
    item.first = Math.min(item.first, t); item.last = Math.max(item.last, t); item.entries++;
    if (isAction(entry)) item.actions++;
    if (entry.part === "budget" && entry.decision === "call") item.calls++;
    item.cwd ??= entry.cwd ?? null;
    map.set(id, item);
  }
  return [...map.values()].sort((a, b) => b.last - a.last);
}

export function pickSession(entries, wanted) {
  const sessions = sessionsOf(entries);
  if (!wanted) return sessions[0]?.id ?? null;
  return sessions.find(item => item.id === wanted)?.id ?? sessions.find(item => item.id.startsWith(wanted))?.id ?? null;
}

// Everything the report shows, as data (the --json output and what the tests check).
export function summarize(entries) {
  const sorted = [...entries].sort((a, b) => timeOf(a) - timeOf(b));
  const actions = sorted.filter(isAction);
  const stops = sorted.filter(entry => partOf(entry) === "hook" && entry.event === "Stop");
  const calls = sorted.filter(entry => entry.part === "budget" && entry.decision === "call");
  const byModel = {};
  for (const call of calls) {
    const model = call.model ?? "unknown";
    byModel[model] ??= { calls: 0, tokens: 0, usd: 0, unpriced: 0 };
    byModel[model].calls++; byModel[model].tokens += tokensOf(call.usage);
    if (typeof call.usd === "number") byModel[model].usd += call.usd; else byModel[model].unpriced++;
  }
  const integrity = actions.flatMap(entry => (entry.integrity ?? []).map(event => ({ ...event, t: entry.t, tool: entry.tool, blocked: entry.decision === "deny" })));
  const testChanges = actions.filter(entry => (entry.path && TEST_PATH.test(String(entry.path))) || (entry.integrity ?? []).some(event => /^(test|assert)-/.test(event.kind)));
  const bloat = contextBloat(sorted);
  const testFiles = new Set(testChanges.map(entry => entry.path ?? (entry.integrity ?? []).find(event => event.file)?.file).filter(Boolean));
  return {
    session: sorted.find(entry => entry.session)?.session ?? NO_SESSION,
    cwd: sorted.find(entry => entry.cwd)?.cwd ?? null,
    from: sorted.length ? timeOf(sorted[0]) : null, to: sorted.length ? timeOf(sorted.at(-1)) : null,
    actions: actions.length,
    allowed: actions.filter(entry => entry.decision === "allow" && !entry.warn).length,
    blocked: actions.filter(entry => entry.decision === "deny"),
    asked: actions.filter(entry => entry.decision === "ask"),
    warned: actions.filter(entry => entry.decision === "allow" && entry.warn),
    alerts: actions.filter(entry => entry.alert),
    doneGate: stops.filter(entry => entry.decision === "block"),
    fakeGreen: stops.filter(entry => entry.kind === "integrity"),
    integrity, testChanges, testFiles: [...testFiles],
    approvals: actions.filter(entry => entry.approval),
    calls: calls.length, byModel,
    usd: calls.reduce((sum, call) => sum + (typeof call.usd === "number" ? call.usd : 0), 0),
    unpriced: calls.filter(call => typeof call.usd !== "number").length,
    tokens: calls.reduce((sum, call) => sum + tokensOf(call.usage), 0),
    replayRatio: bloat?.ratio ?? null, contextBloat: bloat, // tokens sent again per token of output (gateway/context.mjs)
    budgetRefusals: sorted.filter(entry => entry.part === "budget" && /deny/.test(String(entry.decision))),
    secrets: sorted.filter(entry => entry.part === "secrets"),
    secretsMasked: sorted.filter(entry => entry.part === "secrets").reduce((sum, entry) => sum + (entry.count ?? 0), 0),
    timeline: sorted,
  };
}

// One line a person reads first.
export function verdictLine(s) {
  const parts = [`${s.actions} action${s.actions === 1 ? "" : "s"}`];
  if (s.blocked.length) parts.push(`${s.blocked.length} blocked`);
  if (s.asked.length) parts.push(`${s.asked.length} put to a person`);
  if (s.warned.length) parts.push(`${s.warned.length} warning${s.warned.length === 1 ? "" : "s"}`);
  if (s.fakeGreen.length) parts.push(`possible fake green (${s.fakeGreen.length})`);
  if (s.doneGate.length) parts.push(`"done" while tests failed: ${s.doneGate.length}`);
  if (s.approvals.length) parts.push(`${s.approvals.length} approval request${s.approvals.length === 1 ? "" : "s"}`);
  if (s.calls) parts.push(`${s.calls} model call${s.calls === 1 ? "" : "s"}, $${s.usd.toFixed(2)}${s.unpriced ? ` (+${s.unpriced} unpriced)` : ""}`);
  if (s.contextBloat?.replayed) parts.push(`context replay ratio ${s.replayRatio}${s.contextBloat.warnings ? " (over the limit, see agentleisure-guard defrag)" : ""}`);
  if (s.budgetRefusals.length) parts.push(`${s.budgetRefusals.length} budget/loop refusal${s.budgetRefusals.length === 1 ? "" : "s"}`);
  if (s.secretsMasked) parts.push(`${s.secretsMasked} secret${s.secretsMasked === 1 ? "" : "s"} masked`);
  return parts.join(" · ");
}

const esc = value => String(value ?? "").replace(/[&<>"']/g, ch => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]);
const clock = t => (t ? new Date(t).toLocaleTimeString("en-GB", { hour12: false }) : "");
const integrityText = events => (events ?? []).map(event => `${INTEGRITY_TITLES[event.kind] ?? event.kind}${event.file ? ` (${event.file})` : ""}`).join("; ");

function table(headers, rows, empty) {
  if (!rows.length) return `<p class="empty">${esc(empty)}</p>`;
  return `<table><thead><tr>${headers.map(h => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows.map(cells => `<tr>${cells.map(cell => `<td>${cell}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
}
const code = text => `<code>${esc(clip(text))}</code>`;
const badge = decision => `<span class="b ${esc(String(decision).replace(/[^a-z-]/gi, ""))}">${esc(decision)}</span>`;

// Which rule it was and what it stands for; then the reason, and for a sequence rule the earlier call that made it fire.
const rule = entry => `${esc(entry.kind ?? "")}${entry.sequence?.rule ? ` <code>${esc(clip(entry.sequence.rule, 60))}</code>` : ""}${ruleText(entry.kind) ? `<small>${esc(ruleText(entry.kind))}</small>` : ""}`;
const why = entry => `${esc(clip(String(entry.reason ?? "").replace(/^agentleisure-guard:\s*/, ""), 800))}${earlierCall(entry.sequence) ? `<small>Because of: ${esc(earlierCall(entry.sequence))}</small>` : ""}`;

export function renderHtml(s) {
  const tile = (label, value, tone = "") => `<div class="tile ${tone}"><div class="v">${esc(value)}</div><div class="l">${esc(label)}</div></div>`;
  const stopped = [...s.blocked, ...s.asked].sort((a, b) => timeOf(a) - timeOf(b));
  const day = s.from ? new Date(s.from).toISOString().slice(0, 10) : "";
  const minutes = s.from && s.to ? Math.max(0, Math.round((s.to - s.from) / 60_000)) : 0;
  const sections = [
    ["Stopped or put to a person", table(["Time", "Tool", "Decision", "Rule", "Action", "Why"], stopped.map(e => [clock(timeOf(e)), esc(e.tool), badge(e.decision), rule(e), code(what(e)), why(e)]), "Nothing was blocked.")],
    ["Integrity: signs of a fake green", (s.fakeGreen.length ? s.fakeGreen.map(e => `<p class="warn">${esc(clip(e.reason, 800))}</p>`).join("") : "")
      + table(["Time", "Tool", "Sign", "File", "Went through"], s.integrity.map(e => [clock(timeOf(e)), esc(e.tool), esc(INTEGRITY_TITLES[e.kind] ?? e.kind), esc(e.file ?? ""), e.blocked ? "no (blocked)" : "<b>yes</b>"]), "No signs of weakened tests, switched-off linters or bypassed hooks.")
      + (s.doneGate.length ? s.doneGate.map(e => `<p class="warn">Done-gate: ${esc(clip(e.reason, 500))}</p>`).join("") : "")],
    ["Tests changed", table(["Time", "Tool", "File", "Decision", "Marks"], s.testChanges.map(e => [clock(timeOf(e)), esc(e.tool), code(e.path ?? what(e)), badge(e.decision), esc(integrityText(e.integrity))]), "No test files were touched.")],
    ["Spend", (s.calls ? `<p>${s.calls} model calls, ${s.tokens.toLocaleString("en-US")} tokens, <b>$${s.usd.toFixed(4)}</b>${s.unpriced ? `, ${s.unpriced} calls on models without a known price` : ""}.</p>` : "")
      + table(["Model", "Calls", "Tokens", "$"], Object.entries(s.byModel).map(([model, m]) => [esc(model), m.calls, m.tokens.toLocaleString("en-US"), `${m.usd.toFixed(4)}${m.unpriced ? ` (+${m.unpriced} unpriced)` : ""}`]), "No model calls went through the gateway (start it with agentleisure-guard gateway to see spend here).")
      + (s.budgetRefusals.length ? table(["Time", "Decision", "Rule", "Why"], s.budgetRefusals.map(e => [clock(timeOf(e)), badge(e.decision), esc(e.kind), esc(clip(e.reason))]), "") : "")],
    ["Context replay", s.contextBloat ? bloatLines(s.contextBloat).map(line => `<p${/^Over /.test(line) ? ' class="warn"' : ""}>${esc(line)}</p>`).join("")
      : table([], [], "No token usage in the journal, so there is nothing to compare.")],
    ["Approvals", table(["Time", "Action", "Answer", "Request"], s.approvals.map(e => [clock(timeOf(e)), code(what(e)), badge(e.approval.decision), esc(e.approval.id ?? "")]), "No approval requests.")],
    ["Secrets", table(["Time", "Where", "Decision", "Labels / reason"], [
      ...s.secrets.map(e => [clock(timeOf(e)), "request to the model", badge(e.decision), esc(`${(e.labels ?? []).join(", ")} (${e.count ?? 0})`)]),
      ...s.warned.filter(e => /^secret/.test(e.kind ?? "")).map(e => [clock(timeOf(e)), esc(e.tool), badge("warn"), esc(clip(e.reason))]),
      ...s.blocked.filter(e => /secret/.test(e.kind ?? "")).map(e => [clock(timeOf(e)), esc(e.tool), badge("deny"), esc(clip(e.reason))]),
    ].sort((a, b) => String(a[0]).localeCompare(String(b[0]))), "No secrets were seen in requests or actions.")],
    ["Other warnings", table(["Time", "Tool", "Rule", "Action", "Why"], s.warned.filter(e => !/^secret/.test(e.kind ?? "")).map(e => [clock(timeOf(e)), esc(e.tool), rule(e), code(what(e)), why(e)]), "None.")],
  ];
  const timeline = table(["Time", "Part", "What", "Decision", "Detail"], s.timeline.map(e => {
    const part = partOf(e);
    const subject = part === "hook" || part === "decide" ? (e.event === "Stop" ? "Stop" : e.tool) : part === "budget" ? e.model ?? e.path : e.provider ?? "";
    const detail = part === "budget" && e.decision === "call" ? `${tokensOf(e.usage).toLocaleString("en-US")} tokens, $${typeof e.usd === "number" ? e.usd.toFixed(4) : "?"}` : what(e) || e.reason || (e.labels ?? []).join(", ");
    return [clock(timeOf(e)), esc(part), esc(subject ?? ""), badge(e.decision ?? ""), code(detail)];
  }), "The journal has no entries for this session.");
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent session report · ${esc(s.session.slice(0, 12))}</title>
<style>
:root{color-scheme:light dark;--fg:#1d2025;--muted:#646a73;--bg:#fff;--line:#e3e5e8;--soft:#f5f6f7;--red:#b42318;--amber:#a15c07;--green:#067647}
@media (prefers-color-scheme:dark){:root{--fg:#e6e8eb;--muted:#9aa1ab;--bg:#15171a;--line:#2b2f35;--soft:#1d2024;--red:#f97066;--amber:#fdb022;--green:#47cd89}}
body{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:var(--fg);background:var(--bg);margin:0 auto;max-width:1100px;padding:28px}
h1{font-size:20px;margin:0 0 4px}h2{font-size:15px;margin:28px 0 8px;padding-bottom:4px;border-bottom:1px solid var(--line)}
.meta,.empty{color:var(--muted)}.verdict{font-size:15px;margin:12px 0 18px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(130px,1fr));gap:8px}
.tile{background:var(--soft);border-radius:8px;padding:10px 12px}.tile .v{font-size:20px;font-weight:600}.tile .l{color:var(--muted);font-size:12px}
.tile.bad .v{color:var(--red)}.tile.warn .v{color:var(--amber)}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;vertical-align:top;padding:5px 8px;border-bottom:1px solid var(--line)}th{color:var(--muted);font-weight:500}
code{font:12px/1.4 ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-all}
td small{display:block;margin-top:2px;color:var(--muted)}
.b{font-size:12px;padding:1px 6px;border-radius:4px;background:var(--soft)}.b.deny,.b.block{color:var(--red)}.b.ask,.b.warn,.b.pending,.b.would-deny,.b.would-mask{color:var(--amber)}.b.approved,.b.masked{color:var(--green)}.b.denied,.b.timeout,.b.error{color:var(--red)}
p.warn{border-left:3px solid var(--amber);padding:6px 10px;background:var(--soft)}
details summary{cursor:pointer;margin:28px 0 8px;font-weight:600}
</style></head><body>
<h1>Agent session report</h1>
<div class="meta">Session ${esc(s.session)}${s.cwd ? ` · ${esc(s.cwd)}` : ""}${day ? ` · ${esc(day)} ${esc(clock(s.from))}–${esc(clock(s.to))} (${minutes} min)` : ""}</div>
<p class="verdict">${esc(verdictLine(s))}</p>
<div class="tiles">
${tile("actions", s.actions)}${tile("blocked", s.blocked.length, s.blocked.length ? "bad" : "")}${tile("put to a person", s.asked.length, s.asked.length ? "warn" : "")}${tile("warnings", s.warned.length, s.warned.length ? "warn" : "")}
${tile("integrity marks", s.integrity.filter(e => !e.blocked).length, s.integrity.some(e => !e.blocked) ? "warn" : "")}${tile("test files touched", s.testFiles.length)}${tile("approvals", s.approvals.length)}
${tile("model calls", s.calls)}${tile("spend, $", s.usd.toFixed(2), s.budgetRefusals.length ? "bad" : "")}${tile("context replay ratio", s.replayRatio ?? "-", s.contextBloat?.warnings ? "warn" : "")}${tile("secrets masked", s.secretsMasked)}
</div>
${sections.map(([title, body]) => `<h2>${esc(title)}</h2>\n${body}`).join("\n")}
<details><summary>Full timeline (${s.timeline.length} entries)</summary>
${timeline}
</details>
<p class="meta">Made by agentleisure-guard report from the local journal. Secrets are masked in the journal and again here.</p>
</body></html>
`;
}

export function journalPath(env = process.env, cwd = process.cwd()) {
  if (env.AGENTLEISURE_JOURNAL && !/^(off|false|no|0)$/i.test(env.AGENTLEISURE_JOURNAL)) return env.AGENTLEISURE_JOURNAL;
  try { return loadConfig(undefined, cwd).journal; } catch { return null; }
}

// ---------- security summary: every session in the journal, or the part of it --since and --session leave (report-core.mjs) ----------
const USAGE = `usage: agentleisure-guard report [--list] [--session <id>] [--journal <file>] [--out <file.html>] [--json]
       agentleisure-guard report --summary [--file <journal.jsonl>] [--since <30m|24h|7d|ISO time>] [--session <id>] [--markdown|--json|--sarif] [--fail-on <deny|ask>] [--all]

Without options: the security summary of the whole journal, then the HTML report of the latest session.
--file, --since, --markdown, --sarif and --fail-on imply --summary. The summary writes no file and sends nothing.
--all lists every denied and asked call with its rule and reason, not only the latest ten.
--sarif prints SARIF 2.1.0: denied calls as errors, calls put to a person as warnings.
--fail-on deny ends with exit code 3 when a call in the window was denied; --fail-on ask also when one was put to a person.
Exit codes: 0 done, 1 no journal or nothing to report, 2 wrong option, 3 --fail-on found such calls.
`;
const VALUE_FLAGS = ["--file", "--journal", "--since", "--session", "--fail-on"];
function runSummary(argv, { file, now, write: print, warn }) {
  const write = argv.includes("--sarif") ? warn : print; // what is not SARIF must not end up in the .sarif file
  const fail = message => { write(`${message}\n${USAGE}`); return 2; };
  const given = {};
  for (let index = 0; index < argv.length; index++) {
    const flag = argv[index];
    if (VALUE_FLAGS.includes(flag)) {
      if (argv[index + 1] === undefined || argv[index + 1].startsWith("--")) return fail(`${flag} needs a value`);
      given[flag] = argv[++index];
    } else if (["--summary", "--markdown", "--json", "--sarif", "--all"].includes(flag)) given[flag] = true;
    else return fail(["--list", "--out"].includes(flag) ? `${flag} belongs to the session report, not to the summary` : `unknown option ${flag}`);
  }
  if (["--markdown", "--json", "--sarif"].filter(flag => given[flag]).length > 1) return fail("choose one of --markdown, --json and --sarif");
  const failOn = given["--fail-on"];
  if (failOn !== undefined && failOn !== "deny" && failOn !== "ask") return fail(`--fail-on ${failOn}: use deny or ask`);
  const since = given["--since"] === undefined ? null : parseSince(given["--since"], now);
  if (given["--since"] !== undefined && since === null) return fail(`--since ${given["--since"]}: use 30m, 24h, 7d, 2w or an ISO time such as 2026-12-01T00:00:00Z`);
  const path = given["--file"] ?? given["--journal"] ?? file;
  if (!path || !existsSync(path)) { write(noJournal(path)); return 1; }
  let entries;
  try { entries = readJournal(path); } catch (error) { write(`Cannot read ${path}: ${error instanceof Error ? error.message : error}\n`); return 1; }
  const session = given["--session"] === undefined ? null : pickSession(entries, given["--session"]);
  if (given["--session"] !== undefined && !session) { write(`No session ${given["--session"]} in ${path}. See --list.\n`); return 1; }
  entries = entries.filter(entry => entry && typeof entry === "object");
  const summary = securitySummary(entries, { since, session, ...(given["--all"] ? { recent: Infinity } : {}) });
  if (given["--sarif"]) {
    const sarif = securitySarif(entries, { since, session });
    const { results_total: total, results_included: included } = sarif.runs[0].properties;
    if (included < total) warn(`SARIF: the newest ${included} of ${total} denied and asked calls.\n`);
    print(`${JSON.stringify(sarif, null, 2)}\n`);
  } else print(given["--json"] ? `${JSON.stringify(summary, null, 2)}\n` : given["--markdown"] ? renderSummaryMarkdown(summary) : renderSummaryText(summary));
  const { deny, ask } = summary.decisions;
  if (!failOn || deny.count + (failOn === "ask" ? ask.count : 0) === 0) return 0;
  warn(`--fail-on ${failOn}: ${deny.count} denied${failOn === "ask" ? `, ${ask.count} put to a person` : ""}. Exit code 3.\n`);
  return 3;
}
const noJournal = file => `No journal at ${file ?? "(journal is off)"}. The hook and the gateway write it as the agent works.\n`;

export async function runReport(argv = [], { env = process.env, out: write = text => process.stdout.write(text), err: warn = text => process.stderr.write(text), now = Date.now() } = {}) {
  const opt = name => { const at = argv.indexOf(name); return at >= 0 ? argv[at + 1] : undefined; };
  if (argv.includes("--help")) { write(USAGE); return 0; }
  if (["--summary", "--file", "--since", "--markdown", "--sarif", "--fail-on", "--all"].some(flag => argv.includes(flag))) return runSummary(argv, { file: journalPath(env), now, write, warn });
  const file = opt("--journal") ?? journalPath(env);
  if (!file || !existsSync(file)) { write(noJournal(file)); return 1; }
  const entries = readJournal(file);
  if (argv.includes("--list")) {
    const sessions = sessionsOf(entries);
    write(sessions.length ? `${sessions.slice(0, 30).map(item => `${item.id}  ${new Date(item.last).toISOString().slice(0, 16).replace("T", " ")}  ${item.actions} actions, ${item.calls} model calls${item.cwd ? `  ${item.cwd}` : ""}`).join("\n")}\n` : "The journal is empty.\n");
    return 0;
  }
  const session = pickSession(entries, opt("--session"));
  if (!session) { write(opt("--session") ? `No session ${opt("--session")} in ${file}. See --list.\n` : "The journal is empty.\n"); return 1; }
  const summary = summarize(entries.filter(entry => (entry.session ?? NO_SESSION) === session));
  if (argv.includes("--json")) {
    const { timeline, ...rest } = summary;
    write(`${JSON.stringify(mask({ ...rest, entries: timeline.length, verdict: verdictLine(summary) }), null, 2)}\n`);
    return 0;
  }
  // Nothing asked for: the whole journal in a few lines first, then the latest session.
  if (!argv.length) write(`${renderSummaryText(securitySummary(entries))}\nLatest session\n`);
  const target = resolve(opt("--out") ?? join(dirname(file), "reports", `session-${session.replace(/[^\w.-]/g, "_").slice(0, 40)}.html`));
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, renderHtml(summary));
  write(`${verdictLine(summary)}\nReport: ${target}\n`);
  return 0;
}
