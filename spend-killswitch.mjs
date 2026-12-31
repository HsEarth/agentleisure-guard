// Hard spend caps in USD, per session and per day: once one is reached, the hook refuses every further tool call.
//   agentleisure.yaml:
//     budget:
//       max_session_usd: 5        # or maxSessionUsd
//       max_daily_usd: 25         # or maxDailyUsd
//       rates:                    # $ per 1M tokens, on top of the built-in table (gateway/budget.mjs)
//         my-model:
//           input: 1
//           output: 4
//
// Where the numbers come from: Claude Code names its transcript in every hook event, and each answer in it carries the model and the tokens
// it used. The hook reads what was added since the last call. Subagents write transcripts of their own, next to that of the session
// (<session>/subagents/*.jsonl); what they used counts for the session and the day as well. Other agents and scripts can report usage with `agentleisure-guard budget record`.
// The totals are in .agentleisure/budget-state.json in the project. This is an estimate from list prices, not the bill: discounts and
// server-side tools are not in it, and neither is a subagent whose transcript is somewhere else. The last answer before a cap can go over it. Keep a limit at the
// provider too. Off until a cap is set.
import { closeSync, existsSync, fstatSync, mkdirSync, openSync, readFileSync, readSync, readdirSync, renameSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { costOf } from "./gateway/budget.mjs";

export const BUDGET_STATE = ".agentleisure/budget-state.json";
/** What a model without a known price is counted at, $ per 1M tokens. Better too much than nothing: a cap that counts zero never trips. */
export const FALLBACK_RATE = Object.freeze({ input: 5, output: 25 });
const KEEP_DAYS = 8; const KEEP_SESSIONS = 200; const CHUNK = 4 * 1024 * 1024;

const pick = (map, ...names) => { for (const name of names) if (map?.[name] !== undefined && map[name] !== null) return map[name]; return null; };
/** The caps and rates of a config (loadConfig), in snake_case or camelCase. A cap that is not a number is NaN and refuses, like the spend vault.
 *  @param {any} config @returns {{ session: number | null, day: number | null, rates: Record<string, object> }} */
export function spendCaps(config) {
  const budget = config?.budget; const cap = value => (value === null ? null : typeof value === "number" && value >= 0 ? value : NaN);
  return { session: cap(pick(budget, "max_session_usd", "maxSessionUsd")), day: cap(pick(budget, "max_daily_usd", "maxDailyUsd")), rates: { ...budget?.prices, ...budget?.rates } };
}
export const capsActive = caps => caps.session !== null || caps.day !== null;

/** The local calendar day, as the daily cap counts it. */
export const dayOf = time => { const at = new Date(time); return `${at.getFullYear()}-${String(at.getMonth() + 1).padStart(2, "0")}-${String(at.getDate()).padStart(2, "0")}`; };

/** The cost of one call. `known` is false when the model has no price and FALLBACK_RATE (or rates.default) was used. */
export function usageCost(model, usage, rates = {}) {
  const priced = costOf(model, usage, rates);
  if (priced.known && Number.isFinite(priced.usd)) return { usd: Math.max(0, priced.usd), known: true };
  const { usd } = costOf("default", usage, { default: { ...FALLBACK_RATE, ...rates.default } });
  return { usd: Number.isFinite(usd) ? Math.max(0, usd) : 0, known: false };
}

// ---------- the state file ----------
const isMap = value => value !== null && typeof value === "object" && !Array.isArray(value);
const empty = () => ({ version: 1, days: {}, sessions: {} });
export function readSpend(root) {
  try { const state = JSON.parse(readFileSync(join(root, BUDGET_STATE), "utf8")); return isMap(state) && isMap(state.days) && isMap(state.sessions) ? state : empty(); } catch { return empty(); }
}
function writeSpend(root, state, now) {
  const oldest = dayOf(now - KEEP_DAYS * 86_400_000);
  for (const day of Object.keys(state.days)) if (day < oldest) delete state.days[day];
  const old = Object.entries(state.sessions).sort(([, a], [, b]) => (b.updated ?? 0) - (a.updated ?? 0)).slice(KEEP_SESSIONS);
  for (const [id] of old) delete state.sessions[id];
  // The ids of counted answers are only needed while a session can still gain transcripts.
  for (const item of Object.values(state.sessions)) if (item.seen && now - (item.updated ?? 0) > 2 * 86_400_000) delete item.seen;
  const path = join(root, BUDGET_STATE); const folder = dirname(path);
  mkdirSync(folder, { recursive: true });
  if (!existsSync(join(folder, ".gitignore"))) writeFileSync(join(folder, ".gitignore"), "*\n"); // local numbers, not for the repository
  const part = `${path}.${process.pid}.tmp`; writeFileSync(part, JSON.stringify(state));
  try { renameSync(part, path); } catch { writeFileSync(path, JSON.stringify(state)); } // Windows: another process has the file open
}
const sessionOf = (state, id) => (state.sessions[id] ??= { usd: 0, calls: 0, unknown: 0 });
const dayIn = (state, day) => (state.days[day] ??= { usd: 0, calls: 0, unknown: 0 });

/** The money spent so far. @returns {{ session: number, day: number }} */
export const spentIn = (state, session, now = Date.now()) => ({ session: state.sessions[session]?.usd ?? 0, day: state.days[dayOf(now)]?.usd ?? 0 });

/** Adds one call by hand: `usd`, or `model` and `usage` ({ input, output, cache_read, cache_write_5m, cache_write_1h } in tokens). */
export function recordSpend(root, { session = "cli", model = null, usage = null, usd = null, rates = {}, now = Date.now() }) {
  const cost = usd === null ? usageCost(model, usage ?? {}, rates) : { usd, known: true };
  if (!Number.isFinite(cost.usd) || cost.usd < 0) throw new Error("an amount has to be a number that is not negative");
  const state = readSpend(root);
  for (const bucket of [sessionOf(state, session), dayIn(state, dayOf(now))]) { bucket.usd += cost.usd; bucket.calls += 1; if (!cost.known) bucket.unknown = (bucket.unknown ?? 0) + 1; }
  state.sessions[session].updated = now;
  writeSpend(root, state, now);
  return { ...cost, spent: spentIn(state, session, now) };
}
/** Starts counting again: `scope` is "session", "day" or "all". What the transcript already holds stays counted as seen. */
export function resetSpend(root, { scope = "all", session = null, now = Date.now() } = {}) {
  const state = readSpend(root); const zero = bucket => { bucket.usd = 0; bucket.calls = 0; bucket.unknown = 0; };
  if (scope !== "day") for (const [id, bucket] of Object.entries(state.sessions)) if (scope === "all" || session === null || id === session) zero(bucket);
  if (scope !== "session" && state.days[dayOf(now)]) zero(state.days[dayOf(now)]);
  writeSpend(root, state, now);
}

// ---------- the transcript of Claude Code ----------
// One answer can take several lines, all with the same message id; the last one has the final count. A resumed session copies older lines
// into a new file, so today's ids are kept with the day: the same answer is not counted twice there.
function readNewLines(path, offset) {
  const file = openSync(path, "r");
  try {
    const { size } = fstatSync(file); let at = size < offset ? 0 : offset; const restarted = at !== offset; const lines = []; let rest = Buffer.alloc(0);
    while (at < size) {
      const buffer = Buffer.alloc(Math.min(CHUNK, size - at)); const got = readSync(file, buffer, 0, buffer.length, at);
      if (!got) break;
      at += got; rest = Buffer.concat([rest, buffer.subarray(0, got)]);
      const end = rest.lastIndexOf(10);
      if (end >= 0) { lines.push(...rest.subarray(0, end).toString("utf8").split("\n")); rest = rest.subarray(end + 1); }
    }
    return { lines, offset: at - rest.length, restarted }; // a line still being written waits for the next call
  } finally { closeSync(file); }
}
/** Counts what a transcript gained since the last call. Changes `state`. @returns {boolean} whether something changed */
export function readTranscript(state, { session, path, rates = {}, now = Date.now() }) { return readUsage(state, { session, path, rates, now, agent: false }); }
function readUsage(state, { session, path, rates, now, agent }) {
  const entry = sessionOf(state, session); const known = agent ? entry.agents?.[path] : entry.source; const source = known && (agent || known.path === path) ? known : { ...(agent ? {} : { path }), offset: 0, last: {} };
  const { lines, offset, restarted } = readNewLines(path, source.offset);
  if (offset === source.offset && known && !lines.length) return false;
  if (restarted) source.last = {};
  for (const line of lines) {
    if (!line.includes('"usage"')) continue;
    let item; try { item = JSON.parse(line); } catch { continue; }
    const message = item?.message; const used = message?.usage;
    if (item?.type !== "assistant" || !isMap(used) || message.model === "<synthetic>") continue;
    const count = value => (Number.isFinite(value) && value > 0 ? value : 0); const made = isMap(used.cache_creation) ? used.cache_creation : null;
    const usage = { input: count(used.input_tokens), output: count(used.output_tokens), cache_read: count(used.cache_read_input_tokens),
      cache_write_5m: made ? count(made.ephemeral_5m_input_tokens) : count(used.cache_creation_input_tokens), cache_write_1h: made ? count(made.ephemeral_1h_input_tokens) : 0, speed: used.speed ?? null };
    const { usd, known } = usageCost(message.model, usage, rates);
    const id = String(message.id ?? item.uuid ?? offset); const time = Date.parse(item.timestamp ?? ""); const day = dayOf(Number.isNaN(time) ? now : time);
    const add = (bucket, before) => { bucket.usd += Math.max(0, usd - (before ?? 0)); if (before === undefined) { bucket.calls += 1; if (!known) bucket.unknown = (bucket.unknown ?? 0) + 1; } };
    // A subagent that starts from a copy of the conversation repeats the answers of the session in its own file.
    entry.seen ??= {}; const before = source.last[id] ?? (agent ? entry.seen[id] : undefined); add(entry, before);
    source.last[id] = Math.max(usd, before ?? 0); entry.seen[id] = Math.max(usd, entry.seen[id] ?? 0);
    if (day >= dayOf(now - KEEP_DAYS * 86_400_000)) { const bucket = dayIn(state, day); bucket.seen ??= {}; add(bucket, bucket.seen[id]); bucket.seen[id] = Math.max(usd, bucket.seen[id] ?? 0); }
  }
  // Only the latest answers can still grow.
  source.last = Object.fromEntries(Object.entries(source.last).slice(-20)); source.offset = offset;
  if (agent) (entry.agents ??= {})[path] = source; else entry.source = source;
  entry.updated = now;
  return true;
}

const MAX_AGENT_FILES = 500;
// Is this the transcript of a subagent of the session? Its first line names it: as the parent, or, in an agent-<id>.jsonl, as the session.
// null while the first line is still being written.
function belongsTo(path, session) {
  try {
    const file = openSync(path, "r"); let head = "";
    try { const buffer = Buffer.alloc(16 * 1024); head = buffer.toString("utf8", 0, readSync(file, buffer, 0, buffer.length, 0)); } finally { closeSync(file); }
    if (!head.includes("\n") && head.length < 16_000) return null;
    const names = /^agent-/i.test(basename(path)) ? /"(?:parentSessionId|parent_session_id|sessionId|session_id)"\s*:\s*"([^"]+)"/g : /"(?:parentSessionId|parent_session_id)"\s*:\s*"([^"]+)"/g;
    return [...head.matchAll(names)].some(match => match[1] === session);
  } catch { return false; }
}
/** The transcripts of a session's subagents: <session>/subagents/ next to its own transcript, and files next to it that name the session.
 *  @param {string} path the transcript of the session @param {string} session @param {string[]} [others] names already known to belong elsewhere */
export function subagentTranscripts(path, session, others = []) {
  const folder = dirname(path); const own = basename(path).replace(/\.jsonl$/i, ""); const files = []; const strangers = [];
  const enter = (place, depth) => {
    let items = []; try { items = readdirSync(place, { withFileTypes: true }); } catch { return; }
    for (const item of items) { if (item.isDirectory() && depth < 3) enter(join(place, item.name), depth + 1); else if (item.isFile() && /\.jsonl$/i.test(item.name)) files.push(join(place, item.name)); }
  };
  enter(join(folder, own, "subagents"), 0);
  // Older versions of Claude Code put agent-<id>.jsonl next to the session's file.
  let names = []; try { names = readdirSync(folder).filter(name => /\.jsonl$/i.test(name) && name !== basename(path)); } catch { names = []; }
  const known = new Set(others);
  for (const name of names.filter(item => !known.has(item)).slice(-MAX_AGENT_FILES)) {
    const file = join(folder, name); let old = false; try { old = statSync(file).mtimeMs + 86_400_000 < statSync(path).birthtimeMs; } catch { continue; }
    const own = old ? false : belongsTo(file, session); if (own) files.push(file); else if (own === false) strangers.push(name);
  }
  return { files: files.slice(0, MAX_AGENT_FILES), strangers };
}
/** Counts what the subagents of a session used since the last call. Changes `state`. @returns {boolean} whether something changed */
export function readSubagents(state, { session, path, rates = {}, now = Date.now() }) {
  const entry = sessionOf(state, session); const { files, strangers } = subagentTranscripts(path, session, entry.others ?? []); let changed = false;
  for (const file of files) { try { changed = readUsage(state, { session, path: file, rates, now, agent: true }) || changed; } catch { /* unreadable now: read at the next call */ } }
  if (strangers.length) { entry.others = [...(entry.others ?? []), ...strangers].slice(-MAX_AGENT_FILES); changed = true; }
  return changed;
}
/** The transcript of the session. A subagent's own file stands for that of its session. @param {unknown} path */
function sessionTranscript(path) {
  if (typeof path !== "string" || !path) return null;
  const above = /^(.*)[\\/]subagents[\\/].*\.jsonl$/i.exec(path); return above && existsSync(`${above[1]}.jsonl`) ? `${above[1]}.jsonl` : path;
}

const money = value => `$${value.toFixed(value > 0 && value < 0.1 ? 4 : 2)}`;
/** Which cap is reached, or null. @returns {{ scope: "session" | "day", spent: number, cap: number, reason: string } | null} */
export function capReached(spent, caps) {
  for (const [scope, key, words] of [["session", "max_session_usd", "this session has"], ["day", "max_daily_usd", "today's sessions in this project have"]]) {
    const cap = caps[scope]; if (cap === null) continue;
    if (Number.isNaN(cap)) return { scope, spent: spent[scope], cap, reason: `budget.${key} in agentleisure.yaml is not a number, so no call is let through. Tell the user to correct it.` };
    if (spent[scope] >= cap) return { scope, spent: spent[scope], cap, reason: `spend cap reached: ${words} spent about ${money(spent[scope])} of the ${money(cap)} cap (budget.${key}). Stop here and tell the user what is done and what is left. `
      + `The user can raise the cap in agentleisure.yaml, ${scope === "session" ? "start a new session" : "wait for the next day"}, or run "npx agentleisure-guard budget reset --${scope}".` };
  }
  return null;
}
/** For the hook: counts what is new and says whether a cap is reached. null when no cap is set or none is reached.
 *  @param {{ session_id?: string, transcript_path?: string }} event @param {{ config: any, root: string, now?: number }} options */
export function spendVerdict(event, { config, root, now = Date.now() }) {
  const caps = spendCaps(config); if (!capsActive(caps)) return null;
  const session = String(event?.session_id ?? "none"); const state = readSpend(root); const path = sessionTranscript(event?.transcript_path);
  if (path && existsSync(path)) {
    let changed = false; try { changed = readTranscript(state, { session, path, rates: caps.rates, now }); } catch { /* unreadable now: the totals so far still count */ }
    try { changed = readSubagents(state, { session, path, rates: caps.rates, now }) || changed; } catch { /* the same */ }
    if (changed) { try { writeSpend(root, state, now); } catch { /* read again from the same place at the next call */ } }
  }
  return capReached(spentIn(state, session, now), caps);
}

// ---------- the command line ----------
const USAGE = `usage: agentleisure-guard budget [status] [--session <id>] [--json]
       agentleisure-guard budget record (--usd <amount> | --model <id> --input <tokens> --output <tokens>
                                        [--cache-read <tokens>] [--cache-write <tokens>]) [--session <id>]
       agentleisure-guard budget reset --session [<id>] | --day | --all

Hard USD caps for this project: budget.max_session_usd and budget.max_daily_usd in agentleisure.yaml. Once one is reached, the hook
refuses every tool call. The totals are in ${BUDGET_STATE}: an estimate from list prices, not the bill.
Usage of Claude Code and its subagents is read from their transcripts; for anything else use record.
Exit codes: 0 done (status: under the caps), 1 cannot be read or written, 2 wrong option, 3 status: a cap is reached.
`;
export function runBudget(argv = [], { root, config, now = Date.now(), env = process.env, out = text => process.stdout.write(text), err = text => process.stderr.write(text) }) {
  const fail = message => { err(`${message}\n${USAGE}`); return 2; };
  if (argv.includes("--help")) { out(USAGE); return 0; }
  const action = argv[0] && !argv[0].startsWith("--") ? argv[0] : "status"; const flags = argv[0] === action ? argv.slice(1) : argv;
  const known = { status: ["--session", "--json"], record: ["--usd", "--model", "--input", "--output", "--cache-read", "--cache-write", "--session"], reset: ["--session", "--day", "--all"] }[action];
  if (!known) return fail(`budget knows status, record and reset, not ${action}`);
  const given = {};
  for (let index = 0; index < flags.length; index++) {
    const flag = flags[index]; const next = flags[index + 1];
    if (!known.includes(flag)) return fail(`unknown option ${flag}`);
    if (["--json", "--day", "--all"].includes(flag)) { given[flag] = true; continue; }
    if (next === undefined || next.startsWith("--")) { if (action === "reset") { given[flag] = null; continue; } return fail(`${flag} needs a value`); }
    given[flag] = next; index++;
  }
  const caps = spendCaps(config); const latest = state => Object.entries(state.sessions).sort(([, a], [, b]) => (b.updated ?? 0) - (a.updated ?? 0))[0]?.[0] ?? null;
  try {
    if (action === "record") {
      const amount = flag => { if (given[flag] === undefined) return null; const value = Number(given[flag]); return Number.isFinite(value) && value >= 0 ? value : NaN; };
      const [usd, input, output, read, write] = ["--usd", "--input", "--output", "--cache-read", "--cache-write"].map(amount);
      if ([usd, input, output, read, write].some(Number.isNaN)) return fail("amounts and tokens have to be numbers that are not negative");
      if (usd === null && (!given["--model"] || (input === null && output === null))) return fail("record needs --usd, or --model with --input and --output");
      const session = given["--session"] ?? env.AGENTLEISURE_SESSION ?? "cli";
      const { usd: cost, known: priced, spent } = recordSpend(root, { session, usd, model: given["--model"], usage: { input: input ?? 0, output: output ?? 0, cache_read: read ?? 0, cache_write_5m: write ?? 0 }, rates: caps.rates, now });
      out(`Recorded ${money(cost)}${priced ? "" : ` (no price for ${given["--model"]}: counted at $${FALLBACK_RATE.input} / $${FALLBACK_RATE.output} per 1M tokens; set budget.rates)`}. Session ${session}: ${money(spent.session)}, today: ${money(spent.day)}.\n`);
      return 0;
    }
    if (action === "reset") {
      if (!Object.keys(given).length) return fail("reset needs --session, --day or --all");
      if ("--session" in given) resetSpend(root, { scope: "session", session: given["--session"] ?? latest(readSpend(root)), now });
      if (given["--day"]) resetSpend(root, { scope: "day", now });
      if (given["--all"]) resetSpend(root, { scope: "all", now });
      out("The counters were reset. The caps in agentleisure.yaml are as before.\n"); return 0;
    }
    const state = readSpend(root); const session = given["--session"] ?? latest(state); const spent = spentIn(state, session, now); const reached = capReached(spent, caps);
    const unknown = state.days[dayOf(now)]?.unknown ?? 0;
    if (given["--json"]) out(`${JSON.stringify({ session: { id: session, spent_usd: spent.session, cap_usd: caps.session }, day: { date: dayOf(now), spent_usd: spent.day, cap_usd: caps.day }, reached: reached?.scope ?? null, unpriced_calls_today: unknown }, null, 2)}\n`);
    else {
      const of = cap => (cap === null ? "no cap" : Number.isNaN(cap) ? "the cap is not a number" : `cap ${money(cap)}`);
      out(`Session ${session ?? "(none yet)"}: about ${money(spent.session)}, ${of(caps.session)}\nToday ${dayOf(now)}: about ${money(spent.day)}, ${of(caps.day)}\n${unknown ? `${unknown} calls today were of a model without a known price and count at a fallback rate; set budget.rates.\n` : ""}`
        + `${reached ? `Blocked: ${reached.reason}\n` : capsActive(caps) ? "" : "No cap is set. Add budget.max_session_usd or budget.max_daily_usd to agentleisure.yaml.\n"}`);
    }
    return reached ? 3 : 0;
  } catch (error) { err(`${error instanceof Error ? error.message : error}\n`); return 1; }
}
