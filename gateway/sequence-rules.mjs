// Sequence rules: "after A, refuse or review B" over the calls of one session. This file is the vocabulary and the reader of the
// `sequences` section of agentleisure.yaml. No imports, so the policy page runs the same code in the browser; sequences.mjs says which
// calls are an A or a B and keeps the history.

/** What a rule can name in `after` and `then`: what the call does, now and in the past. `tool:<name>` names a tool, with * for any text. */
export const SEQUENCE_ACTIONS = Object.freeze({
  secret_read: Object.freeze({ now: "reads secrets", past: "read secrets" }),
  database_read: Object.freeze({ now: "reads from a database", past: "read from a database" }),
  download: Object.freeze({ now: "downloads a file", past: "downloaded a file" }),
  run_file: Object.freeze({ now: "runs a file", past: "ran a file" }),
  network: Object.freeze({ now: "contacts an outside host", past: "contacted an outside host" }),
  external_post: Object.freeze({ now: "sends data to an outside host", past: "sent data to an outside host" }),
  git_push: Object.freeze({ now: "pushes to a git remote", past: "pushed to a git remote" }),
});
export const DEFAULT_WITHIN_CALLS = 20;

/** Ready-made rules, on only when `sequences.presets` names them. */
export const SEQUENCE_PRESETS = Object.freeze({
  "secret-then-network": Object.freeze({ after: "secret_read", then: "network", decision: "deny", within_calls: 20, within_minutes: 30 }),
  "download-then-run": Object.freeze({ after: "download", then: "run_file", same_file: true, decision: "review", within_calls: 20, within_minutes: 30 }),
  "database-then-post": Object.freeze({ after: "database_read", then: "external_post", decision: "deny", within_calls: 20, within_minutes: 30 }),
});

const KEYS = ["name", "after", "then", "after_match", "then_match", "decision", "within_calls", "within_minutes", "same_file", "allow_hosts"];
const isMap = value => value !== null && typeof value === "object" && !Array.isArray(value);
const listOf = value => (Array.isArray(value) ? value : value === null || value === undefined || value === "" ? [] : [value]).map(String);
const known = name => Object.hasOwn(SEQUENCE_ACTIONS, name) || /^tool:\S+$/.test(name);

function readRule(raw, name, problems) {
  const say = why => { problems.push(`sequence rule ${name}: ${why}`); };
  const before = problems.length;
  for (const key of Object.keys(raw)) if (!KEYS.includes(key)) say(`does not know the setting ${key}`);
  const sides = {};
  for (const side of ["after", "then"]) {
    sides[side] = listOf(raw[side]);
    if (!sides[side].length) say(`needs ${side}`);
    for (const item of sides[side]) if (!known(item)) say(`${side} has to be one of ${Object.keys(SEQUENCE_ACTIONS).join(", ")} or tool:<name>, not ${item}`);
  }
  const pattern = key => { if (raw[key] === undefined || raw[key] === null) return null; try { return new RegExp(String(raw[key]), "i"); } catch { say(`${key} is not a valid pattern`); return null; } };
  const count = key => { const value = raw[key]; if (value === undefined || value === null) return null; if (typeof value === "number" && value > 0) return value; say(`${key} has to be a number above 0`); return null; };
  const decision = raw.decision ?? "deny";
  if (!["deny", "review", "ask"].includes(decision)) say("decision has to be deny or review");
  if (raw.same_file !== undefined && typeof raw.same_file !== "boolean") say("same_file has to be true or false");
  const calls = count("within_calls"); const minutes = count("within_minutes");
  const rule = { name, after: sides.after, then: sides.then, afterMatch: pattern("after_match"), thenMatch: pattern("then_match"), decision: decision === "deny" ? "deny" : "ask",
    // Without a window of its own a rule looks back 20 calls. With both, both have to fit.
    withinCalls: calls ?? (minutes === null ? DEFAULT_WITHIN_CALLS : null), withinMinutes: minutes, sameFile: raw.same_file === true, allowHosts: listOf(raw.allow_hosts) };
  return problems.length === before ? rule : null;
}

/** The rules of a `sequences` section, and what is wrong with it. A rule with a problem is left out, so `doctor` has to say so.
 *  `sequences: [secret-then-network]` is short for `presets`. @param {unknown} section
 *  @returns {{ rules: any[], problems: string[] }} */
export function readSequences(section) {
  const rules = []; const problems = [];
  if (section === null || section === undefined || section === false) return { rules, problems };
  const map = Array.isArray(section) ? { presets: section } : section;
  if (!isMap(map)) return { rules, problems: ["sequences has to be a section with presets or rules"] };
  for (const key of Object.keys(map)) if (!["mode", "presets", "rules"].includes(key)) problems.push(`sequences does not know the setting ${key}`);
  const add = (raw, name) => {
    if (rules.some(rule => rule.name === name)) { problems.push(`sequence rule ${name}: the name is there twice`); return; }
    const rule = readRule(raw, name, problems); if (rule) rules.push(rule);
  };
  for (const name of listOf(map.presets)) if (Object.hasOwn(SEQUENCE_PRESETS, name)) add(SEQUENCE_PRESETS[name], name); else problems.push(`sequences.presets does not know ${name}. Known: ${Object.keys(SEQUENCE_PRESETS).join(", ")}`);
  if (map.rules !== undefined && map.rules !== null && !Array.isArray(map.rules)) problems.push("sequences.rules has to be a list");
  for (const [index, raw] of (Array.isArray(map.rules) ? map.rules : []).entries()) if (isMap(raw)) add(raw, String(raw.name ?? `rule-${index + 1}`)); else problems.push(`sequence rule ${index + 1} is not a map of settings`);
  return { rules, problems };
}

const toolMatches = (pattern, tool) => new RegExp(`^${pattern.split("*").map(part => part.replace(/[^\w]/g, "\\$&")).join(".*")}$`, "i").test(tool);
const named = (side, actions, tool) => side.find(item => (item.startsWith("tool:") ? toolMatches(item.slice(5), tool) : actions.includes(item))) ?? null;
// A name with a slash at the end is a folder (git clone): everything inside it came with it. null: the name could not be read, so it may be any.
function sameFile(downloaded, step) {
  if (downloaded.includes(null) || step.files.includes(null)) return true;
  return downloaded.some(name => (name.endsWith("/") ? step.places.includes(name.slice(0, -1)) : step.files.includes(name)));
}

/** The rules whose first half a call is: [{ rule, action, files }]. `chains` is what stepsOf (sequences.mjs) returns.
 *  @param {any[]} rules @param {any[][]} chains @param {string} tool */
export function firstHalves(rules, chains, tool) {
  const out = [];
  for (const rule of rules) for (const step of chains.flat()) {
    const action = named(rule.after, step.actions, tool);
    if (!action || (rule.afterMatch && !rule.afterMatch.test(step.text))) continue;
    const old = out.find(item => item.rule === rule.name);
    if (old) old.files.push(...step.files); else out.push({ rule: rule.name, action, files: [...step.files] });
  }
  return out;
}

/** The strictest rule this call completes, or null. `trail`: the earlier calls of the session, oldest first, as { t, tool, what, first }.
 *  @returns {{ rule: any, action: string, host: string | null, after: { action: string, tool: string, what: string, t: number, calls_ago: number } } | null} */
export function completedSequence(rules, trail, chains, { tool, what = "", now, allowed = () => false }) {
  let found = null;
  for (const rule of rules) {
    if (found && (found.rule.decision === "deny" || rule.decision !== "deny")) continue;
    for (const steps of chains) for (const [at, step] of steps.entries()) {
      const action = named(rule.then, step.actions, tool);
      if (!action || (rule.thenMatch && !rule.thenMatch.test(step.text))) continue;
      if (rule.allowHosts.length && step.hosts.length && step.hosts.every(host => allowed(host, rule.allowHosts))) continue;
      // The first half may stand in the same command line, before this part of it.
      const own = firstHalves([rule], [steps.slice(0, at)], tool).find(item => !rule.sameFile || sameFile(item.files, step));
      let after = own ? { action: own.action, tool, what, t: now, calls_ago: 0 } : null;
      for (let index = trail.length - 1; !after && index >= 0; index--) {
        const entry = trail[index]; const ago = trail.length - index;
        if ((rule.withinCalls !== null && ago > rule.withinCalls) || (rule.withinMinutes !== null && now - entry.t > rule.withinMinutes * 60_000)) break;
        const half = entry.first?.find(item => item.rule === rule.name);
        if (half && (!rule.sameFile || sameFile(half.files, step))) after = { action: half.action, tool: entry.tool, what: entry.what, t: entry.t, calls_ago: ago };
      }
      if (after && (!found || (rule.decision === "deny" && found.rule.decision !== "deny"))) found = { rule, action, host: step.hosts[0] ?? null, after };
    }
  }
  return found;
}
