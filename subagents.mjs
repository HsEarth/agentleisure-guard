// How many subagents a session may start, and how many may run at the same time.
//   agentleisure.yaml:
//     subagents:
//       max_concurrent: 4     # running at the same time
//       max_total: 12         # started in one session
//       on_limit: deny        # or ask: a person decides about each one past the limit
//       stale_minutes: 30     # one that never reported its end stops counting as running after this long
//
// Off until a limit is set; every preset for an agent with a hook sets 4 and 12. A start is counted before it happens (PreToolUse). The end comes
// from PostToolUse, or from SubagentStop for one in the background. The hook sees a start only when its matcher names the tool, and an agent
// that is started as a program (`claude -p ...` in the shell) is not counted.
import { closeSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";

const SPAWN = /^(Task|Agent|spawn_?agents?|spawn_?sub_?agents?|sub_?agents?|(run|start|launch|create|dispatch|invoke)_?(sub_?)?agents?|delegate(_?task|_to_agent)?)$/i;
const MCP_SPAWN = /^mcp__.+__((spawn|run|start|launch|dispatch)_?(sub_?)?agents?|sub_?agents?)$/i;
/** Does this tool start another agent? @param {unknown} tool */
export const spawnsAgent = tool => SPAWN.test(String(tool ?? "")) || MCP_SPAWN.test(String(tool ?? ""));

const isMap = value => value !== null && typeof value === "object" && !Array.isArray(value);
/** The limits of a config, or null when none is set. One that is not a whole number is NaN and refuses, like a spend cap. @param {any} config */
export function agentLimits(config) {
  const own = isMap(config?.subagents) ? config.subagents : null; if (!own || own.enabled === false) return null;
  const limit = value => (value === undefined || value === null ? null : Number.isInteger(value) && value >= 0 ? value : NaN);
  const concurrent = limit(own.max_concurrent ?? own.maxConcurrent); const total = limit(own.max_total ?? own.maxTotal); if (concurrent === null && total === null) return null;
  const minutes = Number(own.stale_minutes ?? own.staleMinutes ?? 30);
  return { concurrent, total, ask: (own.on_limit ?? own.onLimit) === "ask", mode: own.mode === "warn" || own.mode === "observe" ? own.mode : "enforce", staleMs: (Number.isFinite(minutes) && minutes > 0 ? minutes : 30) * 60_000 };
}

// ---------- the count of a session ----------
// { total, active: [{ id, at, agent, guess }] }. `agent`: the id of a subagent in the background. `guess`: a subagent with this id has stopped,
// and it was taken to be this one until its own PostToolUse comes.
const fileOf = session => join(tmpdir(), `agentleisure-hook-${String(session).replace(/[^\w-]/g, "").slice(0, 64)}-agents.json`);
export function readAgents(session) {
  try { const state = JSON.parse(readFileSync(fileOf(session), "utf8")); if (isMap(state) && Array.isArray(state.active)) return { total: Number(state.total) || 0, active: state.active.filter(isMap) }; } catch { /* none yet */ }
  return { total: 0, active: [] };
}
const pause = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
// Several subagents are often started in one message, and each start is a hook process of its own: one at a time may change the count.
function locked(session, change) {
  const file = fileOf(session); const lock = file.replace(/\.json$/, "-lock.json"); let held = false;
  for (let step = 0; step < 100 && !held; step++) {
    try { closeSync(openSync(lock, "wx")); held = true; } catch (error) {
      if (error?.code !== "EEXIST" && error?.code !== "EPERM" && error?.code !== "EBUSY") break;
      try { if (Date.now() - statSync(lock).mtimeMs > 5000) unlinkSync(lock); } catch { /* somebody else did */ } // left by a process that was killed
      pause(20);
    }
  }
  try {
    const state = readAgents(session); const answer = change(state); const part = `${file.replace(/\.json$/, "")}-${process.pid}.json`;
    writeFileSync(part, JSON.stringify(state)); try { renameSync(part, file); } catch { writeFileSync(file, JSON.stringify(state)); try { unlinkSync(part); } catch { /* gone */ } }
    return answer;
  } finally { if (held) try { unlinkSync(lock); } catch { /* gone */ } }
}
const running = (state, now, staleMs) => state.active.filter(item => now - (Number(item.at) || 0) < staleMs);

/** Counts a start, or says why it goes past a limit. Counted unless it is refused.
 *  @param {any} event @param {{ config: any, now?: number }} options
 *  @returns {{ decision: "allow" | "ask" | "deny", reason: string, warn?: boolean, claimed: string | null, active: number, total: number } | null} null: no start, or no limit */
export function startAgent(event, { config, now = Date.now() }) {
  const limits = agentLimits(config); const session = event?.session_id; if (!limits || !session || !spawnsAgent(event?.tool_name)) return null;
  const id = String(event.tool_use_id ?? event.call_id ?? randomUUID());
  return locked(session, state => {
    state.active = running(state, now, limits.staleMs).filter(item => item.id !== id); const active = state.active.filter(item => !item.guess).length;
    const wrong = Number.isNaN(limits.concurrent) ? "max_concurrent" : Number.isNaN(limits.total) ? "max_total" : null;
    const why = wrong ? `subagents.${wrong} in agentleisure.yaml is not a whole number, so no subagent is started. Tell the user to correct it.`
      : limits.total !== null && state.total >= limits.total ? `this session has started ${state.total} subagents, and the limit is ${limits.total} (subagents.max_total). Do the rest of the work yourself, or tell the user what is left.`
        : limits.concurrent !== null && active >= limits.concurrent ? `${active} subagents are running, and the limit is ${limits.concurrent} at the same time (subagents.max_concurrent). Wait until one has finished, or do this part yourself.` : null;
    const decision = !why || limits.mode !== "enforce" ? "allow" : limits.ask && !wrong ? "ask" : "deny";
    if (decision !== "deny") { state.active.push({ id, at: now }); state.total += 1; }
    return { decision, claimed: decision === "deny" ? null : id, active: decision === "deny" ? active : active + 1, total: state.total, ...(why && limits.mode === "warn" ? { warn: true } : {}),
      reason: !why ? "" : decision === "ask" ? `${why.replace(/(\)\.).*$/s, "$1")} A human must confirm it.` : decision === "allow" ? `${why} (recorded, not blocked: subagents mode is ${limits.mode})` : why };
  });
}
/** Takes a start back that was refused after it was counted. @param {string} session @param {string} id */
export function dropAgent(session, id) { locked(session, state => { const at = state.active.findIndex(item => item.id === id); if (at >= 0) { state.active.splice(at, 1); state.total = Math.max(0, state.total - 1); } }); }

// The answer of a start in the background may be text: "Async agent launched successfully. agentId: ... The agent is working in the background."
// Only how the text opens counts: the report of a finished subagent may speak of background work further down, and ends with an agentId too.
const LAUNCHED = /^\W*(async(hronous)?\s+(sub)?agent\s+(was\s+|has\s+been\s+)?(launched|started)\b|((the|your)\s+)?(sub)?agent\s+((was|has\s+been|is)\s+)?(now\s+)?((launched|started|running|working)\s+)?(successfully\s+)?(asynchronously|in\s+the\s+background)\b)/i;
/** The text of a tool's answer: a string, text blocks, or an object that holds them. @param {any} answer @returns {string} */
const textOf = answer => (typeof answer === "string" ? answer : Array.isArray(answer) ? answer.map(part => (typeof part === "string" ? part : typeof part?.text === "string" ? part.text : "")).join("\n")
  : isMap(answer) ? (typeof answer.text === "string" ? answer.text : typeof answer.content === "string" || Array.isArray(answer.content) ? textOf(answer.content) : "") : "");

/** Counts an end: PostToolUse, PostToolUseFailure or SubagentStop. Returns the count, or null for an event that says nothing about a subagent. @param {any} event */
export function endAgent(event) {
  const session = event?.session_id; const name = event?.hook_event_name; if (!session) return null;
  const stop = name === "SubagentStop"; if (!stop && !(/^PostToolUse(Failure)?$/.test(name ?? "") && spawnsAgent(event.tool_name))) return null;
  if (!readAgents(session).active.length) return null;
  return locked(session, state => {
    const remove = item => { state.active = state.active.filter(other => other !== item); };
    if (stop) {
      const agent = event.agent_id === undefined ? null : String(event.agent_id); const own = agent && state.active.find(item => item.agent === agent);
      // One in the foreground: its PostToolUse follows. Until then the oldest one without a name stands for it.
      if (own) remove(own); else if (!(agent && state.active.some(item => item.guess === agent))) { const guess = state.active.find(item => !item.agent && !item.guess); if (guess) guess.guess = agent ?? "unknown"; }
    } else {
      const answer = isMap(event.tool_response) ? event.tool_response : {}; const text = answer.status === undefined && answer.isAsync === undefined ? textOf(event.tool_response) : ""; const launched = LAUNCHED.test(text);
      const agent = answer.agentId ?? answer.agent_id ?? (launched ? /\bagent_?id\W{1,4}([\w-]+)/i.exec(text)?.[1] : null) ?? null;
      const background = name === "PostToolUse" && (answer.status === "async_launched" || answer.isAsync === true || answer.status === "running" || launched);
      const own = state.active.find(item => item.id === String(event.tool_use_id ?? event.call_id ?? ""));
      if (own) {
        // The guess that belongs to this one: by the name of the subagent, else its own, else any.
        const stopped = agent !== null ? state.active.find(item => item.guess === String(agent)) : own.guess ? own : background ? undefined : state.active.find(item => item.guess);
        const other = stopped && stopped !== own ? stopped : null; if (other) { if (own.guess) other.guess = own.guess; else delete other.guess; }
        if (background && !stopped) {
          if (own.guess) { const next = state.active.find(item => item !== own && !item.agent && !item.guess); if (next) next.guess = own.guess; delete own.guess; }
          if (agent !== null) own.agent = String(agent);
        } else remove(own);
      }
    }
    return { active: state.active.filter(item => !item.guess).length, total: state.total };
  });
}
