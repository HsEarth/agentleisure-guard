// Context replay: how much of what a session sends to the model has been sent before, next to what the model writes. A long
// session sends its whole history with every call, so this is where the tokens go. No imports: the journal page runs it too.
//
// The API reports three kinds of prompt tokens: fresh input, cache writes and cache reads. Cache reads were sent before, that is
// certain. Without a cache nothing says so, so there is one estimate: a prompt that is not shorter than the previous one for the
// same model contains it. A shorter prompt (a compacted session, a subagent) counts only its cache reads.
const round = (value, digits) => Number(value.toFixed(digits));
const count = value => (Number.isFinite(value) && value > 0 ? value : 0);

/** Tokens sent again per token of output, two decimals. */
export const replayRatio = (replayed, output) => round(replayed / Math.max(1, output), 2);

/** Adds one model call to `state` (start with {}) and returns its numbers, or null for a call without usage. `growth` compares the
 *  prompt with the previous one for the same model: 0.25 is 25% longer; null for the first. */
export function trackReplay(state, model, usage) {
  if (!usage) return null;
  const cached = count(usage.cache_read);
  const prompt = count(usage.input) + count(usage.cache_write_5m) + count(usage.cache_write_1h) + cached;
  if (!prompt) return null;
  const output = count(usage.output); const name = String(model ?? "unknown").slice(0, 100);
  state.prompts ??= {};
  const before = Object.hasOwn(state.prompts, name) ? state.prompts[name] : null;
  const replayed = before !== null && prompt >= before ? Math.max(cached, before) : cached;
  state.prompts[name] = prompt;
  state.replayed = (state.replayed ?? 0) + replayed; state.output = (state.output ?? 0) + output;
  state.growing ??= {};
  state.growing[name] = before !== null && prompt > before ? (state.growing[name] ?? 0) + 1 : 0;
  return { prompt, replayed, fresh: prompt - replayed, output, ratio: replayRatio(replayed, output), sessionRatio: replayRatio(state.replayed, state.output),
    growth: before === null ? null : round(prompt / before - 1, 4), growingTurns: state.growing[name] };
}

/** budget.max_context_replay_ratio as a number above 0, or null when it is off. */
export function replayLimit(budget) {
  const limit = budget?.max_context_replay_ratio ?? budget?.maxContextReplayRatio;
  return typeof limit === "number" && limit > 0 ? limit : null;
}

export const DEFRAG_HINT = "To go on in a new session with a shorter history: agentleisure-guard defrag <transcript.jsonl> > shorter.jsonl";
export const bloatReason = (ratio, limit) => `this session has sent ${ratio} tokens again for every token of output (budget.max_context_replay_ratio: ${limit}). ${DEFRAG_HINT}`;

/** The same numbers for a whole journal, from the token usage in it, so journals written before this existed work too. `entries` are
 *  oldest first. `include` picks the calls to add up; the ones before still count as the previous prompt. null without model calls. */
export function contextBloat(entries, include = () => true) {
  const sessions = new Map(); const growth = []; let warnings = 0;
  const total = { calls: 0, prompt: 0, replayed: 0, fresh: 0, output: 0, peakRatio: 0, longestGrowth: 0 };
  for (const entry of entries) {
    if (entry?.part !== "budget") continue;
    if (entry.kind === "context-bloat") { if (include(entry)) warnings++; continue; }
    if (entry.decision !== "call") continue;
    const id = entry.session ?? null;
    if (!sessions.has(id)) sessions.set(id, {});
    const turn = trackReplay(sessions.get(id), entry.model, entry.usage);
    if (!turn || !include(entry)) continue;
    total.calls++;
    for (const key of ["prompt", "replayed", "fresh", "output"]) total[key] += turn[key];
    total.peakRatio = Math.max(total.peakRatio, turn.ratio); total.longestGrowth = Math.max(total.longestGrowth, turn.growingTurns);
    if (turn.growth !== null) growth.push(turn.growth);
  }
  if (!total.calls) return null;
  return { ...total, ratio: replayRatio(total.replayed, total.output),
    averageGrowth: growth.length ? round(growth.reduce((sum, value) => sum + value, 0) / growth.length, 4) : null,
    peakGrowth: growth.length ? growth.reduce((top, value) => Math.max(top, value)) : null, warnings };
}

const number = value => value.toLocaleString("en-US");
const percent = value => `${value > 0 ? "+" : ""}${(value * 100).toFixed(1)}%`;
/** What a report says about it, one sentence per item. */
export function bloatLines(bloat) {
  if (!bloat) return [];
  return [`Replay ratio ${bloat.ratio}: ${number(bloat.replayed)} tokens sent again for ${number(bloat.output)} tokens of output, in ${bloat.calls} model call${bloat.calls === 1 ? "" : "s"}. Highest for one call: ${bloat.peakRatio}.`,
    ...(bloat.averageGrowth === null ? [] : [`Prompt growth from call to call: ${percent(bloat.averageGrowth)} on average, ${percent(bloat.peakGrowth)} at most; longest run of growing prompts: ${bloat.longestGrowth}.`]),
    ...(bloat.warnings ? [`Over budget.max_context_replay_ratio: ${bloat.warnings} warning${bloat.warnings === 1 ? "" : "s"}. ${DEFRAG_HINT}`] : [])];
}
