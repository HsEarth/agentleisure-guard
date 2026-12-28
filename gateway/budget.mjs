// Budget Gate: what an LLM call costs, how much a session and a day have spent, and whether the agent is looping.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { trackReplay } from "./context.mjs";

// $ per 1M tokens, Anthropic first-party rates (cached 2026-11-03). Cache writes are 1.25x input (5 min) and 2x input
// (1 h); cache reads are 0.1x input unless the model lists its own rate. Longest matching prefix wins.
const ANTHROPIC = {
  "claude-fable-5-2": { input: 8, output: 40, cache_read: 0.2 },
  "claude-mythos-5-2": { input: 8, output: 40, cache_read: 0.2 },
  "claude-fable-5-1": { input: 10, output: 50 }, "claude-mythos-5-1": { input: 10, output: 50 },
  "claude-fable-5": { input: 10, output: 50 },
  "claude-opus-5-5": { input: 4, output: 20, cache_read: 0.2, fast: 2 },
  "claude-opus-5": { input: 5, output: 25 }, "claude-opus-4-8": { input: 5, output: 25 },
  "claude-opus-4-7": { input: 5, output: 25 }, "claude-opus-4-6": { input: 5, output: 25 },
  "claude-sonnet-5-5": { input: 2, output: 10, cache_read: 0.1 },
  "claude-sonnet-5": { input: 2, output: 10 }, "claude-sonnet-4-6": { input: 3, output: 15 },
  // Haiku 5.5: prompts above 100K tokens cost $0.50 / $2.50.
  "claude-haiku-5-5": { input: 0.1, output: 0.5, long: { above: 100_000, input: 0.5, output: 2.5 } },
  "claude-haiku-4-5": { input: 1, output: 5 },
};
// OpenAI standard tier, $ per 1M tokens, from https://developers.openai.com/api/docs/pricing read on 2026-12-01
// (https://openai.com/api/pricing/ now shows ChatGPT plans). Flagship models cost more above 272K input tokens.
// gpt-5.6-sol had promotional pricing until 2026-11-30; the row below is what the page listed on 2026-12-01.
// Prices change: override or extend them under budget.prices in agentleisure.yaml.
const long = (input, cache_read, output) => ({ long: { above: 272_000, input, cache_read, output } });
export const OPENAI_PRICES_AS_OF = "2026-12-01";
const OPENAI = {
  "gpt-6.2-astra": { input: 8, cache_read: 0.4, output: 40, ...long(16, 0.8, 60) },
  "gpt-6.2-sol": { input: 2, cache_read: 0.1, output: 10, ...long(4, 0.2, 15) },
  "gpt-6-astra": { input: 10, cache_read: 1, output: 50, ...long(20, 2, 75) },
  "gpt-6.1-sol": { input: 2, cache_read: 0.1, output: 10, ...long(4, 0.2, 15) },
  "gpt-6.1-terra": { input: 1, cache_read: 0.05, output: 5, ...long(2, 0.1, 7.5) },
  "gpt-6-luna": { input: 0.1, cache_read: 0.01, output: 0.5, ...long(0.2, 0.02, 0.75) },
  "gpt-6-sol": { input: 2, cache_read: 0.2, output: 10, ...long(4, 0.4, 15) },
  "gpt-5.6-sol": { input: 4, cache_read: 0.4, output: 20, ...long(8, 0.8, 30) },
  "gpt-5.6-terra": { input: 2, cache_read: 0.2, output: 12, ...long(4, 0.4, 18) },
  "gpt-5.6-luna": { input: 0.2, cache_read: 0.02, output: 1.2, ...long(0.4, 0.04, 1.8) },
  "gpt-5.5": { input: 5, cache_read: 0.5, output: 30, ...long(10, 1, 45) },
  "gpt-5.5-pro": { input: 30, output: 180, ...long(60, 60, 270) },
  "gpt-5.4": { input: 2.5, cache_read: 0.25, output: 15, ...long(5, 0.5, 22.5) },
  "gpt-5.4-pro": { input: 30, output: 180, ...long(60, 60, 270) },
  "gpt-5.4-mini": { input: 0.75, cache_read: 0.075, output: 4.5 }, "gpt-5.4-nano": { input: 0.2, cache_read: 0.02, output: 1.25 },
  "gpt-5.3-codex": { input: 1.75, cache_read: 0.175, output: 14 },
  "gpt-5.2": { input: 1.75, cache_read: 0.175, output: 14 }, "gpt-5.2-pro": { input: 21, output: 168 },
  "gpt-5.1": { input: 1.25, cache_read: 0.125, output: 10 }, "gpt-5": { input: 1.25, cache_read: 0.125, output: 10 },
  "gpt-5-mini": { input: 0.25, cache_read: 0.025, output: 2 }, "gpt-5-nano": { input: 0.05, cache_read: 0.005, output: 0.4 },
  "gpt-5-pro": { input: 15, output: 120 }, "chat-latest": { input: 5, cache_read: 0.5, output: 30 },
  "gpt-4.1": { input: 2, cache_read: 0.5, output: 8 }, "gpt-4.1-mini": { input: 0.4, cache_read: 0.1, output: 1.6 },
  "gpt-4o": { input: 2.5, cache_read: 1.25, output: 10 }, "gpt-4o-mini": { input: 0.15, cache_read: 0.075, output: 0.6 },
  "o3": { input: 2, cache_read: 0.5, output: 8 }, "o3-pro": { input: 20, output: 80 },
};
// Aliases Claude Code accepts on the command line.
const ALIASES = { opus: "claude-opus-5-5", sonnet: "claude-sonnet-5-5", haiku: "claude-haiku-5-5", fable: "claude-fable-5-2" };

// An id matches a priced model exactly, or with a dated snapshot suffix (-20261101, -2026-11-01). A newer model
// (gpt-5.7, claude-opus-5-7) never borrows an older model's price: it comes back unknown instead.
export function priceOf(model, extra = {}) {
  const id = ALIASES[String(model ?? "").toLowerCase()] ?? String(model ?? "").toLowerCase().replace(/^anthropic\./, "").replace(/^openai\//, "");
  const table = { ...ANTHROPIC, ...OPENAI, ...Object.fromEntries(Object.entries(extra ?? {}).map(([key, value]) => [key.toLowerCase(), value])) };
  const key = Object.keys(table).filter(name => id === name || new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}-(\\d{8}|\\d{4}-\\d{2}-\\d{2})$`).test(id)).sort((a, b) => b.length - a.length)[0];
  return key ? { key, ...table[key] } : null;
}

// Normalized usage: { input, output, cache_write_5m, cache_write_1h, cache_read, speed }.
export function costOf(model, usage, extra = {}) {
  const price = priceOf(model, extra);
  if (!price || !usage) return { usd: null, known: false, model };
  const prompt = (usage.input ?? 0) + (usage.cache_write_5m ?? 0) + (usage.cache_write_1h ?? 0) + (usage.cache_read ?? 0);
  const rate = price.long && prompt > price.long.above ? { ...price, ...price.long } : price;
  const fast = usage.speed === "fast" ? rate.fast ?? 1 : 1;
  const perToken = value => (value ?? 0) / 1_000_000;
  const usd = fast * (perToken(usage.input) * rate.input + perToken(usage.output) * rate.output
    + perToken(usage.cache_write_5m) * (rate.cache_write_5m ?? rate.input * 1.25)
    + perToken(usage.cache_write_1h) * (rate.cache_write_1h ?? rate.input * 2)
    + perToken(usage.cache_read) * (rate.cache_read ?? rate.input * 0.1));
  return { usd, known: true, model: price.key };
}

// Anthropic usage object (non-streaming body, or message_start / message_delta in a stream).
function fromAnthropic(usage) {
  if (!usage) return null;
  const creation = usage.cache_creation ?? {};
  const split = creation.ephemeral_5m_input_tokens !== undefined || creation.ephemeral_1h_input_tokens !== undefined;
  return {
    input: usage.input_tokens ?? 0, output: usage.output_tokens ?? 0,
    cache_write_5m: split ? creation.ephemeral_5m_input_tokens ?? 0 : usage.cache_creation_input_tokens ?? 0,
    cache_write_1h: split ? creation.ephemeral_1h_input_tokens ?? 0 : 0,
    cache_read: usage.cache_read_input_tokens ?? 0, speed: usage.speed ?? null,
  };
}
// OpenAI: Chat Completions (prompt/completion tokens) or Responses API (input/output tokens). Cached tokens are part of
// the prompt count there, so they are moved out of `input` into `cache_read`.
function fromOpenAI(usage) {
  if (!usage) return null;
  const prompt = usage.prompt_tokens ?? usage.input_tokens ?? 0;
  const cached = usage.prompt_tokens_details?.cached_tokens ?? usage.input_tokens_details?.cached_tokens ?? 0;
  return { input: Math.max(0, prompt - cached), output: usage.completion_tokens ?? usage.output_tokens ?? 0, cache_write_5m: 0, cache_write_1h: 0, cache_read: cached, speed: null };
}

export function usageFromJson(provider, body) {
  if (!body || typeof body !== "object") return { model: null, usage: null };
  if (provider === "anthropic") return { model: body.model ?? null, usage: fromAnthropic(body.usage) };
  return { model: body.model ?? body.response?.model ?? null, usage: fromOpenAI(body.usage ?? body.response?.usage) };
}

// Reads usage out of a server-sent-events stream as it passes through, chunk by chunk.
export class StreamUsage {
  constructor(provider) { this.provider = provider; this.buffer = ""; this.model = null; this.usage = null; }
  feed(chunk) {
    this.buffer += chunk;
    let at;
    while ((at = this.buffer.indexOf("\n\n")) >= 0) {
      const event = this.buffer.slice(0, at); this.buffer = this.buffer.slice(at + 2);
      const data = event.split(/\r?\n/).filter(line => line.startsWith("data:")).map(line => line.slice(5).trim()).join("");
      if (!data || data === "[DONE]") continue;
      let json; try { json = JSON.parse(data); } catch { continue; }
      this.take(json);
    }
  }
  take(json) {
    if (this.provider === "anthropic") {
      if (json.type === "message_start") { this.model = json.message?.model ?? this.model; this.usage = fromAnthropic(json.message?.usage); }
      if (json.type === "message_delta" && json.usage) {
        const delta = fromAnthropic(json.usage);
        // output_tokens in message_delta is the running total; input counts, when present, are final.
        // message_delta may repeat cache_creation_input_tokens without the 5m/1h split that message_start gave; keep the
        // split when the totals agree (a 1-hour write costs 2x input, a 5-minute one 1.25x).
        const before = this.usage;
        const hasSplit = json.usage.cache_creation?.ephemeral_5m_input_tokens !== undefined || json.usage.cache_creation?.ephemeral_1h_input_tokens !== undefined;
        const sameWrites = before && (before.cache_write_5m + before.cache_write_1h) === (delta.cache_write_5m + delta.cache_write_1h);
        const writes = hasSplit || !sameWrites ? { cache_write_5m: delta.cache_write_5m, cache_write_1h: delta.cache_write_1h } : { cache_write_5m: before.cache_write_5m, cache_write_1h: before.cache_write_1h };
        this.usage = { ...(before ?? delta), output: Math.max(before?.output ?? 0, delta.output), speed: delta.speed ?? before?.speed ?? null,
          ...(json.usage.input_tokens !== undefined ? { input: delta.input, ...writes, cache_read: delta.cache_read } : {}) };
      }
    } else {
      this.model = json.model ?? json.response?.model ?? this.model;
      const usage = json.usage ?? (json.type === "response.completed" ? json.response?.usage : null);
      if (usage) this.usage = fromOpenAI(usage);
    }
  }
  result() { if (this.buffer.trim()) this.feed("\n\n"); return { model: this.model, usage: this.usage }; }
}

// ---------- loops ----------
// The tail of the conversation since the last message a person wrote: each tool call with its result.
function toolTail(provider, body) {
  const messages = Array.isArray(body?.messages) ? body.messages : Array.isArray(body?.input) ? body.input : [];
  const calls = []; const results = new Map();
  for (const message of messages) {
    const content = Array.isArray(message?.content) ? message.content : [];
    const human = message?.role === "user" && (typeof message.content === "string" || content.some(block => block?.type === "text") && !content.some(block => block?.type === "tool_result"));
    if (human) { calls.length = 0; results.clear(); continue; }
    if (provider === "anthropic") {
      for (const block of content) {
        if (block?.type === "tool_use") calls.push({ id: block.id, signature: `${block.name}:${JSON.stringify(block.input ?? {})}`, name: block.name });
        if (block?.type === "tool_result") results.set(block.tool_use_id, { error: Boolean(block.is_error), text: JSON.stringify(block.content ?? "").slice(0, 2000) });
      }
    } else {
      for (const call of message?.tool_calls ?? []) calls.push({ id: call.id, signature: `${call.function?.name}:${call.function?.arguments ?? ""}`, name: call.function?.name });
      if (message?.role === "tool") results.set(message.tool_call_id, { error: /error|exception|failed/i.test(String(message.content ?? "").slice(0, 300)), text: String(message.content ?? "").slice(0, 2000) });
      if (message?.type === "function_call") calls.push({ id: message.call_id, signature: `${message.name}:${message.arguments ?? ""}`, name: message.name });
      if (message?.type === "function_call_output") results.set(message.call_id, { error: /error|exception|failed/i.test(String(message.output ?? "").slice(0, 300)), text: String(message.output ?? "").slice(0, 2000) });
    }
  }
  return calls.map(call => ({ ...call, result: results.get(call.id) ?? null }));
}

// A loop: the same tool call with the same input N times in a row, or N failed results in a row from the same tool
// with the same output. Returns a reason or null.
export function detectLoop(provider, body, { repeats = 4, error_repeats = 4 } = {}) {
  const tail = toolTail(provider, body);
  if (tail.length >= repeats) {
    const last = tail.slice(-repeats);
    if (last.every(call => call.signature === last[0].signature)) return `the same ${last[0].name} call ${repeats} times in a row`;
  }
  if (tail.length >= error_repeats) {
    const last = tail.slice(-error_repeats);
    if (last.every(call => call.result?.error) && last.every(call => call.name === last[0].name && call.result.text === last[0].result.text))
      return `${error_repeats} failed ${last[0].name} calls in a row with the same error`;
  }
  return null;
}

// ---------- spend ledger ----------
export class Ledger {
  constructor(path) { this.path = path; this.state = { days: {}, sessions: {} }; try { if (existsSync(path)) this.state = { days: {}, sessions: {}, ...JSON.parse(readFileSync(path, "utf8")) }; } catch { /* fresh */ } }
  static today() { const now = new Date(); return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-${String(now.getDate()).padStart(2, "0")}`; }
  spent(session) { return { session: this.state.sessions[session]?.usd ?? 0, day: this.state.days[Ledger.today()]?.usd ?? 0 }; }
  add(session, usd, tokens) {
    const day = Ledger.today();
    for (const [bucket, key] of [[this.state.sessions, session], [this.state.days, day]]) {
      bucket[key] ??= { usd: 0, calls: 0, tokens: 0 };
      bucket[key].usd += usd ?? 0; bucket[key].calls += 1; bucket[key].tokens += tokens ?? 0;
    }
    this.save();
  }
  // Context replay of one call and of the session so far (context.mjs). null without usage. add() writes it to disk.
  replay(session, model, usage) {
    const entry = this.state.sessions[session] ??= { usd: 0, calls: 0, tokens: 0 };
    return trackReplay(entry.replay ??= {}, model, usage);
  }
  // Consecutive identical upstream errors for a session (429/5xx storms).
  error(session, signature) {
    const entry = this.state.sessions[session] ??= { usd: 0, calls: 0, tokens: 0 };
    entry.errors = entry.lastError === signature ? (entry.errors ?? 0) + 1 : 1; entry.lastError = signature;
    this.save();
    return entry.errors;
  }
  clearErrors(session) { const entry = this.state.sessions[session]; if (entry?.errors) { entry.errors = 0; entry.lastError = null; this.save(); } }
  save() { try { mkdirSync(dirname(this.path), { recursive: true }); writeFileSync(this.path, JSON.stringify(this.state)); } catch { /* best effort */ } }
}

export const signatureOf = text => createHash("sha256").update(String(text)).digest("hex").slice(0, 16);
