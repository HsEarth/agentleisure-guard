// The local gateway process: an HTTP proxy between the agent and the model APIs.
//   ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic   (Claude Code)
//   OPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1      (tools that call the OpenAI API directly)
// Requests and streamed responses pass through unchanged; usage is read on the way and priced; the Budget Gate
// refuses a call in enforce mode when the session or day budget is spent or the agent is looping.
// POST /agentleisure/decide answers whether a tool call may run (decide.mjs); nothing under /agentleisure/ is ever passed on.
import { createServer } from "node:http";
import { createSecretRedactor, redactorFor } from "../agent-guard.mjs";
import { modeOf } from "./config.mjs";
import { DECIDE_PATH, handleLocal } from "./decide.mjs";
import { Ledger, StreamUsage, costOf, detectLoop, signatureOf, usageFromJson } from "./budget.mjs";
import { bloatReason, replayLimit } from "./context.mjs";
import { journal as writeJournal } from "./journal.mjs";
import { collectSecrets, maskRequest } from "./secrets.mjs";

const HOP = /^(host|connection|content-length|transfer-encoding|accept-encoding|keep-alive|proxy-connection|upgrade)$/i;
const BILLED = /\/v1\/(messages|chat\/completions|responses|completions)\/?$/;

function route(url, config) {
  const match = /^\/(anthropic|openai)(\/.*)?$/.exec(url);
  if (match) return { provider: match[1], target: `${config.upstream[match[1]].replace(/\/$/, "")}${match[2] ?? "/"}` };
  return { provider: "anthropic", target: `${config.upstream.anthropic.replace(/\/$/, "")}${url}` };
}

// A refusal the agent understands: the provider's own error shape, with a reason it can report to the user.
function refuse(res, provider, kind, reason) {
  const message = `agentleisure gateway (${kind}): ${reason} Stop and tell the user; do not retry.`;
  const body = provider === "anthropic" ? { type: "error", error: { type: "invalid_request_error", message } } : { error: { message, type: kind, code: kind } };
  res.writeHead(400, { "content-type": "application/json", "x-agentleisure-decision": kind });
  res.end(JSON.stringify(body));
}

export async function startGateway(config, { log = message => process.stderr.write(`${message}\n`), session: fixedSession } = {}) {
  const ledger = new Ledger(config.state);
  const started = `gateway-${Date.now()}`;
  const budget = config.budget;
  const roots = config.secrets?.roots?.length ? config.secrets.roots : [process.cwd()];
  let secretCache = { at: 0, values: new Map() };
  // secrets.redaction: hmac. One random salt per session, in memory only: after a restart the same secret gets another tag.
  redactorFor(config.secrets?.redaction); // throws on an unknown style
  const redactors = new Map();
  const redactorOf = session => {
    if (config.secrets?.redaction !== "hmac") return null;
    if (!redactors.has(session)) redactors.set(session, createSecretRedactor());
    return redactors.get(session);
  };
  const limit = replayLimit(budget);
  const secrets = () => { if (Date.now() - secretCache.at > 10_000) secretCache = { at: Date.now(), values: collectSecrets(roots) }; return secretCache.values; };

  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks);
    if (handleLocal(req, res, raw, { config, journal: entry => writeJournal(config.journal, entry, entry.session ? redactorOf(entry.session) : null) })) return;
    const { provider, target } = route(req.url ?? "/", config);
    const session = fixedSession ?? String(req.headers["x-claude-code-session-id"] ?? req.headers["x-agentleisure-session"] ?? process.env.AGENTLEISURE_SESSION ?? started);
    const redact = redactorOf(session);
    const journal = (path, entry) => writeJournal(path, entry, redact);
    const billed = req.method === "POST" && BILLED.test(new URL(target).pathname);
    let body = null;
    if (billed) { try { body = JSON.parse(raw.toString("utf8")); } catch { body = null; } }
    const mode = modeOf(config, "budget");
    const base = { part: "budget", session, provider, path: new URL(target).pathname, model: body?.model ?? null, mode };

    // Checks before the call.
    if (billed) {
      const spent = ledger.spent(session);
      const reasons = [];
      if (budget.session_usd != null && spent.session >= budget.session_usd) reasons.push(["budget", `the session has spent $${spent.session.toFixed(2)} of its $${budget.session_usd} budget.`]);
      if (budget.day_usd != null && spent.day >= budget.day_usd) reasons.push(["budget", `today's spend is $${spent.day.toFixed(2)} of the $${budget.day_usd} daily budget.`]);
      const loop = body ? detectLoop(provider, body, budget.loop) : null;
      if (loop) reasons.push(["loop", `${loop}.`]);
      const storm = ledger.state.sessions[session]?.errors ?? 0;
      if (storm >= (budget.loop?.error_repeats ?? 4)) reasons.push(["loop", `the API returned the same error ${storm} times in a row.`]);
      if (reasons.length) {
        const [kind, reason] = reasons[0];
        journal(config.journal, { ...base, decision: mode === "enforce" ? "deny" : "would-deny", kind, reason, spent });
        if (mode === "enforce") { if (storm) ledger.clearErrors(session); return refuse(res, provider, kind, reason); }
        if (mode === "warn") log(`agentleisure gateway: would refuse (${kind}): ${reason}`);
      }
    }

    // Secrets Shield: secrets inside the request (tool output, pasted keys). enforce replaces them with stable labels;
    // warn/observe only count them, so broken tasks and cache effects can be measured before switching it on.
    let outgoing = raw;
    if (billed && body) {
      const secretMode = modeOf(config, "secrets");
      const masked = maskRequest(body, secrets(), secretMode === "enforce", redact);
      const labels = Object.keys(masked.hits);
      if (labels.length) {
        journal(config.journal, { part: "secrets", session, provider, model: body.model ?? null, mode: secretMode, decision: secretMode === "enforce" ? "masked" : "would-mask", labels, count: Object.values(masked.hits).reduce((sum, n) => sum + n, 0) });
        if (secretMode === "enforce") outgoing = Buffer.from(JSON.stringify(masked.body));
        else if (secretMode === "warn") log(`agentleisure gateway: ${labels.length} secret(s) in the request would be masked: ${labels.join(", ")}`);
      }
    }

    // Forward, streaming the answer through as it arrives.
    const headers = {};
    for (const [key, value] of Object.entries(req.headers)) if (!HOP.test(key) && value !== undefined) headers[key] = Array.isArray(value) ? value.join(", ") : value;
    headers["accept-encoding"] = "identity";
    let upstream;
    try {
      upstream = await fetch(target, { method: req.method, headers, body: ["GET", "HEAD"].includes(req.method ?? "GET") ? undefined : outgoing, redirect: "manual" });
    } catch (error) {
      journal(config.journal, { ...base, decision: "error", reason: String(error?.message ?? error) });
      res.writeHead(502, { "content-type": "application/json" });
      return res.end(JSON.stringify({ type: "error", error: { type: "api_error", message: `agentleisure gateway: upstream unreachable (${error?.message ?? error})` } }));
    }
    const out = {};
    upstream.headers.forEach((value, key) => { if (!HOP.test(key) && key !== "content-encoding") out[key] = value; });
    res.writeHead(upstream.status, out);
    const streaming = /text\/event-stream/.test(upstream.headers.get("content-type") ?? "");
    const reader = upstream.body?.getReader();
    const decoder = new TextDecoder();
    const sse = new StreamUsage(provider);
    let text = "";
    if (reader) {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        res.write(value);
        if (!billed) continue;
        const piece = decoder.decode(value, { stream: true });
        if (streaming) sse.feed(piece); else if (text.length < 4_000_000) text += piece;
      }
    }
    res.end();

    if (!billed) return;
    const found = streaming ? sse.result() : (() => { try { return usageFromJson(provider, JSON.parse(text)); } catch { return { model: null, usage: null }; } })();
    const model = found.model ?? body?.model ?? null;
    const cost = costOf(model, found.usage, budget.prices);
    const tokens = found.usage ? found.usage.input + found.usage.output + found.usage.cache_write_5m + found.usage.cache_write_1h + found.usage.cache_read : 0;
    const turn = ledger.replay(session, model, found.usage);
    ledger.add(session, cost.usd ?? 0, tokens);
    if (upstream.status >= 400) ledger.error(session, signatureOf(`${upstream.status}:${text.slice(0, 500)}`)); else ledger.clearErrors(session);
    journal(config.journal, { ...base, model, status: upstream.status, decision: "call", usage: found.usage, usd: cost.usd, priced: cost.known, spent: ledger.spent(session),
      ...(turn ? { replayRatio: turn.ratio, contextBloat: { prompt: turn.prompt, replayed: turn.replayed, fresh: turn.fresh, output: turn.output, growth: turn.growth, growingTurns: turn.growingTurns, sessionRatio: turn.sessionRatio } } : {}) });
    // Context bloat: said once when the session goes over the limit, and again only after it was back under it. Never a refusal.
    const over = turn !== null && limit !== null && turn.sessionRatio > limit;
    const replay = ledger.state.sessions[session].replay;
    if (turn && over !== Boolean(replay.over)) {
      replay.over = over; ledger.save();
      const reason = bloatReason(turn.sessionRatio, limit);
      if (over) journal(config.journal, { ...base, model, decision: "warn", kind: "context-bloat", reason, replayRatio: turn.sessionRatio, limit });
      if (over && mode !== "observe") log(`agentleisure gateway: ${reason}`);
    }
  });

  return new Promise(resolve => server.listen(config.gateway.port ?? 0, config.gateway.host ?? "127.0.0.1", () => {
    const { port } = server.address();
    const url = `http://${config.gateway.host ?? "127.0.0.1"}:${port}`;
    resolve({ server, port, url, decideUrl: `${url}${DECIDE_PATH}`, ledger, close: () => new Promise(done => { server.close(() => done()); server.closeAllConnections?.(); }) });
  }));
}
