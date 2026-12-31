// POST /agentleisure/decide on the local gateway: one tool call in, { decision: "allow" | "deny" | "review" } out. For agents that have no
// hook: a framework asks before it runs a tool (adapters/python). The rules are those of `agentleisure-guard check` plus the sequence rules
// over the calls of the same `session`. Nothing is sent anywhere; the journal gets a masked line.
import { classifyCall, scanText } from "../agent-guard.mjs";
import { approvalMinutes, approvalsDir, approveCommand, callHash, checkApproval, listApprovals, namesApprovals, usesLocalApproval, waitingText } from "../local-approvals.mjs";
import { previewFor, withPreview } from "../loss-preview.mjs";
import { recordCall, sequenceVerdict } from "../sequences.mjs";
import { modeOf } from "./config.mjs";

export const DECIDE_PATH = "/agentleisure/decide";
const MAX_BODY = 1_000_000;
const STRENGTH = { allow: 0, ask: 1, deny: 2 };
const isMap = value => value !== null && typeof value === "object" && !Array.isArray(value);
const listOf = value => (Array.isArray(value) ? value : typeof value === "string" && value ? [value] : []).map(String);

// The sections of agentleisure.yaml that classifyCall can judge from the text of a call, when they enforce.
function enforced(config) {
  const on = part => modeOf(config, part) === "enforce"; const { egress, drift } = config;
  return {
    ...(on("egress") && egress ? { egress: { denyAll: egress.deny_all === true, allowHosts: listOf(egress.allow_hosts) } } : {}),
    ...(on("drift") && drift ? { blockBackgroundDaemons: drift.block_background_daemons === true, allowed_roots: listOf(drift.allowed_roots) } : {}),
    ...(config.confirm_external_actions ? { confirm_external_actions: config.confirm_external_actions } : {}),
    ...(config.sql_guard?.mode === "enforce" ? { sql_guard: true } : {}), ...(config.secret_guard?.mode === "enforce" ? { secret_guard: config.secret_guard } : {}),
  };
}

/** The decision on one call. @param {{ tool: string, args?: unknown, session?: string, cwd?: string }} call
 *  @returns {{ answer: object, entry: object | null }} what the caller gets, and the line for the journal (null while the same call waits) */
export function decideLocally({ tool, args = {}, session = null, cwd = process.cwd() }, { config, env = process.env, now = Date.now() }) {
  const input = typeof args === "string" ? { input: args, command: args } : args ?? {};
  const event = { tool_name: tool, tool_input: input, session_id: session ?? undefined, cwd };
  const dir = approvalsDir({ config, env, root: cwd });
  const plain = classifyCall({ tool, args, ...enforced(config) });
  let verdict = { decision: plain.decision, rule: plain.rule, reason: plain.reason };
  if (namesApprovals(scanText(args), { dir, env })) verdict = { decision: "deny", rule: "approvals", reason: "Only the owner answers approval requests, in a terminal of their own. This call names the approvals folder or the command that answers." };
  const found = config.sequences ? sequenceVerdict(event, { config, now }) : null;
  if (found && (STRENGTH[found.decision] > STRENGTH[verdict.decision] || (verdict.decision === "allow" && !verdict.rule)))
    verdict = { decision: found.decision, rule: "sequence", reason: found.reason.replace(/^agentleisure-guard:\s*(\w)/, (_, first) => first.toUpperCase()), sequence: found.sequence, ...(found.warn ? { warn: true } : {}) };

  // A question goes to the owner of this machine when approval.mode is local. Secrets are never put to a vote.
  let approval; let again = false; const secret = verdict.rule === "secret_exfiltration" || verdict.rule === "hardcoded_secret";
  const vote = verdict.decision === "ask" && usesLocalApproval(config) && !secret;
  // What the call would cost, looked up once: a client that waits may ask every second, and the request it waits for has the preview already.
  const known = vote && listApprovals(dir, now).some(item => ["pending", "approved"].includes(item.state) && item.hash === callHash({ tool, args, cwd }));
  const preview = verdict.decision === "allow" || known ? null : previewFor(verdict.rule, { tool, args, cwd }, { config, env });
  if (vote) {
    const asked = checkApproval({ dir, tool, args, cwd, reason: withPreview(verdict.reason, preview), rule: verdict.rule, source: "decision API", session, minutes: approvalMinutes(config), now });
    again = asked.decision === "pending" && asked.again === true;
    approval = { decision: asked.decision, id: asked.id, hash: asked.hash, by: "local" };
    if (asked.decision === "approved") verdict = { ...verdict, decision: "allow", reason: `${verdict.reason} Approved by the owner on this machine, for this call only.` };
    else verdict = { ...verdict, decision: asked.decision === "pending" ? "ask" : "deny", reason: `${verdict.reason} ${waitingText(asked, dir, env)}` };
    if (asked.decision === "pending") approval = { ...approval, command: approveCommand(asked.id, dir, env), expires_at: new Date(asked.expires).toISOString() };
  }
  // A review that nobody answered did not run as far as this endpoint knows.
  // A client that waits asks again and again: that is still one call, for the window and for the journal.
  if (config.sequences && !again) recordCall(event, verdict.decision === "allow" ? "allow" : "deny", config, now);
  const { decision, rule, reason, sequence, warn } = verdict;
  const text = typeof input.command === "string" ? input.command : scanText(args);
  return {
    answer: { decision: decision === "ask" ? "review" : decision, rule: rule ?? null, reason: decision === "allow" ? reason : withPreview(reason, preview), ...(sequence ? { sequence } : {}), ...(approval ? { approval } : {}), history: Boolean(session && config.sequences) },
    entry: again ? null : { part: "decide", event: "decide", session, cwd, tool, decision, kind: rule ?? null, reason, ...(warn ? { warn } : {}), ...(sequence ? { sequence } : {}), ...(approval ? { approval: { decision: approval.decision, id: approval.id, hash: approval.hash, by: approval.by } } : {}), command: text.slice(0, 2000) },
  };
}

const LOOPBACK = /^(127\.\d+\.\d+\.\d+|::1|::ffff:127\.\d+\.\d+\.\d+)$/;
/** Answers every request under /agentleisure/ and says so with true; the arguments of a tool must never reach a model API by mistake.
 *  Web pages are kept out: a page cannot send JSON here without an Origin, and a host name pointed at this machine is not one of ours. */
export function handleLocal(req, res, raw, { config, journal }) {
  const path = String(req.url ?? "").split("?")[0];
  if (!/^\/agentleisure(\/|$)/.test(path)) return false;
  const send = (status, body) => { res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" }); res.end(JSON.stringify(body)); return true; };
  const refuse = (status, reason) => send(status, { decision: "deny", rule: "bad_request", reason });
  if (!LOOPBACK.test(req.socket.remoteAddress ?? "")) return refuse(403, "Only programs on this machine may ask.");
  if (req.headers.origin !== undefined || !/^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i.test(req.headers.host ?? "")) return refuse(403, "Requests of web pages are refused.");
  if (path !== DECIDE_PATH) return refuse(404, `There is only ${DECIDE_PATH} here.`);
  if (req.method !== "POST") return refuse(405, "Use POST.");
  if (!/^application\/json\b/i.test(req.headers["content-type"] ?? "")) return refuse(415, "Send application/json.");
  if (raw.length > MAX_BODY) return refuse(413, "The call is too long to be checked.");
  let body; try { body = JSON.parse(raw.toString("utf8")); } catch { return refuse(400, "The body is not valid JSON."); }
  if (!isMap(body) || typeof body.tool !== "string" || !body.tool.trim() || body.tool.length > 300) return refuse(400, "The body needs a tool name: { tool, args, session }.");
  for (const key of ["session", "cwd"]) if (body[key] !== undefined && body[key] !== null && (typeof body[key] !== "string" || body[key].length > 1000)) return refuse(400, `${key} has to be a text.`);
  try {
    const { answer, entry } = decideLocally({ tool: body.tool, args: body.args ?? {}, session: body.session || null, cwd: body.cwd || process.cwd() }, { config });
    if (entry) journal(entry);
    return send(200, answer);
  } catch { return refuse(500, "The guard could not judge this call, so it is refused."); }
}
