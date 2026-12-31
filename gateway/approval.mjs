// Approval Gate: an irreversible action waits for a yes from the owner in Telegram.
//  - the request shows the command, the repository and the reason, with a deadline;
//  - no answer by the deadline is a no;
//  - a yes covers this one call (the request id is bound to a hash of the command and folder), never the session;
//  - only the owner's chat id can answer; anyone else's button press is ignored;
//  - the bot token comes from ALG_TELEGRAM_TOKEN only and never reaches a log, the journal or an error message.
// Local and dependency-free: long polling (getUpdates), no webhook, so nothing listens on the network.
import { createHash, randomBytes } from "node:crypto";
import { mask } from "./journal.mjs";

const escape = text => String(text ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
export const commandHash = (command, cwd) => createHash("sha256").update(`${cwd ?? ""}\n${command ?? ""}`).digest("hex").slice(0, 16);

export function approvalMessage({ command, repo, reason, preview = null, minutes }) {
  const shown = mask(String(command ?? "")).slice(0, 700);
  return [
    "<b>Agent wants to run an irreversible action</b>",
    `<b>Repository:</b> ${escape(repo || "(unknown)")}`,
    `<b>Why it needs you:</b> ${escape(String(reason ?? "").replace(/^agentleisure-guard:\s*/, "").slice(0, 300))}`,
    ...(preview ? [`<b>Loss preview:</b> ${escape(mask(String(preview)).slice(0, 600))}`] : []),
    `<b>Command:</b>\n<pre>${escape(shown)}</pre>`,
    `No answer in ${minutes} min = <b>No</b>. A yes covers this one command only.`,
  ].join("\n");
}

// Errors from fetch can carry the request URL, and the URL carries the token: mask it before anything is shown.
const scrub = (text, token) => (token ? String(text).split(token).join("[token]") : String(text));

export function telegramClient({ token, api = "https://api.telegram.org", fetchImpl = fetch }) {
  if (!token) throw new Error("ALG_TELEGRAM_TOKEN is not set");
  const call = async (method, body) => {
    let response;
    try { response = await fetchImpl(`${api}/bot${token}/${method}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }); }
    catch (error) { throw new Error(`telegram ${method} failed: ${scrub(error?.message ?? error, token)}`); }
    const json = await response.json().catch(() => ({}));
    if (!json.ok) throw new Error(`telegram ${method}: ${scrub(json.description ?? response.status, token)}`);
    return json.result;
  };
  return { call };
}

// Sends the request and waits. Returns { decision: "approved" | "denied" | "timeout" | "error", id, hash, detail }.
// Anything but "approved" means the action must not run.
export async function requestApproval({ token, chatId, command, cwd, repo, reason, preview = null, timeoutMs = 5 * 60_000, api, fetchImpl, pollSeconds = 25, now = () => Date.now() }) {
  const id = randomBytes(8).toString("hex");
  const hash = commandHash(command, cwd);
  const owner = String(chatId ?? "");
  if (!token || !owner) return { decision: "error", id, hash, detail: "approval is configured without ALG_TELEGRAM_TOKEN or a chat id; refusing" };
  let client;
  try { client = telegramClient({ token, api, fetchImpl }); } catch (error) { return { decision: "error", id, hash, detail: scrub(error.message, token) }; }
  const minutes = Math.max(1, Math.round(timeoutMs / 60_000));
  let sent;
  try {
    sent = await client.call("sendMessage", { chat_id: owner, text: approvalMessage({ command, repo, reason, preview, minutes }), parse_mode: "HTML",
      reply_markup: { inline_keyboard: [[{ text: "✅ Yes, run it", callback_data: `alg:${id}:${hash}:a` }, { text: "❌ No", callback_data: `alg:${id}:${hash}:d` }]] } });
  } catch (error) { return { decision: "error", id, hash, detail: scrub(error.message, token) }; }
  const deadline = now() + timeoutMs;
  let offset;
  const finish = async (decision, note) => {
    try { await client.call("editMessageText", { chat_id: owner, message_id: sent.message_id, text: `${approvalMessage({ command, repo, reason, preview, minutes })}\n\n<b>${escape(note)}</b>`, parse_mode: "HTML" }); } catch { /* the decision stands either way */ }
    return { decision, id, hash, detail: note };
  };
  while (now() < deadline) {
    let updates = [];
    try { updates = await client.call("getUpdates", { offset, timeout: Math.max(0, Math.min(pollSeconds, Math.ceil((deadline - now()) / 1000))), allowed_updates: ["callback_query"] }); }
    catch (error) { return finish("error", `Could not reach Telegram (${scrub(error.message, token)}); refused.`); }
    for (const update of updates ?? []) {
      offset = update.update_id + 1;
      const query = update.callback_query;
      const match = /^alg:([0-9a-f]{16}):([0-9a-f]{16}):([ad])$/.exec(String(query?.data ?? ""));
      if (!query || !match || match[1] !== id) continue; // another request's button, or not ours at all
      const fromOwner = String(query.from?.id ?? "") === owner && String(query.message?.chat?.id ?? owner) === owner;
      if (!fromOwner) { try { await client.call("answerCallbackQuery", { callback_query_id: query.id, text: "Only the owner can answer this." }); } catch { /* ignore */ } continue; }
      if (match[2] !== hash) continue; // bound to another command
      try { await client.call("answerCallbackQuery", { callback_query_id: query.id, text: match[3] === "a" ? "Approved" : "Denied" }); } catch { /* ignore */ }
      return match[3] === "a" ? finish("approved", "Approved. It runs once.") : finish("denied", "Denied. It will not run.");
    }
  }
  return finish("timeout", "No answer in time: denied. It will not run.");
}
