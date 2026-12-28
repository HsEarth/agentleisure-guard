// agentleisure-guard defrag: prunes the repetition out of an agent transcript or log with fixed rules. No model, no network,
// no clock, no randomness: the same input always gives the same output. A plain JavaScript copy of lib/context-spa.ts (the
// Context Spa on agentleisure.com); tests/defrag-cli.test.mjs checks that both give the same result.
//   agentleisure-guard defrag [file] [--json]
//
// Only repetition is removed, and the last copy always stays (the first one for a goal or a decision). Before returning,
// audit() compares the input with the output: if one identifier or key line is missing, the input comes back unchanged.
import { readFileSync } from "node:fs";

export const PRUNED_KEYS = ["failed_retries", "repeated_outputs", "repeated_messages", "repeated_lines", "progress_lines", "ansi_codes"];
export const TOKEN_ESTIMATE_METHOD = "characters / 4, rounded up. An estimate, not a tokenizer count.";
export const estimateTokens = (characters) => Math.ceil(characters / 4);
const size = (text) => ({ characters: text.length, estimated_tokens: estimateTokens(text.length) });

const LONG_OUTPUT = 200; // a repeated output shorter than this stays: a short "ok" means something else after each command
const LONG_MESSAGE = 40;
const MIN_COPIES = 3; // lines have to repeat this often in a row before they are folded
const MAX_CYCLE = 30;
const note = (text) => `[context-spa: ${text}]`;
const plural = (count, one, many) => `${count} ${count === 1 ? one : many}`;

/* ---------- What a line is ---------- */

// Colour codes, cursor movement, window titles and stray control characters. \r is handled as a line break.
const ANSI = /\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)|\u001b\[[0-?]*[ -/]*[@-~]|\u001b[@-Z\\^_]|[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;

const NO_FAILURE = /\b(?:0|no|zero|without)\s+(?:errors?|failures?|failed|failing)\b/gi;
const FAILURE = /\b(?:errors?|failed|failure|failing|fatal|exception|traceback|panic|denied|refused|rejected|unauthorized|forbidden|timed?[ -]?out|not found|cannot|could not|unable to|exit(?:ed with)? (?:code|status):? [1-9]\d*|(?:HTTP|status)(?: code)?[ /:]*[45]\d\d)\b|ошибк|не удалось|отказано/i;
const FAILURE_CODE = /\b(?:E[A-Z]{4,}|ERR_[A-Z_]+)\b/;
export const isFailure = (text) => { const rest = text.replace(NO_FAILURE, ""); return FAILURE.test(rest) || FAILURE_CODE.test(rest); };

const PROGRESS_WORD = /\b(?:download|upload|install|fetch|build|compil|extract|unpack|resolv|receiv|transfer|process|load|copy|writ|push|pull|index|render|progress|wait|poll)\w*|загруз|установ|сборк/i;
const COUNTER = /\d+(?:\.\d+)?\s?%|\b\d+(?:\.\d+)?\s?(?:[KMG]i?B)?\s?(?:\/|of)\s?\d+(?:\.\d+)?/;
const SPINNER = /^\s*[\u2800-\u28ff◐◓◑◒]/;
const BAR = /[#=█▓▒░━]{3,}|\.{4,}/;
const isProgress = (line) => line.length < 300 && !isFailure(line) && (SPINNER.test(line) || (COUNTER.test(line) && (PROGRESS_WORD.test(line) || BAR.test(line))));

// Lines worth a check of their own: what the work is for, what was decided, what comes next.
const KEY_FIRST = /^[\s>*#-]*(?:\*\*)?(?:goal|objective|task|requirements?|constraints?|decisions?|decided|root cause|цель|задача|требовани[ея]|ограничени[ея]|решени[ея]|решили|причина)(?:\*\*)?\s*(?::|[–—-]\s)/i;
const KEY_LAST = /^[\s>*#-]*(?:\*\*)?(?:next steps?|next|todo|to do|remaining|blocked by|open questions?|следующи[ей] шаги?|дальше|осталось)(?:\*\*)?\s*(?::|[–—-]\s)/i;
const isKey = (line) => KEY_FIRST.test(line) || KEY_LAST.test(line);

// "Let me try again." and nothing else. A sentence that also says how or what does not match.
const FILLER = /^(?:(?:ok(?:ay)?|hmm+|sorry|right|alright|well)[,.! ]+)?(?:(?:let me|let's|i'll|i will|i am|i'm|going to)\s+)?(?:just\s+)?(?:(?:try|trying|run|running)(?: (?:it|that|this|(?:the |this )?(?:same )?(?:command|request|call|tests?)))? (?:again|once more|one more time)|retry|retrying)[.!… ]*$|^(?:сейчас |давайте )?(?:попробую|пробую|попробуем|повторю|повторяю)(?: (?:ещё|еще) раз| снова)?[.!… ]*$/i;

/* ---------- Signatures: what may differ between two copies ---------- */

const ISO_TIME = String.raw`\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d)?(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?`;
const CLOCK = String.raw`\d\d:\d\d:\d\d(?:[.,]\d+)?`;
const LEADING_TIME = new RegExp(String.raw`^([ \t]*[\[(]?)(?:${ISO_TIME}|${CLOCK}|[A-Z][a-z]{2} +\d+ ${CLOCK})(?=[\]) ]|$)`, "gm");
const ANY_TIME = new RegExp(String.raw`\b(?:${ISO_TIME}|${CLOCK})\b`, "g");
// \b knows only Latin letters, so the Russian words get a look-behind.
const ATTEMPT = /(?<![\wа-яё])(attempt|retry|retrying|retries|попытка)(\s*[#(:]?\s*)\d{1,3}(?:\s*(?:\/|of|из)\s*\d{1,3})?(?![\w.])/gi;
const ELAPSED = /(?<![\wа-яё])(in|took|elapsed|duration|time|через|за)(:?\s*\(?)\d+(?:\.\d+)?\s?(?:ms|s|sec|secs|seconds?|m|min|minutes?)\b/gi;
const PAREN_TIME = /\(\d+(?:\.\d+)?\s?(?:ms|s)\)/g;
const REQUEST_ID = /\b((?:request|trace|correlation|span)[-_ ]?id["']?\s*[:= ]\s*["']?)([\w-]*\d[\w-]*)/gi;

const maskLeadingTime = (text) => text.replace(LEADING_TIME, "$1<time>");
const maskVolatile = (text) => maskLeadingTime(text).replace(ANY_TIME, "<time>").replace(ATTEMPT, "$1 <n>").replace(ELAPSED, "$1 <t>").replace(PAREN_TIME, "(<t>)");
const maskProgress = (line) => maskVolatile(line).replace(SPINNER, " ").replace(/\d+(?:\.\d+)?\s?(?:[KMG]i?B(?:\/s)?|%|B\/s)|\b\d+(?:\.\d+)?\s?(?:\/|of)\s?\d+(?:\.\d+)?|\b\d\d:\d\d\b/g, "<n>")
  .replace(/[#=█▓▒░━>.\s-]{2,}/g, " ").trim();
// Two failures are the same failure when only the time, the attempt number, the elapsed time or a request id differs.
// Anything else has to match exactly, apart from the time at the start of a line.
const sameKey = (text) => (isFailure(text) || /(?<![\wа-яё])(?:attempt|retry|retrying|попытка)(?![\wа-яё])/i.test(text) ? maskVolatile(text).replace(REQUEST_ID, "$1<id>") : maskLeadingTime(text)).trimEnd();
const messageKey = (text) => text.length > 2000 ? text.trim() : FILLER.test(text.trim()) ? "<filler>" : maskVolatile(text).replace(/\s+/g, " ").replace(/[.!… ]+$/, "").trim();

/* ---------- Identifiers and key lines, for the audit ---------- */

const IDENTIFIERS = [
  /\bhttps?:\/\/[^\s"'`<>()[\]{}\\]+/g,
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, // UUID
  /\b0x[0-9a-f]+\b/gi,
  /\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,64}\b/gi, // commit or content hash
  /\b[A-Za-z][A-Za-z0-9]{0,40}[_-](?=[A-Za-z0-9_-]{0,80}\d)[A-Za-z0-9_-]{2,}\b/g, // req_8f2a, ord-1001, JIRA-42
  /(?<![\w@.\\/-])(?:[A-Za-z]:\\|~\/|\.{0,2}\/)?(?:[\w@.-]+[\\/])+[\w@.-]*[A-Za-z_][\w@.-]*(?::\d+(?::\d+)?)?/g, // path, with a line number
  /(?<![\w-])[\w-]+\.[A-Za-z][A-Za-z0-9]{0,5}(?::\d+(?::\d+)?)?\b/g, // file.ext:12
  /\b(?:E[A-Z]{4,}|ERR_[A-Z_]+|TS\d{4}|[45]\d\d)\b/g, // error codes
  /\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, // IP
  /\b\d{5,}\b/g,
];
const cleanForAudit = (text) => text.replace(ANSI, "").split(/\r\n|\r|\n/).map(line => isProgress(line) ? maskProgress(line) : maskVolatile(line)).join("\n");
export function identifiersIn(text) {
  const found = new Set();
  const clean = cleanForAudit(text);
  for (const pattern of IDENTIFIERS) for (const match of clean.matchAll(pattern)) found.add(match[0].replace(/[.,;:]+$/, ""));
  for (const match of clean.matchAll(REQUEST_ID)) found.add(match[2]);
  return found;
}
export function keyLinesIn(text) {
  return new Set(text.replace(ANSI, "").split(/\r\n|\r|\n/).filter(isKey).map(line => line.trim()));
}
function audit(before, after) {
  // An id carried over in a note stands there without its label, so whole words of the output count as well.
  let words = null;
  const has = (to, item) => to.has(item) || (words ??= new Set(after.split(/[\s"'`,;()[\]{}]+/))).has(item);
  const count = (from, to) => ({ found: from.size, kept: [...from].filter(item => has(to, item)).length });
  return { identifiers: count(identifiersIn(before), identifiersIn(after)), key_lines: count(keyLinesIn(before), keyLinesIn(after)) };
}
// Request ids that differ between copies of one failure are not thrown away: the note on the kept copy lists them.
function onlyIn(removed, kept) {
  const known = identifiersIn(kept), extra = new Set();
  for (const text of removed) for (const id of identifiersIn(text)) if (!known.has(id)) extra.add(id);
  return extra.size ? `; ids seen only there: ${[...extra].join(" ")}` : "";
}

/* ---------- Line by line, inside one output ---------- */

function cleanAnsi(text, pruned) {
  return text.replace(ANSI, () => { pruned.ansi_codes++; return ""; });
}

/** Folds progress and repeated lines. A text with nothing to fold comes back as it was, line endings included. */
function cleanLines(text, pruned) {
  const before = pruned.progress_lines + pruned.repeated_lines;
  // A progress bar redraws its line with \r. Each redraw becomes a line, so the progress rule can fold them.
  const lines = [];
  let progress = null;
  for (const line of text.replace(/\r\n/g, "\n").split(/[\r\n]/)) {
    const key = isProgress(line) ? maskProgress(line) : null;
    if (key !== null && key === progress) { lines[lines.length - 1] = line; pruned.progress_lines++; } else lines.push(line);
    progress = key;
  }

  // The same block of up to MAX_CYCLE lines, over and over: keep the last copy and say how many went.
  const keys = lines.map(sameKey), out = [];
  for (let at = 0; at < lines.length;) {
    let folded = false;
    for (let period = 1; period <= MAX_CYCLE && at + period * MIN_COPIES <= lines.length; period++) {
      if (keys[at] !== keys[at + period]) continue;
      let same = 0;
      while (at + same + period < lines.length && keys[at + same] === keys[at + same + period]) same++;
      const copies = Math.floor(same / period) + 1;
      if (copies < MIN_COPIES) continue;
      const cut = (copies - 1) * period, removed = lines.slice(at, at + cut), kept = lines.slice(at + cut, at + cut + period);
      const mark = note(`${period === 1 ? "line above" : `${period} lines above`} repeated, ${plural(copies - 1, "earlier copy", "earlier copies")} removed${onlyIn([removed.join("\n")], kept.join("\n"))}`);
      if (removed.join("\n").length <= mark.length) continue;
      out.push(...kept, mark);
      pruned.repeated_lines += cut;
      at += copies * period;
      folded = true;
      break;
    }
    if (!folded) out.push(lines[at++]);
  }
  return pruned.progress_lines + pruned.repeated_lines === before ? text : out.join("\n");
}

/* ---------- Across the transcript ---------- */

// The parts both formats are reduced to. `text` is what the part shows; removing or rewriting it is up to the format.

function dropRepeats(parts, pruned) {
  // 1. The same call with the same result: earlier attempts go, call and result together.
  const results = new Map();
  for (const part of parts) if (part.kind === "result" && part.call !== undefined) results.set(part.call, part);
  const attempts = new Map();
  for (const call of parts) {
    const result = call.kind === "call" && call.call !== undefined ? results.get(call.call) : undefined;
    if (!result) continue;
    const key = `${sameKey(call.text)}\n\u0000${sameKey(result.text)}`;
    const group = attempts.get(key);
    if (group) group.push({ call, result }); else attempts.set(key, [{ call, result }]);
  }
  for (const group of attempts.values()) {
    if (group.length < 2) continue;
    const last = group[group.length - 1], earlier = group.slice(0, -1), failed = isFailure(last.result.text);
    const texts = earlier.map(({ call, result }) => `${call.text}\n${result.text}`);
    const what = `${plural(earlier.length, failed ? "earlier attempt" : "earlier run", failed ? "earlier attempts" : "earlier runs")} with the same ${failed ? "failure" : "output"}`;
    const mark = note(`${what} removed${onlyIn(texts, `${last.call.text}\n${last.result.text}`)}`);
    if (texts.join("\n").length <= mark.length) continue;
    for (const { call, result } of earlier) call.removed = result.removed = true;
    (last.result.marks ??= []).push(mark);
    pruned[failed ? "failed_retries" : "repeated_outputs"] += earlier.length;
  }

  // 2. The same long output from a different call: the last copy stays, earlier ones become a pointer to it.
  const outputs = new Map();
  for (let index = parts.length - 1; index >= 0; index--) {
    const part = parts[index];
    if (part.removed || (part.kind !== "result" && part.kind !== "output") || part.text.trim().length < LONG_OUTPUT) continue;
    const key = maskLeadingTime(part.text).trim();
    if (!outputs.has(key)) { outputs.set(key, part); continue; }
    part.text = note("same output as a later one, kept there");
    pruned.repeated_outputs++;
  }

  // 3. The same message again. An answer to a person always stays, and so does a short one that is not mere filler.
  const messages = new Map();
  parts.forEach((part, index) => {
    if (part.kind !== "message" || parts[index - 1]?.kind === "user") return;
    const key = messageKey(part.text);
    if (key !== "<filler>" && key.length < LONG_MESSAGE && !isKey(part.text)) return;
    const group = messages.get(key);
    if (group) group.push(part); else messages.set(key, [part]);
  });
  for (const group of messages.values()) {
    if (group.length < 2) continue;
    const kept = KEY_FIRST.test(group[0].text) ? group[0] : group[group.length - 1];
    for (const part of group) if (part !== kept) { part.removed = true; pruned.repeated_messages++; }
  }
}

/* ---------- Plain text ---------- */

const USER = /^(?:\*\*)?(?:user|human|system|пользователь)(?:\*\*)?\s*:/i;
const SAY = /^(?:\*\*)?(?:assistant|agent|ai|thought|thinking|агент|ассистент)(?:\*\*)?\s*:\s*/i;
const CALL = /^(?:\$|PS [^>\n]*>|>>>|❯)\s+\S|^(?:tool|action|tool[_ ]call|running|executing|command)\s*:|^\[(?:tool|call|tool_call|bash)\b[^\]]*\]/i;

const blockStart = (line) => USER.test(line) ? "user" : SAY.test(line) ? "message" : CALL.test(line) ? "step" : null;

function splitText(text) {
  const blocks = [];
  let block = { kind: "output", lines: [] };
  const open = (kind) => { if (block.lines.length) blocks.push(block); block = { kind, lines: [] }; };
  let afterBlank = true, key = false;
  for (const line of text.split("\n")) {
    const start = blockStart(line);
    if (start) { open(start); key = false; }
    // A goal, decision or next step in its own paragraph is a block of its own, up to the next blank line.
    else if (afterBlank && line.trim() && isKey(line)) { open("message"); key = true; }
    else if (afterBlank && line.trim() && (key || block.kind === "user" || block.kind === "message")) { open("output"); key = false; }
    block.lines.push(line);
    afterBlank = !line.trim();
  }
  open("output");
  return blocks;
}

function defragText(text, pruned) {
  const parts = [], pieces = [];
  let steps = 0;
  const add = (own, head, tail) => { parts.push(...own); pieces.push({ parts: own, head, tail }); };
  const crlf = text.includes("\r\n") && !/(?:^|[^\r])\n/.test(text);
  for (const { kind, lines } of splitText(cleanAnsi(text, pruned).replace(/\r\n/g, "\n"))) {
    // Blank lines at the end travel with their block, so a removed block leaves no hole.
    let end = lines.length;
    while (end > 0 && !lines[end - 1].trim()) end--;
    const tail = lines.slice(end).map(line => `\n${line}`).join(""), body = lines.slice(0, end);
    if (kind === "step") {
      const call = String(steps++);
      add([{ kind: "call", text: body[0], call }, { kind: "result", text: cleanLines(body.slice(1).join("\n"), pruned), call }], "", tail);
    } else if (kind === "output") {
      // Paragraphs of a log, each compared on its own.
      const paragraphs = cleanLines(body.join("\n"), pruned).split(/(\n(?:[ \t]*\n)+)/);
      for (let index = 0; index < paragraphs.length; index += 2) {
        const gap = paragraphs[index + 1];
        add([{ kind, text: paragraphs[index] }], "", gap === undefined ? tail : gap.slice(0, -1));
      }
    } else {
      const joined = body.join("\n"), head = kind === "message" ? SAY.exec(joined)?.[0] ?? "" : "";
      add([{ kind, text: joined.slice(head.length) }], head, tail);
    }
  }
  dropRepeats(parts, pruned);
  const output = pieces.filter(piece => !piece.parts.every(part => part.removed)).map(({ parts: own, head, tail }) =>
    head + own.flatMap((part, index) => [...(index > 0 && !part.text ? [] : [part.text]), ...(part.marks ?? [])]).join("\n") + tail).join("\n");
  return crlf ? output.replaceAll("\n", "\r\n") : output;
}

/* ---------- Messages: OpenAI, Anthropic, Claude Code and Codex session records ---------- */

const isObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
const asText = (value) => typeof value === "string" ? value : value === undefined ? "" : JSON.stringify(value);
// A number this long does not survive JSON.parse in JavaScript, so a record that has one is never rewritten.
const unsafeNumbers = (raw) => /\d{16,}/.test(raw.replace(/"[^"\\]*(?:\\[\s\S][^"\\]*)*"/g, '""'));
const TIME_KEYS = new Set(["ts", "time", "timestamp", "@timestamp", "created_at", "createdAt"]);

/** Finds the texts, calls and results of one record. Records of any other shape are left alone. */
function readEntry(value, raw, pruned) {
  const entry = { value, raw, slots: [], known: false, locked: raw !== null && isObject(value) && unsafeNumbers(raw), changed: false, dropped: false };
  if (!isObject(value)) return entry;
  const body = isObject(value.message) ? value.message : isObject(value.payload) ? value.payload : value;
  const slot = (part, write, remove, clean = false) => {
    const original = part.text;
    if (clean && !entry.locked) part.text = cleanLines(cleanAnsi(part.text, pruned), pruned);
    entry.slots.push({ part, write, remove, original });
    entry.known = true;
  };
  const dropEntry = () => { entry.dropped = true; };
  // A result is a string or a list of blocks; the text blocks are read as one text and written back to the first.
  const result = (holder, key, call, remove) => {
    const content = holder[key], blocks = Array.isArray(content) ? content.filter(item => isObject(item) && typeof item.text === "string") : [];
    if (typeof content === "string") slot({ kind: "result", call, text: content }, text => { holder[key] = text; }, remove, true);
    else if (blocks.length === 1 && content.length === 1) slot({ kind: "result", call, text: String(blocks[0].text) }, text => { blocks[0].text = text; }, remove, true);
    // Images, several blocks or no text: compared as a whole, and a note becomes one more block.
    else slot({ kind: "result", call, text: asText(content) }, text => {
      const added = text.slice(asText(content).length).trim();
      holder[key] = text.startsWith(asText(content)) && added ? [...(Array.isArray(content) ? content : []), { type: "text", text: added }] : text;
    }, remove);
  };

  if (body.type === "function_call" && typeof body.call_id === "string") {
    slot({ kind: "call", call: body.call_id, text: `${asText(body.name)} ${asText(body.arguments)}` }, () => {}, dropEntry);
    return entry;
  }
  if (body.type === "function_call_output" && typeof body.call_id === "string") { result(body, "output", body.call_id, dropEntry); return entry; }
  if (typeof body.role !== "string") return entry;
  if (body.role === "tool" && typeof body.tool_call_id === "string") { result(body, "content", body.tool_call_id, dropEntry); return entry; }

  const removed = new Set();
  const settle = () => {
    if (Array.isArray(body.content)) body.content = body.content.filter(item => !removed.has(item));
    if (Array.isArray(body.tool_calls)) { body.tool_calls = body.tool_calls.filter(item => !removed.has(item)); if (!body.tool_calls.length) delete body.tool_calls; }
    const empty = body.content === null || body.content === undefined || body.content === "" || (Array.isArray(body.content) && !body.content.length);
    if (empty && !body.tool_calls) entry.dropped = true;
  };
  const kind = body.role === "assistant" ? "message" : "user";
  const removeItem = (item) => () => { removed.add(item); settle(); };
  if (typeof body.content === "string" && body.content) slot({ kind, text: body.content }, text => { body.content = text; }, () => { body.content = null; settle(); });
  if (Array.isArray(body.content)) for (const item of body.content) {
    if (!isObject(item)) continue;
    if (item.type === "tool_use" && typeof item.id === "string") slot({ kind: "call", call: item.id, text: `${asText(item.name)} ${asText(item.input)}` }, () => {}, removeItem(item));
    else if (item.type === "tool_result" && typeof item.tool_use_id === "string") result(item, "content", item.tool_use_id, removeItem(item));
    else if (typeof item.text === "string") slot({ kind, text: item.text }, text => { item.text = text; }, removeItem(item));
  }
  if (Array.isArray(body.tool_calls)) for (const item of body.tool_calls) {
    if (!isObject(item) || typeof item.id !== "string") continue;
    const called = isObject(item.function) ? item.function : item;
    slot({ kind: "call", call: item.id, text: `${asText(called.name)} ${asText(called.arguments)}` }, () => {}, removeItem(item));
  }
  return entry;
}

// Everything an unknown record says except when.
const timeless = (entry) => isObject(entry.value) ? JSON.stringify(entry.value, (name, value) => TIME_KEYS.has(name) ? undefined : value) : entry.raw ?? JSON.stringify(entry.value);
const shownText = (entry, original) => entry.known
  ? entry.slots.map(slot => original ? slot.original : slot.part.removed ? "" : [slot.part.text, ...(slot.part.marks ?? [])].join("\n")).join("\n")
  : timeless(entry);

function defragEntries(entries, pruned) {
  // A call may be edited only if its own record and the record with its result both may.
  const lockedCalls = new Set(entries.filter(entry => entry.locked).flatMap(entry => entry.slots.map(slot => slot.part.call)));
  const open = (slot, entry) => !entry.locked && (slot.part.call === undefined || !lockedCalls.has(slot.part.call));
  dropRepeats(entries.flatMap(entry => entry.slots.filter(slot => open(slot, entry) || slot.part.kind === "user").map(slot => slot.part)), pruned);
  for (const entry of entries) for (const { part, write, remove, original } of entry.slots) {
    const text = [part.text, ...(part.marks ?? [])].join("\n");
    if (part.removed) { remove(); entry.changed = true; } else if (text !== original) { write(text); entry.changed = true; }
  }
  // Records of an unknown shape (event logs): only identical neighbours go, whatever their timestamps say.
  const keys = entries.map(entry => entry.known || entry.locked || !isObject(entry.value) ? null : timeless(entry));
  for (let index = 1; index < entries.length; index++) if (keys[index] !== null && keys[index] === keys[index - 1]) {
    entries[index - 1].dropped = true;
    pruned.repeated_lines++;
  }
}

/* ---------- Entry point ---------- */

function parse(text) {
  const trimmed = text.trim();
  if (/^[[{]/.test(trimmed)) {
    let value;
    try { value = JSON.parse(trimmed); } catch { value = undefined; }
    const list = Array.isArray(value) ? value : isObject(value) && Array.isArray(value.messages) ? value.messages : null;
    if (list) {
      const indent = /^[[{]\r?\n([ \t]+)/.exec(trimmed)?.[1];
      return { format: "json", entries: pruned => list.map(item => readEntry(item, null, pruned)), print: entries => {
        const kept = entries.filter(entry => !entry.dropped).map(entry => entry.value);
        return JSON.stringify(Array.isArray(value) ? kept : { ...value, messages: kept }, null, indent);
      } };
    }
  }
  const lines = text.split(/\r?\n/).filter(line => line.trim());
  const values = lines.map(line => { if (!line.trimStart().startsWith("{")) return undefined; try { return JSON.parse(line) ; } catch { return undefined; } });
  // One cut-off line, as in a log that is still being written, does not turn the file into plain text.
  const good = values.filter(value => value !== undefined).length;
  if (!good || lines.length - good > Math.floor(lines.length / 10)) return null;
  return { format: "jsonl", entries: pruned => lines.map((line, index) => readEntry(values[index], line, pruned)),
    print: entries => entries.filter(entry => !entry.dropped).map(entry => entry.changed ? JSON.stringify(entry.value) : entry.raw).join("\n") + (text.endsWith("\n") ? "\n" : "") };
}

const noPruned = () => ({ ansi_codes: 0, progress_lines: 0, repeated_lines: 0, failed_retries: 0, repeated_outputs: 0, repeated_messages: 0 });

/** Prunes a transcript (plain text, JSONL or a JSON list of messages) and measures what that removed. */
export function defragContext(input) {
  const parsed = parse(input), pruned = noPruned(), format = parsed?.format ?? "text";
  const finish = (output, checks, unchanged) => {
    const characters = input.length - output.length;
    return { output, format, before: size(input), after: size(output), removed: { characters, percent: input.length ? Math.round(characters / input.length * 1000) / 10 : 0 },
      pruned: unchanged ? noPruned() : pruned, checks, unchanged };
  };
  let output, before = input, after;
  if (parsed) {
    if (format === "json" && unsafeNumbers(input)) return finish(input, audit(input, input), "unsafe_numbers");
    const entries = parsed.entries(pruned);
    before = entries.map(entry => shownText(entry, true)).join("\n");
    defragEntries(entries, pruned);
    output = parsed.print(entries);
    after = entries.filter(entry => !entry.dropped).map(entry => shownText(entry, false)).join("\n");
  } else after = output = defragText(input, pruned);
  if (output.length >= input.length || !Object.values(pruned).some(Boolean)) return finish(input, audit(before, before), "nothing_to_prune");
  const checks = audit(before, after);
  if (checks.identifiers.kept < checks.identifiers.found || checks.key_lines.kept < checks.key_lines.found) return finish(input, audit(before, before), "audit_failed");
  return finish(output, checks, null);
}

/* ---------- agentleisure-guard defrag [file] [--json] ---------- */

const HELP = `agentleisure-guard defrag [file] [--json]
  Prunes the repetition out of an agent transcript or log: colour codes, progress bars, repeated lines, repeated failed
  attempts, repeated outputs and messages. Reads the file, or standard input when no file (or -) is given. Plain text,
  JSONL and a JSON list of messages work. Fixed rules, no model, nothing leaves this machine, the file is not changed.
  Identifiers, goals, decisions and next steps are compared before and after: if one would be lost, the text comes back
  unchanged. Prints the pruned text (sizes go to stderr), or everything as JSON with --json.
`;

async function readInput(file) {
  if (file && file !== "-") return readFileSync(file);
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks);
}

/** Runs the command and returns the exit code: 0 done (also when nothing was pruned), 1 unreadable input, 2 wrong usage. */
export async function runDefrag(argv = []) {
  if (argv.includes("--help") || argv.includes("-h")) { process.stdout.write(HELP); return 0; }
  const files = argv.filter(word => word === "-" || !word.startsWith("-"));
  const unknown = argv.find(word => word !== "-" && word.startsWith("-") && word !== "--json");
  if (unknown || files.length > 1) { process.stderr.write(`${unknown ? `unknown option ${unknown}` : "one file at a time"}\n${HELP}`); return 2; }
  if (!files.length && process.stdin.isTTY) { process.stderr.write(HELP); return 2; }
  let input;
  // Strict decoding: a text in another encoding is refused, never printed damaged. A byte order mark is kept.
  try { input = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(await readInput(files[0])); }
  catch (error) { process.stderr.write(`${files[0] ?? "standard input"}: ${error instanceof TypeError ? "not UTF-8 text" : error instanceof Error ? error.message : error}\n`); return 1; }
  const result = defragContext(input);
  if (argv.includes("--json")) { process.stdout.write(`${JSON.stringify({ object: "agentleisure.context_defrag", ...result, token_estimate_method: TOKEN_ESTIMATE_METHOD }, null, 2)}\n`); return 0; }
  process.stdout.write(result.output);
  const { before, after, removed, pruned, unchanged } = result;
  process.stderr.write(unchanged ? `[defrag] unchanged (${unchanged}): ${before.characters} characters, about ${before.estimated_tokens} tokens\n`
    : `[defrag] ${before.characters} -> ${after.characters} characters (${removed.percent}% removed), about ${before.estimated_tokens} -> ${after.estimated_tokens} tokens (characters / 4); ${PRUNED_KEYS.filter(key => pruned[key]).map(key => `${key} ${pruned[key]}`).join(", ")}\n`);
  return 0;
}
