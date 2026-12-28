// One JSONL journal for every gateway part: the hook's decisions, LLM calls and their cost, approvals.
// Secrets never reach it: key-shaped strings are masked before writing.
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { mask } from "./mask.mjs";

export { mask };

// `off` (or false) anywhere a journal path is set turns journaling off.
export const journalOff = path => !path || path === false || /^(off|false|no|0)$/i.test(String(path));

/** With `redact` (createSecretRedactor) secrets become tags; without it they are cut to four characters. */
export function journal(path, entry, redact = null) {
  if (journalOff(path)) return;
  try { mkdirSync(dirname(path), { recursive: true }); appendFileSync(path, `${JSON.stringify(mask({ t: new Date().toISOString(), ...entry }, redact))}\n`); } catch { /* the journal must never break the agent */ }
}

export function readJournal(path) {
  if (!path || !existsSync(path)) return [];
  return readFileSync(path, "utf8").split(/\r?\n/).filter(Boolean).map(line => { try { return JSON.parse(line); } catch { return null; } }).filter(Boolean);
}
