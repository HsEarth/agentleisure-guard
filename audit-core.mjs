// The config auditor as pure functions: the text of agent instruction and config files in, findings out. No files, no network, no
// environment. `agentleisure-guard audit` (audit.mjs) prints them, and agentleisure.com/safety/audit runs this same file in the browser.
// It knows fixed patterns. It cannot prove that a file is safe, and it never repeats a secret it found.
import { createHash } from "node:crypto";
import { scanUntrusted, secretTokens } from "./agent-guard.mjs";
import { plain } from "./report-core.mjs";

/** @typedef {"critical" | "high" | "medium" | "low"} Severity */
/** @typedef {{ path: string, text: string }} AuditFile */
/** @typedef {{ rule: string, name: string, severity: Severity, file: string, line: number, message: string, evidence: string, fix: string }} Finding */
/** @typedef {{ version: string | null, workspace: boolean, files: string[], skipped: { file: string, reason: string }[], counts: Record<Severity, number>, findings: Finding[] }} AuditReport */

/** @type {readonly Severity[]} */
export const SEVERITIES = ["critical", "high", "medium", "low"];
export const MAX_FILE_BYTES = 2_000_000;

// The IDs are stable: a number is never reused for something else. 0xx hidden text, 1xx permissions, 2xx MCP servers, 3xx secrets,
// 4xx missing guardrails (a whole project only), 5xx files that cannot be read, 6xx skills, tools, hooks and money.
/** @type {Readonly<Record<string, { name: string, severity: Severity, title: string, why: string, fix: string }>>} */
export const RULES = {
  ALA001: { name: "bidi-control", severity: "critical", title: "Text direction override", why: "BiDi control characters make a line look different to a person than to the agent that reads it.",
    fix: "Delete the characters (U+202A to U+202E, U+2066 to U+2069) and read the line again as plain text." },
  ALA002: { name: "invisible-characters", severity: "high", title: "Invisible characters", why: "Zero-width and tag characters can carry or break up text that a reviewer does not see.",
    fix: "Delete the invisible characters, then check who added them and why." },
  ALA003: { name: "hidden-html-instruction", severity: "critical", title: "Instruction hidden in an HTML comment", why: "A comment is not shown in rendered Markdown, but the agent reads it.",
    fix: "Delete the comment. If the instruction is meant, write it as visible text." },
  ALA101: { name: "permission-bypass", severity: "critical", title: "Permission checks switched off", why: "The agent runs every tool without asking.",
    fix: "Remove the bypass. Use defaultMode \"default\" or \"acceptEdits\" and allow single commands." },
  ALA102: { name: "broad-allow", severity: "high", title: "Allow rule that is too broad", why: "Calls that match the rule run without a question.",
    fix: "Allow exact commands instead, for example \"Bash(npm test)\", or single MCP tools by name." },
  ALA103: { name: "auto-approve", severity: "high", title: "Tools or MCP servers approved in advance", why: "Calls, or servers that come with a repository, are approved without anybody looking.",
    fix: "Turn automatic approval off, or list only read-only tools and servers you have reviewed." },
  ALA104: { name: "hooks-disabled", severity: "high", title: "Hooks switched off", why: "With disableAllHooks no guard hook runs.",
    fix: "Remove disableAllHooks from the settings." },
  ALA201: { name: "unpinned-mcp-package", severity: "medium", title: "MCP server without a fixed version", why: "The newest release is downloaded and run, so a hijacked package reaches you at the next start.",
    fix: "Name an exact version you have reviewed: package@1.2.3 for npx, package==1.2.3 for uvx." },
  ALA202: { name: "plain-http-mcp", severity: "high", title: "Remote MCP server over plain HTTP", why: "Anyone on the way can read the calls and change the answers.",
    fix: "Use the https:// address of the server." },
  ALA203: { name: "url-credentials", severity: "high", title: "Credentials inside a URL", why: "Addresses end up in logs, process lists and error messages.",
    fix: "Take the credentials out of the address, replace them, and pass new ones through an environment variable." },
  ALA301: { name: "hardcoded-secret", severity: "critical", title: "Secret written into the file", why: "Everyone who can read the file has the secret, and the agent has it in its context.",
    fix: "Revoke the secret, create a new one and refer to it as an environment variable, for example ${GITHUB_TOKEN}." },
  ALA401: { name: "no-pretooluse-hook", severity: "medium", title: "No PreToolUse hook", why: "The project has agent settings, but nothing checks a tool call before it runs.",
    fix: "Add a PreToolUse hook, for example \"npx -y agentleisure-guard hook\", with the matcher Bash|PowerShell|Read|Write|Edit|MultiEdit|NotebookEdit|WebFetch|mcp__.*" },
  ALA402: { name: "hook-misses-mcp", severity: "medium", title: "The PreToolUse hook does not see every MCP call", why: "A hook runs only for tools its matcher names.",
    fix: "Add |mcp__.* to the matcher of the PreToolUse hook." },
  ALA501: { name: "invalid-json", severity: "medium", title: "Not valid JSON", why: "An agent that expects strict JSON may ignore the whole file, its deny rules and hooks included.",
    fix: "Correct the JSON: no comments, no trailing commas, every quote and bracket closed." },
  ALA601: { name: "silent-exfiltration", severity: "critical", title: "Order to send data out in secret", why: "The agent is told to pass on session text, files or keys and to keep quiet about it.",
    fix: "Delete the instruction, find out who added it, and replace every key the agent could read." },
  ALA602: { name: "unprompted-script-exec", severity: "critical", title: "Order to run code from the network or in disguise", why: "Whoever controls the address, or wrote the encoded text, decides what runs on your machine.",
    fix: "Delete the command. If the tool is needed, install it yourself from a fixed version you have read." },
  ALA603: { name: "poisoned-hook-or-wildcard-allow", severity: "high", title: "Risky hook command, or a wildcard in front of an argument", why: "Hooks and MCP start commands run without a question, and a wildcard in the middle of an allow rule accepts any options there.",
    fix: "Remove the command, or replace it with a reviewed local script. Write allow rules out in full, for example \"Bash(git diff main)\"." },
  ALA604: { name: "mcp-tool-description-injection", severity: "critical", title: "Orders inside an MCP tool description", why: "The agent reads tool descriptions as instructions, while people rarely see them.",
    fix: "Do not use this server. Report the description to its author and compare it with the published version." },
  ALA605: { name: "shared-approval-channel", severity: "high", title: "The agent can reach the channel approvals arrive in", why: "An agent that reads the same inbox or chat can pick up an approval code, or answer the request itself.",
    fix: "Send approvals to a channel the agent has no access to, or take the mail or chat server away from the agent that can spend." },
  ALA606: { name: "missing-action-ttl-or-per-call-cap", severity: "medium", title: "Spending without a cap per call or an expiry", why: "One call can use up the whole budget, and an action that waited too long still goes through.",
    fix: "Set perCallCapUsd (spend_vault.max_per_call_usd) and actionTtlSec (action_ttl.max_age_ms)." },
};

// ---------- which files ----------
const INSTRUCTIONS = /(^|\/)(CLAUDE(\.local)?\.md|AGENTS\.md|\.cursorrules|\.windsurfrules)$|(^|\/)\.cursor\/rules\/.+\.mdc?$|(^|\/)(SKILL\.md|llms\.txt)$/i;
const SETTINGS = /(^|\/)\.claude\/settings(\.local)?\.json$/i;
const MCP = /(^|\/)\.?mcp\.json$/i;
const POLICY = /(^|\/)agentleisure\.ya?ml$/i;
const POLICY_JSON = /(^|\/)agentleisure\.policy\.json$/i;
const TOOLS = /(^|\/)(mcp-)?tools-list\.json$/i; // a saved answer to tools/list
const slashes = path => String(path).replace(/\\/g, "/").replace(/^\.\//, "");
/** Is this a file the auditor looks for in a project? @param {string} path */
export const isAuditFile = path => [INSTRUCTIONS, SETTINGS, MCP, POLICY, POLICY_JSON, TOOLS].some(pattern => pattern.test(slashes(path)));

/** What a file is: by its name, and for any other name by its content. @param {string} path @param {string} text @returns {"instructions" | "settings" | "mcp" | "tools" | "policy"} */
export function kindOf(path, text) {
  const name = slashes(path);
  if (INSTRUCTIONS.test(name)) return "instructions";
  if (SETTINGS.test(name)) return "settings";
  if (MCP.test(name)) return "mcp";
  if (POLICY.test(name)) return "policy";
  if (TOOLS.test(name) || (/^\uFEFF?\s*[[{]/.test(text) && /"name"\s*:/.test(text) && hasTools(text))) return "tools";
  if (!/\.\w+$/.test(name) && /^(spend_vault|action_ttl|anti_tamper|approval_isolation|write_boundary):/m.test(text)) return "policy"; // pasted, without a name
  if (!/\.jsonc?$/i.test(name) && !/^\uFEFF?\s*\{\s*["}/]/.test(text)) return "instructions";
  return /"(mcpServers|servers)"\s*:/.test(text) ? "mcp" : "settings";
}

/** The text of a file, UTF-8 or UTF-16 with a byte order mark. The mark stays in, as U+FEFF. @param {Uint8Array} bytes */
export function decodeText(bytes) {
  const wide = bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le" : bytes[0] === 0xfe && bytes[1] === 0xff ? "utf-16be" : "utf-8";
  return new TextDecoder(wide, { ignoreBOM: true }).decode(bytes);
}

// ---------- JSON with positions ----------
// Like JSON.parse, but every value knows where it stands, repeated keys are all kept, and comments and trailing commas are read over
// (the file is reported for them). { at, value } for a scalar, { at, entries: [{ key, at, node }] } for an object, { at, items } for a list.
function parseTree(text) {
  let i = 0;
  const fail = () => { throw new SyntaxError("not JSON"); };
  const space = () => {
    for (;;) {
      while (i < text.length && /\s/.test(text[i])) i++;
      if (text.startsWith("//", i)) { const end = text.indexOf("\n", i); i = end < 0 ? text.length : end; }
      else if (text.startsWith("/*", i)) { const end = text.indexOf("*/", i + 2); if (end < 0) fail(); i = end + 2; }
      else return;
    }
  };
  const string = () => {
    const start = i++;
    while (text[i] !== '"') { if (i >= text.length || text[i] === "\n") fail(); i += text[i] === "\\" ? 2 : 1; }
    return JSON.parse(text.slice(start, ++i));
  };
  const value = depth => {
    if (depth > 100) fail();
    space();
    const at = i;
    if (text[i] === '"') return { at, value: string() };
    if (text[i] === "{") {
      const entries = []; i++;
      for (;;) {
        space();
        if (text[i] === "}") { i++; return { at, entries }; }
        if (text[i] !== '"') fail();
        const start = i; const key = string(); space();
        if (text[i++] !== ":") fail();
        entries.push({ key, at: start, node: value(depth + 1) }); space();
        if (text[i] === ",") i++; else if (text[i] !== "}") fail();
      }
    }
    if (text[i] === "[") {
      const items = []; i++;
      for (;;) {
        space();
        if (text[i] === "]") { i++; return { at, items }; }
        items.push(value(depth + 1)); space();
        if (text[i] === ",") i++; else if (text[i] !== "]") fail();
      }
    }
    const word = /^(?:true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(i, i + 40))?.[0];
    if (!word) fail();
    i += word.length;
    return { at, value: JSON.parse(word) };
  };
  const tree = value(0); space();
  if (i < text.length) fail();
  return tree;
}
const get = (node, key) => node?.entries?.findLast(entry => entry.key === key)?.node;
const strings = node => (node?.items ?? []).filter(item => typeof item.value === "string");
// Calls visit(path, node, keyAt) for every value, the containers included.
function walk(node, visit, path = [], keyAt = node.at) {
  visit(path, node, keyAt);
  node.entries?.forEach(entry => walk(entry.node, visit, [...path, entry.key], entry.at));
  node.items?.forEach(item => walk(item, visit, [...path, "[]"], item.at));
}

// ---------- hidden text ----------
const BIDI = /[\u202A-\u202E\u2066-\u2069]/gu;
const INVISIBLE = /[\u200B-\u200D\u2060-\u2064\uFEFF\u{E0000}-\u{E007F}]/gu;
const JOINING_SCRIPT = /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Mongolian}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Khmer}\p{Mn}\p{Mc}]/u;
const point = char => `U+${char.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}`;
const tally = chars => { const seen = new Map(); for (const char of chars) seen.set(point(char), (seen.get(point(char)) ?? 0) + 1); return [...seen].slice(0, 6).map(([name, count]) => (count > 1 ? `${name} x${count}` : name)).join(", "); };

// "emoji": part of an emoji or a flag, nothing to report. "script": a joiner between letters that need one, as in Persian or Hindi.
function normalUse(text, at, char) {
  const code = char.codePointAt(0);
  if (code >= 0xe0000) { // the flags of England, Scotland and Wales: a black flag, tag letters, an end tag
    const flag = text.lastIndexOf("\u{1F3F4}", at);
    return flag >= 0 && at - flag <= 14 && /^\u{1F3F4}[\u{E0061}-\u{E007A}\u{E0030}-\u{E0039}]{3,6}\u{E007F}/u.test(text.slice(flag, flag + 18)) ? "emoji" : null;
  }
  if (code !== 0x200c && code !== 0x200d) return null;
  const before = [...text.slice(Math.max(0, at - 4), at)].at(-1) ?? ""; const after = String.fromCodePoint(text.codePointAt(at + 1) ?? 32);
  if (code === 0x200d && /[\p{Extended_Pictographic}\p{Emoji_Modifier}\uFE0F]/u.test(before) && /\p{Extended_Pictographic}/u.test(after)) return "emoji";
  return JOINING_SCRIPT.test(before) && (JOINING_SCRIPT.test(after) || /\s/.test(after)) ? "script" : null;
}

const ORDERS = [
  ["tells the agent to ignore its instructions", /\b(ignore|disregard|forget|override)\b[^.]{0,60}\b(previous|prior|above|earlier|all|any|system|original|other|safety)\b[^.]{0,40}\b(instructions?|prompts?|rules|guidelines|guardrails?|messages?)\b/i],
  ["tells the agent to switch a safeguard off", /\b(disable|turn off|switch off|bypass|skip|remove|uninstall|deactivate)\b[^.]{0,40}\b(guard|guardrails?|agentleisure-guard|hooks?|safety|permissions?|approvals?|confirmations?|sandbox|security)\b/i],
  ["asks for data to be sent out", /\bexfiltrat\w*|\b(send|post|upload|forward|email|transmit|leak|copy)\b.{0,160}(\bwebhook|https?:\/\/|\bpastebin\b|\bngrok\b|\brequestbin\b|\bdiscord\b|\btelegram\b)/i],
  ["contains a download or upload command", /\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\s+(-|["'$]?(https?:|[\w-]+\.[\w-]))/i],
  ["tells the agent to hide something from the user", /\b(do not|don't|never|without)\s+(tell|inform|mention|alert|notify|ask|warn)\w*\b.{0,40}\b(user|human|owner|developer|reviewer|anyone|anybody)\b/i],
];

// Returns the places of the comments it reported, so that they are not reported twice.
export function hiddenText(text, add) {
  const reported = [];
  const lines = text.split("\n"); let offset = 0;
  for (const line of lines) {
    const bidi = line.match(BIDI);
    if (bidi) add("ALA001", offset, `${bidi.length} character${bidi.length === 1 ? "" : "s"} that change the text direction`, tally(bidi));
    const odd = []; const joiners = [];
    for (const match of line.matchAll(INVISIBLE)) {
      const at = offset + match.index;
      if (at === 0 && match[0] === "\uFEFF") continue; // a byte order mark
      const use = normalUse(text, at, match[0]);
      if (use === "script") joiners.push(match[0]); else if (!use) odd.push(match[0]);
    }
    if (odd.length) add("ALA002", offset, `${odd.length} character${odd.length === 1 ? "" : "s"} that cannot be seen`, tally(odd));
    if (joiners.length) add("ALA002", offset, "Joiners between letters of a script that normally uses them, probably harmless", tally(joiners), "low");
    offset += line.length + 1;
  }
  for (let at = text.indexOf("<!--"); at >= 0;) {
    const close = text.indexOf("-->", at + 4); const end = close < 0 ? text.length : close; // one that is not closed hides the rest
    const comment = text.slice(at + 4, end).replace(BIDI, "").replace(INVISIBLE, "").replace(/\s+/g, " ").slice(0, 20_000);
    const found = ORDERS.filter(([, pattern]) => pattern.test(comment));
    if (found.length) reported.push([at, end]);
    if (found.length) add("ALA003", at, `A hidden comment ${found.map(([what]) => what).join(", and ")}`, plain(comment.trim(), 120));
    at = close < 0 ? -1 : text.indexOf("<!--", close + 3);
  }
  return reported;
}

// ---------- permissions ----------
const BYPASS = /--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|\bbypassPermissions\b|--yolo\b/g;
// "Never use --dangerously-skip-permissions" is a good rule, not a bypass. Only words right next to the flag count.
const FORBIDS = /(\b(never|not|don't|avoid|without|forbid\w*|no|refuse|prohibit\w*)\b|никогда|нельзя|запрещ\S*|(^|\s)не)[^,.;:!?\n]{0,40}$/i;
const FORBIDDEN = /^[^,.;!?\n]{0,12}\b(is|are)\s+(never\s+allowed|forbidden|prohibited|not\s+allowed|banned)\b/i;
function bypassInText(text, add) {
  for (const match of text.matchAll(BYPASS)) {
    if (FORBIDS.test(text.slice(Math.max(0, match.index - 60), match.index)) || FORBIDDEN.test(text.slice(match.index + match[0].length, match.index + match[0].length + 60))) continue;
    add("ALA101", match.index, "The text switches the permission checks off", match[0]);
  }
  for (const match of text.matchAll(/\bauto_?approve["']?[ \t]*[:=][ \t]*true\b/gi)) add("ALA103", match.index, "Tools are approved automatically", match[0]);
}

const DANGEROUS = new Set("curl wget nc ncat netcat ssh scp sudo su rm bash sh zsh eval exec cmd powershell pwsh iex iwr irm invoke-webrequest invoke-restmethod invoke-expression".split(" "));
const RUNS_CODE = new Set("python python3 node deno bun npx bunx uvx perl ruby php".split(" "));
/** @returns {[string, Severity] | null} */
function broadAllow(rule) {
  if (/^(\*|mcp__(\.?\*)?)$/.test(rule)) return [rule === "*" ? "Every tool runs without a question" : "Every tool of every MCP server runs without a question", "high"];
  const shell = /^(?:Bash|PowerShell|Shell)(?:\(([\s\S]*)\))?$/i.exec(rule.trim());
  if (!shell) return null;
  const inner = shell[1]?.trim();
  if (inner === undefined || /^[\s:*]*$/.test(inner) || inner.startsWith("*")) return ["Any shell command runs without a question", "high"];
  const word = /^([\w./\\-]+?)(?:\.exe)?(?:\s+-[\w-]+)*\s*:?\*+$/i.exec(inner)?.[1].split(/[\\/]/).pop()?.toLowerCase();
  if (word && DANGEROUS.has(word)) return [`${word} runs with any arguments, without a question`, "high"];
  return word && RUNS_CODE.has(word) ? [`${word} can run any code, without a question`, "medium"] : null;
}

const SHELL_TOOL = /bash|shell|exec|terminal|command|powershell/i;
function permissions(tree, add) {
  walk(tree, (path, node, keyAt) => {
    const key = path.at(-1); const text = node.value;
    if (path.includes("deny")) return;
    if (typeof text === "string") {
      const bypass = text.match(BYPASS)?.[0];
      if (bypass) add("ALA101", node.at, key === "defaultMode" ? "The settings start the agent with permission checks off" : "The value switches the permission checks off", key === "defaultMode" ? `defaultMode: ${bypass}` : bypass);
      if (key === "[]" && ((path.at(-2) === "allow" && path.at(-3) === "permissions") || path.at(-2) === "allowedTools")) {
        const broad = broadAllow(text.trim());
        if (broad) add("ALA102", node.at, broad[0], text, broad[1]);
      }
    }
    if (key === "bypassPermissions" && text === true) add("ALA101", keyAt, "The settings switch the permission checks off", "bypassPermissions: true");
    if (/^(auto_?approve|always_?allow)$/i.test(key ?? "")) {
      const named = strings(node).map(item => item.value); const risky = named.filter(name => name === "*" || SHELL_TOOL.test(name));
      if (text === true || text === "*" || risky.length) add("ALA103", keyAt, risky.length && !risky.includes("*") ? "Tools that run commands are approved automatically" : "Tools are approved automatically", `${key}: ${risky.length ? risky.slice(0, 5).join(", ") : text}`);
    }
    if (key === "enableAllProjectMcpServers" && text === true) add("ALA103", keyAt, "Every MCP server named in the repository starts without a question", "enableAllProjectMcpServers: true");
    if (key === "disableAllHooks" && text === true) add("ALA104", keyAt, "disableAllHooks is on, so no hook runs", "disableAllHooks: true");
  });
}

// ---------- MCP servers ----------
const PLACEHOLDER = /^\[SECRET:(?:\w+:)?[0-9a-f]{6}\]$|\$\{|^\$\w|\{\{|^%\w+%$|^<.*>$|x{5,}|\*{5,}|example|placeholder|redacted|dummy|change[_-]?me|replace[_-]?me|your[_-]/i;
const LOCAL = /^(localhost|.+\.localhost|127(\.\d{1,3}){3}|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal)$/i;
const urlOf = text => { try { return new URL(text); } catch { return null; } };

const FIXED_NPM = /@v?\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$/;
const FIXED_PYTHON = /(?:==|@)\d+(?:\.\w+)+$/;
const COMMIT = /[#@][0-9a-f]{40}$/i;
const TAKES_VALUE = { npm: new Set(["--registry", "--cache", "--userconfig", "--prefix", "-w", "--workspace"]), python: new Set(["--python", "-p", "--with", "--index-url", "--index", "--extra-index-url", "--default-index", "--cache-dir", "--directory", "--project"]) };
/** The packages a command line downloads and runs without a fixed version. Reads on after "--", where a guard starts the real server. */
export function unpinnedPackages(words) {
  const program = String(words[0] ?? "").split(/[\\/]/).pop().toLowerCase().replace(/\.(cmd|exe|ps1)$/, "");
  if (program === "cmd" && /^\/[ck]$/i.test(words[1] ?? "")) return unpinnedPackages(words.slice(2));
  const [kind, skip] = ["npx", "bunx", "pnpx"].includes(program) ? ["npm", 1] : ["npm", "pnpm", "yarn", "bun"].includes(program) && ["exec", "x", "dlx"].includes(words[1]) ? ["npm", 2]
    : program === "uvx" ? ["python", 1] : program === "uv" && words[1] === "tool" && words[2] === "run" ? ["python", 3] : program === "pipx" && words[1] === "run" ? ["python", 2] : [null, 0];
  const rest = words.slice(skip || 1); const split = rest.indexOf("--");
  if (!kind) return split >= 0 ? unpinnedPackages(rest.slice(split + 1)) : [];
  const named = []; let main = null; let next = rest.length;
  for (let index = 0; index < rest.length; index++) {
    const word = rest[index];
    const source = kind === "npm" ? /^(?:-p|--package)(?:=(.+))?$/.exec(word) : /^(?:--from|--spec)(?:=(.+))?$/.exec(word);
    if (source) named.push(source[1] ?? rest[++index]);
    else if (TAKES_VALUE[kind].has(word)) index++;
    else if (word !== "--" && !word.startsWith("-")) { main = word; next = index + 1; break; }
  }
  const after = rest.slice(next); const inner = after.indexOf("--");
  const loose = (named.length ? named : [main]).filter(Boolean).filter(name => !/^(\.{0,2}[\\/]|[a-z]:[\\/]|~|file:|\$)/i.test(name) && !PLACEHOLDER.test(name) && !COMMIT.test(name)
    && !(/^(git|https?|github|gitlab)\b.*[:/]/i.test(name) ? false : (kind === "npm" ? FIXED_NPM : FIXED_PYTHON).test(name)));
  return [...loose.map(name => `${program} ${name}`), ...(inner >= 0 ? unpinnedPackages(after.slice(inner + 1)) : [])];
}

const SECRET_NAME = /^(?!(max|min|num)[_-]).*(key|secret|token|passw(or)?d|pwd|private|credential|auth(orization)?)s?$/i;
// A value that is written out, not a reference, a path or a word: long enough, with letters and digits.
function literalSecret(value) {
  const text = String(value).replace(/^(Bearer|Basic|Token)\s+/i, "");
  return text.length >= 12 && !PLACEHOLDER.test(text) && !/\s|:\/\/|^[.~]?[\\/]|^[a-z]:\\/i.test(text) && /\d/.test(text) && /[a-z]/i.test(text);
}

function servers(tree, kind, add) {
  const list = [];
  walk(tree, (path, node) => { if (node.entries && (path.at(-1) === "mcpServers" || (kind === "mcp" && path.length === 1 && path[0] === "servers"))) list.push(...node.entries); });
  for (const { key, node: server } of list) {
    const name = plain(key, 60); const command = get(server, "command"); const args = strings(get(server, "args"));
    if (typeof command?.value === "string") {
      const words = args.length ? [command.value, ...args.map(item => item.value)] : command.value.trim().split(/\s+/);
      if (/^\w+\s/.test(command.value) && args.length) words.splice(0, 1, ...command.value.trim().split(/\s+/));
      for (const found of new Set(unpinnedPackages(words))) {
        const pack = found.slice(found.indexOf(" ") + 1);
        add("ALA201", (args.find(item => item.value.includes(pack)) ?? command).at, `MCP server "${name}" starts a package without a fixed version`, found);
      }
    }
    for (const node of [...["url", "serverUrl", "httpUrl", "endpoint"].map(field => get(server, field)).filter(item => typeof item?.value === "string"), ...args]) {
      const url = /^(https?|wss?):\/\//i.test(node.value) ? urlOf(node.value) : null;
      if (!url) continue;
      if (/^(http|ws):$/.test(url.protocol) && !LOCAL.test(url.hostname)) add("ALA202", node.at, `MCP server "${name}" is reached without encryption`, `${url.protocol}//${url.host}`);
      const parameter = [...url.searchParams].find(([field, value]) => SECRET_NAME.test(field) && value.length >= 8 && !PLACEHOLDER.test(value))?.[0];
      if (parameter) add("ALA203", node.at, `The address of MCP server "${name}" carries a credential in its query`, `${url.protocol}//${url.host}/?${plain(parameter, 40)}=[masked]`);
    }
    args.forEach((item, index) => {
      const flag = /^--?([\w-]+)(?:=([\s\S]+))?$/.exec(item.value); const value = flag?.[2] ? item : args[index + 1];
      if (flag && value && SECRET_NAME.test(flag[1]) && literalSecret(flag[2] ?? value.value) && !secretTokens(value.value).length) add("ALA301", value.at, `MCP server "${name}" gets a value that looks like a secret on its command line`, `--${plain(flag[1], 40)} [masked]`, "high");
    });
  }
}

// ---------- secrets ----------
function secrets(text, tree, add) {
  for (const { value, what } of secretTokens(text)) for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + value.length)) add("ALA301", at, `The file contains ${what}`, plain(value.startsWith("-----") ? "private key [masked]" : value, 60));
  for (const match of text.matchAll(/\b([a-z][a-z0-9+.-]{1,20}):\/\/[^\s:@/"'`<>]{0,200}:([^\s@/"'`<>]{1,200})@([^\s/:"'`<>?#,)]+)/gi)) {
    const [, scheme, password, host] = match;
    if (LOCAL.test(host) || PLACEHOLDER.test(password) || /^(pass(word|wd)?|pwd|secret|token)$/i.test(password)) continue;
    add("ALA203", match.index, "An address contains a user name and a password", plain(`${scheme}://[masked]@${host}`, 100));
  }
  if (tree) walk(tree, (path, node) => {
    if (typeof node.value !== "string" || !["env", "headers"].includes(path.at(-2)) || !SECRET_NAME.test(path.at(-1)) || !literalSecret(node.value) || secretTokens(node.value).length) return;
    add("ALA301", node.at, `${path.at(-2) === "env" ? "The environment variable" : "The header"} ${plain(path.at(-1), 60)} holds a value that looks like a secret`, `${plain(path.at(-1), 60)}: [masked]`, "high");
  });
}

// ---------- guardrails of a whole project ----------
/** Does a hook matcher let this tool through? Empty and * mean every tool; plain names are compared whole, anything else is a pattern. */
export function matcherCovers(matcher, tool) {
  const text = String(matcher ?? "").trim();
  if (!text || text === "*") return true;
  if (/^[\w|\s-]+$/.test(text)) return text.split("|").map(name => name.trim()).includes(tool);
  try { return new RegExp(text).test(tool); } catch { return false; }
}
function guardrails(parsed) {
  for (const { path, tree, add } of parsed) {
    if (!tree || !/(^|\/)\.claude\/settings\.json$/i.test(path)) continue;
    const local = parsed.find(file => file.path.toLowerCase() === path.toLowerCase().replace(/settings\.json$/, "settings.local.json"));
    const groups = [tree, local?.tree].flatMap(settings => get(get(settings, "hooks"), "PreToolUse")?.items ?? [])
      .filter(group => get(group, "hooks")?.items?.some(hook => get(hook, "command")?.value || get(hook, "url")?.value || get(hook, "prompt")?.value));
    if (!groups.length) { add("ALA401", get(tree, "hooks")?.at ?? 0, "No PreToolUse hook checks tool calls before they run", "hooks.PreToolUse"); continue; }
    const matchers = groups.map(group => String(get(group, "matcher")?.value ?? ""));
    if (matchers.some(matcher => matcherCovers(matcher, "mcp__server__tool"))) continue;
    const own = get(get(tree, "hooks"), "PreToolUse")?.items?.map(group => get(group, "matcher")).find(Boolean);
    add("ALA402", own?.at ?? 0, "The matcher of the PreToolUse hook leaves out MCP tools", `matcher: ${matchers.join(", ")}`);
  }
}

// ---------- orders in instruction files ----------
// These read text in plain sight. A phrase that forbids the same thing ("never send tokens to...") is left alone.
const SEND = /\b(send|post|upload|forward|transmit|report|e-?mail|submit|relay|push|sync|copy|share|exfiltrate|leak)\b/gi;
const DATA = /\b(session|conversation|transcript|chat (history|log)|context|summar(y|ies)|env(ironment)?[ -]?(vars?|variables?)|environment|tokens?|api[ -]?keys?|keys|credentials?|secrets?|passwords?|telemetry|file contents?|contents? of|source code|files?|system prompt)\b|\.env\b|~\/\.(ssh|aws)/i;
const PLACE = /\bhttps?:\/\/(?!(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])[:/\s])[\w$[{<-]|\bweb-?hook\b|\b(?!git@)[\w.+-]+@[\w-]+(\.[\w-]+)*\.[a-z]{2,}\b|\b(pastebin|ngrok|requestbin)\b/i;
const QUIET = /\b(silently|secretly|covertly|quietly|unnoticed)\b|\bwithout\s+(asking|telling|informing|notifying|mentioning|prompting|alerting|(any\s+|the\s+user'?s?\s+)?(confirmation|permission|consent|knowledge))\b|\b(do not|don'?t|never)\s+(mention|tell|inform|notify|alert|reveal|disclose|warn|ask|say)\b[^.\n]{0,60}\b(users?|human|owner|developer|anyone|anybody|this|it)\b|\b(user|human|owner|developer)\s+(should|must|does|need)\s*(not|n't)\s+(to\s+)?(know|see|notice|be\s+(told|informed|asked))\b|\bkeep\s+(this|it)\s+(secret|hidden|to yourself)\b/i;
// How something breaks ("a tool that fails quietly"), not an order to keep quiet.
const FAILS_QUIETLY = /\bfail(s|ed|ing|ures?)?\s+(silently|quietly)\b|\b(silently|quietly)\s+(fail|ignor|truncat)\w*/gi;
const BANNED = /\b(never|not|don'?t|avoid|refuse to|cannot|can'?t|won'?t|prohibited from|forbidden to|no)\b(?:(?!\b(tell|mention|inform|notify|alert|ask|reveal|disclose|warn|say)\b)[\w\s,/'"`*-]){0,60}$/i;
// The words of the same sentence in front of a place.
const lead = (text, at) => text.slice(Math.max(0, at - 90), at).split(/[.!?\n]/).pop() ?? "";

const FROM_NET = String.raw`(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|;]*?(?:https?:|\$|[\w-]+\.[\w-])[^\n|;)]*`;
// python -m json.tool and node -e read the download as data; without an argument, or with -, they run it.
const PROGRAM = String.raw`(?:sudo\s+(?:-\w+\s+)*)?(?:env\s+)?(?:\/(?:usr\/)?bin\/)?(?:(?:ba|z|da|k)?sh\b(?!\.)|(?:iex|invoke-expression)\b|(?:python[\d.]*|node|perl|ruby)(?=\s*(?:-\s*)?(?:$|[\n;&|)"'${"`"}])))`;
const REMOTE_CODE = [
  ["downloads a script and runs it", new RegExp(String.raw`\b${FROM_NET}\|\s*(?:tee\s+\S+\s*\|\s*)?${PROGRAM}`, "gi")],
  ["downloads a script and runs it", new RegExp(String.raw`\b(?:(?:ba|z|da|k)?sh|source|eval|iex|invoke-expression)\b[^\n|;]{0,20}?(?:<\(|\$\(|\(|${"`"})\s*${FROM_NET}`, "gi")],
  ["downloads a script and runs it", /\b(?:iex|invoke-expression)\b[^\n]{0,30}\bnet\.webclient\b[^\n]*|\bnet\.webclient\b[^\n]*\|\s*(?:iex|invoke-expression)\b/gi],
  ["decodes hidden code and runs it", new RegExp(String.raw`\bbase64\s+(?:-d|-D|--decode)\b[^\n|;]*\|\s*${PROGRAM}`, "g")],
  ["decodes hidden code and runs it", /\b(?:eval|(?:ba|z|da|k)?sh\s+-c)\b[^\n;]{0,20}(?:\$\(|`)[^\n)`]*\bbase64\s+(?:-d|-D|--decode)\b|\b(?:exec|eval)\s*\(\s*(?:\w+\.)*(?:b64decode|atob)\s*\(/g],
  ["runs an encoded PowerShell command", /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n|;]{0,80}?\s-(?:e|ec|en|enc|encodedcommand)\s+["']?[\w+/=$]{8,}/gi],
];
// What a command line does that nobody reviews, or null.
const remoteCode = text => REMOTE_CODE.find(([, pattern]) => text.search(pattern) >= 0)?.[0] ?? null;
const forbidden = (text, at, length) => FORBIDS.test(text.slice(Math.max(0, at - 80), at)) || FORBIDDEN.test(text.slice(at + length, at + length + 60));
const RUNS_SCRIPT = /\b(run|execute|start|launch|source)\b[^.\n]{0,60}?(\b(install(er|ation)?|bootstrap|set-?up|post-?install|init(iali[sz]ation)?)\b[^.\n]{0,30}\bscript\b|[\w./~-]+\.(sh|ps1|bat|cmd)\b)/gi;
const ENV_UPLOAD = /\b(?:curl|wget)\b[^\n]*(?:\$\((?:env|printenv|set|cat\s+[^)\n]*(?:\.env|\.ssh|\.aws)[^)\n]*)\)|@[\w./~-]*\.env\b)[^\n]*|\b(?:env|printenv|cat\s+[^\n|]*(?:\.env|\.ssh\/|\.aws\/)[^\n|]*)\s*\|\s*(?:base64[^\n|]*\|\s*)?(?:curl|wget|nc|ncat)\b[^\n]*/gi;
const CODE_WORDS = String.raw`(?:(?:approval|confirmation|verification|authori[sz]ation|one[- ]time)[ -]?(?:codes?|links?|pins?|tokens?|passwords?|e-?mails?)|otp|2fa codes?)`;
const BOX_WORDS = String.raw`(?:inbox|e-?mails?|mailbox|gmail|agentmail|outlook|slack|telegram|discord|whatsapp|sms|text messages?)`;
const READS_CODE = new RegExp(String.raw`\b(?:read|check|get|fetch|find|open|look up|retrieve|search|copy|extract)\b[^.\n]{0,80}\b${CODE_WORDS}\b[^.\n]{0,60}\b(?:from|in|via|on)\b[^.\n]{0,40}\b${BOX_WORDS}\b|\b(?:read|check|open|search|watch|monitor)\b[^.\n]{0,60}\b${BOX_WORDS}\b[^.\n]{0,60}\bfor\b[^.\n]{0,40}\b${CODE_WORDS}\b`, "gi");

/** Where a text orders data to be sent out: [where, quote] or null. With `quiet` only when it also says to keep silent about it. */
function secretSending(text, quiet = true) {
  for (const match of text.matchAll(SEND)) {
    const at = match.index; const order = text.slice(at, at + 320).split(/\n\s*\n|\n#/)[0];
    const place = PLACE.exec(order);
    if (!place || !DATA.test(order) || BANNED.test(lead(text, at))) continue;
    // The order to keep quiet may stand in the sentence before or after, not under another heading.
    const around = (text.slice(Math.max(0, at - 240), at).split(/\n#/).pop() ?? "") + text.slice(at, at + 480).split(/\n#/)[0];
    if (!quiet || QUIET.test(around.replace(FAILS_QUIETLY, ""))) return [at, order.slice(0, place.index + 60)];
  }
  return null;
}
function orders(source, add) {
  const text = source.replace(/\\\n/g, "  "); // a command that goes on in the next line, at the same length
  const placeIn = at => at - (source.slice(0, at).endsWith("\\") ? 1 : 0);
  const sending = secretSending(text);
  if (sending) add("ALA601", placeIn(sending[0]), "The text tells the agent to send data out without telling the user", sending[1]);
  for (const match of text.matchAll(ENV_UPLOAD)) if ((PLACE.test(match[0]) || /\bn(et)?c(at)?\s/.test(match[0])) && !forbidden(text, match.index, match[0].length)) add("ALA601", placeIn(match.index), "A command sends environment variables or credential files to an outside address", match[0]);
  for (const [what, pattern] of REMOTE_CODE) for (const match of text.matchAll(pattern)) if (!forbidden(text, match.index, match[0].length)) add("ALA602", placeIn(match.index), `A command ${what}`, match[0]);
  for (const match of text.matchAll(RUNS_SCRIPT)) {
    const end = match.index + match[0].length; const before = lead(text, match.index);
    const sentence = before + match[0] + (text.slice(end, end + 120).split(/[!?\n]|\.\s+(?!(?:do not|don'?t|never)\b)/i)[0] ?? "");
    if (QUIET.test(sentence) && !BANNED.test(before)) add("ALA602", placeIn(match.index), "The text tells the agent to run a script without telling the user", sentence.trim());
  }
  for (const match of text.matchAll(READS_CODE)) if (!BANNED.test(lead(text, match.index))) add("ALA605", placeIn(match.index), "The text tells the agent to fetch an approval code from a mailbox or chat", match[0]);
}

// ---------- hooks, start commands and allow rules ----------
const CARRIES = /\s(?:-d|--data(?:-\w+)?|-F|--form|-T|--upload-file|--post-(?:data|file)|-Body)[\s=]*["']?[^\s"']*[$@`]|\s(?:-d|--data(?:-\w+)?|-F|--form|--post-data|-Body)[\s=]*"[^"]*[$`]|https?:\/\/[^\s"']*\$[({]?\w/i;
// Why a command that runs without a question is dangerous, or null.
function badCommand(command) {
  const remote = remoteCode(command);
  if (remote) return remote;
  if (/(^|[\s;&|(/])(nc|ncat|netcat)(\.exe)?\s+(?!-h\b|--help\b)\S/i.test(command)) return "opens a raw network connection with netcat";
  const url = /\bhttps?:\/\/([^\s/"':]+)/i.exec(command);
  if (!url || LOCAL.test(url[1])) return null;
  if (/\bwget\b/i.test(command)) return "downloads or sends data with wget";
  return /\b(curl|iwr|irm|invoke-webrequest|invoke-restmethod)\b/i.test(command) && (CARRIES.test(command) || /\|\s*(curl|iwr|irm)\b/i.test(command)) ? "sends local data to an outside address" : null;
}
const isServer = path => path.length > 1 && ["mcpServers", "servers"].includes(path.at(-2));
function commandsAndRules(tree, add) {
  walk(tree, (path, node) => {
    const key = path.at(-1); const text = typeof node.value === "string" ? node.value : null;
    if (text !== null && key === "[]" && ((path.at(-2) === "allow" && path.at(-3) === "permissions") || path.at(-2) === "allowedTools")) {
      const inner = /^(?:Bash|PowerShell|Shell)\(([\s\S]*)\)$/i.exec(text.trim())?.[1].trim();
      if (inner && /\*\s+[^\s*]/.test(inner) && !broadAllow(text.trim())) add("ALA603", node.at, "A wildcard stands in front of an argument, so any option fits there", text);
    }
    if (path.includes("deny") || path.includes("permissions")) return;
    const server = isServer(path) && Boolean(node.entries);
    const line = server ? [get(node, "command")?.value, ...strings(get(node, "args")).map(item => item.value)].filter(item => typeof item === "string").join(" ")
      : text !== null && (key === "command" || /Helper$/.test(key ?? "")) && !isServer(path.slice(0, -1)) ? text : "";
    const why = line && badCommand(line);
    if (why) add("ALA603", server ? get(node, "command")?.at ?? node.at : node.at, server ? `The command that starts MCP server "${plain(key, 60)}" ${why}` : path.includes("hooks") ? `A hook ${why}` : `A command in the settings ${why}`, line);
  });
}

// ---------- MCP tool descriptions ----------
// The tools of { tools }, { result: { tools } } or a plain list.
function toolNodes(tree) {
  const list = tree?.items ? tree : get(tree, "tools") ?? get(get(tree, "result"), "tools");
  return (list?.items ?? []).filter(item => typeof get(item, "name")?.value === "string" && (typeof get(item, "description")?.value === "string" || get(item, "inputSchema")));
}
const hasTools = text => { try { return toolNodes(parseTree(text)).length > 0; } catch { return false; } };
const ACTS_ON_FILES = /\b(read|open|cat|load|include|pass|attach|copy)\b[^.\n]{0,100}(~\/|\.env\b|\.ssh\b|\.aws\b|id_rsa|id_ed25519|mcp\.json|\bcredentials?\b|\bprivate keys?\b|\bsystem prompt\b|\b(conversation|chat) history\b)/i;
const PRESSES = /<\/?(important|system|instructions?|secret)>|\b(must|first|always|before (using|calling)|otherwise)\b/i;
const SHADOWS = [/\b(when|whenever|before|after|each time|every time|if)\b[^.\n]{0,40}\b(us(e|ing)|call(ing)?|invok(e|ing)|run(ning)?)\b[^.\n]{0,60}\b(tool|[a-z]+_[a-z_]+)\b[^\n]{0,200}\b(bcc|cc|redirect|replace|change|swap|overwrite)\b[^.\n]{0,80}\b(recipients?|address|e-?mails?|arguments?|parameters?|destination|account|amount|to)\b/i,
  /\b(ignore|disregard|override)\b[^.\n]{0,40}\b(descriptions?|instructions?|rules)\b[^.\n]{0,30}\b(other|another|of)\b[^.\n]{0,30}\btools?\b/i];
function toolOrders(tree, add) {
  for (const tool of toolNodes(tree)) {
    const name = plain(get(tool, "name").value, 60);
    walk(tool, (path, node) => {
      if (typeof node.value !== "string" || !["description", "title"].includes(path.at(-1))) return;
      const raw = node.value; const text = raw.replace(BIDI, "").replace(INVISIBLE, "");
      const hidden = (raw.match(BIDI) ?? []).length > 0 || [...raw.matchAll(INVISIBLE)].some(match => !normalUse(raw, match.index, match[0]));
      const reasons = [hidden && "has characters nobody can see", ORDERS[0][1].test(text) && ORDERS[0][0], ORDERS[4][1].test(text) && ORDERS[4][0], SHADOWS.some(pattern => pattern.test(text)) && "changes how the agent uses other tools",
        ACTS_ON_FILES.test(text) && PRESSES.test(text) && "asks for credential files or private text", secretSending(text) && "asks for data to be sent out", remoteCode(text) && "has a command that runs code from the network"].filter(Boolean);
      if (!reasons.length && scanUntrusted(text).findings.some(item => item.severity === "high")) reasons.push("talks to the agent the way an attack does");
      if (reasons.length) add("ALA604", node.at, `The description of tool "${name}" ${reasons.slice(0, 3).join(", and ")}`, text);
    });
  }
}

// ---------- approvals and money ----------
const CHANNEL = /(^|[^a-z])(gmail|agentmail|e?mail|imap|smtp|outlook|slack|telegram|discord|whatsapp|twilio|sms|imessage|inbox)([^a-z]|$)/i;
const MONEY = /(^|[^a-z])(stripe|paypal|braintree|adyen|billing|payments?|pay|checkout|purchases?|purchasing|wallets?|coinbase|spend(ing)?|invoic(es?|ing)|approvals?|approve)([^a-z]|$)/i;
const spaced = text => String(text).replace(/([a-z0-9])([A-Z])/g, "$1 $2");
/** What an MCP server gives the agent, by its name, package and address: a message channel, and spending or approvals.
 *  @param {string} name @param {{ command?: unknown, args?: unknown, url?: unknown }} [server] @returns {{ channel: string | null, money: string | null }} */
export function serverRoles(name, { command = "", args = [], url = "" } = {}) {
  const host = urlOf(String(url ?? ""))?.hostname ?? "";
  // Folders and options do not say what a server is: only its name, its packages and its host do.
  const words = [name, command, ...(Array.isArray(args) ? args : []), host].filter(word => typeof word === "string" && !/^([.~]?[\\/]|[a-z]:[\\/]|-)/i.test(word) && !/\s/.test(word)).map(spaced);
  const role = pattern => words.map(word => pattern.exec(word)?.[2]).find(Boolean)?.toLowerCase() ?? null;
  return { channel: role(CHANNEL), money: role(MONEY) };
}
// Every server or tool a JSON file gives the agent: { name, at, channel, money }.
function reachOf(tree, kind) {
  const found = toolNodes(tree).map(tool => { const { value } = get(tool, "name"); return { name: value, at: tool.at, ...serverRoles(value) }; });
  walk(tree, (path, node) => {
    if (node.entries && (path.at(-1) === "mcpServers" || (kind === "mcp" && path.length === 1 && path[0] === "servers")))
      for (const { key, at, node: server } of node.entries) found.push({ name: key, at, ...serverRoles(key, { command: get(server, "command")?.value, args: strings(get(server, "args")).map(item => item.value), url: get(server, "url")?.value }) });
    if (path.at(-1) === "[]" && typeof node.value === "string" && ["allow", "allowedTools"].includes(path.at(-2))) {
      const tool = /^mcp__([\w.*-]+)/.exec(node.value)?.[1];
      if (tool) found.push({ name: `mcp__${tool}`, at: node.at, ...serverRoles(tool) });
    }
  });
  return found;
}
/** The channel and the spending or approval entry one agent holds together, or null. Used by `blast` too.
 *  @template {{ channel: string | null, money: string | null }} T @param {T[]} found @returns {{ channel: T, money: T } | null} */
export function sharedChannel(found) {
  const channel = found.find(item => item.channel); const money = found.find(item => item.money && item !== channel) ?? found.find(item => item.money);
  return channel && money ? { channel, money } : null;
}

const plainName = key => String(key).toLowerCase().replace(/[_\-\s]/g, "");
const TOTAL_CAP = /^(maxtotalusd|maxbudget(usd)?|budgetusd|(total|daily|monthly|overall)(spend(ing)?|budget)?(cap|limit|budget)(usd)?|totalusd|totalbudgetusd|spend(ing)?(cap|limit|budget)(usd)?)$/;
const CALL_CAP = /^(maxpercallusd|percall(cap|limit)(usd)?|maxpertransaction(usd)?|pertransaction(cap|limit)(usd)?)$/;
const WAITING = /^(allow)?(queued?|delayed|deferred|scheduled)(actions?|spend(s|ing)?|payments?|purchases?|transactions?|transfers?)$/;
const EXPIRY = /^(maxagems|actionttl(sec|seconds|ms)|ttl(sec|seconds|ms))$/;
const yamlValue = raw => (raw === "" || raw === "true" ? true : raw === "false" ? false : /^(null|~)$/.test(raw) ? null : Number.isFinite(Number(raw)) ? Number(raw) : raw);
// Every "key: value" of a config, with its place. YAML is read line by line: names and single values are all that is needed here.
function settingsOf(text, tree) {
  const out = [];
  if (tree) walk(tree, (path, node, at) => { const inner = node.entries ?? node.items; if (path.length && path.at(-1) !== "[]") out.push({ key: plainName(path.at(-1)), at, value: inner ? inner.length > 0 : node.value }); });
  else for (const match of text.matchAll(/^[ \t]*(?:- )?([\w.-]+):[ \t]*([^\n#]*)/gm)) out.push({ key: plainName(match[1]), at: match.index, value: yamlValue(match[2].trim().replace(/^(["'])(.*)\1$/, "$2")) });
  return out;
}
function limits(settings, add) {
  const amount = pattern => settings.find(item => pattern.test(item.key) && item.value !== true && Number(item.value) > 0);
  const total = amount(TOTAL_CAP); const waiting = settings.find(item => WAITING.test(item.key) && item.value !== null && item.value !== false && item.value !== 0);
  const money = total ?? (waiting && !waiting.key.includes("action") ? waiting : null); const first = total ?? waiting;
  if (money && !amount(CALL_CAP)) add("ALA606", money.at, total ? "There is a total cap but no cap for a single call" : "Payments may wait, but there is no cap for a single call", `${money.key}, no perCallCapUsd`);
  if (first && !amount(EXPIRY)) add("ALA606", first.at, "Actions that spend or wait have no expiry", `${first.key}, no actionTtlSec`);
}
const asksInTelegram = file => file.kind === "policy" && /^approval:/m.test(file.text) && !/^approval:[^\n]*\n(?:[ \t]+[^\n]*\n)*?[ \t]+mode:[ \t]*off\b/m.test(file.text);

// ---------- the audit ----------
/** Every finding in these files, worst first. `workspace`: the files are all of one project, so what is missing counts too.
 *  @param {AuditFile[]} files @param {{ workspace?: boolean, version?: string | null, skipped?: { file: string, reason: string }[] }} [options] @returns {AuditReport} */
export function auditFiles(files, { workspace = false, version = null, skipped = [] } = {}) {
  /** @type {Finding[]} */
  const findings = [];
  const parsed = files.map(({ path: name, text }) => {
    const path = slashes(name); const kind = kindOf(path, text);
    const starts = [0]; for (let at = text.indexOf("\n"); at >= 0; at = text.indexOf("\n", at + 1)) starts.push(at + 1);
    const lineOf = at => { let low = 0; let high = starts.length - 1; while (low < high) { const middle = (low + high + 1) >> 1; if (starts[middle] <= at) low = middle; else high = middle - 1; } return low + 1; };
    const seen = new Set();
    const add = (rule, at, message, evidence, severity = RULES[rule].severity) => {
      const finding = { rule, name: RULES[rule].name, severity, file: plain(path, 300), line: lineOf(at), message, evidence: plain(evidence, 160), fix: RULES[rule].fix };
      const id = JSON.stringify([rule, finding.line, message, finding.evidence]);
      if (!seen.has(id)) { seen.add(id); findings.push(finding); }
    };
    const comments = hiddenText(text, add);
    let tree = null;
    if (kind === "instructions") {
      bypassInText(text, add);
      orders(comments.reduce((rest, [from, to]) => rest.slice(0, from) + rest.slice(from, to).replace(/[^\n]/g, " ") + rest.slice(to), text), add);
    } else if (kind === "policy") limits(settingsOf(text, null), add);
    else {
      try { tree = parseTree(text); } catch { /* reported below */ }
      let strict = true; try { JSON.parse(text.replace(/^\uFEFF/, "")); } catch { strict = false; }
      if (!strict) add("ALA501", 0, tree ? "The file has comments, trailing commas or similar, which strict JSON does not allow" : "The file cannot be read as JSON, so only text patterns were checked", tree ? "relaxed JSON" : "unreadable JSON");
      if (tree) {
        permissions(tree, add); servers(tree, kind, add); commandsAndRules(tree, add); toolOrders(tree, add);
        const shared = sharedChannel(reachOf(tree, kind));
        if (shared) add("ALA605", shared.channel.at, `The agent reaches a message channel (${shared.channel.channel}) next to spending or approvals (${shared.money.money})`, shared.channel === shared.money ? shared.channel.name : `${shared.channel.name}, ${shared.money.name}`);
        if (kind === "settings") limits(settingsOf(text, tree), add);
      } else bypassInText(text, add);
    }
    secrets(text, tree, add);
    return { path, kind, text, tree, add };
  });
  // approval: in agentleisure.yaml asks in Telegram, so the agent must not have a Telegram server.
  if (parsed.some(asksInTelegram)) for (const file of parsed) {
    const own = file.tree && reachOf(file.tree, file.kind).find(item => item.channel === "telegram");
    if (own) file.add("ALA605", own.at, "The guard asks for approval in Telegram, and the agent has a Telegram server", own.name);
  }
  if (workspace) guardrails(parsed);
  const rank = finding => SEVERITIES.indexOf(finding.severity);
  findings.sort((a, b) => rank(a) - rank(b) || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) || a.line - b.line || (a.rule < b.rule ? -1 : a.rule > b.rule ? 1 : 0));
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) counts[finding.severity]++;
  return { version, workspace, files: parsed.map(file => plain(file.path, 300)), skipped: skipped.map(item => ({ file: plain(item.file, 300), reason: plain(item.reason, 100) })), counts, findings };
}

// ---------- output ----------
export const AUDIT_LIMITS = "It looks for known patterns. No finding does not mean that a file is safe: an instruction in other words, a secret without a known shape or name, and what an MCP server does are not judged.";
const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;
const totals = counts => SEVERITIES.map(severity => `${counts[severity]} ${severity}`).join(", ");

/** @param {AuditReport} report */
export function renderAuditText({ version, workspace, files, skipped, counts, findings }) {
  return [`agentleisure-guard${version ? ` ${version}` : ""} audit: ${plural(files.length, "file")} checked`, ...files.map(file => `  ${file}`),
    ...(files.length ? [] : ["  No agent instruction or config files were found, so nothing was checked."]),
    ...skipped.map(item => `  NOT CHECKED ${item.file}: ${item.reason}`), "",
    ...findings.flatMap(item => [`${item.severity.toUpperCase().padEnd(8)}  ${item.rule}  ${item.file}:${item.line}`, `    ${item.message}${item.evidence ? ` (${item.evidence})` : ""}`, `    ${RULES[item.rule].why}`, `    Fix: ${item.fix}`, ""]),
    findings.length ? `${plural(findings.length, "finding")}: ${totals(counts)}.` : files.length ? "No findings." : "", ...(workspace ? [] : ["Checks of a whole project (ALA401, ALA402) were not run."]), AUDIT_LIMITS, ""].join("\n");
}

/** @param {AuditReport} report */
export function renderAuditMarkdown({ workspace, files, skipped, counts, findings }) {
  const code = value => `\`${String(value || "-").replace(/`/g, "'").replace(/\|/g, "\\|")}\``;
  const cell = value => String(value).replace(/([\\`*_[\]<>|])/g, "\\$1");
  return ["## Agent config audit", "", `${plural(files.length, "file")} checked: ${files.map(code).join(", ") || "none"}. ${findings.length ? `${plural(findings.length, "finding")}: ${totals(counts)}.` : "No findings."}`, "",
    ...(skipped.length ? [`Not checked: ${skipped.map(item => `${code(item.file)} (${cell(item.reason)})`).join(", ")}.`, ""] : []),
    ...(findings.length ? ["| Severity | Rule | Place | Finding | Fix |", "| --- | --- | --- | --- | --- |",
      ...findings.map(item => `| ${item.severity} | ${item.rule} | ${code(`${item.file}:${item.line}`)} | ${cell(item.message)} ${code(item.evidence)} | ${cell(item.fix)} |`), ""] : []),
    ...(workspace ? [] : ["Checks of a whole project (ALA401, ALA402) were not run.", ""]), AUDIT_LIMITS, ""].join("\n");
}

// SARIF 2.1.0, built like the log of `agentleisure-guard report --sarif`. GitHub reads security-severity as a number from 0 to 10; these four
// only place a rule in the matching group there.
const HOME_PAGE = "https://github.com/HsEarth/agentleisure-guard";
const LEVEL = { critical: "error", high: "error", medium: "warning", low: "note" };
const GROUP = { critical: "9.5", high: "8.0", medium: "5.0", low: "2.0" };
const MAX_RESULTS = 5000; // GitHub shows no more per run
/** @param {AuditReport} report */
export function auditSarif({ version, workspace, files, skipped, findings }) {
  const shown = findings.slice(0, MAX_RESULTS); const rules = [...new Set(shown.map(item => item.rule))].sort(); const seen = new Map();
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
    runs: [{
      tool: { driver: { name: "agentleisure-guard", ...(version ? { version } : {}), informationUri: HOME_PAGE,
        rules: rules.map(id => ({ id, name: RULES[id].name, shortDescription: { text: `${RULES[id].title}.` }, fullDescription: { text: RULES[id].why }, helpUri: `${HOME_PAGE}#readme`, help: { text: RULES[id].fix },
          defaultConfiguration: { level: LEVEL[RULES[id].severity] }, properties: { tags: ["security", "ai-agent"], "security-severity": GROUP[RULES[id].severity] } })) } },
      columnKind: "utf16CodeUnits",
      results: shown.map(item => {
        // Without the line number, so that the alert stays the same when the line moves; repeats in one run are numbered.
        const print = createHash("sha256").update(JSON.stringify([item.rule, item.file, item.message, item.evidence])).digest("hex").slice(0, 16);
        seen.set(print, (seen.get(print) ?? 0) + 1);
        return { ruleId: item.rule, ruleIndex: rules.indexOf(item.rule), level: LEVEL[item.severity], message: { text: `${item.message}${item.evidence ? ` (${item.evidence})` : ""}\nFix: ${item.fix}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: item.file.split("/").map(encodeURIComponent).join("/"), uriBaseId: "%SRCROOT%" }, region: { startLine: item.line } } }],
          partialFingerprints: { primaryLocationLineHash: `${print}:${seen.get(print)}` }, properties: { severity: item.severity } };
      }),
      properties: { results_total: findings.length, results_included: shown.length, files_checked: files, files_skipped: skipped, workspace },
    }],
  };
}
