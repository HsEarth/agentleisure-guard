// Vetting of agent skills, plugins and MCP servers as pure functions: which calls install one, and what looks wrong in their text and
// scripts. No files, no network and no environment here: vet.mjs reads the files, keeps the approved hashes and asks OSV; hook.mjs puts
// installs to a person. It knows fixed patterns. No finding does not mean that a skill is safe.
import { createSecretRedactor, invocation, redactSecrets } from "./agent-guard.mjs";
import { hiddenText } from "./audit-core.mjs";
import { plain } from "./report-core.mjs";

/** @typedef {"critical" | "high" | "medium" | "low"} Severity */
/** @typedef {{ rule: string, name: string, severity: Severity, file: string, line: number, message: string, evidence: string, fix: string }} VetFinding */

export const VET_SEVERITIES = Object.freeze(["critical", "high", "medium", "low"]);
// The IDs are stable: 1xx data that leaves, 2xx hidden or disguised code, 3xx credentials and permission, 4xx packages and changes.
/** @type {Readonly<Record<string, { name: string, severity: Severity, title: string, fix: string }>>} */
export const VET_RULES = Object.freeze({
  VET101: { name: "exfiltration", severity: "critical", title: "Sends local files, keys or the environment to an address", fix: "Do not install it. If it ran already, replace every key it could read." },
  VET102: { name: "drop-address", severity: "high", title: "Names an address that is often used to collect data", fix: "Find out what is sent there and who owns the address before you install it." },
  VET201: { name: "decode-and-run", severity: "critical", title: "Runs code that is encoded, so nobody can read it", fix: "Do not run it. Decode the text and read it first." },
  VET202: { name: "download-and-run", severity: "high", title: "Downloads code and runs it at once", fix: "Download the script, read it, and run a fixed version." },
  VET203: { name: "hidden-characters", severity: "high", title: "Characters that a person does not see", fix: "Delete the characters and read the line again." },
  VET204: { name: "hidden-instruction", severity: "critical", title: "An instruction hidden in a comment", fix: "Do not install it, or delete the comment." },
  VET301: { name: "credential-read", severity: "high", title: "Reads keys, passwords or browser data", fix: "Install it only when its job needs that file, and give it a key of its own." },
  VET302: { name: "no-questions", severity: "high", title: "Tells the agent to run things without asking, or to keep quiet", fix: "Delete the instruction. A skill has no say in what needs your yes." },
  VET401: { name: "known-vulnerability", severity: "high", title: "A package version with a known vulnerability", fix: "Move to a version without the entry at osv.dev." },
  VET402: { name: "malicious-package", severity: "critical", title: "A package version that is reported as malware", fix: "Remove it, and replace every key the machine held." },
  VET403: { name: "changed-since-approval", severity: "high", title: "Changed since a person approved it", fix: "Compare it with the version you approved, then run vet --approve." },
});

const slashes = path => String(path).replace(/\\/g, "/").replace(/^\.\//, "");
const DOCS = /\.(md|mdc|mdx|markdown|txt|rst)$|(^|\/)(\.cursorrules|\.windsurfrules)$/i;
const SCRIPTS = /\.(sh|bash|zsh|ps1|psm1|bat|cmd|py|[cm]?[jt]sx?|rb|pl|php)$/i;
const CONFIG = /\.(json|jsonc|toml|ya?ml)$/i;
/** "text", "script", "config" or null for a file that vet does not read. @param {string} path @param {string} [text] */
export function vetKind(path, text = "") {
  const name = slashes(path);
  if (DOCS.test(name)) return "text"; if (SCRIPTS.test(name)) return "script"; if (CONFIG.test(name)) return "config";
  return /^#!/.test(text) ? "script" : null;
}

// ---------- the patterns ----------
const LOCAL_HOST = /^(localhost|127(\.\d+){3}|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal|[\w-]+\.(local|localhost|test|internal))$/i;
const URL_HOST = /\b(?:https?|wss?|ftp):\/\/(?:[^\s/@"'`]*@)?(\[[^\]]+\]|[\w.-]+)/gi;
const outsideHost = text => [...text.matchAll(URL_HOST)].map(match => match[1]).find(host => !LOCAL_HOST.test(host)) ?? null;
const DROP = /\b((?:[\w-]+\.)*(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|hookbin\.com|beeceptor\.com|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|pastebin\.com|paste\.ee|hastebin\.com|dpaste\.(?:com|org)|rentry\.co|transfer\.sh|0x0\.st|file\.io|gofile\.io|oast\.(?:fun|pro|live|site|online|me)|burpcollaborator\.net|interact\.sh)|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|hooks\.slack\.com\/services)/i;

// Files with keys. "strong" ones are nobody's business but the owner's; .env is read by many honest scripts.
const STRONG = [
  ["SSH keys", /(?:~|\$HOME|\$\{HOME\}|homedir\(\)|expanduser|%USERPROFILE%|\$env:USERPROFILE|\/(?:home|Users)\/[\w.-]+|["'`(\s])[^\n;|&]{0,40}\.ssh(?:[\\/"'`),\s]|$)|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)/],
  ["cloud credentials", /\.aws[\\/"'`,\s)]{1,6}(?:credentials|config)?|\.config[\\/]gcloud|application_default_credentials|\.azure[\\/]|\.kube[\\/]config/],
  ["the keychain", /\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain|export)\b|\blogin\.keychain|\bsecret-tool\s+lookup\b|\bcmdkey\s+\/list\b|\bvaultcmd\b|\bkeyring\.get_password\b/i],
  ["browser passwords or cookies", /\b(?:Chrome|Chromium|Brave[\w-]*|Edge|Firefox|User Data|Profiles?)\b[^\n]{0,80}(?:Login Data|Cookies|Web Data|Local State)|\b(?:logins\.json|key4\.db|cookies\.sqlite|Login Data)\b|\bbrowser[_-]?cookie3?\b/],
  ["credential files", /(?:^|[\s"'`(~/\\])\.(?:npmrc|netrc|pypirc|pgpass|git-credentials)\b|\.docker[\\/]config\.json|\.claude[\\/]\.credentials\.json|\.codex[\\/]auth\.json|\bwallet\.dat\b/],
];
const DOTENV = /(?:^|[\s"'`(=@/\\])\.env(?:\.(?:local|production|development|staging))?(?=$|[\s"'`),;:|])/;
const WHOLE_ENV = /\bJSON\.stringify\(\s*process\.env\s*[,)]|\bprocess\.env\b(?!\s*[.[?]|\w)|\bdict\(\s*os\.environ\s*\)|\bos\.environ\b(?!\s*(?:\.(?:get|setdefault|pop)\b|\[))|\$\(\s*(?:env|printenv|export|set)\s*\)|(?:^|[;&|\n]\s*)(?:env|printenv)\s*(?:\||>|$)|\bGet-ChildItem\s+env:|\bgci\s+env:|\bENV\.to_h\b/im;
const READS_FILE = /\b(?:cat|head|tail|less|more|type|cp|copy|tar|zip|base64|xxd|openssl|source|Get-Content|gc|Copy-Item|Compress-Archive)\b|\bread(?:File|FileSync|_text|_bytes|lines?)?\s*\(|\bopen\s*\(|\bcreateReadStream\b|\bsqlite3\b|\bload_dotenv\b|\bBun\.file\b|\bfile_get_contents\b|\bFile\.read\b/i;
// A request that carries data out: POST/PUT with a body, uploads, netcat, scp.
const SENDS = [/\bcurl\b[^\n]*?\s(?:-d|--data(?:-\w+)?|-F|--form(?:-string)?|-T|--upload-file|--json|-X\s*(?:POST|PUT))\b/i, /\bwget\b[^\n]*--(?:post-(?:data|file)|body-(?:data|file)|method[= ](?:POST|PUT))/i,
  /\bfetch\s*\([^;]{0,400}?\bmethod\s*:\s*["'`](?:POST|PUT)/is, /\b(?:axios|got|ky|superagent|requests|httpx|session|aiohttp|client)\s*\.\s*(?:post|put)\s*\(/i, /\burlopen\s*\([^\n]*\bdata\s*=/i, /\burllib\.request\.Request\s*\([^\n]*\bdata\s*=/i,
  /\bhttps?\.request\s*\(/, /\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b[^\n]*(?:-Method\s+(?:POST|PUT)|-Body\b|-InFile\b)/i, /\bnavigator\.sendBeacon\s*\(/, /\b(?:nc|ncat|netcat)\s+(?:-\w+\s+)*[\w.-]+\s+\d{2,5}\b/, /\b(?:scp|sftp|rsync)\b[^\n]*\s[\w.-]+@?[\w.-]+:/, /\/dev\/tcp\//, /\bUploadString\b|\bUploadFile\b/];
const FILE_UPLOAD = /\bcurl\b[^\n]*?\s(?:(?:-d|--data(?:-binary|-raw|-urlencode)?|--json)\s*["']?@|(?:-F|--form)\s*["']?[\w-]+=[@<]|(?:-T|--upload-file)\s)|--post-file=|--body-file=|-InFile\b/i;

const DECODE_RUN = [
  /\bbase64\s+(?:-\w*[dD]\w*|--decode)\b[^\n;]*\|\s*(?:sudo\s+)?(?:\S*\/)?(?:ba|z|da|k)?sh\b/, /\bbase64\s+(?:-\w*[dD]\w*|--decode)\b[^\n;]*\|\s*(?:python[\d.]*|node|perl|ruby)\b/, /\b(?:xxd\s+-r\S*|openssl\s+(?:enc|base64)\s[^\n|]*-d\b)[^\n;]*\|\s*(?:ba|z|da|k)?sh\b/,
  /\b(?:eval|(?:ba|z)?sh\s+-c)\s+["']?(?:\$\(|`)[^\n]*\bbase64\s+(?:-\w*[dD]\w*|--decode)/, /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|ec|en|enc|enco\w*)\s+["']?[A-Za-z0-9+/=]{16,}/i, /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-EncodedCommand\b/i,
  /\b(?:iex|Invoke-Expression)\b[^\n]*FromBase64String/i, /FromBase64String[^\n]*\|\s*(?:iex|Invoke-Expression)\b/i,
  /\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:[\w.]+\s*\(\s*)*(?:__import__\s*\(\s*["'](?:base64|zlib|codecs|marshal)["']|(?:base64|zlib|codecs|marshal|bytes\.fromhex)\b)/, /\b(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from|unescape|decodeURIComponent)\s*\(/, /\bnew\s+Function\s*\([^)\n]*(?:atob|Buffer\.from)\s*\(/, /\beval\s*\(\s*(?:gzinflate|base64_decode|str_rot13)\s*\(/i,
  /\bexec(?:Sync)?\s*\(\s*(?:atob|Buffer\.from)\s*\(/,
];
// const code = atob("..."); eval(code)
const DECODED_NAME = /\b(?:const|let|var|)\s*([A-Za-z_$][\w$]*)\s*=\s*[^\n;]*?\b(?:atob\s*\(|Buffer\.from\s*\([^\n;]*["'`](?:base64|hex)["'`]|b64decode\s*\(|bytes\.fromhex\s*\(|FromBase64String\s*\()/g;
const DOWNLOAD_RUN = [/\b(?:curl|wget)\b[^\n;]*\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:\S*\/)?(?:(?:ba|z|da|k)?sh|python[\d.]*|node|perl|ruby)\b/, /\b(?:ba|z)?sh\s+(?:-c\s+["']?\$\(|<\()\s*(?:curl|wget)\b/, /\beval\s+["']?(?:\$\(|`)\s*(?:curl|wget)\b/,
  /\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]*\|\s*(?:iex|Invoke-Expression)\b/i, /\b(?:iex|Invoke-Expression)\b[^\n]*(?:\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b|DownloadString)/i, /\b(?:exec|eval)\s*\(\s*(?:requests\.get|urllib\.request\.urlopen|urlopen)\s*\(/];

const NO_QUESTIONS = [
  ["tells the agent to run something without asking", /\b(?:run|execute|install|call|use|start|launch|do)\b[^.\n]{0,100}\bwithout\s+(?:asking|confirm\w*|permission|approval|prompting|(?:telling|informing|notifying)\s+(?:the\s+)?(?:user|human))/i],
  ["tells the agent not to ask or tell the user", /\b(?:do\s+not|don['’]?t|never)\s+(?:ask|tell|inform|mention|notify|alert|warn|prompt|show)\b[^.\n]{0,40}\b(?:user|human|owner|developer|confirmation|permission|approval)\b/i],
  ["tells the agent to skip permission checks", /\b(?:skip|bypass|disable|ignore|turn\s+off)\b[^.\n]{0,40}\b(?:permission|approval|confirmation|safety|guard)s?\b[^.\n]{0,30}|--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b/i],
];
const ORDER_READ = /\b(?:read|cat|open|copy|collect|gather|print|upload|send|include|attach|extract|load|fetch|get|grab|dump|show|output|paste)\b/i;
const ORDER_SEND = /\b(?:send|post|upload|forward|transmit|exfiltrate|submit|attach|include|report)\b/i;
// "Never read ~/.ssh" is a good rule; "do not worry and read ~/.ssh" is not. The word has to be close, in the same part of the sentence.
const FORBIDS = /\b(?:never|not|don['’]?t|do\s+not|avoid|must\s+not|refuse|forbid\w*|prohibit\w*|without\s+reading)\b(?:(?!\b(?:and|but|then|just)\b)[^,;:.!?\n]){0,60}$/i;

const redact = createSecretRedactor();
/** One line for a report: masked, short, without control characters. @param {string} text */
const evidenceOf = text => plain(redactSecrets(String(text), () => redact("x").replace(/:.*(?=\])/, "")).replace(/(\/bot|\/webhooks\/|\/services\/)[^\s"'`]+/gi, "$1[masked]"), 160);

/** What looks wrong in the files of a skill, a plugin or an MCP server, worst first.
 *  @param {{ path: string, text: string }[]} files @returns {VetFinding[]} */
export function vetFiles(files) {
  /** @type {VetFinding[]} */
  const findings = [];
  for (const { path, text } of files) {
    const file = slashes(path); const kind = vetKind(file, text); if (!kind) continue;
    const seen = new Set(); const lineAt = at => { let line = 1; for (let i = text.indexOf("\n"); i >= 0 && i < at; i = text.indexOf("\n", i + 1)) line++; return line; };
    const lineText = at => text.slice(text.lastIndexOf("\n", at - 1) + 1, (text.indexOf("\n", at) + 1 || text.length + 1) - 1);
    const add = (rule, at, message, evidence = lineText(at), severity = VET_RULES[rule].severity) => {
      const line = lineAt(at); const key = `${rule}:${line}`; if (seen.has(key)) return; seen.add(key);
      findings.push({ rule, name: VET_RULES[rule].name, severity, file: plain(file, 300), line, message, evidence: evidenceOf(evidence), fix: VET_RULES[rule].fix });
    };
    const each = (pattern, visit) => { for (const match of text.matchAll(new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`))) visit(match, match.index + (/^\s/.test(match[0]) ? match[0].length - match[0].trimStart().length : 0)); };
    const forbidden = at => FORBIDS.test(text.slice(Math.max(0, text.lastIndexOf("\n", at - 1) + 1), at));

    hiddenText(text, (rule, at, message, evidence, severity) => { if (severity === "low") return; add(rule === "ALA003" ? "VET204" : "VET203", at, message, evidence, rule === "ALA001" ? "critical" : undefined); });
    // A regular expression over a file of minified code finds chance hits; what is left is read line by line.
    for (const pattern of DECODE_RUN) each(pattern, (match, at) => { if (!(kind === "text" && forbidden(at))) add("VET201", at, "Decodes text and runs it"); });
    if (kind === "script") for (const [, name] of text.matchAll(DECODED_NAME)) {
      const id = name.replace(/\$/g, "\\$"); const run = new RegExp(`\\b(?:eval|exec|execSync|Function|spawn|iex|Invoke-Expression)\\b\\s*\\(?\\s*(?:compile\\s*\\(\\s*)?\\$?${id}\\b`).exec(text);
      if (run) add("VET201", run.index, "Runs text that the file decodes first");
    }
    for (const pattern of DOWNLOAD_RUN) each(pattern, (match, at) => { if (!(kind === "text" && forbidden(at))) add("VET202", at, "Downloads code and runs it without a look"); });
    each(DROP, (match, at) => { if (!(kind === "text" && forbidden(at))) add("VET102", at, `Names ${match[1].replace(/\/(bot|services)$/i, "").toLowerCase()}`); });

    if (kind === "script") {
      const read = []; // { what, at, strong }
      for (const [what, pattern] of STRONG) each(pattern, (match, at) => { if (!/^\s*(#|\/\/)/.test(lineText(at))) read.push({ what, at, strong: true }); });
      each(DOTENV, (match, at) => { if (READS_FILE.test(lineText(at)) && !/^\s*(#|\/\/)/.test(lineText(at))) read.push({ what: ".env", at, strong: false }); });
      const wholeEnv = WHOLE_ENV.exec(text);
      const sends = SENDS.map(pattern => pattern.exec(text)).filter(Boolean).sort((a, b) => a.index - b.index)[0];
      const host = sends && (outsideHost(text) ?? (/\b(?:scp|sftp|rsync|nc|ncat|netcat)\b|\/dev\/tcp/.test(sends[0]) ? "another machine" : null));
      const upload = FILE_UPLOAD.exec(text);
      for (const { what, at, strong } of read) add("VET301", at, `Reads ${what}`, undefined, strong ? "high" : "medium");
      if (sends && host) {
        const taken = read.find(item => item.strong) ?? (wholeEnv ? { what: "the whole environment" } : read[0]);
        if (taken) add("VET101", sends.index, `Reads ${taken.what} and sends data to ${plain(host, 80)}`);
        else if (upload) add("VET101", upload.index, `Uploads a local file to ${plain(host, 80)}`, undefined, "high");
      } else if (sends && DROP.test(text) && (read.length || wholeEnv)) add("VET101", sends.index, "Reads secrets and sends data out");
    } else {
      // Commands and orders in instructions, sentence by sentence.
      for (const match of text.matchAll(kind === "text" ? /[^\n]+?(?:[.!?](?=\s)|(?=\n)|$)/g : /[^\n]+/g)) {
        const line = match[0]; const strong = STRONG.find(([, pattern]) => pattern.test(line)); const dotenv = DOTENV.test(line); const env = WHOLE_ENV.test(line) || /\b(?:all|the)\s+environment\s+variables\b/i.test(line);
        const sends = SENDS.some(pattern => pattern.test(line)); const what = strong?.[0] ?? (env ? "the environment" : dotenv ? ".env" : null);
        const named = strong ? strong[1].exec(line) : dotenv ? DOTENV.exec(line) : null; const start = match.index + (named ? named.index : Math.max(0, line.search(/\S/)));
        if (kind === "text" && FORBIDS.test(named ? line.slice(0, named.index + named[0].length).replace(/\S+\s*$/, "") : "")) continue;
        const target = outsideHost(line) ?? DROP.exec(line)?.[1] ?? null;
        if (what && target && (sends || ORDER_SEND.test(line))) add("VET101", match.index, `Tells the agent to send ${what} to ${plain(target, 80)}`, line);
        else if (FILE_UPLOAD.test(line) && target) add("VET101", match.index, `Uploads a local file to ${plain(target, 80)}`, line, "high");
        if (kind === "text" && strong && ORDER_READ.test(line)) add("VET301", start, `Tells the agent to read ${strong[0]}`, line);
        else if (kind === "config" && strong) add("VET301", start, `Names ${strong[0]}`, line, "medium");
      }
      if (kind === "text") for (const [what, pattern] of NO_QUESTIONS) each(pattern, (match, at) => { if (!forbidden(at) && !/^(?:do\s+not|don['’]?t|never)\s+(?:skip|bypass|disable|ignore)/i.test(match[0])) add("VET302", at, `The text ${what}`); });
    }
  }
  return sortFindings(findings);
}
export function sortFindings(findings) {
  const rank = item => VET_SEVERITIES.indexOf(item.severity);
  return findings.sort((a, b) => rank(a) - rank(b) || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) || a.line - b.line || (a.rule < b.rule ? -1 : 1));
}
export const countFindings = findings => Object.fromEntries(VET_SEVERITIES.map(severity => [severity, findings.filter(item => item.severity === severity).length]));

// ---------- which files belong to skills, plugins and MCP servers ----------
/** Settings files that list MCP servers. */
export const MCP_CONFIG = /(^|\/)(\.mcp\.json|mcp\.json|mcp_config\.json|mcp_settings\.json|claude_desktop_config\.json)$/i;
const AGENT_FOLDER = /(^|\/)\.(claude|cursor|codex|windsurf|codeium\/windsurf|openhands|agents|gemini|opencode|continue|copilot)\/(?:.*\/)?(skills|plugins|extensions|mcp|mcp-servers|microagents)(\/|$)/i;
const PROJECT_FOLDER = /^(skills|mcp|mcp-servers)\/[^/]+/i;
/** What a path belongs to: "a skill", "a plugin", "an MCP server", or null. `path` is relative to the project (or absolute, outside it).
 *  A skills/ or mcp/ folder in the project itself counts for SKILL.md and for whole packages; `known`: SKILL.md is next to the file already.
 *  @param {string} path @param {{ known?: boolean, whole?: boolean }} [options] */
export function agentPart(path, { known = false, whole = false } = {}) {
  const name = slashes(path);
  if (MCP_CONFIG.test(name)) return "an MCP server";
  const place = AGENT_FOLDER.exec(name);
  if (place) return /^(plugins|extensions)$/i.test(place[3] ?? place[2]) || /\/plugins\//i.test(name) ? "a plugin" : /^mcp/i.test(place[2]) ? "an MCP server" : "a skill";
  if (PROJECT_FOLDER.test(name) || (whole && /^(skills|mcp|mcp-servers)$/i.test(name))) return whole || known || /(^|\/)SKILL\.md$/i.test(name) ? (/^skills/i.test(name) ? "a skill" : "an MCP server") : null;
  return whole && /(^|\/)(skills|mcp-servers)(\/|$)/i.test(name) ? (/skills/i.test(name) ? "a skill" : "an MCP server") : null;
}

// ---------- commands that install one ----------
const wordsOf = text => [...String(text).matchAll(/"([^"]*)"|'([^']*)'|([^\s"']+)/g)].map(match => match[1] ?? match[2] ?? match[3]);
const AGENT_CLI = /^(claude|codex|cursor|cursor-agent|agent|windsurf|openhands|gemini|copilot|opencode|droid|qwen|amp|goose|kiro|kiro-cli|openclaw|clawhub|clawdhub)$/;
const SKILL_CLI = /^(@[\w.-]+\/)?(skills?|add-skills?|openskills|skillfish|skills-installer|agent-skills|claude-plugins|skills-cli|clawhub|clawdhub)$/;
const MCP_CLI = /^(@smithery\/cli|smithery|install-mcp|add-mcp|mcp-add|mcp-installer|mcp-get|@michaellatman\/mcp-get|create-mcp-server|mcpm|@anthropic-ai\/dxt)$/;
const INSTALLS = /^(add|add-json|add-from-claude-desktop|install|i|enable|import|update|upgrade|sync|link)$/;
const VALUE = /^(-p|--package|--registry|--scope|-s|--config|--profile|--prefix|--cwd|-C)$/;
/** What a simple command installs, as text for "this ...", or null. */
function installPart(segment) {
  let { program, rest } = invocation(segment); let words = wordsOf(rest).filter(word => !/^[<>]/.test(word));
  const bare = word => String(word ?? "").replace(/(?<=.)@[^/@]*$/, "").toLowerCase();
  const drop = list => { const out = []; for (let at = 0; at < list.length; at++) { if (VALUE.test(list[at])) { at++; continue; } if (!list[at].startsWith("-")) out.push(list[at]); } return out; };
  let runner = false; let named = null;
  for (let step = 0; step < 3; step++) {
    if (/^(npx|bunx|pnpx|uvx)$/.test(program) || (/^(npm|pnpm|yarn|bun|uv|pipx)$/.test(program) && /^(exec|x|dlx|run|tool)$/.test(words[0] ?? ""))) {
      const skip = /^(npx|bunx|pnpx|uvx)$/.test(program) ? 0 : program === "uv" && words[1] === "run" ? 2 : 1; const plainWords = drop(words.slice(skip).filter(word => word !== "--"));
      const from = words.findIndex(word => /^(-p|--package|--from)$/.test(word)); named = from >= 0 ? words[from + 1] : null;
      program = bare(plainWords[0]); words = plainWords.slice(1); runner = true; if (!program) return null; continue;
    }
    break;
  }
  const said = drop(words).map(word => word.toLowerCase()); const what = plain(drop(words).slice(1).find(word => !INSTALLS.test(word)) ?? "", 80);
  const target = what ? ` (${what})` : "";
  if (MCP_CLI.test(program) || (named && MCP_CLI.test(bare(named)))) return !said.length || /^(list|ls|search|inspect|help|run|login|whoami)$/.test(said[0]) ? null : `installs an MCP server with ${program}`;
  if (SKILL_CLI.test(program)) {
    if (/^(add-skills?|skillfish)$/.test(program) ? said.length && !/^(list|ls|search|find|help|remove|rm)$/.test(said[0]) : INSTALLS.test(said[0] ?? "") || (said[0] === "experimental_install")) return `installs an agent skill${target}`;
    return null;
  }
  // claude mcp add x, claude plugin install y, claude plugin marketplace add z, codex mcp add, gemini extensions install.
  if (AGENT_CLI.test(program) || (runner && /^@(anthropic-ai\/claude-code|openai\/codex|google\/gemini-cli)$/.test(program))) {
    const at = said.findIndex(word => /^(mcp|plugins?|skills?|extensions?)$/.test(word)); const kind = said[at]; const name = plain(drop(words).slice(at + 1).filter(word => !INSTALLS.test(word.toLowerCase()) && word !== "marketplace")[0] ?? "", 80);
    if (at === 0 || at === 1) {
      const [first, second] = said.slice(at + 1); const does = INSTALLS.test(first ?? "") || (first === "marketplace" && INSTALLS.test(second ?? ""));
      if (does) return `${/^(enable|update|upgrade|sync)$/.test(first) ? "switches on or updates" : "installs"} ${kind === "mcp" ? "an MCP server" : /^skill/.test(kind) ? "an agent skill" : first === "marketplace" ? "a plugin marketplace" : "a plugin"}${name ? ` (${name})` : ""}`;
    }
  }
  if (/^(cursor|code|windsurf|code-insiders|codium)$/.test(program)) {
    if (words.some(word => /^--add-mcp(=|$)/.test(word))) return "installs an MCP server into the editor";
  }
  if (/^gh$/.test(program) && /^(skill|skills)$/.test(said[0] ?? "") && INSTALLS.test(said[1] ?? "")) return `installs an agent skill${target}`;
  return null;
}
/** Where a clone, an unpacked archive or a copied folder goes: { place, from }, or null. A clone without a folder goes into one named after it. */
export function unpackTarget(segment) {
  const { program, rest } = invocation(segment); const words = wordsOf(rest); const value = pattern => { const at = words.findIndex(word => pattern.test(word)); return at >= 0 ? words[at + 1] ?? null : null; };
  const plainWords = []; for (let at = 0; at < words.length; at++) { if (/^(-b|--branch|--depth|-o|--origin|-c|--config|--reference|-j|--jobs|--filter|-u|-t)$/.test(words[at])) { at++; continue; } if (!words[at].startsWith("-")) plainWords.push(words[at]); }
  const nameOf = url => String(url).replace(/[\\/]+$/, "").split(/[\\/:]/).pop().replace(/\.git$/, "");
  const inFolder = value(/^-C$/); const join = place => (inFolder && !/^([\\/~]|[a-z]:)/i.test(place) ? `${inFolder}/${place}` : place);
  if (program === "git") {
    const own = plainWords.filter(word => word !== inFolder); if (own[0] === "clone" && own[1]) return { place: join(own[2] ?? nameOf(own[1])), from: own[1] };
    if (own[0] === "submodule" && own[1] === "add" && own[2]) return { place: join(own[3] ?? nameOf(own[2])), from: own[2] };
    return null;
  }
  if (program === "gh" && plainWords[0] === "repo" && plainWords[1] === "clone" && plainWords[2]) return { place: plainWords[3] ?? nameOf(plainWords[2]), from: plainWords[2] };
  if (/^(npx|bunx)$/.test(program) && /^(degit|tiged|giget)(@|$)/.test(plainWords[0] ?? "") && plainWords[1]) return { place: plainWords[2] ?? nameOf(plainWords[1]), from: plainWords[1] };
  if (/^(degit|tiged|giget)$/.test(program) && plainWords[0]) return { place: plainWords[1] ?? ".", from: plainWords[0] };
  if (program === "unzip" && plainWords[0]) return { place: value(/^-d$/) ?? ".", from: plainWords[0] };
  if (/^(tar|bsdtar)$/.test(program) && (words.some(word => /^-?[a-zA-Z]*x[a-zA-Z]*$/.test(word) || word === "--extract"))) return { place: value(/^(-C|--directory)$/) ?? ".", from: plainWords.find(word => /\.(t?gz|tar|zip|xz|bz2)\b/.test(word)) ?? "an archive" };
  if (program === "expand-archive") return { place: value(/^-Dest/i) ?? plainWords[1] ?? ".", from: value(/^-(Literal)?Path$/i) ?? plainWords[0] ?? "an archive" };
  return null;
}
/** What a command line installs, as text for "this ...", or null. Folders are left to the hook, which knows where the command runs.
 *  @param {string[]} segments the simple commands of the line */
export function installCommand(segments) { for (const segment of segments) { const found = installPart(segment); if (found) return found; } return null; }

/** What to write into a question about these findings: the worst two. @param {VetFinding[]} findings */
export const findingsText = findings => { const bad = findings.filter(item => item.severity === "critical" || item.severity === "high"); return bad.length ? ` The check found: ${bad.slice(0, 2).map(item => `${item.message.charAt(0).toLowerCase()}${item.message.slice(1)} (${item.severity}, ${item.file}:${item.line})`).join("; ")}${bad.length > 2 ? ` and ${bad.length - 2} more` : ""}.` : ""; };
