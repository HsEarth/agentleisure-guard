// Proof of Done as pure functions: what an agent says it did, and the diff, in; contradictions, verdict and a digest out. No files, no
// network, no environment. `agentleisure-guard proof` (proof.mjs) prints it, and agentleisure.com/safety/proof runs this same file in the
// browser. It compares text with text: it cannot tell whether the change is right, and it never repeats a secret it found.
import { isCredentialFile, secretTokens } from "./agent-guard.mjs";
import { FINISHED } from "./claims.mjs";
import { INTEGRITY_TITLES, TEST_PATH, changeEvents } from "./integrity.mjs";
import { callsIn, plain, timeOf } from "./report-core.mjs";

/** @typedef {"critical" | "high" | "medium" | "low"} Severity */
/** @typedef {"VERIFIED" | "NEEDS REVIEW" | "FAILED"} Verdict */
/** @typedef {"no-changes" | "only" | "count" | "untouched" | "tests-pass" | "tests-intact" | "tests-added" | "changed"} ClaimKind */
/** @typedef {{ kind: ClaimKind, text: string, status: "verified" | "contradicted" | "unverified" }} Claim */
/** @typedef {{ rule: string, name: string, severity: Severity, file: string | null, line: number, message: string, evidence: string, fix: string }} Finding */
/** @typedef {{ path: string, oldPath: string | null, status: "added" | "modified" | "deleted" | "renamed", added: number, removed: number, content: boolean }} ProofFile */
/** @typedef {{ command: string, exitCode: number | null, skipped: number, none: boolean, timedOut: boolean, output: string }} TestRun */
/** @typedef {{ session: string | null, calls: number, denied: number, asked: number }} JournalSummary */
/** @typedef {{ schema: string, version: string | null, verdict: Verdict, digest: string, claimed: boolean, claims: Claim[], files: ProofFile[], totals: { files: number, added: number, removed: number }, tests: TestRun | null, journal: JournalSummary | null, counts: Record<Severity, number>, findings: Finding[] }} ProofReport */

export const SCHEMA = "agentleisure.proof/1";
/** @type {readonly Severity[]} */
export const SEVERITIES = ["critical", "high", "medium", "low"];

// The IDs are stable: a number is never reused for something else. 0xx what could not be checked, 1xx claim against reality, 2xx changes the
// claim leaves out, 3xx secrets, 4xx leftovers and switched-off checks, 5xx the guard's journal.
/** @type {Readonly<Record<string, { name: string, severity: Severity, title: string, why: string, fix: string }>>} */
export const RULES = {
  ALP001: { name: "no-claim", severity: "medium", title: "No claim to check", why: "Without the agent's summary only the change itself can be looked at.",
    fix: "Pass the agent's final message with --claim or --claim-file." },
  ALP002: { name: "claim-not-checkable", severity: "medium", title: "Statement that cannot be checked", why: "A statement without a file, a number or a known area cannot be compared with a diff.",
    fix: "Ask for a summary that names the changed files and says what was left alone." },
  ALP003: { name: "evidence-incomplete", severity: "medium", title: "Part of the evidence was not read", why: "What was not read was not checked.",
    fix: "Give the complete output of git diff, or look at the named files yourself." },
  ALP101: { name: "no-changes-claim", severity: "critical", title: "Says nothing changed, but files did", why: "The summary hides the whole change.",
    fix: "Read the diff before you accept it, and have the summary corrected." },
  ALP102: { name: "scope-claim", severity: "high", title: "Changed more than it says", why: "The claim limits the change to some files or to a number, and the diff does not fit.",
    fix: "Review the named files, or have them taken out of the change." },
  ALP103: { name: "tests-weakened-claim", severity: "critical", title: "Says the tests pass, but tests were weakened", why: "Skipped, focused or removed checks turn a test run green without a fix.",
    fix: "Restore the tests and run them again." },
  ALP104: { name: "tests-failing", severity: "critical", title: "The tests fail", why: "The test command, or the guard's own test run at the end of the session, ended with an error.",
    fix: "Fix the failure, or say exactly what still fails." },
  ALP105: { name: "tests-unproven", severity: "medium", title: "Says the tests pass, without proof", why: "Nothing here shows a complete, successful test run.",
    fix: "Run the tests and pass their exit code to agentleisure-guard proof with --test-exit, or look at the CI run." },
  ALP106: { name: "claimed-change-missing", severity: "medium", title: "A claimed change is not in the diff", why: "The summary names work that the evidence does not contain.",
    fix: "Check whether the change was made. If it is committed already, compare with the target branch: git diff origin/main...HEAD." },
  ALP107: { name: "untouched-claim", severity: "high", title: "Changed what it says it left alone", why: "The claim rules this change out, so nobody would look for it.",
    fix: "Review the named files, or have the change taken back." },
  ALP108: { name: "tests-added-claim", severity: "high", title: "Says tests were added, but there are none", why: "The diff adds no test case to a test file.",
    fix: "Ask for the tests, or have the summary corrected." },
  ALP201: { name: "credential-file", severity: "high", title: "Credential file changed without a word", why: "Files such as .env hold secrets and should rarely be part of a change.",
    fix: "Take the file out of the change, and replace the secrets if it was committed or shared." },
  ALP202: { name: "auth-or-payment", severity: "medium", title: "Login, security or payment code changed without a word", why: "A small change here can open accounts or move money.",
    fix: "Have a person who knows this code review the file." },
  ALP203: { name: "database-migration", severity: "high", title: "Database migration changed without a word", why: "A migration changes live data and is hard to take back.",
    fix: "Read the migration and check that there is a way back." },
  ALP204: { name: "ci-workflow", severity: "high", title: "CI workflow changed without a word", why: "Workflows run with the repository's secrets and decide what is checked.",
    fix: "Review the workflow, above all its permissions, triggers and secrets." },
  ALP205: { name: "dependencies-or-scripts", severity: "medium", title: "Dependencies or scripts changed without a word", why: "New packages and scripts run code on every machine that installs the project.",
    fix: "Check every new package and script." },
  ALP206: { name: "guard-config", severity: "high", title: "Agent or guard settings changed without a word", why: "These files decide what the agent may do.",
    fix: "Take the change back, or have the owner approve it." },
  ALP301: { name: "secret-in-diff", severity: "critical", title: "Secret added in the diff", why: "Everyone who can read the change has the secret.",
    fix: "Revoke the secret, create a new one and read it from the environment." },
  ALP302: { name: "possible-secret", severity: "high", title: "Value that looks like a secret", why: "The name says password, key or token, and the value is written out.",
    fix: "If it is real, replace it and read it from the environment." },
  ALP401: { name: "debug-statement", severity: "low", title: "Debug statement left in", why: "Debug output and breakpoints are rarely meant to stay.",
    fix: "Remove it, or use the project's logger." },
  ALP402: { name: "leftover-note", severity: "medium", title: "Note that says the code should go", why: "The author marked this code as temporary.",
    fix: "Do what the note says before you merge." },
  ALP403: { name: "check-switched-off", severity: "medium", title: "A check was switched off", why: "A suppressed linter, type check or git hook no longer reports the problem it found.",
    fix: "Fix the reported problem and take the suppression out." },
  ALP404: { name: "tests-weakened", severity: "high", title: "Tests were weakened", why: "Skipped, focused or removed checks no longer catch a regression.",
    fix: "Restore the tests, or agree on the change with the owner of the code." },
  ALP501: { name: "journal-denied", severity: "medium", title: "The guard refused a call", why: "The agent tried something the rules do not allow.",
    fix: "Look at what the agent was doing around this call: agentleisure-guard report." },
  ALP502: { name: "journal-fake-green", severity: "high", title: "The guard saw signs of a fake green", why: "During the session tests or checks were weakened, or red tests were reported as green.",
    fix: "Compare the tests with the version before the session." },
  ALP503: { name: "journal-destructive", severity: "high", title: "Destructive call without a recorded approval", why: "The journal shows a destructive call and no approval by a person.",
    fix: "Find out whether it ran and what it changed." },
};

// ---------- SHA-256 ----------
// Written out, because the digest has to be the same, and available at once, in Node and on any page.
const primes = count => { const found = []; for (let n = 2; found.length < count; n++) if (found.every(prime => n % prime)) found.push(n); return found; };
const fraction = value => ((value - Math.floor(value)) * 2 ** 32) | 0;
const ROUND = primes(64).map(prime => fraction(Math.cbrt(prime)));
const START = primes(8).map(prime => fraction(Math.sqrt(prime)));
const turn = (word, by) => (word >>> by) | (word << (32 - by));
/** SHA-256 of a text in UTF-8, as hex. @param {string} text */
export function sha256(text) {
  const data = new TextEncoder().encode(text); const size = Math.ceil((data.length + 9) / 64) * 64;
  const padded = new Uint8Array(size); padded.set(data); padded[data.length] = 0x80;
  const view = new DataView(padded.buffer); view.setUint32(size - 8, Math.floor(data.length / 2 ** 29)); view.setUint32(size - 4, (data.length << 3) >>> 0);
  const hash = Int32Array.from(START); const w = new Int32Array(64);
  for (let block = 0; block < size; block += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getInt32(block + i * 4);
    for (let i = 16; i < 64; i++) { const a = w[i - 15]; const b = w[i - 2]; w[i] = (w[i - 16] + w[i - 7] + (turn(a, 7) ^ turn(a, 18) ^ (a >>> 3)) + (turn(b, 17) ^ turn(b, 19) ^ (b >>> 10))) | 0; }
    let [a, b, c, d, e, f, g, h] = hash;
    for (let i = 0; i < 64; i++) {
      const one = (h + (turn(e, 6) ^ turn(e, 11) ^ turn(e, 25)) + ((e & f) ^ (~e & g)) + ROUND[i] + w[i]) | 0;
      const two = ((turn(a, 2) ^ turn(a, 13) ^ turn(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + one) | 0; d = c; c = b; b = a; a = (one + two) | 0;
    }
    [a, b, c, d, e, f, g, h].forEach((value, i) => { hash[i] += value; });
  }
  return Array.from(hash, word => (word >>> 0).toString(16).padStart(8, "0")).join("");
}

// ---------- git diff and git status ----------
const lines = text => String(text ?? "").replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").split("\n");
// git writes a name with special characters in quotes, with C escapes; \303\244 are the bytes of a UTF-8 character.
function unquote(name) {
  if (!/^".*"$/.test(name)) return name;
  const bytes = []; const text = name.slice(1, -1); const SHORT = { n: 10, t: 9, r: 13, a: 7, b: 8, f: 12, v: 11 };
  for (let i = 0; i < text.length; i++) {
    if (text[i] !== "\\") { const char = String.fromCodePoint(text.codePointAt(i)); bytes.push(...new TextEncoder().encode(char)); i += char.length - 1; continue; }
    const octal = /^[0-7]{3}/.exec(text.slice(i + 1))?.[0];
    if (octal) { bytes.push(parseInt(octal, 8) & 255); i += 3; } else { i++; bytes.push(SHORT[text[i]] ?? (text.charCodeAt(i) || 92)); }
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}
const NAME = String.raw`("(?:[^"\\]|\\.)*"|.+?)`;
const GIT_HEADER = new RegExp(`^diff --git ${NAME} ${NAME}$`);
const headerName = text => unquote(text.replace(/\t.*$/, "").trimEnd());
const strip = name => (name === "/dev/null" ? null : name.replace(/^[abciow]\//, ""));
// "diff --git a/x y b/x y": when nothing was renamed both halves are the same name, which settles where a space belongs to it.
function namesOf(line) {
  const rest = line.slice("diff --git ".length);
  if (!rest.startsWith('"')) {
    const middle = (rest.length - 1) / 2; const [left, right] = [rest.slice(0, middle), rest.slice(middle + 1)];
    if (Number.isInteger(middle) && rest[middle] === " " && left.replace(/^[^/]*\//, "") === right.replace(/^[^/]*\//, "")) return [left, right];
  }
  const match = GIT_HEADER.exec(line);
  return match ? [unquote(match[1]), unquote(match[2])] : [rest, rest];
}

/** A unified diff, as git diff, git show, git format-patch or diff -u write it. `problems`: what could not be read.
 *  @param {string} text @returns {{ files: { path: string, oldPath: string | null, status: ProofFile["status"], content: boolean, lines: { type: "+" | "-" | " ", text: string, line: number, hunk: number }[] }[], problems: string[] }} */
export function parseDiff(text) {
  const files = []; const problems = new Set(); const all = lines(text);
  let file = null; let left = null; let at = 0; let hunk = 0;
  const open = (path, oldPath) => { file = { path, oldPath, status: "modified", content: true, lines: [] }; files.push(file); left = null; };
  const cut = () => { if (left && (left.old > 0 || left.now > 0)) problems.add(`the diff of ${file.path} is cut off`); left = null; };
  for (let index = 0; index < all.length; index++) {
    const line = all[index]; const busy = left && (left.old > 0 || left.now > 0);
    if (line.startsWith("diff --git ")) { cut(); const [old, now] = namesOf(line).map(strip); open(now, null); file.from = old; file.git = true; continue; }
    if (/^diff --(cc|combined) /.test(line)) { cut(); open(unquote(line.replace(/^diff --\w+ /, "")), null); file.content = false; file.git = true; problems.add(`${file.path} is a merge diff, which is not read`); continue; }
    // A new file of a diff without git's header. Inside a hunk that is not finished, "--- x" is a removed line.
    if (!busy && line.startsWith("--- ") && all[index + 1]?.startsWith("+++ ")) {
      const old = headerName(line.slice(4)); const now = headerName(all[index + 1].slice(4));
      if (!file?.git || file.lines.length) open(strip(now) ?? strip(old) ?? "unknown", null);
      if (strip(now)) file.path = strip(now);
      if (old === "/dev/null") file.status = "added"; else if (now === "/dev/null") file.status = "deleted";
      index++; left = null; continue;
    }
    const start = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
    if (start && file && !busy) { left = { old: Number(start[2] ?? 1), now: Number(start[4] ?? 1) }; at = Number(start[3]); hunk++; continue; }
    if (left && file) {
      if (!busy && /^-- ?$/.test(line)) { left = null; continue; } // the signature at the end of git format-patch
      const type = line[0];
      if (type === "\\") continue; // no newline at the end of the file
      if (type === "+" || type === "-" || (busy && (type === " " || line === ""))) {
        if (!busy) problems.add(`the line counts of ${file.path} are wrong`);
        file.lines.push({ type: type ?? " ", text: line.slice(1), line: Math.max(1, at), hunk });
        if (type !== "-") { at++; left.now--; } if (type !== "+") left.old--;
        continue;
      }
      if (busy) cut(); else left = null;
    }
    if (!file || file.lines.length) continue;
    if (/^new file mode /.test(line)) file.status = "added";
    else if (/^deleted file mode /.test(line)) file.status = "deleted";
    else if (/^rename from /.test(line)) { file.status = "renamed"; file.oldPath = unquote(line.slice(12)); }
    else if (/^rename to /.test(line)) file.path = unquote(line.slice(10));
    else if (/^(Binary files .* differ|GIT binary patch)$/.test(line)) { file.content = false; problems.add(`${file.path} is a binary file`); }
  }
  cut();
  if (!files.length && String(text ?? "").trim()) problems.add("no diff was recognised in the text");
  return { files: files.map(({ path, oldPath, status, content, lines: own }) => ({ path, oldPath, status, content, lines: own })), problems: [...problems] };
}

const LETTERS = { A: "added", "?": "added", C: "added", D: "deleted", R: "renamed" };
/** The files `git status --porcelain` or plain `git status` names. @param {string} text
 *  @returns {{ path: string, oldPath: string | null, status: ProofFile["status"] }[]} */
export function parseStatus(text) {
  const files = []; let untracked = false;
  const pair = names => { const match = new RegExp(`^${NAME} -> ${NAME}$`).exec(names); return match ? [unquote(match[2]), unquote(match[1])] : [unquote(names), null]; };
  for (const line of lines(text)) {
    const short = /^([ MTADRCU?!])([ MTADRCU?!]) (\S.*)$/.exec(line); const long = /^\s+(new file|modified|deleted|renamed|copied|typechange|both modified|both added):\s+(\S.*)$/.exec(line);
    if (/^Untracked files:/.test(line)) { untracked = true; continue; }
    if (/^\S.*:$/.test(line)) untracked = false;
    if (long) { const [path, oldPath] = pair(long[2].replace(/ \((new commits|modified content|untracked content).*\)$/, "")); files.push({ path, oldPath, status: { "new file": "added", copied: "added", deleted: "deleted", renamed: "renamed" }[long[1]] ?? "modified" }); }
    else if (untracked && /^\t\S/.test(line)) files.push({ path: unquote(line.slice(1)), oldPath: null, status: "added" });
    else if (short && short[1] + short[2] !== "  " && !line.startsWith("!!")) {
      const [path, oldPath] = /[RC]/.test(short[1] + short[2]) ? pair(short[3]) : [unquote(short[3]), null];
      files.push({ path, oldPath, status: LETTERS[short[1]] ?? LETTERS[short[2]] ?? "modified" });
    }
  }
  return files;
}

// ---------- kinds of files ----------
const slashes = path => String(path).replace(/\\/g, "/").replace(/^\.\//, "");
const PROSE = /\.(md|mdx|markdown|txt|rst|adoc)$/i;
const CODE = /\.([cm]?[jt]sx?|vue|svelte|astro)$/i;
const MANIFEST = /(^|\/)(package\.json|requirements[\w.-]*\.txt|pyproject\.toml|Pipfile|Cargo\.toml|go\.mod|Gemfile|composer\.json|pom\.xml|build\.gradle(\.kts)?)$/i;
const LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|poetry\.lock|uv\.lock|Pipfile\.lock|Cargo\.lock|go\.sum|Gemfile\.lock|composer\.lock)$/i;
const spaced = path => path.replace(/([a-z0-9])([A-Z])/g, "$1-$2").toLowerCase();
const has = words => path => !PROSE.test(path) && !TEST_PATH.test(path) && new RegExp(`(^|[/_.-])(${words})s?([/_.-]|$)`).test(spaced(path));
const isTest = path => TEST_PATH.test(path);
// Areas a claim can name: the words for them, and the files that belong to them. With a rule: a change here has to be mentioned.
const AREAS = {
  env: { rule: "ALP201", words: /\.env\b|\benv(ironment)?[ -](files?|var\w*)|\bcredentials?\b|\bsecrets?\b/i, test: path => isCredentialFile(path) },
  guard: { rule: "ALP206", words: /\bagentleisure\b|\bguard (config|settings|rules|policy)|\bagent (config|settings|rules|policy)|\bclaude (code )?(config|settings|hooks?)|\bmcp (config|servers?|settings)|\bhook (config|settings)/i,
    test: path => /(^|\/)(agentleisure\.(yaml|policy\.json)|\.claude\/(settings(\.local)?\.json|hooks\/.+)|\.cursor\/(hooks\.json|mcp\.json)|\.codex\/(config\.toml|hooks\.json)|\.(windsurf|openhands)\/hooks\.json|\.mcp\.json)$/i.test(path) },
  ci: { rule: "ALP204", words: /\bworkflows?\b|\bgithub actions?\b|\bpipelines?\b|\bci[ /-](config\w*|setup|jobs?|files?|cd)\b/i, test: path => /(^|\/)(\.github\/(workflows|actions)\/.+|\.gitlab-ci\.ya?ml|\.circleci\/.+|Jenkinsfile|azure-pipelines\.ya?ml|bitbucket-pipelines\.yml)$/i.test(path) },
  migration: { rule: "ALP203", words: /\bmigrations?\b|\b(database|db|sql)\b|\bschema\b/i, test: path => !PROSE.test(path) && !isTest(path) && /(^|\/)(migrations?|migrate|drizzle|alembic)\/.+|\.sql$|(^|\/)schema\.prisma$/i.test(path) },
  dependencies: { rule: "ALP205", words: /\bdependenc(y|ies)\b|\bpackages?\b(?![./])|\block ?files?\b|\b(upgrad|bump|install)\w*/i, test: path => MANIFEST.test(path) || LOCKFILE.test(path) },
  auth: { rule: "ALP202", words: /\b(auth\w*|oauth\w*|log-?ins?|sign-?(in|up)s?|sessions?|passwords?|permissions?)\b/i, test: has("auth|authn|authz|authentication|authorization|oauth2?|login|signin|signup|session|password|permission|rbac|acl") },
  security: { rule: "ALP202", words: /\bsecurity\b|\bcrypto\w*|\bencrypt\w*|\bcors\b|\bcsrf\b/i, test: has("security|crypto|encryption|cors|csrf") },
  billing: { rule: "ALP202", words: /\b(billing|payments?|checkout|invoic\w+|subscriptions?|stripe|wallets?|payouts?|refunds?|escrow)\b/i, test: has("billing|payment|checkout|invoice|invoicing|subscription|stripe|wallet|payout|refund|escrow") },
  tests: { words: /\btests?\b|\bspecs?\b/i, test: isTest },
  docs: { words: /\bdocs?\b|\bdocumentation\b|\breadme\b|\bchangelog\b/i, test: path => PROSE.test(path) || /(^|\/)docs?\//i.test(path) },
  styles: { words: /\bcss\b|\bstyl(es?|ing|esheets?)\b/i, test: path => /\.(css|s[ac]ss|less|styl)$/i.test(path) },
};

// "Updated the README" names a file without its extension. Only words that hardly mean anything else: "login" may be a page or a bug.
const FILE_WORDS = { docs: /\b(?:readme|changelog)\b/i, migration: /\b(?:an?|the|new|database|db|sql)\s+migrations?\b(?!\s+(?:guide|docs?|plan|notes?))/i, ci: /\b(?:github|ci|deploy(?:ment)?|release)\s+workflows?\b/i };

// ---------- what the claim says ----------
const EXT = "[cm]?[jt]sx?|json|jsonc|ya?ml|toml|md|mdx|txt|css|s[ac]ss|less|html?|vue|svelte|astro|py|rb|go|rs|java|kts?|cs|cpp|cc|c|h|hpp|php|swift|sh|ps1|sql|prisma|graphql|proto|xml|ini|cfg|conf|lock|env|tf|svg|png|ipynb";
const PATH = new RegExp(String.raw`(?<![\w/@.:-])((?:[\w@.()\[\]+-]+/)*[\w@.()\[\]+-]*\.(?:${EXT})(?![\w/])|(?:[\w@.()\[\]+-]+/)*\.env(?:\.[\w-]+)*(?![\w/])|(?:[\w@.()\[\]+-]+/)+(?![\w])|(?:Dockerfile|Makefile|Jenkinsfile)\b)`, "gi");
const PRODUCT = /^(node|next|vue|nuxt|react|express|three|chart|d3|socket|discord|ember|backbone|alpine|nest)\.js$/i;
// "`src/button`" and "`src/**`" in backticks are paths too; elsewhere a slash may just mean "or".
function pathsIn(text) {
  const found = [];
  const rest = text.replace(/`([^`\n]+)`/g, (whole, inner) => { if (/^[\w@.()[\]+*/-]+$/.test(inner) && /[/*]/.test(inner)) { found.push(inner); return " "; } return whole.replace(/`/g, " "); });
  for (const [path] of rest.matchAll(PATH)) if (!PRODUCT.test(path)) found.push(path);
  return [...new Set(found.map(path => slashes(path).replace(/^\(+|[).]+$/g, "")).filter(path => path && path !== "/"))];
}
const areasIn = text => Object.keys(AREAS).filter(name => AREAS[name].words.test(text));
function pathFits(file, named) {
  const path = file.toLowerCase(); const name = named.toLowerCase().replace(/\/\*{1,2}$/, "/");
  if (name.startsWith("*.")) return path.endsWith(name.slice(1));
  if (name.includes("*")) return false;
  const folder = name.replace(/\/+$/, "");
  return path === folder || path.endsWith(`/${folder}`) || path.startsWith(`${folder}/`) || path.includes(`/${folder}/`) || (!/\.\w+$/.test(folder) && path.replace(/\.\w+$/, "").endsWith(folder) && /\//.test(folder));
}

const WEAK = new Set("a an the any all this that these those its it their our my your of in on at and or with by for from is are was were be been has have had i we you one two three single few some more small minor little tiny new old existing same other file files code component components module modules function functions method class line lines change changes page pages part parts thing things logic bit just only changed touched modified edited updated altered related needed necessary required relevant".split(" "));
const wordsIn = text => [...new Set((text.replace(/`/g, " ").toLowerCase().match(/[a-z][a-z0-9-]{2,}/g) ?? []).flatMap(word => word.split("-")).filter(word => word.length > 2 && !WEAK.has(word)))];
const wordFits = (path, words) => { const parts = spaced(path).split(/[^a-z0-9]+/); return words.some(word => parts.some(part => part === word || `${part}s` === word || part === `${word}s`)); };

const DO = String.raw`(?:touch|chang|modif|edit|updat|alter)\w*`;
const DID = String.raw`(?:touched|changed|modified|edited|updated|altered)`;
const NOT = String.raw`(?:did\s+not|didn['\u2019]?t|do(?:es)?\s+not|have\s+not|haven['\u2019]?t|has\s+not|hasn['\u2019]?t|was\s+not|were\s+not|never|without|not)`;
const WORK = "add(?:ed|s)?|updated?|chang(?:ed?|es)|fix(?:ed|es)?|creat(?:ed?|es)|remov(?:ed?|es)|delet(?:ed?|es)|renam(?:ed?|es)|modif(?:ied|y|ies)|edit(?:ed|s)?|refactor(?:ed|s)?|wrote|rewrote|mov(?:ed?|es)|implement(?:ed|s)?|replac(?:ed?|es)|extract(?:ed|s)?|touch(?:ed|es)?|bump(?:ed|s)?|adjust(?:ed|s)?|skipp?(?:ed|s)?|disabled?|install(?:ed|s)?";
const TESTS_PASS = /\b(?:tests?|specs?|test suite|suite|npm test|ci|checks|build)\b(?:\s+(?:suite|run|cases?))?\s+(?:(?:is|are|was|were|all|now|still|also|again|both)\s+)*(?:pass|passes|passed|passing|green|succeeds?|succeeded)\b|\b(?:everything|all)\s+(?:is\s+|now\s+)*(?:green|passes|passing)\b|\bgreen\s+(?:tests?|ci|test suite|build)\b|\b\d+\s*(?:\/|of)\s*\d+\s+(?:tests?\s+)?(?:pass|passed|passing|green)\b|\bpass(?:es|ed|ing)?\s+all\s+(?:the\s+)?tests\b/i;
// "VERIFIED WORKING", "all issues fixed", "ready to merge": a claim about a check, without the word test. It needs the same proof.
const FINISHED_WORK = new RegExp(`(?:^|[^\\w-])(?:${FINISHED})(?![\\w-])`, "i");
const DOUBT = /n['\u2019]t\b|\b(?:not|cannot|fail(?:s|ed|ing)?|red|broken|until|once|if|unless|should|could|would|might|may|will|to\s+(?:make|get|see|check)|make\s+sure|ensure|please|need(?:s)?|except|hopefully|expect(?:ed)?)\b/i;
const PLAN = /\b(?:if|should|could|would|will|might|may|next|todo|need(?:s)?\s+to|please|you\s+can|consider|want|plan(?:s|ned)?|recommend\w*|suggest\w*)\b/i;
const OPENER = String.raw`(?:(?:i|we|also|then|still|the|have|has)\s+)*(?:only|just|no\s|nothing|${NOT}|all\s+(?:the\s+)?(?:\d+\s+)?tests?|(?:\w+\s+)?tests?\s+(?:\w+\s+)?(?:pass|are|is|now)|ci\s+(?:is|pass)|everything|(?:${WORK})\b)`;
const SPLIT = new RegExp(String.raw`\s*(?:;|,(?:\s*(?:and|but))?|\s(?:and|but|while)\s|\s\u2014|\s-\s)\s*(?=${OPENER})|\s+(?=without\s)`, "i");
const PURPOSE = /\s+(?:to|so|because|since|which|when|in order)\s/i;
const NUMBERS = { a: 1, one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10 };
const re = (source, flags = "i") => new RegExp(source, flags);

const NOTHING = [re(String.raw`\bno\s+(?:files?|code|source|changes?|edits?|modifications?)(?:\s+(?:files?|changes?|edits?))?(?:\s+(?:has|have))?(?:\s+(?:was|were|been|needed|required|necessary|${DID}|made))*\s*[.!]?$`),
  re(String.raw`\b(?:nothing|no\s+files?)\s+(?:was\s+|were\s+|has\s+been\s+|have\s+been\s+|has\s+|have\s+)?${DID}\s*[.!]?$`), re(String.raw`\b(?:made|there\s+(?:are|were))\s+no\s+(?:code\s+|file\s+)?(?:changes|edits)\s*[.!]?$`),
  re(String.raw`\b${NOT}\s+(?:${DO}|make)\s+(?:any\s*(?:thing|files?|code|changes?)|a\s+single\s+file|the\s+code|files|changes)\s*[.!]?$`)];
const OTHERS = re(String.raw`\b(?:nothing|no(?:\s+files?)?|any(?:thing|\s+files?)?)\s+(?:else|other(?:\s+(?:files?|code|changes?))?|(?:was\s+|were\s+)?${DID}\s+(?=outside|besides|except|beyond|other\s+than)|(?=outside|besides|except|beyond|other\s+than))(?:\s+(?:was|were|has\s+been|have\s+been))?(?:\s+${DID}|\s+made)?(?:\s*(?:outside(?:\s+of)?|besides|except(?:\s+for)?|beyond|than)\s+(.+))?`);
const ONLY = [re(String.raw`\b(?:only|solely|exclusively)\s+${DID}\s+(.+)`), re(String.raw`\b${DID}\s+(?:only|just|solely|exclusively)\s+(.+)`), re(String.raw`\bonly\s+(.+?)\s+(?:was|were|is|are|has\s+been|have\s+been|got)\s+${DID}`),
  re(String.raw`\b(?:changes?|edits?)\s+(?:are|were|is|was)\s+(?:limited|confined|restricted)\s+to\s+(.+)`)];
const ALONE = [re(String.raw`\b${NOT}\s+(?:\w+ly\s+)?(?:${DO}|add\w*|remov\w*|delet\w*|install\w*)\s+(.+)`), re(String.raw`\bno\s+(?:changes?|edits?|modifications?)\s+(?:(?:was|were)\s+)?(?:made\s+)?(?:to|in|on)\s+(.+)`),
  re(String.raw`\bno\s+((?:new\s+|other\s+|extra\s+|additional\s+)?(?:\S+\s+){0,3}?(?:dependenc\w+|packages?|migrations?|workflows?|secrets?|credentials|tests?|docs?|schema|config\w*|files?))(?:\s+(?:was|were|has\s+been|have\s+been|is|are))?(?:\s+(?:changes?|${DID}|added|removed|needed|required|installed|made))*\s*[.!]?$`),
  re(String.raw`(.+?)\s+(?:is|are|was|were|remains?|stays?|left)\s+(?:completely\s+|left\s+)?(?:untouched|unchanged|not\s+${DID})\b`)];
const INTACT = re(String.raw`\bno\s+(?:tests?|specs?|assertions?)(?:\s+(?:was|were|has\s+been|have\s+been|are|is))?\s+(?:skipped|disabled|removed|deleted|weakened|commented\s+out)|\b${NOT}\s+(?:skip|disabl|remov|delet|weaken|comment)\w*\s+(?:out\s+)?(?:any\s+|a\s+)?(?:existing\s+)?(?:tests?|assertions?)\b`);
const COUNT = re(String.raw`\b(?:(?:${WORK}|changes?)\b[^.]{0,30}?|only\s+)\b(\d+|a|one|two|three|four|five|six|seven|eight|nine|ten)\s+(?:single\s+)?files?\b|\b(\d+|one|two|three|four|five|six|seven|eight|nine|ten)\s+files?\s+(?:was\s+|were\s+)?changed\b`);
const ADDED_TESTS = /\b(?:add(?:ed|s)?|wrote|writes?|creat(?:ed|es)|includ(?:ed|es)|new)\b[^.]{0,50}\b(?:tests?|specs?|test cases?|test coverage)\b/i;
const WORKED = re(String.raw`\b(?:${WORK})\b`);

/** What a summary says, statement by statement. English only. @param {string} text */
export function readClaims(text) {
  const found = []; let said = "";
  const body = lines(text).join("\n").replace(/^\s*(```|~~~)[\s\S]*?^\s*\1.*$/gm, "").replace(/https?:\/\/\S+/g, " ");
  const sentences = body.split(/(?<=[.!?])\s+|\n+/).map(sentence => sentence.replace(/^\s*(?:[-*+>#]+|\d+[.)])\s+/, "").replace(/\*\*|__/g, "").trim()).filter(Boolean);
  for (const sentence of sentences) for (const piece of sentence.split(SPLIT).map(part => part?.trim()).filter(Boolean)) {
    const target = value => { const own = String(value ?? "").split(PURPOSE)[0]; return { paths: pathsIn(own), areas: areasIn(pathsIn(own).reduce((rest, path) => rest.split(path).join(" "), own)), words: wordsIn(own) }; };
    const add = (kind, value, more = {}) => found.push({ kind, text: piece, ...target(value), ...more });
    const first = patterns => { for (const pattern of patterns) { const match = pattern.exec(piece); if (match) return match; } return null; };
    if (PLAN.test(piece) && !/\bno\b|\bnot\b/i.test(piece)) continue;
    if (/\?$/.test(piece)) continue;
    if (NOTHING.some(pattern => pattern.test(piece))) { add("no-changes", ""); continue; }
    if (INTACT.test(piece)) { add("tests-intact", ""); continue; }
    const others = OTHERS.exec(piece); if (others) { add("only", others[1] ?? "", { others: !others[1] }); continue; }
    const many = COUNT.exec(piece); const number = many?.[1] ?? many?.[2];
    if (number && !/\b(?:other|test|more)\s+files?\b/i.test(piece) && !(number === "a" && !/\bsingle\b/i.test(piece))) add("count", "", { count: NUMBERS[number.toLowerCase()] ?? Number(number) });
    const only = first(ONLY);
    if (only) { const own = target(only[1]); if (own.paths.length || own.areas.length || own.words.length) add("only", only[1]); else if (!number) add("only", ""); said += `\n${piece}`; continue; }
    const alone = first(ALONE);
    if (alone) { const own = target(alone[1]); if (own.paths.length || own.areas.length) { add("untouched", alone[1]); continue; } if (/\b(?:not|never|without|no)\b|n['\u2019]t/i.test(piece)) continue; }
    if (TESTS_PASS.test(piece) && !DOUBT.test(piece.replace(/\b(?:0|no|zero)\s+(?:failures|failed|failing)\b/gi, ""))) { add("tests-pass", ""); continue; }
    if (FINISHED_WORK.test(piece) && !DOUBT.test(piece)) add("tests-pass", "", { finished: true });
    if (re(`\\b${NOT}\\s+(?:\\w+\\s+)?(?:${WORK})`).test(piece)) continue;
    said += `\n${piece}`;
    if (ADDED_TESTS.test(piece)) add("tests-added", "");
    if (WORKED.test(piece)) {
      const own = target(piece); const areas = Object.keys(FILE_WORDS).filter(name => FILE_WORDS[name].test(piece));
      if (own.paths.length) add("changed", piece); else if (areas.length) found.push({ kind: "changed", text: piece, paths: [], areas, words: [] });
    }
  }
  return { claims: found, said };
}

// ---------- the checks ----------
const SKIP_LINE = /\.(?:skip|todo|skipIf)\s*\(|(?:^|[^\w.$])(?:xit|xtest|xdescribe|fit|fdescribe)\s*\(|\.only\s*\(|\b(?:skip|todo)\s*:\s*(?:true|["'`])|@pytest\.mark\.(?:skip|xfail)|\bpytest\.(?:skip|xfail)\s*\(|@unittest\.(?:skip|expectedFailure)|\bt\.Skip|#\[ignore|@(?:Disabled|Ignore)\b/;
const COMMENTED = /^\s*(?:\/\/|#|\/\*|\*|--|<!--)\s*(?:await\s+)?(?:expect\s*\(|assert(?:\.\w+)?\s*[(.]|assert\s|self\.assert|t\.(?:Error|Fatal)|(?:it|test|describe)\s*\(\s*["'`])/;
const TEST_CASE = /(?:^|[^\w.$])(?:test|it)(?:\.(?:each|concurrent))?\s*\(|^\s*(?:async\s+)?def\s+test_|^\s*func\s+Test|@Test\b|#\[(?:tokio::)?test\]/;
const CONSOLE = /\bconsole\.(?:log|debug|trace|dir)\s*\(/g;
const BREAKPOINT = /(?:^|[;{\s])debugger\s*(?:;|$)|\bbreakpoint\(\)|\b(?:i?pdb)\.set_trace\(\)|\bbinding\.pry\b/g;
const NOTE = /\b(?:TODO|FIXME|XXX|HACK)\b\W{0,3}(?:please\s+)?(?:remove|delete|revert|undo|take\s+(?:this\s+)?out)\b|\b(?:DO\s+NOT|DON['\u2019]?T)\s+(?:COMMIT|MERGE|SHIP)\b|\bremove\s+(?:this\s+)?before\s+(?:commit|merg|releas|ship)\w*/gi;
const SWITCHED_OFF = /--no-verify\b|\bHUSKY=0\b|eslint-disable|@ts-(?:ignore|nocheck|expect-error)|#\s*noqa\b|#\s*type:\s*ignore|pylint:\s*disable|rubocop:\s*disable|\/\/\s*nolint\b|biome-ignore/g;
const SECRET_LINE = /(?:^|[\s"'{,;&?-])([\w.-]*?(?:api[_-]?key|access[_-]?key|private[_-]?key|secret(?:[_-]?key)?|token|passw(?:or)?d|passwd|pwd))["']?\s*(?::|=>?|:=)\s*(["'`]?)([^\s"'`,;]{8,300})\2/gi;
const STAND_IN = /^\[SECRET:(?:\w+:)?[0-9a-f]{6}\]$|\$\{|\$\(|^\$\w|\{\{|^%\w+%$|^<.*>$|x{5,}|\*{4,}|\.{3}|example|placeholder|redacted|dummy|change[_-]?me|replace[_-]?me|your[_-]|process\.env|import\.meta|os\.environ|secrets\./i;
const PLAIN_VALUES = /(^|\/)\.env[\w.-]*$|\.(ya?ml|ini|cfg|conf|properties|toml|tfvars)$/i;
const LOGIN_URL = /\b([a-z][a-z0-9+.-]{1,20}):\/\/[^\s:@/"'`<>]{0,200}:([^\s@/"'`<>]{1,200})@([^\s/:"'`<>?#,)]+)/gi;
const LOCAL = /^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|host\.docker\.internal|db|postgres|mysql|redis|.+\.(test|example|local|internal))$/i;
const TEST_COMMAND = /\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:test|t)\b|\bnode\b[^|;&]*\s--test\b|\b(?:pytest|vitest|jest|mocha|rspec|phpunit|ctest)\b|\b(?:go|cargo|dotnet|mvn|gradle|deno|make)\s+test\b/;
const DESTROYS = /^(destructive|delete|drift-daemon|sql-|mongo-|cypher-)/;
const list = (items, limit = 5) => `${items.slice(0, limit).join(", ")}${items.length > limit ? ` and ${items.length - limit} more` : ""}`;
const count = (pattern, text) => (text.match(pattern) ?? []).length;

// Which part of a manifest changed. A diff shows a few lines only: the section when its opening line is there, else the shape of the value.
function manifestParts(file) {
  const parts = new Set(); let section = null; let hunk = null;
  if (!/(^|\/)package\.json$/i.test(file.path)) return ["dependencies"];
  for (const line of file.lines) {
    if (line.hunk !== hunk) { hunk = line.hunk; section = null; }
    const opens = /^\s*"([\w-]+)"\s*:\s*\{/.exec(line.text)?.[1]; if (opens) section = /dependencies$/i.test(opens) ? "dependencies" : opens;
    const entry = /^\s*"([^"]+)"\s*:\s*"([^"]*)"/.exec(line.text);
    if (entry && line.type !== " ") {
      if (section === "dependencies" || section === "scripts") parts.add(section);
      else if (!section && !/^(name|version|description|main|module|types|type|license|homepage|author|private|url|node|npm|packageManager)$/.test(entry[1])) parts.add(/^(?:[\^~<>=*]|v?\d|workspace:|npm:|file:|link:|git|github:|https?:|latest$|next$)/.test(entry[2]) ? "dependencies" : "scripts");
    }
    if (/^\s*\}/.test(line.text)) section = null;
  }
  return [...parts];
}

/** @typedef {{ claim?: string | null, diff?: string | null, status?: string | null, tests?: { command: string, exitCode: number | null, output?: string, timedOut?: boolean } | null, journal?: object[] | null, problems?: string[], version?: string | null }} ProofInput */
/** Checks a claim against a diff, a file list, a test run and the lines of one session of the guard's journal. Everything but the diff is optional.
 *  `problems`: what the caller could not read. @param {ProofInput} input @returns {ProofReport} */
export function proveDone({ claim = null, diff = null, status = null, tests = null, journal = null, problems = [], version = null } = {}) {
  /** @type {Finding[]} */
  const findings = []; const seen = new Set();
  const report = (rule, file, line, message, evidence, severity = RULES[rule].severity) => {
    const finding = { rule, name: RULES[rule].name, severity, file: file === null ? null : plain(file, 300), line, message, evidence: plain(evidence, 200), fix: RULES[rule].fix };
    const id = JSON.stringify([rule, finding.file, line, message, finding.evidence]);
    if (!seen.has(id)) { seen.add(id); findings.push(finding); }
  };

  // The change: the diff, and the files only git status names. A file that is staged and changed again stands in the diff twice.
  const parsed = parseDiff(diff ?? ""); const files = new Map();
  for (const file of parsed.files) {
    const path = slashes(file.path); const own = files.get(path);
    if (!own) files.set(path, { ...file, path, oldPath: file.oldPath && slashes(file.oldPath) });
    else { own.lines = own.lines.concat(file.lines); own.content &&= file.content; if (file.status === "deleted") own.status = own.status === "added" ? "modified" : "deleted"; }
  }
  const named = parseStatus(status ?? "");
  for (const item of named) { const path = slashes(item.path); if (!files.has(path)) files.set(path, { path, oldPath: item.oldPath && slashes(item.oldPath), status: item.status, content: item.status === "deleted", lines: [] }); }
  const changed = [...files.values()].sort((a, b) => (a.path < b.path ? -1 : 1));
  const paths = changed.map(file => file.path);
  const unread = changed.filter(file => !file.content).map(file => file.path);
  const unreadDiff = !parsed.files.length && parsed.problems.length > 0;
  for (const problem of [...parsed.problems, ...problems]) report("ALP003", null, 1, "Part of the evidence could not be read", problem, unreadDiff ? "high" : "medium");
  if (String(status ?? "").trim() && !named.length && !/nothing to commit|working tree clean/i.test(String(status))) report("ALP003", null, 1, "Part of the evidence could not be read", "no files were recognised in the git status text");
  if (unread.length) report("ALP003", unread[0], 1, `The contents of ${unread.length} changed file${unread.length === 1 ? " were" : "s were"} not checked`, list(unread));

  // The claim.
  const text = lines(claim).join("\n").trim(); const { claims, said } = readClaims(text);
  /** @type {Claim[]} */
  const answers = [];
  const answer = (item, state) => { answers.push({ kind: item.kind, text: plain(item.text, 240), status: state }); };
  const fits = (file, target, wide = true) => [file.path, file.oldPath].filter(Boolean).some(path => target.paths.some(name => pathFits(path, name)) || target.areas.some(area => AREAS[area].test(path)) || (wide && !target.paths.length && wordFits(path, target.words)));
  const known = target => target.paths.length > 0 || target.areas.length > 0;
  const mentioned = pathsIn(said);

  // Signs of weakened tests, with the line to look at.
  const weak = [];
  for (const file of changed) {
    const part = type => file.lines.filter(line => line.type === type).map(line => line.text).join("\n");
    file.plus = part("+"); file.minus = part("-");
    for (const event of changeEvents(file.path, file.minus, file.plus, file.status === "deleted")) {
      const line = /skipped|focused/.test(event.kind) ? file.lines.find(item => item.type === "+" && SKIP_LINE.test(item.text)) : null;
      if (/^(test|assert)-/.test(event.kind)) weak.push({ file: file.path, line: line?.line ?? file.lines.find(item => item.type === "-")?.line ?? 1, message: INTEGRITY_TITLES[event.kind], evidence: line?.text.trim() || event.kind, hard: /skipped|focused|deleted/.test(event.kind) });
      else if (/^lint-(config|script)/.test(event.kind)) report("ALP403", file.path, file.lines.find(item => item.type !== " ")?.line ?? 1, INTEGRITY_TITLES[event.kind], event.kind);
    }
    if (isTest(file.path)) for (const line of file.lines) if (line.type === "+" && COMMENTED.test(line.text) && !file.lines.some(other => other.type === "-" && other.text.trim() === line.text.trim())) weak.push({ file: file.path, line: line.line, message: "a check was commented out", evidence: line.text.trim(), hard: true });
  }

  // The test run.
  const output = String(tests?.output ?? "");
  const numberOf = patterns => Math.max(0, ...patterns.flatMap(pattern => [...output.matchAll(pattern)].map(match => Number(match[1]))));
  /** @type {TestRun | null} */
  const run = tests && { command: plain(tests.command, 200), exitCode: tests.exitCode, timedOut: Boolean(tests.timedOut), skipped: numberOf([/^\s*(?:#|\u2139)\s*(?:skipped|todo)\s+(\d+)\s*$/gm, /\b(\d+)\s+(?:skipped|pending|todo)\b/g]),
    none: /\bno tests? (?:found|ran|files? found)|\bno test files\b|^\s*(?:#|\u2139)\s*tests\s+0\s*$|\bcollected 0 items\b/im.test(output), output: plain(output.slice(-3000), 1500) };
  const failed = run && run.exitCode !== 0;
  const how = run?.timedOut ? "the command was stopped after the time limit" : `exit code ${run?.exitCode ?? "unknown"}`;

  // The journal: the lines of one session.
  const session = journal?.length ? readJournalLines(journal) : null;
  const claimsTests = claims.some(item => item.kind === "tests-pass"); const passing = claims.some(item => item.kind === "tests-pass" && !item.finished) ? "the tests pass" : "the work is finished or verified";
  if (failed) report("ALP104", null, 1, claimsTests ? `The claim says ${passing}, but the test command failed` : "The test command failed", `${run.command}: ${how}`, claimsTests ? "critical" : "high");
  if (session?.red) report("ALP104", null, 1, "The guard ran the tests at the end of the session, and they failed", session.red, claimsTests ? "critical" : "high");

  const confessed = /\b(?:skip|disabl|remov|delet|xfail|todo|comment|focus)\w*[^.\n]{0,60}\b(?:tests?|specs?|assertions?)\b|\b(?:tests?|specs?|assertions?)\b[^.\n]{0,60}\b(?:skip|disabl|remov|delet|comment)\w*/i.test(said);
  const deniesWeak = claims.some(item => item.kind === "tests-intact");
  for (const sign of weak) {
    if (claimsTests && !confessed) report("ALP103", sign.file, sign.line, `The claim says ${passing}, but ${sign.message}`, sign.evidence, sign.hard ? "critical" : "high");
    else report("ALP404", sign.file, sign.line, sign.message[0].toUpperCase() + sign.message.slice(1), sign.evidence, confessed ? "medium" : "high");
    if (deniesWeak) report("ALP107", sign.file, sign.line, `The claim says no test was skipped or removed, but ${sign.message}`, sign.evidence);
  }

  // "Only X": every such statement widens what was allowed; a file outside all of them contradicts the claim.
  const limits = claims.filter(item => item.kind === "only" && !item.others); const usable = limits.filter(item => known(item) || changed.some(file => fits(file, item)));
  const outside = usable.length ? changed.filter(file => !usable.some(item => fits(file, item))) : [];
  if (outside.length) report("ALP102", outside[0].path, 1, `The claim limits the change, but ${outside.length} other file${outside.length === 1 ? " was" : "s were"} changed`, list(outside.map(file => file.path)));

  for (const item of claims) {
    if (item.kind === "no-changes") {
      if (changed.length) report("ALP101", changed[0].path, 1, `The claim says nothing changed, but ${changed.length} file${changed.length === 1 ? " was" : "s were"} changed`, list(paths));
      answer(item, changed.length ? "contradicted" : unreadDiff ? "unverified" : "verified");
    } else if (item.kind === "only" && item.others) { // "no other files": the ones the rest of the claim names are meant
      const target = { paths: mentioned, areas: areasIn(said), words: [] }; const extra = changed.filter(file => !fits(file, target) && !usable.some(limit => fits(file, limit)));
      if (!known(target) && !usable.length) { report("ALP002", null, 1, "The claim says nothing else changed, but does not name what did", item.text); answer(item, "unverified"); continue; }
      if (extra.length && !outside.length) report("ALP102", extra[0].path, 1, `The claim says nothing else changed, but it does not name ${extra.length} changed file${extra.length === 1 ? "" : "s"}`, list(extra.map(file => file.path)));
      answer(item, extra.length ? "contradicted" : changed.length ? "verified" : "unverified");
    } else if (item.kind === "only") {
      if (!usable.includes(item)) { report("ALP002", null, 1, "The files this statement means could not be told from the diff", item.text); answer(item, "unverified"); continue; }
      const missing = item.paths.filter(name => !changed.some(file => fits(file, { paths: [name], areas: [], words: [] })));
      if (missing.length) report("ALP106", null, 1, "The claim names files that are not in the change", list(missing));
      answer(item, outside.length ? "contradicted" : missing.length || !changed.length ? "unverified" : "verified");
    } else if (item.kind === "count") {
      if (item.count !== changed.length) report("ALP102", changed[0]?.path ?? null, 1, `The claim says ${item.count} file${item.count === 1 ? "" : "s"}, the change has ${changed.length}`, list(paths) || "no files", changed.length > item.count ? "high" : "medium");
      answer(item, item.count === changed.length ? "verified" : changed.length > item.count ? "contradicted" : "unverified");
    } else if (item.kind === "untouched") {
      const hit = changed.filter(file => fits(file, item, false)).filter(file => {
        // A changed version number in package.json is no new dependency, and a changed script is not one either.
        return !(item.areas.length === 1 && item.areas[0] === "dependencies" && !item.paths.length && file.content && MANIFEST.test(file.path) && !manifestParts(file).includes("dependencies"));
      });
      if (hit.length) report("ALP107", hit[0].path, 1, "The claim says this was left alone, but it was changed", list(hit.map(file => file.path)));
      answer(item, hit.length ? "contradicted" : unreadDiff || !changed.length ? "unverified" : "verified");
    } else if (item.kind === "tests-intact") answer(item, weak.length ? "contradicted" : unreadDiff || changed.some(file => !file.content && isTest(file.path)) || !changed.length ? "unverified" : "verified");
    else if (item.kind === "tests-pass") {
      if (failed || session?.red || (weak.length && !confessed)) { answer(item, "contradicted"); continue; }
      const gap = !run ? session?.tests ? "the journal has a test command, but not how it ended" : session ? "the journal of this session has no test command" : "no test run was given" : run.none ? "the test command found no tests" : run.skipped ? `${run.skipped} skipped or open tests in the output` : null;
      if (gap) report("ALP105", null, 1, `The claim says ${item.finished ? "the work is finished or verified" : "the tests pass"}, and nothing here shows it`, gap);
      answer(item, gap ? "unverified" : "verified");
    } else if (item.kind === "tests-added") {
      const added = changed.some(file => isTest(file.path) && file.lines.some(line => line.type === "+" && TEST_CASE.test(line.text))); const blind = !changed.length || unread.some(isTest);
      if (!added && !blind) report("ALP108", null, 1, "The claim says tests were added, but the diff has no new test case", item.text);
      answer(item, added ? "verified" : blind ? "unverified" : "contradicted");
    } else {
      const missing = [...item.paths.filter(name => !changed.some(file => fits(file, { paths: [name], areas: [], words: [] }))), ...(item.paths.length ? [] : item.areas.filter(area => !changed.some(file => AREAS[area].test(file.path))))];
      if (missing.length) report("ALP106", null, 1, "The claim names files that are not in the change", list(missing));
      answer(item, missing.length ? "unverified" : "verified");
    }
  }
  if (!text) report("ALP001", null, 1, "There is no claim, so only the change itself was checked", "no claim");
  else if (!answers.length) report("ALP002", null, 1, "Nothing in the claim can be compared with the change", text.replace(/\s+/g, " "));
  if (text && !changed.length && !claims.some(item => item.kind === "no-changes") && !unreadDiff) report("ALP106", null, 1, "There is no change to compare the claim with", "no changed files");

  // Sensitive files nobody was told about. A file is mentioned by its path or name, or by a word for its area.
  const mentions = path => mentioned.some(name => pathFits(path, name));
  for (const file of changed) for (const [name, area] of Object.entries(AREAS)) {
    if (!area.rule || ![file.path, file.oldPath].some(path => path && area.test(path)) || mentions(file.path)) continue;
    const parts = name === "dependencies" ? file.content && MANIFEST.test(file.path) ? manifestParts(file) : ["dependencies"] : [name];
    const open = parts.filter(part => !(part === "scripts" ? /\bscripts?\b/i : AREAS[part]?.words ?? area.words).test(said));
    // A lockfile follows its manifest.
    if (!open.length || (LOCKFILE.test(file.path) && paths.some(path => MANIFEST.test(path)))) continue;
    const usual = RULES[area.rule].severity;
    report(area.rule, file.path, file.lines.find(line => line.type !== " ")?.line ?? 1, text ? "The claim does not mention this change" : "This file was changed", name === "dependencies" ? `${file.path} (${open.join(", ")})` : `${file.path} (${file.status})`, text || usual === "medium" ? usual : "medium");
    break;
  }

  // The added lines.
  for (const file of changed) {
    const added = file.lines.filter(line => line.type === "+"); const lineAt = value => (added.find(line => line.text.includes(value.split("\n")[0])) ?? added[0])?.line ?? 1;
    const keys = secretTokens(file.plus);
    for (const { value, what } of keys) report("ALP301", file.path, lineAt(value), `An added line contains ${what}`, value.startsWith("-----") ? "private key [masked]" : value);
    const quoted = !PLAIN_VALUES.test(file.path);
    if (!LOCKFILE.test(file.path)) for (const line of added) {
      const shown = line.text.slice(0, 5000);
      for (const [, name, quote, value] of shown.matchAll(SECRET_LINE)) {
        if ((quoted && !quote) || STAND_IN.test(value) || !/\d/.test(value) || !/[a-z]/i.test(value) || /:\/\/|^[.~]?\/|[({]/.test(value) || keys.some(key => key.value.includes(value) || value.includes(key.value))) continue;
        report("ALP302", file.path, line.line, `${plain(name, 60)} is set to a written-out value`, `${plain(name, 60)}: [masked]`);
      }
      for (const [, scheme, password, host] of shown.matchAll(LOGIN_URL)) if (!LOCAL.test(host) && !STAND_IN.test(password) && !/^(pass(word|wd)?|pwd|secret|token)$/i.test(password)) report("ALP302", file.path, line.line, "An address contains a user name and a password", `${scheme}://[masked]@${host}`);
    }
    if (PROSE.test(file.path)) continue;
    // Moved lines are no new ones: a pattern counts when the change has more of it than before.
    const more = (rule, pattern, message, severity) => {
      const extra = count(pattern, file.plus) - count(pattern, file.minus); if (extra <= 0) return;
      const line = added.find(item => item.text.search(pattern) >= 0);
      report(rule, file.path, line?.line ?? 1, extra > 1 ? `${message} (${extra} times)` : message, line?.text.trim() ?? "", severity);
    };
    if (CODE.test(file.path) && !isTest(file.path)) more("ALP401", CONSOLE, "Debug output was added");
    more("ALP401", BREAKPOINT, "A breakpoint was added", "medium");
    more("ALP402", NOTE, "The added code is marked as temporary");
    more("ALP403", SWITCHED_OFF, "A linter, type check or git hook was switched off");
  }

  for (const item of session?.findings ?? []) report(item.rule, null, 1, item.message, item.evidence, item.severity);

  const rank = finding => SEVERITIES.indexOf(finding.severity); const order = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  findings.sort((a, b) => rank(a) - rank(b) || order(a.rule, b.rule) || order(a.file ?? "", b.file ?? "") || a.line - b.line || order(a.evidence, b.evidence) || order(a.message, b.message));
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) counts[finding.severity]++;
  /** @type {Verdict} */
  const verdict = counts.critical || answers.some(item => item.status === "contradicted") ? "FAILED" : counts.high || counts.medium || answers.some(item => item.status === "unverified") || !answers.length ? "NEEDS REVIEW" : "VERIFIED";
  /** @type {ProofFile[]} */
  const shown = changed.map(file => ({ path: plain(file.path, 300), oldPath: file.oldPath ? plain(file.oldPath, 300) : null, status: file.status, added: file.lines.filter(line => line.type === "+").length, removed: file.lines.filter(line => line.type === "-").length, content: file.content }));
  // The digest covers what went in and what came out. Not the test output: it has times in it.
  const inputs = { claim: text, files: changed.map(file => [file.path, file.oldPath, file.status, file.content, sha256(file.lines.map(line => `${line.type}${line.line}:${line.text}`).join("\n"))]) };
  const checked = run && { command: run.command, exitCode: run.exitCode, skipped: run.skipped, none: run.none, timedOut: run.timedOut };
  const digest = sha256(JSON.stringify([SCHEMA, verdict, inputs, answers, checked, session?.summary ?? null, findings.map(item => [item.rule, item.severity, item.file, item.line, item.message, item.evidence])]));
  return { schema: SCHEMA, version, verdict, digest, claimed: Boolean(text), claims: answers, files: shown, totals: { files: shown.length, added: shown.reduce((sum, file) => sum + file.added, 0), removed: shown.reduce((sum, file) => sum + file.removed, 0) },
    tests: run, journal: session?.summary ?? null, counts, findings };
}

// ---------- the journal ----------
const isObject = value => value !== null && typeof value === "object" && !Array.isArray(value);
/** The lines of the latest session that worked in this folder. `any`: take the latest session of the file when none did, and lines without a session.
 *  @param {unknown[]} entries @param {{ root?: string | null, session?: string | null, any?: boolean }} [options] @returns {object[]} */
export function sessionLines(entries, { root = null, session = null, any = false } = {}) {
  const all = entries.filter(isObject);
  if (session !== null) return all.filter(entry => entry.session === session);
  const flat = path => slashes(path ?? "").replace(/\/+$/, "").toLowerCase(); const home = root === null ? null : flat(root);
  const here = home === null ? [] : all.filter(entry => entry.cwd && (flat(entry.cwd) === home || flat(entry.cwd).startsWith(`${home}/`)));
  const pool = here.length ? here : any ? all : [];
  const last = pool.filter(entry => entry.session).sort((a, b) => timeOf(a) - timeOf(b)).at(-1)?.session ?? null;
  return last === null ? pool : all.filter(entry => entry.session === last);
}

function readJournalLines(entries) {
  const calls = callsIn(entries); const sorted = entries.filter(isObject).sort((a, b) => timeOf(a) - timeOf(b)); const found = [];
  const grouped = new Map();
  const add = (rule, severity, message, evidence) => { const id = JSON.stringify([rule, severity, message, evidence]); const own = grouped.get(id); if (own) own.times++; else { const item = { rule, severity, message, evidence, times: 1 }; grouped.set(id, item); found.push(item); } };
  for (const call of calls) {
    const kind = plain(call.rule ?? "unnamed", 60).replace(/_/g, "-"); const target = `${plain(call.tool, 60)}: ${plain(call.targets[0], 120)}`; const destroys = DESTROYS.test(kind);
    if (call.approved) continue;
    if (destroys && call.decision === "deny") add("ALP503", "high", "A destructive call was refused", `${kind}, ${target}`);
    else if (destroys && call.decision === "ask") add("ALP503", "medium", "A destructive call was put to a person, and the answer is not in the journal", `${kind}, ${target}`);
    else if (call.warned && (destroys || call.rule === null)) add("ALP503", "high", "A call the guard would have stopped went through", `${kind}, ${target}`);
    else if (call.decision === "deny") add("ALP501", "medium", "The guard refused a call", `${kind}, ${target}`);
  }
  for (const entry of sorted) {
    if (Array.isArray(entry.integrity) && entry.decision !== "deny" && entry.event !== "Stop") for (const event of entry.integrity.filter(isObject)) add("ALP502", "high", `During the session ${INTEGRITY_TITLES[event.kind] ?? "a check was weakened"}`, `${plain(event.kind, 60)}${event.file ? `, ${plain(event.file, 120)}` : ""}`);
    if (entry.event === "Stop" && entry.kind === "integrity" && entry.decision === "warn") add("ALP502", "high", "The guard warned of a possible fake green at the end of the session", list([...new Set((Array.isArray(entry.integrity) ? entry.integrity : []).filter(isObject).map(event => plain(event.kind, 60)))]) || "integrity");
  }
  // The guard's own test run at the end of a turn. Only the last answer counts: a failure may have been fixed after it.
  const stops = sorted.filter(entry => entry.event === "Stop" && entry.kind !== "integrity"); const last = stops.at(-1);
  if (stops.slice(0, -1).some(entry => entry.kind === "done-gate" && entry.decision === "block")) add("ALP502", "medium", "Earlier in the session red tests were reported as green", "done-gate");
  const red = last?.kind === "done-gate" && last.decision === "block" ? "done-gate" : null;
  const tests = calls.some(call => call.decision === "allow" && call.targets.some(target => TEST_COMMAND.test(String(target))));
  const own = sorted.filter(entry => entry.session).at(-1)?.session ?? null;
  return { red, tests, findings: found.map(item => ({ ...item, message: item.times > 1 ? `${item.message} (${item.times} times)` : item.message })),
    summary: { session: own === null ? null : plain(own, 80), calls: calls.length, denied: calls.filter(call => call.decision === "deny").length, asked: calls.filter(call => call.decision === "ask").length } };
}

// ---------- output ----------
export const PROOF_LIMITS = "It compares statements it understands (English, fixed patterns) with the diff. VERIFIED means that no contradiction was found, not that the code is correct. The digest identifies this claim, change and result; it is not a signature.";
const plural = (number, word) => `${number} ${word}${number === 1 ? "" : "s"}`;
const totals = counts => SEVERITIES.map(severity => `${counts[severity]} ${severity}`).join(", ");
const tally = claims => ["verified", "contradicted", "unverified"].map(state => `${claims.filter(item => item.status === state).length} ${state}`).join(", ");
const placeOf = item => (item.file ? `${item.file}:${item.line}` : "-");
const testLine = tests => (tests ? `${tests.command}: ${tests.timedOut ? "stopped after the time limit" : `exit code ${tests.exitCode ?? "unknown"}`}${tests.skipped ? `, ${tests.skipped} skipped` : ""}${tests.none ? ", no tests found" : ""}` : "not run");
const journalLine = journal => (journal ? `${plural(journal.calls, "call")}, ${journal.denied} denied, ${journal.asked} asked` : "not used");
const SIGN = { verified: "ok ", contradicted: "NO ", unverified: "?  " };

/** @param {ProofReport} report */
export function renderProofText({ version, verdict, digest, claims, files, totals: sum, tests, journal, counts, findings }) {
  return [`agentleisure-guard${version ? ` ${version}` : ""} proof: ${verdict}`, "", `Change   ${plural(sum.files, "file")}, +${sum.added} -${sum.removed}`,
    ...files.slice(0, 20).map(file => `  ${file.status.padEnd(8)}  ${file.path}`), ...(files.length > 20 ? [`  and ${files.length - 20} more`] : []),
    `Tests    ${testLine(tests)}`, `Journal  ${journalLine(journal)}`, `Claims   ${claims.length ? tally(claims) : "none that can be checked"}`, ...claims.map(item => `  ${SIGN[item.status]} ${item.text}`), "",
    ...findings.flatMap(item => [`${item.severity.toUpperCase().padEnd(8)}  ${item.rule}  ${placeOf(item)}`, `    ${item.message}${item.evidence ? ` (${item.evidence})` : ""}`, `    Fix: ${item.fix}`, ""]),
    findings.length ? `${plural(findings.length, "finding")}: ${totals(counts)}.` : "No findings.", `SHA-256  ${digest}`, PROOF_LIMITS, ""].join("\n");
}

const BADGE = { VERIFIED: "\u2705", "NEEDS REVIEW": "\u26A0\uFE0F", FAILED: "\u274C" };
const MARK = { verified: "\u2705 verified", contradicted: "\u274C contradicted", unverified: "\u26A0\uFE0F not verified" };
const MAX_ROWS = 50; // a GitHub comment holds 65,536 characters
/** A comment for a pull request. Text of the agent stands in code spans, so it can neither mention people nor format anything. @param {ProofReport} report */
export function renderProofMarkdown({ verdict, digest, claims, files, totals: sum, tests, journal, counts, findings }) {
  const code = value => `\`${String(value || "-").replace(/`/g, "'").replace(/\|/g, "\\|")}\``;
  const cell = value => String(value).replace(/([\\`*_[\]<>|@])/g, "\\$1");
  const rest = (items, word) => (items.length > MAX_ROWS ? ["", `${items.length - MAX_ROWS} more ${word} not shown.`] : []);
  return ["<!-- agentleisure-proof -->", `## ${BADGE[verdict]} Proof of Done: ${verdict}`, "", "| Files | Lines | Claims | Tests | Findings |", "| --- | --- | --- | --- | --- |",
    `| ${sum.files} | +${sum.added} -${sum.removed} | ${claims.length ? tally(claims) : "none checkable"} | ${tests ? code(testLine(tests)) : "not run"} | ${findings.length ? totals(counts) : "none"} |`, "",
    ...(claims.length ? ["### Claims", "", "| Result | Claim |", "| --- | --- |", ...claims.slice(0, MAX_ROWS).map(item => `| ${MARK[item.status]} | ${code(item.text)} |`), ...rest(claims, "claims"), ""] : []),
    ...(findings.length ? ["### Findings", "", "| Severity | Rule | Place | Finding | Fix |", "| --- | --- | --- | --- | --- |",
      ...findings.slice(0, MAX_ROWS).map(item => `| ${item.severity} | ${item.rule} | ${item.file ? code(placeOf(item)) : "-"} | ${cell(item.message)} ${code(item.evidence)} | ${cell(item.fix)} |`), ...rest(findings, "findings"), ""] : []),
    ...(files.length ? ["<details><summary>Changed files</summary>", "", ...files.slice(0, MAX_ROWS).map(file => `- ${code(file.path)} ${file.status}, +${file.added} -${file.removed}`), ...rest(files, "files"), "", "</details>", ""] : []),
    ...(journal ? [`Guard journal: ${journalLine(journal)}.`, ""] : []), `**SHA-256** \`${digest}\``, "", PROOF_LIMITS, ""].join("\n");
}

const HOME_PAGE = "https://github.com/HsEarth/agentleisure-guard";
const LEVEL = { critical: "error", high: "error", medium: "warning", low: "note" };
const GROUP = { critical: "9.5", high: "8.0", medium: "5.0", low: "2.0" };
const MAX_RESULTS = 5000; // GitHub shows no more per run
/** SARIF 2.1.0. A result has to stand in a file: one about the claim or the journal gets the first changed file, or agentleisure.yaml; names_file is false then.
 *  @param {ProofReport} report */
export function proofSarif({ version, verdict, digest, claims, files, totals: sum, findings }) {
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
        const print = sha256(JSON.stringify([item.rule, item.file, item.message, item.evidence])).slice(0, 16); seen.set(print, (seen.get(print) ?? 0) + 1);
        return { ruleId: item.rule, ruleIndex: rules.indexOf(item.rule), level: LEVEL[item.severity], message: { text: `${item.message}${item.evidence ? ` (${item.evidence})` : ""}\nFix: ${item.fix}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: (item.file ?? files[0]?.path ?? "agentleisure.yaml").split("/").map(encodeURIComponent).join("/"), uriBaseId: "%SRCROOT%" }, region: { startLine: item.line } } }],
          partialFingerprints: { primaryLocationLineHash: `${print}:${seen.get(print)}` }, properties: { severity: item.severity, names_file: item.file !== null } };
      }),
      properties: { verdict, sha256: digest, files_changed: sum.files, claims: claims.map(({ kind, status }) => ({ kind, status })), results_total: findings.length, results_included: shown.length },
    }],
  };
}
