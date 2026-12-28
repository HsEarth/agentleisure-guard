// `agentleisure-guard pr-comment`: one comment on a pull request with what audit and proof found. A second run changes that comment instead of
// adding another. It reads the JSON reports of the two commands, starts no program, and talks only to the GitHub API.
//   agentleisure-guard audit --json > audit.json
//   agentleisure-guard proof --diff change.diff --claim-file claim.txt --json > proof.json
//   agentleisure-guard pr-comment --audit audit.json --proof proof.json --strict
import { appendFileSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

export const MARKER = "<!-- agentleisure-guard-pr -->";
const USAGE = `usage: agentleisure-guard pr-comment [--audit <audit.json>] [--proof <proof.json>] [--repo <owner/name>] [--pr <number>]
                                     [--author <login>] [--dry-run] [--strict]

Writes a short summary of "audit --json" and "proof --json" as one comment on a pull request, and updates that comment on the next run.
--audit <path>    the report of agentleisure-guard audit --json
--proof <path>    the report of agentleisure-guard proof --json; at least one of the two is needed
--repo, --pr      default: GITHUB_REPOSITORY and the pull request of the event in GITHUB_EVENT_PATH
--author <login>  whose earlier comment may be changed; default: one written by a bot, as with the workflow's GITHUB_TOKEN
--dry-run         print the comment and send nothing
--strict          exit code 1 on a critical or high finding, or a config file that could not be checked
The token comes from GITHUB_TOKEN and needs pull-requests: write. In GitHub Actions the summary of the run gets the same text.
A pull request from a fork gets no comment: its token can only read. The text is then in the summary of the run.
Exit codes: 0 done; 1 --strict stopped it; 2 wrong option or a report that cannot be read; 3 the comment could not be written.
`;
const LEVELS = ["critical", "high", "medium", "low"];
const MAX_ROWS = 10;
const MAX_PAGES = 50;
const MARK = { VERIFIED: "✅", "NEEDS REVIEW": "⚠️", FAILED: "❌" };
const isMap = value => value !== null && typeof value === "object" && !Array.isArray(value);
class CommentError extends Error {}

// The reports quote the pull request, which anybody can write: one line, no Markdown, HTML or links, and an @ that mentions nobody.
const GAP = String.fromCharCode(0x200b);
const line = (value, max) => { const flat = [...String(value ?? "").replace(/\s+/g, " ").trim()]; return flat.length > max ? `${flat.slice(0, max - 1).join("")}…` : flat.join(""); };
const cell = value => line(value, 240).replace(/&/g, "&amp;").replace(/([\\`*_[\]|~])/g, "\\$1").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/:\/\/|www\.|[@#]/gi, found => `${found[0]}${GAP}${found.slice(1)}`);
const code = value => `\`${line(value, 160).replace(/`/g, "'").replace(/\|/g, "\\|") || "-"}\``;

/** A report as the two commands print it; throws when it is something else. */
function checked(report, kind) {
  const fine = isMap(report) && isMap(report.counts) && LEVELS.every(level => Number.isInteger(report.counts[level])) && Array.isArray(report.findings) && report.findings.every(isMap)
    && (kind === "audit" ? Array.isArray(report.files) && Array.isArray(report.skipped) : Object.hasOwn(MARK, report.verdict) && /^[0-9a-f]{64}$/.test(report.digest));
  if (!fine) throw new CommentError(`this is not a report of agentleisure-guard ${kind} --json`);
  return report;
}

/** True when --strict has to stop the run: the same rule as audit --strict and proof --strict. */
export const isBlocking = ({ audit = null, proof = null }) => [audit, proof].some(report => report && report.counts.critical + report.counts.high > 0) || (audit?.skipped.length ?? 0) > 0;

/** The comment, from one or both reports. The same reports give the same text. */
export function renderPrComment({ audit = null, proof = null }) {
  if (!audit && !proof) throw new CommentError("give an audit report, a proof report or both");
  if (audit) checked(audit, "audit");
  if (proof) checked(proof, "proof");
  const row = (name, result, counts) => `| ${name} | ${result} | ${LEVELS.map(level => counts[level]).join(" | ")} |`;
  const found = [proof, audit].flatMap(report => report?.findings ?? []).sort((a, b) => LEVELS.indexOf(a.severity) - LEVELS.indexOf(b.severity));
  const files = audit ? `${audit.files.length} file${audit.files.length === 1 ? "" : "s"} checked${audit.skipped.length ? `, ${audit.skipped.length} could not be checked` : ""}` : "";
  return [MARKER, "## AgentLeisure Guard", "", "| Check | Result | Critical | High | Medium | Low |", "| --- | --- | --- | --- | --- | --- |",
    ...(proof ? [row("Does the description fit the diff?", `${MARK[proof.verdict]} ${proof.verdict}`, proof.counts)] : []),
    ...(audit ? [row("Files the agent obeys", files, audit.counts)] : []), "",
    ...(found.length ? ["| Severity | Rule | Place | Finding |", "| --- | --- | --- | --- |",
      ...found.slice(0, MAX_ROWS).map(item => `| ${cell(item.severity)} | ${cell(item.rule)} | ${item.file ? code(item.line ? `${item.file}:${item.line}` : item.file) : "-"} | ${cell(item.message)} |`),
      ...(found.length > MAX_ROWS ? ["", `${found.length - MAX_ROWS} more in the reports.`] : [])] : ["No findings."]), "",
    ...(audit?.skipped.length ? [`Not checked: ${audit.skipped.slice(0, MAX_ROWS).map(item => code(item?.file)).join(", ")}${audit.skipped.length > MAX_ROWS ? ` and ${audit.skipped.length - MAX_ROWS} more` : ""}.`, ""] : []),
    ...(proof ? [`Proof of Done, SHA-256 \`${proof.digest}\`. It is a digest, not a signature.`, ""] : []),
    "Fixed patterns, no model: no finding does not mean that the code is right or safe.", ""].join("\n");
}

/** Creates the comment, or changes the one an earlier run wrote. Only a comment that starts with the marker and comes from a bot (or from `author`)
 *  is changed: anybody can put the marker into a comment of their own.
 *  @returns {Promise<{ action: "created" | "updated" | "unchanged", id: number, url: string | null }>} */
export async function upsertComment({ repo, pr, body, token, author = null, api = "https://api.github.com", fetch: request = globalThis.fetch, timeoutMs = 20_000 }) {
  const call = async (path, method = "GET", content = undefined) => {
    let response;
    try {
      response = await request(`${api.replace(/\/+$/, "")}/repos/${repo}/issues/${path}`, { method, signal: AbortSignal.timeout(timeoutMs), redirect: "error",
        headers: { accept: "application/vnd.github+json", authorization: `Bearer ${token}`, "user-agent": "agentleisure-guard", "x-github-api-version": "2022-11-28", ...(content ? { "content-type": "application/json" } : {}) },
        ...(content ? { body: JSON.stringify(content) } : {}) });
    } catch (error) { throw new CommentError(`GitHub could not be reached (${method}, ${error?.name ?? "error"})`); }
    if (!response.ok) throw new CommentError(`GitHub answered ${response.status} (${method})${response.status === 403 || response.status === 404 ? ", the token needs pull-requests: write" : ""}`);
    try { return await response.json(); } catch { throw new CommentError(`GitHub sent an answer that is not JSON (${method})`); }
  };
  const ours = comment => typeof comment?.body === "string" && comment.body.startsWith(MARKER) && (author ? comment.user?.login?.toLowerCase() === author.toLowerCase() : comment.user?.type === "Bot");
  let old = null;
  for (let page = 1; !old; page++) {
    const list = await call(`${pr}/comments?per_page=100&page=${page}`);
    if (!Array.isArray(list)) throw new CommentError("GitHub sent no list of comments");
    old = list.find(ours) ?? null;
    if (list.length < 100) break;
    // Going on without having seen them all could add a second comment.
    if (!old && page >= MAX_PAGES) throw new CommentError(`there are more than ${MAX_PAGES * 100} comments, too many to look for the earlier one`);
  }
  if (old && old.body.replace(/\r\n/g, "\n").trim() === body.trim()) return { action: "unchanged", id: old.id, url: old.html_url ?? null };
  const saved = old ? await call(`comments/${old.id}`, "PATCH", { body }) : await call(`${pr}/comments`, "POST", { body });
  return { action: old ? "updated" : "created", id: saved.id, url: saved.html_url ?? null };
}

export async function runPrComment(argv = [], { cwd = process.cwd(), env = process.env, fetch: request = globalThis.fetch, out = text => process.stdout.write(text), err = text => process.stderr.write(text) } = {}) {
  const values = {}; let strict = false; let dry = false;
  const fail = message => { err(`${message}\n${USAGE}`); return 2; };
  for (let index = 0; index < argv.length; index++) {
    const word = argv[index];
    if (word === "--help" || word === "-h") { out(USAGE); return 0; }
    if (word === "--strict") strict = true;
    else if (word === "--dry-run") dry = true;
    else if (["--audit", "--proof", "--repo", "--pr", "--author"].includes(word)) {
      const value = argv[++index];
      if (!value || value.startsWith("--")) return fail(`${word} needs a value`);
      if (values[word] !== undefined) return fail(`${word} can be given once`);
      values[word] = value;
    } else return fail(`unknown option ${word}`);
  }
  if (!values["--audit"] && !values["--proof"]) return fail("give --audit, --proof or both");

  const reports = {};
  for (const kind of ["audit", "proof"]) if (values[`--${kind}`]) {
    const path = values[`--${kind}`];
    try { reports[kind] = checked(JSON.parse(readFileSync(resolve(cwd, path), "utf8")), kind); }
    catch (error) { err(`${path}: ${error instanceof CommentError ? error.message : "cannot be read as JSON"}\n`); return 2; }
  }
  const body = renderPrComment(reports); const verdict = strict && isBlocking(reports) ? 1 : 0;
  if (dry) { out(body); return verdict; }

  let event = {};
  if (env.GITHUB_EVENT_PATH) { try { event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8")); } catch { /* --pr and --repo still work */ } }
  const pull = event?.pull_request; const repo = values["--repo"] ?? env.GITHUB_REPOSITORY; const pr = String(values["--pr"] ?? pull?.number ?? "");
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo ?? "")) return fail("no repository: give --repo <owner/name> or set GITHUB_REPOSITORY");
  if (!/^[1-9]\d{0,9}$/.test(pr)) return fail("no pull request: give --pr <number>, or run it on the pull_request event");
  let summary = "";
  if (env.GITHUB_STEP_SUMMARY) { try { appendFileSync(env.GITHUB_STEP_SUMMARY, `${body}\n`); summary = " The result is in the summary of the run."; } catch { err("The summary of the run could not be written.\n"); } }
  if (pull && String(pull.number) === pr && pull.base?.repo?.full_name && pull.head?.repo?.full_name !== pull.base.repo.full_name) {
    out(`Pull request ${pr} comes from a fork, so its token cannot write a comment.${summary}\n`); return verdict;
  }
  if (!env.GITHUB_TOKEN) return fail("GITHUB_TOKEN is not set");
  try {
    const { action, url } = await upsertComment({ repo, pr, body, token: env.GITHUB_TOKEN, author: values["--author"] ?? null, api: env.GITHUB_API_URL || undefined, fetch: request });
    out(`Comment ${action}${url ? `: ${url}` : ""}\n`);
  } catch (error) {
    if (!(error instanceof CommentError)) throw error;
    err(`The comment could not be written: ${error.message}.${summary}\n`);
    return verdict || 3;
  }
  return verdict;
}
