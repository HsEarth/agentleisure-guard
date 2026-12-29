// `agentleisure-guard team push` and `team pull`: the Team Hub (https://agentleisure.com/safety/team) from the command line.
//   push   POST /api/team/snapshots?actor=<who>&repo=<owner/name>: the numbers of the local journal, or of a saved report or proof
//   pull   GET /api/team/policy: the team's agentleisure.yaml and agentleisure.policy.json
// The key goes into the Authorization header and nowhere else. The hub keeps only counts, times, the verdict and the digest, so only those are
// sent: commands, paths, reasons and claim texts are taken out here, before the request. Nothing is sent without one of these two commands.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { MODES } from "./gateway/config.mjs";
import { lintYaml, parseYaml } from "./gateway/presets.mjs";
import { readJournal } from "./gateway/journal.mjs";
import { validatePolicy } from "./policy.mjs";
import { parseSince, securitySummary } from "./report-core.mjs";
import { journalPath } from "./report.mjs";

export const DEFAULT_HUB = "https://agentleisure.com";
const TIMEOUT_MS = 15_000; const MAX_ANSWER = 1_000_000;
const FILES = { yaml: "agentleisure.yaml", policy: "agentleisure.policy.json" };

/** The hub's address: https, or http on this machine. Throws on anything else, so that a key is not sent in the clear. */
export function hubUrl(env = process.env) {
  const given = env.AGENTLEISURE_HUB_URL || DEFAULT_HUB; let url; try { url = new URL(given); } catch { throw new Error("AGENTLEISURE_HUB_URL is not an address"); }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) throw new Error("AGENTLEISURE_HUB_URL has to start with https://");
  if (url.username || url.password || url.search || url.hash) throw new Error("AGENTLEISURE_HUB_URL has to be a plain address, without a login or a query");
  return url.href.replace(/\/+$/, "");
}
/** AGENTLEISURE_TEAM_KEY (an agent key) or AGENTLEISURE_LICENSE_KEY (a Team license) as the bearer token; with both, the license goes along and raises the tier. */
export function authHeaders(env = process.env) {
  const [team, license] = [env.AGENTLEISURE_TEAM_KEY, env.AGENTLEISURE_LICENSE_KEY].map(key => String(key ?? "").trim());
  if (!team && !license) throw new Error("no key: set AGENTLEISURE_TEAM_KEY (an agent key from https://agentleisure.com/console) or AGENTLEISURE_LICENSE_KEY (a Team license)");
  if ([team, license].some(key => /[^\x21-\x7e]/.test(key))) throw new Error("the key has characters that do not belong in one; copy it again");
  return { authorization: `Bearer ${team || license}`, ...(team && license ? { "x-agentleisure-license": license } : {}) };
}

/** What the hub reads of `report --summary --json` or `proof --json`, and nothing else. null when it is neither. @param {any} raw */
export function snapshotBody(raw) {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
  if (raw.schema === "agentleisure.proof/1") return { schema: raw.schema, verdict: raw.verdict, digest: raw.digest, totals: { files: raw.totals?.files }, claims: (raw.claims ?? []).map(() => ({})), findings: (raw.findings ?? []).map(() => ({})),
    ...(raw.journal ? { journal: { calls: raw.journal.calls, denied: raw.journal.denied } } : {}) };
  if (!raw.decisions || !("calls" in raw)) return null;
  const counts = Object.fromEntries(["allow", "ask", "deny"].map(name => [name, { count: raw.decisions[name]?.count }]));
  const { warnings, prompt, calls } = raw.contextBloat ?? {};
  return { from: raw.from ?? null, to: raw.to ?? null, calls: raw.calls, decisions: counts, replayRatio: raw.replayRatio ?? null, ...(raw.contextBloat ? { contextBloat: { warnings, prompt, calls } } : {}),
    rules: (Array.isArray(raw.rules) ? raw.rules : []).filter(item => item?.rule === "loop" || item?.rule === "loop_stopped").map(item => ({ rule: item.rule, deny: item.deny })) };
}

const ACTOR = /^[\p{L}\p{N}][\p{L}\p{N} ._@+-]{0,63}$/u; const REPO = /^[A-Za-z0-9_.-]{1,100}(\/[A-Za-z0-9_.-]{1,100}){0,2}$/;
export function whoAmI(env = process.env) {
  const name = String(env.AGENTLEISURE_ACTOR || env.GITHUB_ACTOR || env.USER || env.USERNAME || "").replace(/[^\p{L}\p{N} ._@+-]/gu, "-").replace(/^[^\p{L}\p{N}]+/u, "").slice(0, 64);
  return name || "unknown";
}
export function whichRepo(cwd, env = process.env) {
  if (REPO.test(env.GITHUB_REPOSITORY ?? "")) return env.GITHUB_REPOSITORY;
  let remote = ""; try { remote = execFileSync("git", ["config", "--get", "remote.origin.url"], { cwd, encoding: "utf8", windowsHide: true, timeout: 5000, stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch { /* no git, or no origin */ }
  const found = /[/:]([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/.exec(remote)?.[1];
  return found && REPO.test(found) ? found : basename(cwd).replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 100) || "project";
}

const WHY = { invalid_agent_key: "the hub does not know this key", invalid_license: "the license was not accepted", rate_limited: "too many requests; try again in a minute", revision_conflict: "someone saved another version; run team pull first",
  invalid_actor: "the hub does not accept this --actor", invalid_repo: "the hub does not accept this --repo", team_hub_unavailable: "the hub is not available right now; nothing was confirmed as saved" };
/** One request to the hub. Never follows a redirect, so the key stays with the address it was meant for. */
export async function hubRequest(path, { method = "GET", body, env = process.env, fetch: send = globalThis.fetch, timeoutMs = TIMEOUT_MS } = {}) {
  const headers = { accept: "application/json", ...authHeaders(env), ...(body === undefined ? {} : { "content-type": "application/json" }) };
  let response; let text;
  try { response = await send(`${hubUrl(env)}${path}`, { method, headers, ...(body === undefined ? {} : { body: JSON.stringify(body) }), redirect: "error", signal: AbortSignal.timeout(timeoutMs) }); text = await response.text(); }
  catch (error) { if (/AGENTLEISURE_HUB_URL/.test(error?.message ?? "")) throw error; throw new Error("the hub cannot be reached"); }
  let answer = null; try { answer = text.length <= MAX_ANSWER ? JSON.parse(text) : null; } catch { /* below */ }
  if (!response.ok) { const code = /^[a-z_]{1,40}$/.test(answer?.error ?? "") ? answer.error : null; throw new Error(`the hub refused it: ${WHY[code] ?? code ?? "no reason given"} (HTTP ${response.status})`); }
  if (answer === null || typeof answer !== "object") throw new Error("the hub gave no usable answer");
  return answer;
}

/** Sends one snapshot. `source` is the parsed output of report or proof. */
export async function pushSnapshot(source, { actor, repo, ...options } = {}) {
  const body = snapshotBody(source); if (!body) throw new Error("this is neither the output of \"report --summary --json\" nor of \"proof --json\"");
  if (!ACTOR.test(actor ?? "")) throw new Error("--actor has to be 1 to 64 letters, digits, spaces or . _ @ + -");
  if (!REPO.test(repo ?? "")) throw new Error("--repo has to look like owner/name");
  return hubRequest(`/api/team/snapshots?${new URLSearchParams({ actor, repo })}`, { ...options, method: "POST", body });
}

const sha = text => createHash("sha256").update(text, "utf8").digest("hex");
function problemsOf({ yaml, policy }) {
  const found = [];
  if (yaml !== null) { found.push(...lintYaml(yaml).map(({ line, why }) => `${FILES.yaml}: line ${line} ${why}`)); const config = parseYaml(yaml); if (config?.mode !== undefined && !MODES.includes(config.mode)) found.push(`${FILES.yaml}: mode has to be ${MODES.join(", ")}`); }
  if (policy !== null) { try { found.push(...validatePolicy(JSON.parse(policy)).errors.map(error => `${FILES.policy}: ${error}`)); } catch { found.push(`${FILES.policy}: is not valid JSON`); } }
  return found;
}
/** Fetches the team policy and writes its files. Without `force` a local file with other contents is left alone, and then nothing is written.
 *  @returns {Promise<{ status: "none" | "differs" | "done", revision: number, files: { file: string, status: "created" | "unchanged" | "replaced" | "differs", backup?: string }[] }>} */
export async function pullPolicy({ cwd = process.cwd(), force = false, now = Date.now(), ...options } = {}) {
  const doc = await hubRequest("/api/team/policy", options); const text = value => (typeof value === "string" && value ? value : null);
  const got = { yaml: text(doc.yaml), policy: text(doc.policy) }; const revision = Number.isSafeInteger(doc.revision) ? doc.revision : 0;
  if (got.yaml === null && got.policy === null) return { status: "none", revision, files: [] };
  for (const key of ["yaml", "policy"]) if (got[key] !== null && doc.sha256?.[key] && sha(got[key]) !== doc.sha256[key]) throw new Error(`${FILES[key]} does not fit its SHA-256; nothing was written`);
  const problems = problemsOf(got); if (problems.length) throw new Error(`the team policy cannot be used, nothing was written:\n  ${problems.join("\n  ")}`);
  const files = Object.entries(got).filter(([, value]) => value !== null).map(([key, value]) => { const path = join(cwd, FILES[key]); const before = existsSync(path) ? readFileSync(path, "utf8") : null; return { file: FILES[key], path, value, before, status: before === null ? "created" : before === value ? "unchanged" : force ? "replaced" : "differs" }; });
  const view = files.map(({ file, status }) => ({ file, status }));
  if (files.some(item => item.status === "differs")) return { status: "differs", revision, files: view };
  for (const [at, item] of files.entries()) {
    if (item.status === "unchanged") continue;
    if (item.status === "replaced") {
      const folder = join(cwd, ".agentleisure", "policy-backups"); mkdirSync(folder, { recursive: true });
      if (!existsSync(join(cwd, ".agentleisure", ".gitignore"))) writeFileSync(join(cwd, ".agentleisure", ".gitignore"), "*\n");
      const name = `${new Date(now).toISOString().replace(/[:.]/g, "-")}-${item.file}`; writeFileSync(join(folder, name), item.before); view[at].backup = `.agentleisure/policy-backups/${name}`;
    }
    writeFileSync(item.path, item.value);
  }
  return { status: "done", revision, files: view };
}

const USAGE = `usage: agentleisure-guard team push [--since 24h] [--file <report.json | proof.json>] [--actor <name>] [--repo <owner/name>] [--dry-run] [--json]
       agentleisure-guard team pull [--force] [--json]

push  sends the numbers of the local journal (or of a saved "report --summary --json" or "proof --json") to the Team Hub: counts, times, the
      verdict and the digest. No command, path or text of yours is sent. --dry-run prints what would be sent and sends nothing.
pull  writes the team's agentleisure.yaml and agentleisure.policy.json into this folder. A file with other contents is replaced only with
      --force; the old one is kept in .agentleisure/policy-backups.
Environment: AGENTLEISURE_TEAM_KEY (agent key) or AGENTLEISURE_LICENSE_KEY (Team license); AGENTLEISURE_HUB_URL (default ${DEFAULT_HUB}).
Exit codes: 0 done, 1 refused, not reachable or a local file differs, 2 wrong option.
`;
export async function runTeam(argv = [], { cwd = process.cwd(), env = process.env, now = Date.now(), fetch: send = globalThis.fetch, out = text => process.stdout.write(text), err = text => process.stderr.write(text) } = {}) {
  const fail = message => { err(`${message}\n${USAGE}`); return 2; };
  if (argv.includes("--help")) { out(USAGE); return 0; }
  const [action, ...flags] = argv; const known = { push: { "--since": 1, "--file": 1, "--actor": 1, "--repo": 1, "--dry-run": 0, "--json": 0 }, pull: { "--force": 0, "--json": 0 } }[action];
  if (!known) return fail("team knows push and pull");
  const given = {};
  for (let index = 0; index < flags.length; index++) {
    const flag = flags[index]; if (!Object.hasOwn(known, flag)) return fail(`unknown option ${flag}`);
    if (!known[flag]) { given[flag] = true; continue; }
    if (flags[index + 1] === undefined || flags[index + 1].startsWith("--")) return fail(`${flag} needs a value`);
    given[flag] = flags[++index];
  }
  if (given["--since"] && given["--file"]) return fail("--since belongs to the journal, not to --file");
  try {
    if (action === "pull") {
      const result = await pullPolicy({ cwd, force: given["--force"], env, now, fetch: send });
      if (given["--json"]) out(`${JSON.stringify(result, null, 2)}\n`);
      else if (result.status === "none") out("The team has no policy yet. Save one at the Team Hub first.\n");
      else out(`Team policy, revision ${result.revision}\n${result.files.map(item => `  ${item.file}: ${item.status === "differs" ? "has other contents here" : item.status}${item.backup ? `, the old one is ${item.backup}` : ""}\n`).join("")}${result.status === "differs" ? "Nothing was written. Use --force to replace it; the old file is kept.\n" : ""}`);
      return result.status === "differs" ? 1 : 0;
    }
    const since = given["--since"] === undefined ? null : parseSince(given["--since"], now);
    if (given["--since"] !== undefined && since === null) return fail("--since: use 30m, 24h, 7d, 2w or an ISO time");
    let source;
    if (given["--file"]) { try { source = JSON.parse(readFileSync(given["--file"], "utf8").replace(/^\uFEFF/, "")); } catch { throw new Error(`${given["--file"]} cannot be read as JSON`); } }
    else { const path = journalPath(env, cwd); if (!path || !existsSync(path)) throw new Error("there is no journal yet; the hook and the gateway write it as the agent works"); source = JSON.parse(JSON.stringify(securitySummary(readJournal(path).filter(entry => entry && typeof entry === "object"), { since }))); }
    const actor = given["--actor"] ?? whoAmI(env); const repo = given["--repo"] ?? whichRepo(cwd, env);
    if (given["--dry-run"]) { const body = snapshotBody(source); if (!body) throw new Error("this is neither the output of \"report --summary --json\" nor of \"proof --json\""); out(`${JSON.stringify({ actor, repo, body }, null, 2)}\n`); return 0; }
    const answer = await pushSnapshot(source, { actor, repo, env, fetch: send });
    if (given["--json"]) out(`${JSON.stringify(answer, null, 2)}\n`);
    else { const alerts = answer.alerts?.events ?? []; out(`Sent to the Team Hub as ${actor}, ${repo}: ${answer.snapshot?.kind ?? "snapshot"} ${answer.snapshot?.id ?? ""}\n${alerts.length ? `Alerts raised: ${alerts.join(", ")}\n` : ""}`); }
    return 0;
  } catch (error) { err(`${error instanceof Error ? error.message : error}\n`); return 1; }
}
