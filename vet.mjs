// `agentleisure-guard vet`: a look at agent skills, plugins and MCP servers before (and after) they are trusted.
//   agentleisure-guard vet [<path>] [--approve [--force]] [--offline | --all-packages] [--json] [--strict]
// Reads instructions and scripts (rules in vet-core.mjs), compares them with the hashes a person approved, and asks osv.dev about the
// versions of MCP and agent packages. It starts nothing it finds. The hook uses changedUnits() and never goes to the network.
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, renameSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { decodeText } from "./audit-core.mjs";
import { plain } from "./report-core.mjs";
import { MCP_CONFIG, VET_RULES, countFindings, sortFindings, vetFiles, vetKind } from "./vet-core.mjs";

const USAGE = `usage: agentleisure-guard vet [<path>] [--approve [--force]] [--offline | --all-packages] [--json] [--strict]

Looks at agent skills, plugins and MCP servers: orders and scripts that send out files or keys, code in disguise, hidden characters, reads of
credentials, "run this without asking", and package versions with an entry at osv.dev. Starts nothing that it finds.
<path>          a skill, a plugin, a config file or any folder (default: the skill, plugin and MCP places of this project)
--approve       remember the content as approved. The hook asks again when it changes. Refused on a critical finding
--force         approve in spite of a critical finding
--offline       do not ask osv.dev. Otherwise the names and versions of MCP and agent packages are sent there, and nothing else
--all-packages  ask about every package of the lock file, not only MCP and agent packages
--json          the report as data
--strict        exit code 1 on a critical or high finding, or when a file could not be checked
Exit codes: 0 done, also with findings; 1 --strict or --approve stopped it; 2 wrong option or no such path.
`;
export const VET_LIMITS = "It looks for known patterns. No finding does not mean that a skill is safe: code that is written differently, packages it installs later and what a remote server does are not judged.";
const SKIP = new Set([".git", "node_modules", ".venv", "venv", "__pycache__", ".next"]);
const MAX_FILES = 2000; const MAX_BYTES = 2_000_000;
const slashes = path => path.replace(/\\/g, "/");
const isMap = value => value !== null && typeof value === "object" && !Array.isArray(value);
const hash = value => createHash("sha256").update(value).digest("hex");
const stable = value => JSON.stringify(value, (_, item) => (isMap(item) ? Object.fromEntries(Object.entries(item).sort(([a], [b]) => (a < b ? -1 : 1))) : item));
const readJson = path => { try { return JSON.parse(readFileSync(path, "utf8").replace(/^\uFEFF/, "")); } catch { return null; } };

// ---------- files ----------
/** Every file below a path, in a fixed order. A linked folder is not entered; it is listed as skipped. */
function listFiles(path) {
  const files = []; const skipped = [];
  const enter = (folder, depth) => {
    let items; try { items = readdirSync(folder, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1)); } catch { skipped.push({ file: folder, reason: "folder cannot be read" }); return; }
    for (const item of items) {
      const full = join(folder, item.name);
      if (item.isSymbolicLink()) { let folderLink = false; try { folderLink = statSync(full).isDirectory(); } catch { /* a dead link */ } if (folderLink) skipped.push({ file: full, reason: "a linked folder is not entered" }); else files.push(full); }
      else if (item.isDirectory()) { if (SKIP.has(item.name)) { if (item.name === "node_modules" || /venv$/.test(item.name)) skipped.push({ file: full, reason: "installed packages are not read" }); } else if (depth > 20) skipped.push({ file: full, reason: "too deep" }); else enter(full, depth + 1); }
      else if (item.isFile()) files.push(full);
      if (files.length > MAX_FILES) return;
    }
  };
  if (statSync(path).isDirectory()) enter(path, 0); else files.push(path);
  if (files.length > MAX_FILES) { files.length = MAX_FILES; skipped.push({ file: path, reason: `more than ${MAX_FILES} files; the rest was not read` }); }
  return { files, skipped };
}
const under = (path, folder) => path === folder || slashes(path).startsWith(`${slashes(folder).replace(/\/$/, "")}/`);
const labelOf = (path, root) => { const inside = relative(root, path); return inside && !inside.startsWith("..") && !isAbsolute(inside) ? slashes(inside) : slashes(path); };

const PLACES = [".claude/skills", ".claude/plugins", ".claude/commands", ".claude/agents", ".cursor/skills", ".cursor/rules", ".codex/skills", ".agents/skills", ".windsurf/skills", ".openhands/skills", ".openhands/microagents", ".gemini/skills", ".gemini/extensions", "skills", "mcp-servers"];
const CONFIGS = [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".codex/mcp.json", ".openhands/mcp.json", "mcp.json"];
const HOME_CONFIGS = [".claude.json", ".cursor/mcp.json", ".codeium/windsurf/mcp_config.json", ".gemini/settings.json", "Library/Application Support/Claude/claude_desktop_config.json", ".config/Claude/claude_desktop_config.json", "AppData/Roaming/Claude/claude_desktop_config.json"];
/** The skill, plugin and MCP places that exist in a project. @param {string} root */
export const agentPlaces = root => [...PLACES, ...CONFIGS].map(place => join(root, place)).filter(existsSync);

// ---------- what a person approves: one skill, one plugin, one MCP server ----------
/** @typedef {{ id: string, kind: "skill" | "plugin" | "mcp", name: string, path: string, hash: string }} Unit */
const serversOf = path => { const found = readJson(path); const map = isMap(found?.mcpServers) ? found.mcpServers : MCP_CONFIG.test(slashes(path)) && isMap(found?.servers) ? found.servers : {}; return Object.entries(map); };
/** The hash of a folder: the names and contents of all its files, but not .git and installed packages. null when it is gone. */
export function folderHash(folder) {
  try { return hash(listFiles(folder).files.map(file => { let own = ""; try { own = lstatSync(file).size > 50_000_000 ? `size:${lstatSync(file).size}` : hash(readFileSync(file)); } catch { own = "unreadable"; } return `${slashes(relative(folder, file))}\0${own}`; }).join("\n")); } catch { return null; }
}
/** The skills, plugins and servers at a path. @param {string} path @returns {Unit[]} */
export function unitsAt(path) {
  /** @type {Unit[]} */
  const units = []; const full = resolve(path); let folder = false; try { folder = statSync(full).isDirectory(); } catch { return []; }
  const servers = file => { for (const [name, server] of serversOf(file)) units.push({ id: `mcp:${slashes(file)}#${name}`, kind: "mcp", name, path: file, hash: hash(stable(server)) }); };
  if (!folder) {
    if (serversOf(full).length) servers(full);
    else if (/^SKILL\.md$/i.test(basename(full))) units.push({ id: `skill:${slashes(dirname(full))}`, kind: "skill", name: basename(dirname(full)), path: dirname(full), hash: folderHash(dirname(full)) ?? "" });
    return units;
  }
  const { files } = listFiles(full); const roots = new Map();
  for (const file of files) {
    if (/[\\/]\.(claude|cursor)-plugin[\\/]plugin\.json$/i.test(file)) roots.set(dirname(dirname(file)), "plugin");
    else if (/^SKILL\.md$/i.test(basename(file)) && !roots.has(dirname(file))) roots.set(dirname(file), "skill");
    else if (MCP_CONFIG.test(slashes(file))) servers(file);
  }
  // A skill inside a plugin or inside another skill is part of that one.
  const names = [...roots.keys()].filter(place => ![...roots.keys()].some(other => other !== place && under(place, other)));
  for (const place of names) units.push({ id: `${roots.get(place)}:${slashes(place)}`, kind: roots.get(place), name: basename(place), path: place, hash: folderHash(place) ?? "" });
  return units.sort((a, b) => (a.id < b.id ? -1 : 1));
}

// ---------- the approved hashes ----------
/** Outside the project, in a folder the agent may not change: ~/.agentleisure/vetted-hashes.json, or AGENTLEISURE_VETTED. */
export const vettedPath = (env = process.env) => env.AGENTLEISURE_VETTED || join(env.HOME || env.USERPROFILE || homedir(), ".agentleisure", "vetted-hashes.json");
export function readVetted(file) { const found = readJson(file); return isMap(found?.units) ? found.units : {}; }
/** Remembers units as approved. @param {string} file @param {Unit[]} units @param {number} [now] */
export function approveUnits(file, units, now = Date.now()) {
  const known = readVetted(file); for (const { id, kind, name, path, hash: value } of units) known[id] = { kind, name, path, hash: value, approved: new Date(now).toISOString() };
  mkdirSync(dirname(file), { recursive: true }); const part = `${file}.${process.pid}.tmp`; writeFileSync(part, `${JSON.stringify({ version: 1, units: known }, null, 2)}\n`, { mode: 0o600 });
  try { renameSync(part, file); } catch { writeFileSync(file, `${JSON.stringify({ version: 1, units: known }, null, 2)}\n`); }
}
/** The approved units that are different on disk now. A deleted one is no change: it can do nothing. `scope`: only units at or below these folders.
 *  @param {string} file @param {{ scope?: string[] | null }} [options] @returns {(Unit & { approved: string })[]} */
export function changedUnits(file, { scope = null } = {}) {
  const out = [];
  for (const [id, item] of Object.entries(readVetted(file))) {
    if (!isMap(item) || typeof item.path !== "string" || (scope && !scope.some(folder => under(resolve(item.path), resolve(folder))))) continue;
    let now = null;
    if (item.kind === "mcp") { const server = serversOf(item.path).find(([name]) => name === item.name); now = server ? hash(stable(server[1])) : null; } else if (existsSync(item.path)) now = folderHash(item.path);
    if (now !== null && now !== item.hash) out.push({ id, kind: item.kind, name: item.name, path: item.path, hash: now, approved: item.approved });
  }
  return out;
}

// ---------- packages and osv.dev ----------
const AGENT_PACKAGE = /mcp|modelcontextprotocol|agent|claude|anthropic|openai|langchain|langgraph|llama[-_]?index|crewai|autogen|copilot|smithery|litellm|skills?\b|^ai$|^@ai-sdk\//i;
const NPM_NAME = /^(@[\w.~-]+\/)?[\w.~-]+$/; const VERSION = /^v?\d+(\.\d+){1,3}([-+.]?[\w.+-]+)?$/;
/** @typedef {{ ecosystem: "npm" | "PyPI", name: string, version: string, file: string }} Package */
function commandPackages(words, file) {
  const out = []; const program = basename(String(words[0] ?? "")).toLowerCase().replace(/\.(cmd|exe)$/, ""); const rest = words.slice(1).map(String);
  if (program === "cmd" && /^\/c$/i.test(rest[0] ?? "")) return commandPackages(rest.slice(1), file);
  const npm = /^(npx|bunx|pnpx)$/.test(program) || (/^(npm|pnpm|yarn|bun)$/.test(program) && /^(exec|x|dlx)$/.test(rest[0] ?? "")); const python = /^(uvx|pipx|uv)$/.test(program);
  if (npm || python) for (const word of rest) {
    const found = npm ? /^((?:@[\w.~-]+\/)?[\w.~-]+)@(\d[\w.+-]*)$/.exec(word) : /^([\w.-]+)(?:\[[\w,-]+\])?(?:==|@)(\d[\w.+!-]*)$/.exec(word);
    if (found) { out.push({ ecosystem: npm ? "npm" : "PyPI", name: found[1], version: found[2], file, named: true }); }
  }
  const at = rest.indexOf("--"); return at >= 0 ? [...out, ...commandPackages(rest.slice(at + 1), file)] : out;
}
/** Exact package versions named in lock files, package.json, requirements and MCP settings at a path. A range is no version: those are counted.
 *  Packages from another registry than npm's own are left out: their names are nobody else's business.
 *  @param {string} path @param {{ all?: boolean, home?: string | null }} [options] @returns {{ packages: Package[], loose: number }} */
export function packagesAt(path, { all = false, home = null } = {}) {
  const found = new Map(); let loose = 0;
  const add = item => { if ((all || item.named || AGENT_PACKAGE.test(item.name)) && VERSION.test(item.version)) found.set(`${item.ecosystem}:${item.name}@${item.version}`, { ecosystem: item.ecosystem, name: item.name, version: item.version.replace(/^v/, ""), file: slashes(item.file) }); };
  let files = []; try { files = listFiles(path).files; } catch { files = []; }
  if (home) files.push(...HOME_CONFIGS.map(name => join(home, name)).filter(existsSync));
  for (const file of files) {
    const name = basename(file).toLowerCase();
    if (name === "package-lock.json" || name === "npm-shrinkwrap.json") {
      const lock = readJson(file);
      for (const [place, item] of Object.entries(isMap(lock?.packages) ? lock.packages : {})) {
        const own = place.split("node_modules/").pop(); if (!place.includes("node_modules/") || !isMap(item) || item.link || (item.resolved && !/^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\//.test(item.resolved))) continue;
        if (typeof item.version === "string" && NPM_NAME.test(item.name ?? own)) add({ ecosystem: "npm", name: item.name ?? own, version: item.version, file });
      }
      if (!isMap(lock?.packages)) for (const [own, item] of Object.entries(isMap(lock?.dependencies) ? lock.dependencies : {})) if (typeof item?.version === "string" && NPM_NAME.test(own) && !(item.resolved && !/^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\//.test(item.resolved))) add({ ecosystem: "npm", name: own, version: item.version, file });
    } else if (name === "package.json") {
      const pack = readJson(file); const locked = existsSync(join(dirname(file), "package-lock.json"));
      for (const [own, range] of Object.entries({ ...(isMap(pack?.dependencies) ? pack.dependencies : {}), ...(isMap(pack?.devDependencies) ? pack.devDependencies : {}) })) {
        if (!(all || AGENT_PACKAGE.test(own)) || !NPM_NAME.test(own)) continue;
        // What is really installed counts before what is asked for.
        const installed = readJson(join(dirname(file), "node_modules", own, "package.json"))?.version;
        if (typeof installed === "string") add({ ecosystem: "npm", name: own, version: installed, file }); else if (VERSION.test(String(range))) add({ ecosystem: "npm", name: own, version: String(range), file }); else if (!locked) loose++;
      }
    } else if (/^requirements[\w.-]*\.txt$/.test(name)) {
      let text = ""; try { text = readFileSync(file, "utf8"); } catch { continue; }
      for (const line of text.split(/\r?\n/)) { const pin = /^\s*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(==\s*([\w.!+-]+))?/.exec(line); if (!pin) continue; if (pin[3]) add({ ecosystem: "PyPI", name: pin[1], version: pin[3], file }); else if (all || AGENT_PACKAGE.test(pin[1])) loose++; }
    }
    if (/\.json$/.test(name)) for (const [, server] of serversOf(file)) if (typeof server?.command === "string") for (const item of commandPackages([...server.command.trim().split(/\s+/), ...(Array.isArray(server.args) ? server.args : [])], file)) add(item);
  }
  return { packages: [...found.values()], loose };
}

export const OSV_URL = "https://api.osv.dev/v1/querybatch";
/** Asks osv.dev about package versions. Never throws: without an answer `status` is "unavailable" and `why` says so.
 *  @param {Package[]} packages @param {{ fetch?: typeof globalThis.fetch, timeoutMs?: number, url?: string }} [options]
 *  @returns {Promise<{ status: "checked" | "unavailable" | "nothing", checked: number, why?: string, hits: (Package & { ids: string[] })[] }>} */
export async function queryOsv(packages, { fetch: ask = globalThis.fetch, timeoutMs = 5000, url = OSV_URL } = {}) {
  if (!packages.length) return { status: "nothing", checked: 0, hits: [] };
  const hits = []; let checked = 0;
  // Only fixed words come back from here: an error text can hold an address with a password (a proxy).
  const failed = why => ({ status: /** @type {const} */ ("unavailable"), checked, why, hits });
  for (let at = 0; at < packages.length; at += 500) {
    const part = packages.slice(at, at + 500); const stop = new AbortController(); let timer;
    try {
      const late = new Promise((_, reject) => { timer = setTimeout(() => { stop.abort(); reject(Object.assign(new Error("timeout"), { name: "TimeoutError" })); }, timeoutMs); });
      const response = await Promise.race([ask(url, { method: "POST", signal: stop.signal, headers: { "content-type": "application/json" }, body: JSON.stringify({ queries: part.map(({ ecosystem, name, version }) => ({ package: { ecosystem, name }, version })) }) }), late]);
      if (!response?.ok) return failed(`osv.dev answered ${Number(response?.status) || "with an error"}`);
      const body = await Promise.race([response.json(), late]);
      if (!Array.isArray(body?.results) || body.results.length !== part.length) return failed("osv.dev gave an answer that cannot be read");
      body.results.forEach((result, index) => { const ids = (Array.isArray(result?.vulns) ? result.vulns : []).map(item => String(item?.id ?? "")).filter(id => /^[\w.:-]{3,60}$/.test(id)); if (ids.length) hits.push({ ...part[index], ids }); });
      checked += part.length;
    } catch (error) { return failed(error?.name === "TimeoutError" || error?.name === "AbortError" ? `no answer within ${timeoutMs / 1000} s` : "osv.dev cannot be reached"); } finally { clearTimeout(timer); }
  }
  return { status: "checked", checked, hits };
}

// ---------- the report ----------
/** Everything vet knows about a path, or about the agent places of a project (`target` null).
 *  @param {{ cwd?: string, target?: string | null, env?: NodeJS.ProcessEnv, home?: string, osv?: boolean, allPackages?: boolean, fetch?: typeof globalThis.fetch, timeoutMs?: number }} [options] */
export async function inspectSkills({ cwd = process.cwd(), target = null, env = process.env, home = env.HOME || env.USERPROFILE || homedir(), osv = false, allPackages = false, fetch: ask = globalThis.fetch, timeoutMs = 5000 } = {}) {
  const root = resolve(cwd); const places = target === null ? agentPlaces(root) : [resolve(root, target)];
  const texts = new Map(); const skipped = [];
  for (const place of places) {
    const listed = listFiles(place); skipped.push(...listed.skipped.map(item => ({ file: labelOf(item.file, root), reason: item.reason })));
    for (const file of listed.files) {
      const label = labelOf(file, root); if (texts.has(label)) continue;
      try {
        if (statSync(file).size > MAX_BYTES) { if (vetKind(label)) skipped.push({ file: label, reason: "larger than 2 MB" }); continue; }
        const bytes = readFileSync(file); const kind = vetKind(label, bytes.subarray(0, 2).toString("latin1")); if (kind) texts.set(label, decodeText(bytes));
      } catch { skipped.push({ file: label, reason: "cannot be read" }); }
    }
  }
  const findings = vetFiles([...texts].map(([path, text]) => ({ path, text })));
  const units = [...new Map(places.flatMap(unitsAt).map(unit => [unit.id, unit])).values()]; const approved = readVetted(vettedPath(env));
  const states = units.map(unit => ({ kind: unit.kind, name: unit.name, path: labelOf(unit.path, root), hash: unit.hash, state: !approved[unit.id] ? "new" : approved[unit.id].hash === unit.hash ? "approved" : "changed" }));
  for (const unit of states) if (unit.state === "changed") findings.push({ rule: "VET403", name: VET_RULES.VET403.name, severity: VET_RULES.VET403.severity, file: plain(unit.path, 300), line: 1, message: `The ${unit.kind === "mcp" ? "MCP server" : unit.kind} ${plain(unit.name, 60)} changed since it was approved`, evidence: "", fix: VET_RULES.VET403.fix });
  let packages = null;
  if (osv) {
    const lists = (target === null ? [root] : places).map(place => packagesAt(place, { all: allPackages, home: target === null ? home : null }));
    const list = [...new Map(lists.flatMap(item => item.packages).map(item => [`${item.ecosystem}:${item.name}@${item.version}`, item])).values()];
    const answer = await queryOsv(list, { fetch: ask, timeoutMs });
    for (const hit of answer.hits) { const bad = hit.ids.find(id => id.startsWith("MAL-")); const rule = bad ? "VET402" : "VET401"; findings.push({ rule, name: VET_RULES[rule].name, severity: VET_RULES[rule].severity, file: plain(labelOf(resolve(hit.file), root), 300), line: 1, message: `${hit.name} ${hit.version} (${hit.ecosystem}) has ${hit.ids.length === 1 ? "an entry" : `${hit.ids.length} entries`} at osv.dev`, evidence: plain((bad ? [bad, ...hit.ids.filter(id => id !== bad)] : hit.ids).slice(0, 5).join(", "), 160), fix: VET_RULES[rule].fix }); }
    packages = { status: answer.status, found: list.length, checked: answer.checked, without_version: lists.reduce((sum, item) => sum + item.loose, 0), ...(answer.why ? { why: answer.why } : {}) };
  }
  sortFindings(findings);
  return { report: { places: places.map(place => labelOf(place, root)), files: texts.size, units: states, packages, counts: countFindings(findings), findings, skipped }, units };
}

const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;
export function renderVet({ places, files, units, packages, counts, findings, skipped }, { version = null } = {}) {
  const osv = packages === null ? ["Packages: osv.dev was not asked."] : packages.status === "nothing" ? ["Packages: no exact version of an MCP or agent package was found."]
    : packages.status === "checked" ? [`Packages: ${plural(packages.checked, "version")} checked at osv.dev.`] : [`Packages: NOT CHECKED, ${packages.why}. ${plural(packages.found, "version")} would have been asked about.`];
  if (packages?.without_version) osv.push(`  ${plural(packages.without_version, "package")} without an exact version could not be checked.`);
  return [`agentleisure-guard${version ? ` ${version}` : ""} vet: ${plural(files, "file")} read${places.length ? ` in ${places.slice(0, 6).join(", ")}${places.length > 6 ? ` and ${places.length - 6} more` : ""}` : ""}`,
    ...(places.length ? [] : ["  No skills, plugins or MCP settings were found in this project."]),
    ...units.map(unit => `  ${{ new: "NOT APPROVED", approved: "approved    ", changed: "CHANGED     " }[unit.state]}  ${unit.kind === "mcp" ? "MCP server" : unit.kind} ${plain(unit.name, 60)}`),
    ...skipped.map(item => `  NOT CHECKED ${plain(item.file, 300)}: ${item.reason}`), ...osv, "",
    ...findings.flatMap(item => [`${item.severity.toUpperCase().padEnd(8)}  ${item.rule}  ${item.file}:${item.line}`, `    ${item.message}${item.evidence ? ` (${item.evidence})` : ""}`, `    Fix: ${item.fix}`, ""]),
    findings.length ? `${plural(findings.length, "finding")}: ${Object.entries(counts).map(([severity, count]) => `${count} ${severity}`).join(", ")}.` : "No findings.", VET_LIMITS, ""].join("\n");
}

const packageVersion = () => { try { return JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")).version; } catch { return null; } };
export async function runVet(argv = [], { cwd = process.cwd(), env = process.env, fetch: ask = globalThis.fetch, timeoutMs = 5000, now = Date.now(), out = text => process.stdout.write(text), err = text => process.stderr.write(text) } = {}) {
  let target = null; const given = new Set(); const fail = message => { err(`${message}\n${USAGE}`); return 2; };
  for (const word of argv) {
    if (word === "--help" || word === "-h") { out(USAGE); return 0; }
    if (["--approve", "--force", "--offline", "--all-packages", "--json", "--strict"].includes(word)) given.add(word);
    else if (word.startsWith("-")) return fail(`unknown option ${word}`);
    else if (target !== null) return fail("only one path can be given"); else target = word;
  }
  if (given.has("--force") && !given.has("--approve")) return fail("--force belongs to --approve");
  if (given.has("--offline") && given.has("--all-packages")) return fail("--offline and --all-packages cannot be used together");
  if (target !== null && !existsSync(resolve(cwd, target))) return fail(`no such path: ${target}`);
  const version = packageVersion();
  const { report, units } = await inspectSkills({ cwd, target, env, osv: !given.has("--offline"), allPackages: given.has("--all-packages"), fetch: ask, timeoutMs });
  let approved = null; let refused = false;
  if (given.has("--approve")) {
    if (!units.length) refused = true;
    else if (report.counts.critical && !given.has("--force")) refused = true;
    else { try { approveUnits(vettedPath(env), units, now); approved = units.length; } catch (error) { err(`The approval could not be saved (${error?.code ?? "error"}).\n`); return 1; } }
  }
  if (given.has("--json")) out(`${JSON.stringify({ version, ...report, ...(given.has("--approve") ? { approved: approved ?? 0 } : {}) }, null, 2)}\n`);
  else out(renderVet(report, { version }));
  if (approved !== null && !given.has("--json")) out(`Approved: ${plural(approved, "item")}. The hook asks when one of them changes.\n`);
  if (refused) err(units.length ? "Not approved: there is a critical finding. Read it, and use --force if you still want it.\n" : "Nothing to approve: no SKILL.md, plugin or MCP server was found there.\n");
  return refused || (given.has("--strict") && (report.counts.critical || report.counts.high || report.skipped.some(item => !/^installed packages/.test(item.reason)))) ? 1 : 0;
}
