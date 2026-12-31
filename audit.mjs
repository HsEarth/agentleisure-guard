// `agentleisure-guard audit`: what is wrong in the instruction and config files the agents of this project read? Read-only, no network.
// This file finds and reads the files; the rules are in audit-core.mjs, which the page agentleisure.com/safety/audit runs too.
//   agentleisure-guard audit [dir | --file <path>] [--json|--sarif|--markdown] [--strict] [--vet]
import { readFileSync, readdirSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { MAX_FILE_BYTES, auditFiles, auditSarif, decodeText, isAuditFile, renderAuditMarkdown, renderAuditText } from "./audit-core.mjs";

const USAGE = `usage: agentleisure-guard audit [<dir> | --file <path>] [--json | --sarif | --markdown] [--strict] [--vet]

Looks for hidden instructions, orders to send data out or run downloaded code, switched-off permission checks, risky hooks and MCP
servers, and secrets in CLAUDE.md, CLAUDE.local.md, AGENTS.md, SKILL.md, llms.txt, .cursorrules, .windsurfrules, .cursor/rules,
.claude/settings.json, .claude/settings.local.json, .mcp.json, mcp.json, tools-list.json (a saved answer to MCP tools/list),
agentleisure.yaml and agentleisure.policy.json, in the folder and the folders below it. Changes nothing and sends nothing.
<dir>          the project to look at (default: the current folder)
--file <path>  one file, under any name, also the JSON of tools/list; without the checks of a whole project
--json         the report as data
--sarif        SARIF 2.1.0, for GitHub Code Scanning
--markdown     a table to paste into a pull request
--strict       exit code 1 on a critical or high finding, or when a file could not be checked
--vet          also check the skills, plugins and MCP servers of the folder and their scripts, as "agentleisure-guard vet --offline" does
Exit codes: 0 done, also with findings; 1 --strict stopped it; 2 wrong option or no such path.
`;
const SKIP = new Set(["node_modules", ".git", ".next", ".venv", "venv", "__pycache__"]);
const slashes = path => path.replace(/\\/g, "/");

function read(path, label, files, skipped) {
  try {
    if (statSync(path).size > MAX_FILE_BYTES) skipped.push({ file: label, reason: "larger than 2 MB" });
    else files.push({ path: label, text: decodeText(readFileSync(path)) });
  } catch { skipped.push({ file: label, reason: "cannot be read" }); }
}

/** The agent files of a folder and those below it, in a fixed order. A linked file is read, a linked folder is not entered. */
export function collectFiles(root) {
  const files = []; const skipped = [];
  const enter = folder => {
    let items;
    try { items = readdirSync(folder, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1)); }
    catch { skipped.push({ file: slashes(relative(root, folder)) || ".", reason: "folder cannot be read" }); return; }
    for (const item of items) {
      const path = join(folder, item.name); const label = slashes(relative(root, path));
      if (item.isDirectory()) { if (!SKIP.has(item.name)) enter(path); continue; }
      if (!isAuditFile(label)) continue;
      if (item.isSymbolicLink()) { try { if (!statSync(path).isFile()) continue; } catch { /* a dead link: read() says so */ } }
      else if (!item.isFile()) continue;
      read(path, label, files, skipped);
    }
  };
  enter(root);
  return { files, skipped };
}

// The name a single file gets in the report: from the current folder, or its last part when it is somewhere else.
function labelOf(path, cwd) {
  const inside = relative(cwd, path);
  if (inside && !inside.startsWith("..") && !isAbsolute(inside)) return slashes(inside);
  return basename(dirname(path)) === ".claude" ? `.claude/${basename(path)}` : basename(path);
}

const packageVersion = () => { try { return JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")).version; } catch { return null; } };

export async function runAudit(argv = [], { cwd = process.cwd(), out = text => process.stdout.write(text), err = text => process.stderr.write(text) } = {}) {
  let folder = null; let file = null; let format = null; let strict = false; let vet = false;
  const fail = message => { err(`${message}\n${USAGE}`); return 2; };
  for (let index = 0; index < argv.length; index++) {
    const word = argv[index];
    if (word === "--help" || word === "-h") { out(USAGE); return 0; }
    if (word === "--strict") strict = true; else if (word === "--vet") vet = true;
    else if (word === "--json" || word === "--sarif" || word === "--markdown") {
      if (format && format !== word) return fail(`${format} and ${word} cannot be used together`);
      format = word;
    } else if (word === "--file") {
      const value = argv[++index];
      if (!value || value.startsWith("--")) return fail("--file needs a path");
      if (file) return fail("--file can be given once");
      file = value;
    } else if (word.startsWith("-")) return fail(`unknown option ${word}`);
    else if (folder !== null) return fail("only one folder can be given");
    else folder = word;
  }
  if (file && folder !== null) return fail("give a folder or --file, not both");
  if (vet && (file || format === "--sarif" || format === "--markdown")) return fail("--vet needs a folder, and prints text or --json");

  const path = resolve(cwd, file ?? folder ?? ".");
  let place;
  try { place = statSync(path); } catch { return fail(`no such ${file ? "file" : "folder"}: ${file ?? folder ?? "."}`); }
  if (file && !place.isFile()) return fail(`--file needs a file: ${file}`);
  if (!file && !place.isDirectory()) return fail(`not a folder: ${folder}. For one file use --file`);

  let found;
  if (file) { found = { files: [], skipped: [] }; read(path, labelOf(path, resolve(cwd)), found.files, found.skipped); }
  else found = collectFiles(path);
  const report = auditFiles(found.files, { workspace: !file, version: packageVersion(), skipped: found.skipped });
  if (vet) {
    const { inspectSkills, renderVet } = await import("./vet.mjs"); const { report: skills } = await inspectSkills({ cwd: path });
    out(format === "--json" ? `${JSON.stringify({ ...report, vet: skills }, null, 2)}\n` : `${renderAuditText(report)}\n${renderVet(skills, { version: report.version })}`);
    return strict && [report, skills].some(item => item.counts.critical || item.counts.high || item.skipped.some(({ reason }) => !/^installed packages/.test(reason))) ? 1 : 0;
  }
  out(format === "--json" ? `${JSON.stringify(report, null, 2)}\n` : format === "--sarif" ? `${JSON.stringify(auditSarif(report), null, 2)}\n` : format === "--markdown" ? renderAuditMarkdown(report) : renderAuditText(report));
  return strict && (report.counts.critical || report.counts.high || report.skipped.length) ? 1 : 0;
}
