// Loss preview: what a call that needs a person would cost, in one to three short lines, for the message that asks.
// It only looks: names and types of files (never contents, except name and version in package.json), and git commands that read. The command
// itself is never run. Entries and time are capped. Whatever cannot be known gives null, and the message stays as it was.
import { execFileSync } from "node:child_process";
import { lstatSync, opendirSync, readFileSync, readdirSync } from "node:fs";
import { devNull, homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { allReadings, invocation, isMcpTool, mcpFields, mirrorDelete, redactSecrets } from "./agent-guard.mjs";
import { SHELL_TOOLS, projectRoot, splitCommands } from "./hook.mjs";
import { CHECKPOINT_DIR, CHECKPOINT_ID } from "./checkpoint.mjs";

export const PREVIEW_LIMITS = Object.freeze({ maxEntries: 5000, walkMs: 50, gitMs: 1500 });
const MAX_TEXT = 600;
const isWindows = process.platform === "win32";
const lower = path => (isWindows ? path.toLowerCase() : path);
const within = (child, parent) => { const c = lower(child); const p = lower(parent); return c === p || c.startsWith(p.endsWith(sep) ? p : p + sep); };
const number = value => value.toLocaleString("en-US");
const count = (value, one, many = `${one}s`) => `${number(value)} ${value === 1 ? one : many}`;
// Control characters and marks that reorder text could make the message say something else.
const clean = (value, most = 80) => { const text = String(value).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, "?"); return text.length > most ? `${text.slice(0, most - 3)}...` : text; };
const look = path => { try { return lstatSync(path); } catch { return null; } };

// ---------- reading the command ----------
// Words of one simple command: { value, glob, unknown }. `unknown`: a variable or the output of another command is part of it.
function wordsOf(text, home) {
  const out = []; let word = null; let quote = null; let skip = false;
  const start = () => { word ??= { value: "", glob: false, unknown: false }; };
  const push = () => { if (word) { if (skip) skip = false; else out.push(word); word = null; } };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (!quote && /\s/.test(ch)) { push(); continue; }
    if (!quote && (ch === ">" || ch === "<")) { if (word && /^\d$/.test(word.value)) word = null; push(); while (/[>&]/.test(text[i + 1] ?? "")) i++; skip = true; continue; }
    start();
    if (ch === quote) { quote = null; continue; }
    if (!quote && (ch === "'" || ch === '"')) { quote = ch; continue; }
    if (quote !== "'") {
      // As the hook reads it: before a letter, a digit, _ or . a backslash separates folders, else it is an escape.
      if (ch === "\\") { if (i + 1 < text.length && !/[\w.]/.test(text[i + 1])) word.value += text[++i]; else word.value += "/"; continue; }
      const known = /^(\$HOME\b|\$\{HOME\}|\$env:USERPROFILE\b)/i.exec(text.slice(i))?.[0]; if (known) { word.value += home; i += known.length - 1; continue; }
      if (ch === "$" || ch === "`" || (ch === "%" && /^%\w+%/.test(text.slice(i)))) word.unknown = true;
    }
    if (!quote && ch === "~" && !word.value && /^(~|~[\\/].*)$/s.test(text.slice(i).split(/\s/)[0])) { word.value = home; continue; }
    if (!quote && /[*?[{]/.test(ch)) word.glob = true;
    word.value += ch;
  }
  push(); return out;
}
const shellPath = path => (isWindows && /^\/[a-zA-Z](\/|$)/.test(path) ? `${path[1]}:${path.slice(2) || "/"}` : path);
// A Windows network share is not looked at: that would contact its server and could hang. The error ends in "no preview".
const at = (base, value) => { const path = shellPath(value); if (isWindows && /^[\\/]{2}/.test(path)) throw new Error("network path"); return isAbsolute(path) ? resolve(path) : resolve(base, path); };
// Only a * or ? in the last part is filled in; anything else counts as not known (null).
function expand(word, base) {
  if (word.unknown || !word.value) return null;
  if (!word.glob) return [at(base, word.value)];
  const full = shellPath(word.value).replace(/\\/g, "/"); const cut = full.lastIndexOf("/"); const folder = cut < 0 ? "" : full.slice(0, cut + 1); const name = full.slice(cut + 1);
  if (/[*?[{]/.test(folder) || /[[{]/.test(name) || name.split("*").length > 4) return null; // many stars would make the pattern slow
  const test = new RegExp(`^${name.replace(/[.+^$()|\\\]}]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`, isWindows ? "i" : "");
  const place = folder ? at(base, folder) : base;
  try { return readdirSync(place).filter(item => test.test(item) && (name.startsWith(".") || !item.startsWith("."))).map(item => join(place, item)); } catch { return null; }
}

// ---------- files ----------
/** Files and folders under `paths`, links not followed. `capped`: a limit was reached, so there are more.
 *  @returns {{ files: number, folders: number, capped: boolean }} */
export function countEntries(paths, { maxEntries = PREVIEW_LIMITS.maxEntries, walkMs = PREVIEW_LIMITS.walkMs, now = () => performance.now() } = {}) {
  const end = now() + walkMs; let files = 0; let folders = 0; const stack = [];
  const full = () => files + folders >= maxEntries || now() > end;
  for (const path of paths) { if (full()) return { files, folders, capped: true }; const info = look(path); if (!info) continue; if (info.isDirectory()) { folders++; stack.push(path); } else files++; }
  while (stack.length) {
    const folder = stack.pop(); let dir; try { dir = opendirSync(folder, { bufferSize: 128 }); } catch { continue; }
    try {
      // One entry at a time, so that a folder with a million files cannot hold up the answer.
      for (let entry = dir.readSync(); entry; entry = dir.readSync()) {
        if (full()) return { files, folders, capped: true };
        if (entry.isDirectory()) { folders++; stack.push(join(folder, entry.name)); } else files++;
      }
    } catch { /* unreadable from here on */ } finally { try { dir.closeSync(); } catch { /* closed */ } }
  }
  return { files, folders, capped: false };
}
const amount = ({ files, folders, capped }) => {
  if (capped) return `${number(files + folders)}+ files and folders (counting stopped there)`;
  return folders ? `${count(files, "file")} in ${count(folders, "folder")}` : count(files, "file");
};
const SYSTEM = isWindows ? ["C:\\Windows", "C:\\Program Files", "C:\\Program Files (x86)", "C:\\ProgramData"] : ["/usr", "/etc", "/bin", "/sbin", "/lib", "/opt", "/boot", "/System", "/Library", "/Applications"];
// Where a path is, when that is worth a word.
function placeOf(path, { root, home }) {
  if (dirname(path) === path) return "a whole drive or the root folder";
  if (within(home, path)) return "the whole home folder";
  if (lower(path) === lower(root)) return "the project itself";
  if (within(root, path)) return "a folder that contains the project";
  if (within(path, root)) return null;
  if (within(path, resolve(tmpdir()))) return "in the temp folder";
  if (SYSTEM.some(dir => within(path, dir))) return "outside the project, in a system folder";
  return within(path, home) ? "outside the project, in the home folder" : "outside the project";
}
const shownPath = (path, { root }) => clean(within(path, root) && lower(path) !== lower(root) ? `./${relative(root, path).split(sep).join("/")}` : path);

// Is there something to go back to? Only existence is looked up. `snapshot` is what the hook has just saved for this very call, if it did.
function undoText(paths, { root, snapshot }) {
  if (snapshot?.id) return snapshot.skipped?.length ? `Undo copy: partly, not saved: ${snapshot.skipped.slice(0, 2).map(item => `${clean(basename(item.path) || item.path, 40)} (${item.why})`).join(", ")}.`
    : "Undo copy: yes, saved just now (without credential files and dependency folders).";
  if (!paths.some(path => within(path, root))) return "Undo checkpoint: none (these files are outside the project).";
  let names = []; try { names = readdirSync(join(root, CHECKPOINT_DIR)); } catch { /* none */ }
  const last = names.filter(name => name.endsWith(".json")).map(name => name.slice(0, -5)).filter(name => CHECKPOINT_ID.test(name)).sort().pop();
  if (!last) return "Undo checkpoint: none.";
  const [, y, mo, d, h, mi] = /^cp-(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)/.exec(last);
  return `Undo checkpoint: yes, from ${y}-${mo}-${d} ${h}:${mi} UTC (without ignored files and later changes).`;
}
function deletion(paths, context, { recursive = true, verb = "deletes" } = {}) {
  const there = []; const end = performance.now() + context.limits.walkMs; let cut = false;
  for (const path of new Set(paths)) {
    if (there.length >= context.limits.maxEntries || performance.now() > end) { cut = true; break; }
    const info = look(path); if (info && (recursive || !info.isDirectory())) there.push(path);
  }
  if (!there.length) return null;
  const found = countEntries(there, context.limits); found.capped ||= cut; const place = there.map(path => placeOf(path, context)).find(Boolean);
  const name = `${shownPath(there[0], context)}${there.length > 1 ? ` and ${number(there.length - 1)}${cut ? "+" : ""} more` : ""}`;
  return { text: `${name}: ${verb} ${amount(found)}${place ? ` (${place})` : ""}. Not reversible.`, paths: there };
}

// ---------- git, reading only ----------
function gitReader(folder, context) {
  const end = context.gitEnd ??= Date.now() + context.limits.gitMs; // one budget for all git commands of a call
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^GIT_/i.test(name)));
  return args => {
    const left = end - Date.now(); if (left <= 0) throw new Error("no time left");
    // No hooks, no file-system monitor, no lock files, no questions.
    return execFileSync("git", ["--no-optional-locks", "-c", `core.hooksPath=${devNull}`, "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", ...args],
      { cwd: folder, env: { ...env, LC_ALL: "C", GIT_TERMINAL_PROMPT: "0" }, windowsHide: true, timeout: left, maxBuffer: 32 * 1024 * 1024, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  };
}
const REF = /^(?!-)[\w./@+-]+$/;
const hideLogin = remote => remote.replace(/^([a-z][\w+.-]*:\/\/)[^/@]*@/i, "$1").replace(/[?#].*$/, "");

function pushPreview(rest, git) {
  const flags = rest.filter(word => word.startsWith("-")); const plain = rest.filter(word => !word.startsWith("-"));
  if (flags.some(flag => /^(-n|--dry-run)$/.test(flag)) || flags.some(flag => /^(-o|--push-option|--repo|--receive-pack|--exec)$/.test(flag))) return null;
  const read = args => { try { return git(args).trim(); } catch { return ""; } };
  const branch = read(["symbolic-ref", "--short", "-q", "HEAD"]);
  const remote = plain[0] ?? (read(["config", "--get", `branch.${branch}.remote`]) || "origin"); const shown = clean(hideLogin(remote));
  if (flags.includes("--mirror")) return `git push --mirror to ${shown}: makes the remote equal to this copy, and deletes remote branches and tags that are not here. Not reversible from here.`;
  let force = flags.some(flag => /^(-[a-z]*f[a-z]*|--force|--force-with-lease(=.*)?)$/.test(flag)); const specs = plain.slice(1);
  if (flags.some(flag => /^(-d|--delete)$/.test(flag)) || specs.some(spec => /^\+?:./.test(spec))) return `git push to ${shown}: deletes ${specs.map(spec => clean(spec.replace(/^\+?:/, ""))).join(", ")} on the remote. Not reversible from here.`;
  if (flags.some(flag => /^--(all|branches)$/.test(flag)) || specs.length > 1) return `git push to ${shown}: several branches${force ? ", with force" : ""}. What others have fetched cannot be taken back.`;
  let spec = specs[0] ?? branch; if (spec.startsWith("+")) { force = true; spec = spec.slice(1); }
  let [from, to = from] = spec.split(":"); if (to === "HEAD") to = branch; to = to.replace(/^refs\/heads\//, "");
  if (!from || !to || !REF.test(from) || !REF.test(to)) return null;
  const between = range => { const value = read(["rev-list", "--count", range, "--"]); return /^\d+$/.test(value) ? Number(value) : null; };
  const known = REF.test(remote) ? `refs/remotes/${remote}/${to}` : null; const ahead = known && between(`${known}..${from}`); const lost = force && known ? between(`${from}..${known}`) : null;
  const size = ahead === null ? "commits not counted (no local record of that remote branch)" : `${count(ahead, "commit")} ahead of the last fetch`;
  return `git push ${clean(from)} to ${shown}/${clean(to)}: ${size}. ${force ? `Force: rewrites the remote branch${lost ? ` and drops ${count(lost, "commit")} from it` : ""}. Not reversible from here.` : "Not forced. What others have fetched cannot be taken back."}`;
}
function changesPreview(sub, rest, git, context) {
  const cut = rest.indexOf("--"); const flags = (cut < 0 ? rest : rest.slice(0, cut)).filter(word => word.startsWith("-")); let paths = cut < 0 ? [] : rest.slice(cut + 1); let staged = false;
  if (sub === "reset") { if (!flags.includes("--hard")) return null; staged = true; }
  else if (sub === "restore") { if (flags.some(flag => /^(-S|--staged)$/.test(flag)) && !flags.some(flag => /^(-W|--worktree)$/.test(flag))) return null; if (flags.some(flag => /^(-s|--source)$/.test(flag))) return null; paths = rest.filter(word => !word.startsWith("-")); }
  else if (flags.some(flag => /^(-f|--force)$/.test(flag)) && cut < 0) staged = true;
  else if (cut < 0) { if (!rest.includes(".")) return null; paths = ["."]; } // else it is a branch, and git keeps the changes
  if (!staged && !paths.length) return null;
  if (sub === "checkout" && cut > 0 && rest.slice(0, cut).some(word => !word.startsWith("-"))) staged = true; // from a commit: the index goes too
  const lines = git(["status", "--porcelain=v1", "-z", "-uno", "--no-renames", "--ignore-submodules=all", ...(paths.length ? ["--", ...paths] : [])]).split("\0").filter(Boolean);
  const lost = lines.filter(line => staged || line[1] !== " ").length;
  return { text: `git ${sub}: ${lost ? `uncommitted changes in ${count(lost, "file")} would be lost. Not reversible with git.` : "no uncommitted changes in tracked files would be lost."}`, paths: lost ? [context.root] : [] };
}
function cleanPreview(rest, git, folder, context) {
  if (rest.some(word => word.startsWith("-") && !/^(-[dfxXq]+|--force|--quiet|--)$/.test(word))) return null;
  // git's own dry run: it lists and removes nothing.
  const names = git(["clean", "-n", ...rest.filter(word => !/^(--force|--quiet)$/.test(word)).map(word => (/^-[dfxXq]+$/.test(word) ? word.replace(/[fq]/g, "") : word)).filter(word => word !== "-")])
    .split(/\r?\n/).map(line => /^Would remove (.+)$/.exec(line)?.[1]).filter(Boolean);
  if (!names.length) return { text: "git clean: no untracked files to delete.", paths: [] };
  const paths = names.map(name => resolve(folder, name));
  return { text: `git clean: deletes ${amount(countEntries(paths, context.limits))} that git does not track. Not reversible.`, paths };
}
function gitPreview(words, base, context) {
  let folder = base; let list = words;
  while (list[0] === "-C" && list[1]) { folder = at(folder, list[1]); list = list.slice(2); }
  const [sub, ...rest] = list; if (!/^(push|reset|checkout|restore|clean)$/.test(sub ?? "")) return null;
  const git = gitReader(folder, context);
  if (sub === "push") return pushPreview(rest, git);
  return sub === "clean" ? cleanPreview(rest, git, folder, context) : changesPreview(sub, rest, git, context);
}

// ---------- packages and deployments ----------
const valueOf = (words, pattern) => { for (let i = 0; i < words.length; i++) { const [name, ...value] = words[i].split("="); if (pattern.test(name)) return value.length ? value.join("=") : words[i + 1]; } return undefined; };
function publishPreview(program, words, base) {
  if (words.some(word => /^(--dry-run|--help|-h)$/.test(word))) return null;
  const plain = words.filter(word => !word.startsWith("-"));
  if (/^(npm|pnpm|yarn|bun)$/.test(program) && (plain[0] === "publish" || (program === "yarn" && plain[0] === "npm" && plain[1] === "publish"))) {
    let what = "a package"; const folder = program === "npm" && plain[1] && /[\\/.]/.test(plain[1]) ? at(base, plain[1]) : base;
    if (valueOf(words, /^(-w|--workspace|--filter|-r|--recursive|-C|--dir|--prefix)$/) === undefined) try { const { name, version } = JSON.parse(readFileSync(join(folder, "package.json"), "utf8")); if (name && version) what = `${name}@${version}`; } catch { /* stays general */ }
    const tag = valueOf(words, /^--tag$/); return `${program} publish: puts ${clean(what)} on the registry${tag ? ` with the tag ${clean(tag, 30)}` : ""}. Not reversible: this version number cannot be used again.`;
  }
  const deploys = { vercel: !plain[0] || plain[0] === "deploy" || !/^[a-z-]+$/.test(plain[0]), netlify: plain[0] === "deploy", wrangler: /^(deploy|publish)$/.test(plain[0] ?? ""), firebase: plain[0] === "deploy", fly: plain[0] === "deploy", flyctl: plain[0] === "deploy", railway: plain[0] === "up" };
  if (!Object.hasOwn(deploys, program) || !deploys[program]) return null;
  const project = valueOf(words, /^(--project|--project-name|--site|-s|-a|--app|-P|--scope)$/); const env = valueOf(words, /^(--env|--environment|--target)$/);
  const target = words.some(word => /^--prod(uction)?$/.test(word)) ? "production" : env && !env.includes("=") && !env.startsWith("-") ? clean(env, 30) : /^(vercel|netlify)$/.test(program) ? "a preview (no --prod)" : "its default environment";
  return `${program} deployment to ${target}${project ? `, project ${clean(project, 40)}` : ""}. It is live once it runs; an earlier version can be deployed again, effects in between stay.`;
}

// ---------- databases ----------
const DB_CLIENT = /^(psql|mysql|mariadb|sqlite3|sqlcmd|duckdb|cockroach|clickhouse-client|bq|snowsql)$/;
const NAME = String.raw`((?:[\w$]+|"[^"]+"|\x60[^\x60]+\x60|\[[^\]]+\])(?:\.(?:[\w$]+|"[^"]+"|\x60[^\x60]+\x60|\[[^\]]+\]))*)`;
/** The first statement that loses data, in words. */
export function sqlPreview(sql) {
  if (String(sql).length > MAX_COMMAND) return null;
  const text = String(sql).replace(/\/\*[\s\S]*?\*\//g, " ").replace(/--[^\n]*/g, " ").replace(/'(?:[^']|'')*'/g, "''"); const found = [];
  for (const statement of text.split(";")) {
    const match = pattern => new RegExp(`^\\s*${pattern}`, "i").exec(statement); let hit;
    if ((hit = match(`DROP\\s+(TABLE|DATABASE|SCHEMA|VIEW|INDEX|COLUMN)\\s+(?:IF\\s+EXISTS\\s+)?${NAME}`))) found.push(`DROP ${hit[1].toUpperCase()} ${clean(hit[2], 60)}: removes it${/^(view|index)$/i.test(hit[1]) ? "" : " with all its data"}`);
    else if ((hit = match(`TRUNCATE\\s+(?:TABLE\\s+)?(?:ONLY\\s+)?${NAME}`))) found.push(`TRUNCATE ${clean(hit[1], 60)}: removes every row`);
    else if ((hit = match(`(?:WITH\\b[\\s\\S]*?\\)\\s*)?DELETE\\s+FROM\\s+(?:ONLY\\s+)?${NAME}`))) found.push(`DELETE from ${clean(hit[1], 60)}: ${/\bWHERE\b/i.test(statement.slice(hit[0].length)) ? "removes the rows its WHERE matches" : "no WHERE, so it removes every row"}`);
    else if ((hit = match(`UPDATE\\s+(?:ONLY\\s+)?${NAME}\\s[\\s\\S]*?\\bSET\\b`))) found.push(`UPDATE ${clean(hit[1], 60)}: ${/\bWHERE\b/i.test(statement.slice(hit[0].length)) ? "changes the rows its WHERE matches" : "no WHERE, so it changes every row"}`);
  }
  return found.length ? `${found[0]}${found.length > 1 ? ` (and ${count(found.length - 1, "more statement")})` : ""}. Rows not counted: the guard does not ask the database. Not reversible without a backup.` : null;
}

// ---------- messages ----------
const SENDS = /(^|[^a-z])(send|reply|forward|post|publish)/i; const MESSAGE = /(mail|message|sms|slack|telegram|whatsapp|discord|teams)/i;
function messagePreview(tool, args) {
  const name = String(tool).replace(/([a-z])([A-Z])/g, "$1_$2"); if (!SENDS.test(name) || !MESSAGE.test(name) || !args || typeof args !== "object") return null;
  let people = 0; const split = value => (Array.isArray(value) ? value.length : typeof value === "string" ? value.split(/[,;]/).filter(part => part.trim()).length : value && typeof value === "object" ? 1 : 0);
  for (const [key, value] of Object.entries(args)) if (/^(to|cc|bcc|recipients?|(to|cc|bcc)_?(emails?|addresses|recipients)|emails?|phone_?numbers?|channels?|channel_?id|chat_?id)$/i.test(key)) people += split(value);
  return people ? `Sends a message to ${count(people, "recipient")} (a list or a channel can reach more people). Not reversible once sent.` : null;
}

// ---------- one call ----------
// A hook that takes too long is ended by the agent, and the call may then run unchecked. So a line made of a thousand commands gets no preview.
const MAX_COMMAND = 20_000;
const inTime = context => { if (performance.now() > context.end) throw new Error("no time left"); };
const DELETE = /^(rm|rmdir|unlink|shred|del|erase|rd|ri|remove-item)$/;
function commandPreviews(command, base, context) {
  const found = []; if (/<<-?\s*["']?\w/.test(command)) return found; // a here-document: its lines are not all commands
  let here = base; let mixed = [];
  for (const { text } of splitCommands(command)) {
    inTime(context);
    const { program, rest } = invocation(text); const words = wordsOf(rest, context.home); const values = words.map(word => word.value); const flags = words.filter(word => /^-/.test(word.value)).map(word => word.value);
    if (/^(cd|pushd|set-location|sl|push-location)$/.test(program)) { const to = words.find(word => !word.value.startsWith("-")); if (!to || to.unknown || to.glob) return found; here = at(here, to.value); continue; }
    if (DELETE.test(program)) {
      const cmdlet = /^(ri|remove-item|del|rd|erase)$/.test(program); const recursive = flags.some(flag => /^(-[a-z]*r[a-z]*|--recursive)$/i.test(flag) && !/^-(force|erroraction|filter|literalpath|path|verbose|confirm|credential|warningaction)$/i.test(flag)) || values.some(value => /^\/s$/i.test(value));
      if (flags.some(flag => /^-(filter|include|exclude|whatif)/i.test(flag))) return found;
      const named = words.filter((word, index) => !/^-./.test(word.value) && !(cmdlet && /^\/[a-z]$/i.test(word.value)) && !/^-(erroraction|warningaction|ea)$/i.test(values[index - 1] ?? ""));
      const paths = named.map(word => { inTime(context); return expand(word, here); }); if (!paths.length || paths.some(list => list === null)) return found; // half a count would say too little
      mixed.push({ recursive, paths: paths.flat() }); continue;
    }
    if (program === "find" && values.includes("-delete")) {
      const end = words.findIndex(word => /^[-(!]/.test(word.value)); const paths = (end > 0 ? words.slice(0, end) : [{ value: ".", glob: false, unknown: false }]).map(word => expand(word, here)); if (paths.some(list => list === null)) return found;
      const narrowed = values.slice(Math.max(end, 0)).some(value => value !== "-delete"); found.push(deletion(paths.flat(), context, { verb: narrowed ? "find -delete, only what its filters match, of at most" : "deletes" })); continue;
    }
    const mirror = mirrorDelete(program, values);
    if (mirror) { const target = words[mirror.places.at(-1)]; const paths = target && !/^[^\\/]{2,}:/.test(target.value) ? expand(target, here) : null; if (paths) found.push(deletion(paths, context, !/destination/.test(mirror.what) ? {} : { verb: "a mirror copy deletes what the source does not have, of at most" })); continue; }
    if (words.some(word => word.unknown)) { if (DB_CLIENT.test(program)) for (const value of values) found.push(sqlPreview(value)); continue; }
    if (program === "git") { found.push(gitPreview(values, here, context)); continue; }
    if (DB_CLIENT.test(program)) { for (const value of values) found.push(sqlPreview(value)); continue; }
    const direct = /^(npx|bunx|pnpx)$/.test(program) ? values.filter((value, index) => index > 0 || !/^-/.test(value)) : null;
    found.push(direct ? publishPreview(direct[0]?.replace(/@.*$/, "") ?? "", direct.slice(1), here) : publishPreview(program, values, here));
  }
  if (mixed.length) { const all = mixed.flatMap(item => (item.recursive ? item.paths : item.paths.filter(path => !look(path)?.isDirectory()))); found.unshift(deletion(all, context)); }
  return found;
}

/** The loss preview of one tool call, or null when nothing useful is known.
 *  @param {{ tool?: string, args?: unknown, cwd?: string }} call
 *  @param {{ env?: object, snapshot?: { id: string | null, skipped?: { path: string, why: string }[] } | null, limits?: object, enabled?: boolean }} [options]
 *  @returns {string | null} */
export function lossPreview({ tool = "", args = {}, cwd = process.cwd() } = {}, { env = process.env, snapshot = null, limits = {}, enabled = true } = {}) {
  if (!enabled) return null;
  try {
    const base = at(process.cwd(), String(cwd)); const context = { root: projectRoot(base), home: resolve(shellPath(env.HOME || env.USERPROFILE || homedir())), limits: { ...PREVIEW_LIMITS, ...limits }, snapshot };
    context.end = performance.now() + 2 * context.limits.walkMs + context.limits.gitMs;
    let found = [];
    if (SHELL_TOOLS.test(tool)) {
      const command = typeof args === "string" ? args : String(args?.command ?? ""); if (command.length > MAX_COMMAND) return null; found = commandPreviews(command, base, context).filter(Boolean);
      // bash -c "..." and the like, unless a cd before it makes the folder uncertain.
      if (!found.length && !/\b(cd|pushd|set-location)\b/i.test(command)) for (const { command: inner } of allReadings(command).commands) { found = commandPreviews(inner, base, context).filter(Boolean); if (found.length) break; }
    } else {
      const { files, commands } = mcpFields(isMcpTool(tool) ? tool : `mcp__local__${tool}`, args); const gone = files.filter(file => file.action === "delete").map(file => at(base, file.path.replace(/^~(?=$|[\\/])/, () => context.home)));
      if (gone.length) found.push(deletion(gone, context));
      for (const { line, cwd: folder } of commands) found.push(...commandPreviews(line, folder ? at(base, folder) : base, context));
      const texts = typeof args === "string" ? [args] : Object.entries(args ?? {}).filter(([key, value]) => typeof value === "string" && /^(query|sql|statement|command|q)$/i.test(key)).map(([, value]) => value);
      if (!found.some(Boolean)) for (const text of texts) found.push(sqlPreview(text));
      found.push(messagePreview(tool, args)); found = found.filter(Boolean);
    }
    if (!found.length) return null;
    const paths = found.flatMap(item => item.paths ?? []); const lines = found.slice(0, 2).map(item => item.text ?? item);
    if (found.length > 2) lines[1] += ` And ${count(found.length - 2, "more action")}.`;
    if (paths.length) lines.push(undoText(paths, context));
    const text = redactSecrets(lines.join("\n"), () => "[secret]"); return text.length > MAX_TEXT ? `${text.slice(0, MAX_TEXT - 3)}...` : text;
  } catch { return null; }
}
// Rules about something else than what the call would destroy: keys, answers to approvals, loops, money, subagents, skills, tests.
const OTHER_RULES = /secret|approval|loop|budget|spend|subagent|skill|integrity|tests|gate|ttl|expired/;
/** loss_preview: false (or off) in agentleisure.yaml switches it off. */
export const previewOn = config => !/^(false|off|no|0)$/i.test(String(config?.loss_preview ?? true));
/** The preview for a call that `rule` asks about or refuses. */
export const previewFor = (rule, call, { config = null, ...options } = {}) => (OTHER_RULES.test(String(rule ?? "")) ? null : lossPreview(call, { ...options, enabled: previewOn(config) }));
/** The message with the preview under it; without one, exactly the message. */
export const withPreview = (reason, preview) => (preview ? `${reason}\nLoss preview: ${preview}` : reason);
