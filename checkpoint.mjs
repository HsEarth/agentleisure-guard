// `agentleisure-guard checkpoint [label]` saves the files of a git project as they are now; `agentleisure-guard undo` brings them back.
//
// Saved: every tracked file and every untracked file that git does not ignore, byte for byte (no line-ending or LFS conversion). The contents go
// into git's own object store, the list into .agentleisure/checkpoints/<id>.json. A ref under refs/agentleisure/ keeps git from cleaning
// them up. No branch, commit, stash or index of yours is touched, here or in undo.
//
// Not saved, and never changed or deleted by undo: ignored files (node_modules, most .env files), untracked credential files, untracked files over
// 50 MB, submodules, and .agentleisure itself. Undo first saves the present state as a checkpoint of its own, so it can be undone.
// git runs with a list of arguments and no shell.
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, readlinkSync, rmSync, rmdirSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { devNull } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { randomBytes } from "node:crypto";
import { isCredentialFile } from "./agent-guard.mjs";

export const CHECKPOINT_DIR = ".agentleisure/checkpoints";
const REFS = "refs/agentleisure/checkpoints/"; const KEEP = 50; const MAX_UNTRACKED = 50 * 1024 * 1024;
export const CHECKPOINT_ID = /^cp-\d{8}T\d{6}-[0-9a-f]{6}$/;

function git(root, args, { input, env = {} } = {}) {
  const clean = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^GIT_(DIR|WORK_TREE|INDEX_FILE|OBJECT_DIRECTORY|COMMON_DIR|NAMESPACE|PREFIX)$/.test(name)));
  // No hooks and no file-system monitor: both would run a program the repository names.
  return execFileSync("git", ["-c", `core.hooksPath=${devNull}`, "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", ...args],
    { cwd: root, input, env: { ...clean, ...env }, windowsHide: true, maxBuffer: 2 ** 30, stdio: ["pipe", "pipe", "pipe"] });
}
const list = buffer => buffer.toString("utf8").split("\0").filter(Boolean);
const ownFolder = path => path === ".agentleisure" || path.startsWith(".agentleisure/");

/** The top folder of the git project around `cwd`. Throws when there is none. */
export function projectTop(cwd = process.cwd()) {
  try { return resolve(git(cwd, ["rev-parse", "--show-toplevel"]).toString("utf8").replace(/\r?\n$/, "")); }
  catch (error) { throw new Error(error?.code === "ENOENT" ? "git is not installed or not on the PATH" : `${cwd} is not inside a git project; checkpoints need one (git init is enough)`); }
}
// Tracked files that exist and untracked ones that are not ignored: { path, mode, size }, and the ones left out.
function survey(root) {
  const files = []; const skipped = []; const seen = new Set(); const modes = new Map();
  for (const line of list(git(root, ["ls-files", "-s", "-z"]))) { const [, mode, path] = /^(\d+) \S+ \d\t([\s\S]+)$/.exec(line) ?? []; if (path) modes.set(path, mode); }
  const look = (path, tracked) => {
    if (ownFolder(path) || seen.has(path)) return;
    seen.add(path);
    if (modes.get(path) === "160000" || path.endsWith("/")) { skipped.push({ path, why: "another repository" }); return; }
    if (/[\r\n]/.test(path)) { skipped.push({ path, why: "a line break in its name" }); return; }
    if (!tracked && isCredentialFile(path)) { skipped.push({ path, why: "a credential file git does not track" }); return; }
    let info; try { info = lstatSync(join(root, path)); } catch { return; } // tracked, but deleted at the moment
    if (info.isSymbolicLink()) { files.push({ path, mode: "120000" }); return; }
    if (!info.isFile()) return;
    if (!tracked && info.size > MAX_UNTRACKED) { skipped.push({ path, why: "over 50 MB and not tracked" }); return; }
    files.push({ path, mode: process.platform === "win32" ? modes.get(path) === "100755" ? "100755" : "100644" : info.mode & 0o111 ? "100755" : "100644" });
  };
  for (const path of modes.keys()) look(path, true);
  for (const path of list(git(root, ["ls-files", "-o", "--exclude-standard", "-z"]))) look(path, false);
  return { files, skipped };
}
// Adds the object name of the present contents to each file; with `write` the contents are stored too.
function hashAll(root, files, write) {
  const plain = files.filter(file => file.mode !== "120000");
  const shas = plain.length ? git(root, ["hash-object", ...(write ? ["-w"] : []), "--no-filters", "--stdin-paths"], { input: `${plain.map(file => file.path).join("\n")}\n` }).toString("utf8").trim().split(/\r?\n/) : [];
  if (shas.length !== plain.length) throw new Error("git could not read every file; nothing was changed");
  plain.forEach((file, at) => { file.sha = shas[at]; });
  for (const file of files) if (file.mode === "120000") file.sha = git(root, ["hash-object", ...(write ? ["-w"] : []), "--stdin"], { input: readlinkSync(join(root, file.path)) }).toString("utf8").trim();
  return files;
}
const headOf = root => { try { return git(root, ["rev-parse", "--verify", "-q", "HEAD"]).toString("utf8").trim() || null; } catch { return null; } };

/** Saves the present files. @param {{ cwd?: string, label?: string, kind?: "manual" | "before-undo", now?: number }} [options] */
export function createCheckpoint({ cwd = process.cwd(), label = "", kind = "manual", now = Date.now() } = {}) {
  const root = projectTop(cwd); const folder = join(root, CHECKPOINT_DIR);
  mkdirSync(folder, { recursive: true });
  if (!existsSync(join(root, ".agentleisure", ".gitignore"))) writeFileSync(join(root, ".agentleisure", ".gitignore"), "*\n");
  const { files, skipped } = survey(root); hashAll(root, files, true);
  const id = `cp-${new Date(now).toISOString().replace(/[-:]/g, "").replace(/\..+/, "")}-${randomBytes(3).toString("hex")}`;
  // An index of its own, so that yours stays as it is. The commit belongs to no branch.
  const index = join(folder, `${id}.index`); const env = { GIT_INDEX_FILE: index };
  try {
    git(root, ["read-tree", "--empty"], { env });
    git(root, ["update-index", "-z", "--index-info"], { env, input: files.map(file => `${file.mode} ${file.sha}\t${file.path}\0`).join("") });
    const tree = git(root, ["write-tree"], { env }).toString("utf8").trim(); const who = { GIT_AUTHOR_NAME: "agentleisure-guard", GIT_AUTHOR_EMAIL: "guard@localhost", GIT_COMMITTER_NAME: "agentleisure-guard", GIT_COMMITTER_EMAIL: "guard@localhost" };
    const commit = git(root, ["-c", "commit.gpgSign=false", "commit-tree", tree, "-m", `checkpoint ${id}`], { env: who }).toString("utf8").trim();
    git(root, ["update-ref", `${REFS}${id}`, commit]);
  } finally { rmSync(index, { force: true }); }
  // Checkpoints of the same second keep their order through a number.
  const count = listCheckpoints({ cwd: root }).reduce((top, item) => Math.max(top, item.number ?? 0), 0) + 1;
  const entry = { version: 1, id, number: count, created: new Date(now).toISOString(), label: String(label).replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, 200), kind, head: headOf(root), files, skipped };
  writeFileSync(join(folder, `${id}.json`), JSON.stringify(entry));
  for (const old of listCheckpoints({ cwd: root }).slice(KEEP)) { rmSync(join(folder, `${old.id}.json`), { force: true }); try { git(root, ["update-ref", "-d", `${REFS}${old.id}`]); } catch { /* already gone */ } }
  return entry;
}

function readCheckpoint(root, id) {
  if (!CHECKPOINT_ID.test(id)) throw new Error("this is not the id of a checkpoint; see agentleisure-guard undo --list");
  let entry; try { entry = JSON.parse(readFileSync(join(root, CHECKPOINT_DIR, `${id}.json`), "utf8")); } catch { throw new Error(`there is no checkpoint ${id} in this project; see agentleisure-guard undo --list`); }
  const safe = file => typeof file?.path === "string" && file.path && !/^([\\/]|[a-z]:)/i.test(file.path) && !file.path.split(/[\\/]/).some(part => part === ".." || part.toLowerCase() === ".git") && !ownFolder(file.path)
    && /^(100644|100755|120000)$/.test(file.mode) && /^[0-9a-f]{40,64}$/.test(file.sha);
  if (entry.id !== id || !Array.isArray(entry.files) || !entry.files.every(safe)) throw new Error(`checkpoint ${id} is damaged; nothing was changed`);
  return entry;
}
/** The checkpoints of the project, newest first. */
export function listCheckpoints({ cwd = process.cwd() } = {}) {
  const root = projectTop(cwd); let names = []; try { names = readdirSync(join(root, CHECKPOINT_DIR)); } catch { return []; }
  return names.filter(name => CHECKPOINT_ID.test(name.replace(/\.json$/, "")) && name.endsWith(".json")).flatMap(name => { try { return [JSON.parse(readFileSync(join(root, CHECKPOINT_DIR, name), "utf8"))]; } catch { return []; } })
    .sort((a, b) => (b.number ?? 0) - (a.number ?? 0));
}

// The contents of many objects, in one run of git for each 200.
function* contents(root, files) {
  for (let from = 0; from < files.length; from += 200) {
    const some = files.slice(from, from + 200); const out = git(root, ["cat-file", "--batch"], { input: `${some.map(file => file.sha).join("\n")}\n` }); let at = 0;
    for (const file of some) {
      const end = out.indexOf(10, at); const [, type, size] = out.toString("utf8", at, end).split(" ");
      if (type !== "blob") throw new Error(`the contents of ${file.path} are no longer in the object store`);
      yield { file, data: out.subarray(end + 1, end + 1 + Number(size)) }; at = end + 2 + Number(size);
    }
  }
}
// A folder on the way that is now a link or a file is removed first: writing through a link would leave the project.
function clearWay(root, path) {
  const parts = path.split("/").slice(0, -1); let here = root;
  for (const part of parts) { here = join(here, part); let info; try { info = lstatSync(here); } catch { break; } if (!info.isDirectory()) unlinkSync(here); }
  mkdirSync(dirname(join(root, path)), { recursive: true });
}
function dropEmpty(root, path) { for (let folder = dirname(join(root, path)); folder !== root && folder.startsWith(root + sep); folder = dirname(folder)) { try { rmdirSync(folder); } catch { return; } } }

/** Brings the files back to a checkpoint (default: the newest one that undo did not make itself).
 *  @param {{ cwd?: string, id?: string | null, now?: number }} [options]
 *  @returns {{ id: string, label: string, restored: string[], removed: string[], left: string[], failed: { path: string, why: string }[], previous: string, headMoved: boolean }} */
export function undoToCheckpoint({ cwd = process.cwd(), id = null, now = Date.now() } = {}) {
  const root = projectTop(cwd); const chosen = id ?? listCheckpoints({ cwd: root }).find(item => item.kind !== "before-undo")?.id;
  if (!chosen) throw new Error("there is no checkpoint yet; make one with: agentleisure-guard checkpoint");
  const target = readCheckpoint(root, chosen); const wanted = new Map(target.files.map(file => [file.path, file]));
  // Everything is checked and read before the first file changes.
  const previous = createCheckpoint({ cwd: root, kind: "before-undo", label: `before undo to ${chosen}`, now });
  const present = new Map(previous.files.map(file => [file.path, file])); const same = (a, b) => a && a.sha === b.sha && a.mode === b.mode;
  const changed = target.files.filter(file => !same(present.get(file.path), file)); const data = [...contents(root, changed)];
  const restored = []; const removed = []; const failed = []; const left = [];
  const attempt = (path, run) => { try { run(); return true; } catch (error) { failed.push({ path, why: error?.code ?? String(error?.message ?? error) }); return false; } };
  const remove = path => { if (attempt(path, () => unlinkSync(join(root, path)))) { removed.push(path); dropEmpty(root, path); } };
  const added = previous.files.map(file => file.path).filter(path => !wanted.has(path));
  // What stands where a file or a folder has to go is removed first (a file that became a folder, and the other way round).
  const inTheWay = added.filter(path => target.files.some(file => file.path.startsWith(`${path}/`) || path.startsWith(`${file.path}/`))); inTheWay.forEach(remove);
  for (const { file, data: bytes } of data) if (attempt(file.path, () => {
    const path = join(root, file.path); clearWay(root, file.path);
    const standing = (() => { try { return lstatSync(path); } catch { return null; } })();
    if (standing?.isDirectory()) throw new Error("a folder with files that git ignores is in its place");
    if (standing && (standing.isSymbolicLink() || file.mode === "120000")) unlinkSync(path);
    if (file.mode === "120000") symlinkSync(bytes.toString("utf8"), path); else { writeFileSync(path, bytes); if (process.platform !== "win32") chmodSync(path, file.mode === "100755" ? 0o755 : 0o644); }
  })) restored.push(file.path);
  // Only now, with the old .gitignore back: a file that was ignored when the checkpoint was made is not a new file.
  const untracked = new Set(survey(root).files.map(file => file.path)); const kept = new Set((target.skipped ?? []).map(item => item.path));
  for (const path of added) if (!inTheWay.includes(path)) { if (untracked.has(path) && !kept.has(path)) remove(path); else left.push(path); }
  left.push(...previous.skipped.map(item => item.path).filter(path => !kept.has(path)));
  return { id: chosen, label: target.label, restored: restored.sort(), removed: removed.sort(), left: left.sort(), failed, previous: previous.id, headMoved: target.head !== headOf(root) };
}

const shown = path => path.replace(/[\u0000-\u001f\u007f-\u009f]/g, "?");
/** `agentleisure-guard checkpoint [label]` */
export function runCheckpoint(argv = [], { cwd = process.cwd(), out = text => process.stdout.write(text), err = text => process.stderr.write(text) } = {}) {
  const usage = "usage: agentleisure-guard checkpoint [label] [--json]\nSaves the files of this git project; agentleisure-guard undo brings them back. No branch, commit or index is changed.\n";
  if (argv.includes("--help")) { out(usage); return 0; }
  const unknown = argv.find(word => word.startsWith("--") && word !== "--json"); if (unknown) { err(`unknown option ${unknown}\n${usage}`); return 2; }
  try {
    const entry = createCheckpoint({ cwd, label: argv.filter(word => word !== "--json").join(" ") });
    if (argv.includes("--json")) out(`${JSON.stringify({ id: entry.id, label: entry.label, created: entry.created, files: entry.files.length, skipped: entry.skipped }, null, 2)}\n`);
    else out(`Checkpoint ${entry.id}${entry.label ? ` (${entry.label})` : ""}: ${entry.files.length} files saved.\n${entry.skipped.map(item => `Not saved: ${shown(item.path)} (${item.why})\n`).join("")}Bring them back with: agentleisure-guard undo ${entry.id}\n`);
    return 0;
  } catch (error) { err(`${error instanceof Error ? error.message : error}\n`); return 1; }
}
/** One line for each checkpoint. */
export const describeCheckpoint = item => `${item.id}  ${item.created.slice(0, 19).replace("T", " ")}  ${item.files.length} files${item.label ? `  ${shown(item.label)}` : ""}\n`;
/** `agentleisure-guard undo [<checkpoint id>]` */
export function runUndo(id = null, { cwd = process.cwd(), json = false, out = text => process.stdout.write(text), err = text => process.stderr.write(text) } = {}) {
  try {
    const result = undoToCheckpoint({ cwd, id });
    if (json) out(`${JSON.stringify(result, null, 2)}\n`);
    else {
      const lines = (title, paths) => (paths.length ? `${title} (${paths.length}):\n${paths.map(path => `  ${shown(path)}\n`).join("")}` : "");
      out(`Back to checkpoint ${result.id}${result.label ? ` (${shown(result.label)})` : ""}.\n${lines("Restored", result.restored)}${lines("Removed, added after the checkpoint", result.removed)}${lines("Left alone", result.left)}`
        + `${result.restored.length + result.removed.length ? "" : "Nothing had changed.\n"}${result.headMoved ? "Commits made since then are still there; only the files went back.\n" : ""}To take this back: agentleisure-guard undo ${result.previous}\n`);
    }
    if (result.failed.length) { err(`Not restored:\n${result.failed.map(item => `  ${shown(item.path)}: ${item.why}\n`).join("")}`); return 1; }
    return 0;
  } catch (error) { err(`${error instanceof Error ? error.message : error}\n`); return 1; }
}
