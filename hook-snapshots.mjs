// What the hook saves before a call changes files, and how `agentleisure-guard undo` brings it back.
//
// The copies are in ~/.agentleisure/snapshots/project-<hash>/<id>/, in the format of snapshots.mjs (the MCP gateway's copies, one folder up),
// so a project keeps its own history and a busy one does not push out another. AGENTLEISURE_SNAPSHOTS=<folder> moves them, =off turns them off.
// At most HOOK_LIMITS.keep snapshots and HOOK_LIMITS.maxTotalBytes for one project: the oldest go first.
//
// Four kinds. "before-tests": the project before a test run, because a test suite can delete or overwrite files the command does not name: the
// commit and the files that differ from it, or without git every file of a small project. "call": the files one call was about to change. "session-start": at the first call of a session, the commit and the files that
// differed from it. "before-undo": the state an undo replaced, so an undo can be undone.
// Never copied: credential files (.env, keys), folders a package manager or build rebuilds, and anything larger than the whole limit. The
// manifest names what was left out. Nothing here follows a link: a link is saved as a link.
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { cpSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { devNull } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { isCredentialFile } from "./agent-guard.mjs";
import { DEFAULT_SNAPSHOT_DIR } from "./snapshots.mjs";

const MB = 1024 * 1024;
export const HOOK_LIMITS = Object.freeze({ keep: 100, maxTotalBytes: 25 * MB });
const MAX_FILES = 5000; const MAX_BEFORE_UNDO = 200 * MB;
const REBUILT = /^(node_modules|\.next|\.turbo|\.cache|__pycache__|\.venv|\.git)$/i;
const ID = /^\d{8}T\d{6}-[a-z0-9]+$/;

const lower = path => (process.platform === "win32" ? path.toLowerCase() : path);
const within = (child, parent) => { const c = lower(child); const p = lower(parent); return c === p || c.startsWith(p.endsWith(sep) ? p : p + sep); };
const look = path => { try { return lstatSync(path); } catch { return null; } };
// The real place of a path that may not exist (any more).
function real(path) {
  let head = resolve(path); let tail = "";
  for (;;) {
    try { return join(realpathSync.native(head), tail); } catch { /* one folder up */ }
    const up = dirname(head); if (up === head) return resolve(path);
    tail = join(relative(up, head), tail); head = up;
  }
}

/** The limits of a config (loadConfig), or null when snapshots are switched off. */
export function snapshotLimits(config) {
  const own = config?.snapshots;
  if (own === false || own === "off" || own?.enabled === false || own?.mode === "off") return null;
  const given = (value, fallback) => (typeof value === "number" && Number.isFinite(value) && value > 0 ? value : fallback);
  return { keep: Math.max(1, Math.floor(given(own?.max_count, HOOK_LIMITS.keep))), maxTotalBytes: Math.floor(given(own?.max_total_mb, HOOK_LIMITS.maxTotalBytes / MB) * MB) };
}
/** The folder whose files belong together: the git project around `cwd`, else null. */
export function gitTop(cwd) {
  for (let dir = resolve(cwd); ; dir = dirname(dir)) { if (existsSync(join(dir, ".git"))) return dir; if (dirname(dir) === dir) return null; }
}
/** Where the snapshots of a project are, or null when they are switched off. */
export function projectStore(root, env = process.env) {
  const base = env.AGENTLEISURE_SNAPSHOTS || DEFAULT_SNAPSHOT_DIR;
  return /^(off|false|no|0)$/i.test(base) ? null : join(base, `project-${createHash("sha256").update(lower(real(root))).digest("hex").slice(0, 16)}`);
}

const manifestOf = (dir, id) => { try { const found = JSON.parse(readFileSync(join(dir, id, "manifest.json"), "utf8")); return found?.id === id && Array.isArray(found.items) ? found : null; } catch { return null; } };
/** The snapshots of a store, newest first. A damaged one is left out. */
export function listHookSnapshots(dir) {
  let names = []; try { names = readdirSync(dir); } catch { return []; }
  return names.filter(name => ID.test(name)).sort().reverse().map(name => manifestOf(dir, name)).filter(Boolean);
}
const drop = (dir, id) => { try { rmSync(join(dir, id), { recursive: true, force: true, maxRetries: 2 }); } catch { /* in use: the next call tries again */ } };
/** Removes the oldest snapshots until both limits hold. `protect` are ids that stay. */
export function pruneHookSnapshots(dir, { keep, maxTotalBytes } = HOOK_LIMITS, protect = []) {
  const list = listHookSnapshots(dir); let count = 0; let total = 0; let full = false;
  for (const { id, bytes = 0 } of list) {
    full ||= count + 1 > keep || total + bytes > maxTotalBytes;
    if (full && !protect.includes(id)) { drop(dir, id); continue; }
    count += 1; total += bytes;
  }
  // A folder without a readable manifest is a copy that was cut off.
  const known = new Set(list.map(item => item.id));
  try { for (const name of readdirSync(dir)) if (ID.test(name) && !known.has(name) && Date.now() - statSync(join(dir, name)).mtimeMs > 3600_000) drop(dir, name); } catch { /* unreadable */ }
}

// Size and exceptions of one path. `left`: what is inside and not copied, relative to it.
function survey(path, info, limit) {
  if (!info.isDirectory()) return { bytes: info.isSymbolicLink() ? 0 : info.size, left: [], fits: info.isSymbolicLink() || info.size <= limit };
  let bytes = 0; let files = 0; const left = []; const stack = [path];
  while (stack.length) {
    const folder = stack.pop();
    for (const name of readdirSync(folder)) {
      const full = join(folder, name); const item = look(full); if (!item) continue;
      if (item.isDirectory()) { if (REBUILT.test(name)) left.push(relative(path, full)); else stack.push(full); continue; }
      if (!item.isSymbolicLink() && (isCredentialFile(full) || !item.isFile())) { left.push(relative(path, full)); continue; }
      bytes += item.isSymbolicLink() ? 0 : item.size; files += 1;
      if (bytes > limit || files > MAX_FILES) return { bytes, left, fits: false };
    }
  }
  return { bytes, left, fits: true };
}

/** Copies `paths` as they are now. `absent` are paths that do not exist yet: undo removes them again.
 *  @returns {{ id: string | null, saved: string[], skipped: { path: string, why: string }[], bytes: number }} id is null when there was nothing to save. */
export function saveSnapshot({ dir, root, tool, note = "", paths = [], absent = [], kind = "call", session = null, limits = HOOK_LIMITS, extra = {}, protect = [], now = Date.now() }) {
  const most = kind === "before-undo" ? MAX_BEFORE_UNDO : limits.maxTotalBytes; const skipped = []; const items = []; let bytes = 0;
  const wanted = [...new Map(paths.map(path => [lower(resolve(path)), resolve(path)])).values()];
  // A path inside a folder that is copied anyway is left out.
  const folders = new Set(wanted.filter(path => look(path)?.isDirectory()).map(lower));
  const covered = path => { for (let up = dirname(path), last = path; up !== last; last = up, up = dirname(up)) if (folders.has(lower(up))) return true; return false; };
  const outer = wanted.filter(path => !folders.size || !covered(path));
  const gone = [...new Set(absent.map(path => resolve(path)))].filter(path => !look(path) && !isCredentialFile(path)).map(original => ({ original, folder: real(dirname(original)) }));
  const last = listHookSnapshots(dir)[0]; const number = (last?.number ?? 0) + 1; const stamp = new Date(now).toISOString();
  // The name sorts by time, and within a millisecond by number.
  const id = `${stamp.slice(0, 19).replace(/[-:]/g, "")}-${stamp.slice(20, 23)}${number.toString(36).padStart(5, "0")}${randomBytes(2).toString("hex")}`;
  const target = join(dir, id);
  for (const original of outer) {
    const info = look(original); if (!info) continue;
    const no = why => skipped.push({ path: original, why });
    if (within(root, original)) { no("the whole project"); continue; }
    if ((within(original, root) ? relative(root, original) : original).split(/[\\/]/).some(part => REBUILT.test(part))) { no("dependencies, a build cache or .git"); continue; }
    if (!info.isDirectory() && !info.isSymbolicLink() && isCredentialFile(original)) { no("a credential file"); continue; }
    if (within(original, dir) || within(dir, original)) { no("the snapshots themselves"); continue; }
    try {
      const found = survey(original, info, most - bytes);
      if (!found.fits) { no("too large"); continue; }
      const stored = String(items.length); const out = new Set(found.left.map(path => lower(join(original, path))));
      mkdirSync(target, { recursive: true, mode: 0o700 });
      cpSync(original, join(target, stored), { recursive: true, verbatimSymlinks: true, filter: source => !out.has(lower(resolve(source))) });
      items.push({ original, stored, type: info.isSymbolicLink() ? "link" : info.isDirectory() ? "dir" : "file", folder: real(dirname(original)), ...(found.left.length ? { left: found.left } : {}) });
      bytes += found.bytes;
    } catch (error) { no(error?.code ?? "cannot be read"); }
  }
  if (!items.length && !gone.length && kind !== "session-start" && !extra.head) { drop(dir, id); return { id: null, saved: [], skipped, bytes: 0 }; }
  mkdirSync(target, { recursive: true, mode: 0o700 });
  writeFileSync(join(target, "manifest.json"), JSON.stringify({ id, ts: stamp, number, kind, session, root, tool, args: String(note).slice(0, 500), bytes, items, absent: gone, skipped, ...extra }, null, 2), { mode: 0o600 });
  pruneHookSnapshots(dir, limits, [id, ...protect]);
  return { id, saved: items.map(item => item.original), skipped, bytes };
}

// ---------- git ----------
function git(root, args) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^GIT_(DIR|WORK_TREE|INDEX_FILE|OBJECT_DIRECTORY|COMMON_DIR|NAMESPACE|PREFIX)$/.test(name)));
  return execFileSync("git", ["--no-optional-locks", "-c", `core.hooksPath=${devNull}`, "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", ...args],
    { cwd: root, env, windowsHide: true, timeout: 10_000, maxBuffer: 256 * MB, stdio: ["ignore", "pipe", "pipe"] });
}
const names = buffer => buffer.toString("utf8").split("\0").filter(Boolean);
/** The files that differ from the last commit: { head, changed (on disk, untracked ones too), deleted }, or null without git. */
export function dirtyFiles(root) {
  try {
    const lines = names(git(root, ["status", "--porcelain=v1", "-z", "-uall", "--no-renames"])); let head = null;
    try { head = git(root, ["rev-parse", "--verify", "-q", "HEAD"]).toString("utf8").trim() || null; } catch { /* no commit yet */ }
    const files = lines.map(line => resolve(root, line.slice(3))); return { head, changed: files.filter(path => look(path)), deleted: files.filter(path => !look(path)) };
  } catch { return null; }
}
/** The state at the first call of a session: the commit, and copies of what differs from it. */
export function saveSessionStart({ dir, root, session, limits = HOOK_LIMITS, now = Date.now() }) {
  const state = gitTop(root) ? dirtyFiles(root) : null;
  // Half of the space at most, so that the calls of the session have room.
  const half = { ...limits, maxTotalBytes: Math.floor(limits.maxTotalBytes / 2) }; let room = half.maxTotalBytes; const fits = []; const over = [];
  for (const path of state?.changed ?? []) { const size = look(path)?.size ?? 0; if (size <= room && fits.length < MAX_FILES) { room -= size; fits.push(path); } else over.push({ path, why: "too large" }); }
  return saveSnapshot({ dir, root, tool: "session start", kind: "session-start", session, paths: fits, absent: state?.deleted ?? [], limits, extra: { head: state?.head ?? null, over }, now });
}

// ---------- before a test run ----------
const NOT_BEFORE_TESTS = /^(node_modules|\.git|dist|build|out|\.next|\.turbo|\.cache|\.venv|venv|target|__pycache__|coverage|\.agentleisure)$/i;
const MAX_TEST_FILES = 2000;
// Every file of a project without git, or null when there are too many or they are too large.
function smallProject(root, limit) {
  const files = []; const stack = [root]; let bytes = 0; let seen = 0;
  while (stack.length) {
    const folder = stack.pop(); let entries = []; try { entries = readdirSync(folder, { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      const path = join(folder, entry.name); if (++seen > MAX_TEST_FILES * 4) return null;
      if (entry.isDirectory()) { if (!NOT_BEFORE_TESTS.test(entry.name)) stack.push(path); continue; }
      if (!entry.isFile() || isCredentialFile(path)) continue;
      bytes += look(path)?.size ?? 0; files.push(path); if (files.length > MAX_TEST_FILES || bytes > limit) return null;
    }
  }
  return files;
}
/** The project before a test run. In git: the commit and copies of what differs from it, so this is fast in a large repository too. Without git:
 *  all files of a small project. `paths` and `absent` are what the call names itself. The same state is not copied twice.
 *  @returns {{ id: string | null, saved: string[], skipped: { path: string, why: string }[], bytes: number }} */
export function saveBeforeTests({ dir, root, tool, note = "", paths = [], absent = [], session = null, limits = HOOK_LIMITS, now = Date.now() }) {
  // Half of the space at most, so that older copies keep some room.
  let room = Math.floor(limits.maxTotalBytes / 2); const top = gitTop(root); const state = top ? dirtyFiles(root) : null;
  const plain = why => { const made = paths.length || absent.length ? saveSnapshot({ dir, root, tool, note, paths, absent, session, limits, now }) : { id: null, saved: [], skipped: [], bytes: 0 }; return { ...made, skipped: [...made.skipped, { path: root, why }] }; };
  if (top && !state) return plain("no copy before the tests: git did not answer");
  const all = state ? state.changed : smallProject(root, room); if (!all) return plain("no copy before the tests: the project has too many or too large files");
  const files = []; const over = [];
  for (const path of all) {
    if (relative(root, path).split(/[\\/]/).some(part => NOT_BEFORE_TESTS.test(part)) || isCredentialFile(path)) continue;
    const size = look(path)?.size ?? 0; if (size <= room && files.length < MAX_TEST_FILES) { room -= size; files.push(path); } else over.push({ path, why: "too large" });
  }
  const mark = createHash("sha256").update(JSON.stringify([state?.head ?? null, [...files, ...paths].map(path => { const info = look(path); return [path, info?.size, info?.mtimeMs]; }), absent, state?.deleted ?? []])).digest("hex");
  const last = listHookSnapshots(dir)[0]; if (last?.kind === "before-tests" && last.mark === mark && !last.undone) return { id: last.id, saved: [], skipped: over, bytes: 0 };
  return saveSnapshot({ dir, root, tool, note, kind: "before-tests", session, paths: [...files, ...paths], absent: [...absent, ...(state?.deleted ?? [])], limits, extra: { reason: "before a test run", head: state?.head ?? null, over, mark }, now });
}
/** Is anything different now from what a snapshot holds? For `undo --last`: a test run that changed nothing is no step to go back. */
export function differsFrom(dir, manifest) {
  try {
    for (const item of manifest.items) {
      const info = look(item.original); if (!info) return true;
      if (item.type !== "file") { if (item.type === "dir") return true; continue; }
      if (!info.isFile() || !readFileSync(item.original).equals(readFileSync(join(dir, manifest.id, item.stored)))) return true;
    }
    if ((manifest.absent ?? []).some(item => look(item.original))) return true;
    if (!manifest.head) return false;
    const known = new Set([...manifest.items, ...(manifest.absent ?? []), ...(manifest.over ?? []).map(item => ({ original: item.path })), ...(manifest.skipped ?? []).map(item => ({ original: item.path }))].map(item => lower(item.original)));
    return names(git(manifest.root, ["diff", "--name-only", "-z", "--no-renames", "--no-ext-diff", manifest.head, "--"])).some(name => !known.has(lower(resolve(manifest.root, name))));
  } catch { return true; }
}

// ---------- undo ----------
/** Puts the files of a snapshot back. The present state is saved first.
 *  @returns {{ id: string, kind: string, restored: string[], removed: string[], failed: { path: string, why: string }[], skipped: { path: string, why: string }[], previous: string | null }} */
export function restoreHookSnapshot(dir, id, { limits = HOOK_LIMITS, now = Date.now() } = {}) {
  const manifest = ID.test(id) ? manifestOf(dir, id) : null; if (!manifest) throw new Error(`snapshot ${id} not found`);
  const items = manifest.items; const absent = manifest.absent ?? []; const known = new Set([...items, ...absent].map(item => lower(item.original)));
  // Files that were as in the commit when the session started come from git.
  const commits = [];
  if (/^(session-start|before-tests)$/.test(manifest.kind) && manifest.head) for (const name of names(git(manifest.root, ["diff", "--name-only", "-z", "--no-renames", "--no-ext-diff", manifest.head, "--"]))) {
    const original = resolve(manifest.root, name); if (known.has(lower(original)) || (manifest.over ?? []).some(item => lower(item.path) === lower(original))) continue;
    try { commits.push({ original, data: git(manifest.root, ["cat-file", "--filters", `${manifest.head}:${name}`]) }); } catch { /* a file added since: it stays */ }
  }
  const all = [...items, ...absent, ...commits].map(item => item.original);
  const before = saveSnapshot({ dir, root: manifest.root, tool: `undo ${id}`, kind: "before-undo", session: manifest.session, paths: all.filter(path => look(path)), absent: all.filter(path => !look(path)), limits, protect: [id], now });
  const lost = before.skipped.find(item => item.why === "too large");
  if (lost) { if (before.id) drop(dir, before.id); throw new Error(`${lost.path} is too large to save first, so nothing was changed. Move it away and try again`); }
  const restored = []; const removed = []; const failed = [];
  const attempt = (item, done, run) => {
    try { if (item.folder && lower(real(dirname(item.original))) !== lower(item.folder)) throw new Error("its folder is now a link to another place"); run(); done.push(item.original); }
    catch (error) { failed.push({ path: item.original, why: error?.code ?? String(error?.message ?? error) }); }
  };
  for (const item of items) attempt(item, restored, () => {
    if (!isAbsolute(item.original) || !/^\d+$/.test(item.stored)) throw new Error("the snapshot is damaged");
    const aside = look(item.original) ? `${item.original}.agentleisure-undo-${now}` : null;
    if (aside) renameSync(item.original, aside);
    try { mkdirSync(dirname(item.original), { recursive: true }); cpSync(join(dir, id, item.stored), item.original, { recursive: true, verbatimSymlinks: true }); }
    catch (error) { if (aside) { rmSync(item.original, { recursive: true, force: true }); renameSync(aside, item.original); } throw error; }
    // What was not copied is still in the folder that stood here: it goes back where it was.
    for (const path of aside ? item.left ?? [] : []) { const from = join(aside, path); const to = join(item.original, path); if (look(from) && !look(to)) { mkdirSync(dirname(to), { recursive: true }); renameSync(from, to); } }
    if (aside) rmSync(aside, { recursive: true, force: true, maxRetries: 2 });
  });
  for (const item of commits) attempt(item, restored, () => { mkdirSync(dirname(item.original), { recursive: true }); if (look(item.original)?.isSymbolicLink()) unlinkSync(item.original); writeFileSync(item.original, item.data); });
  for (const item of absent) if (look(item.original)) attempt(item, removed, () => { if (look(item.original).isDirectory()) throw new Error("a folder is in its place"); unlinkSync(item.original); });
  // The next `undo --last` goes one step further back.
  try { writeFileSync(join(dir, id, "manifest.json"), JSON.stringify({ ...manifest, undone: true }, null, 2), { mode: 0o600 }); } catch { /* it can be restored again */ }
  return { id, kind: manifest.kind, restored, removed, failed, skipped: [...manifest.skipped ?? [], ...manifest.over ?? []], previous: before.id };
}
