// Loss preview of agentleisure-guard: the counts, their limits, and every message that shows them. The judged commands are only read, never run.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { countEntries, lossPreview, previewFor, sqlPreview, withPreview } from "../loss-preview.mjs";

function project({ git = false } = {}) {
  const box = mkdtempSync(join(tmpdir(), "guard-loss-")); const root = join(box, "home", "app"); const env = { ...process.env, HOME: join(box, "home"), USERPROFILE: join(box, "home") };
  const put = (path, data = "x\n") => { const full = join(root, path); mkdirSync(dirname(full), { recursive: true }); writeFileSync(full, data); };
  put("package.json", JSON.stringify({ name: "demo-app", version: "1.2.3" })); put("src/a.js"); put("src/b.js");
  const run = (...args) => execFileSync("git", ["-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", ...args], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  if (git) { run("init", "-q", "-b", "main"); run("add", "."); run("commit", "-qm", "first"); }
  const see = (command, more = {}) => lossPreview({ tool: "Bash", args: { command }, cwd: root }, { env, limits: { walkMs: 5000, gitMs: 20_000 }, ...more });
  return { box, root, env, put, run, see };
}

test("a recursive delete: files, folders, place; and the command is not run", () => {
  const box = project(); for (let i = 0; i < 12; i++) box.put(`build/${i % 3}/f${i}.js`);
  const said = box.see("rm -rf ./build"); console.log(said);
  assert.match(said, /^\.\/build: deletes 12 files in 4 folders\. Not reversible\.\nUndo checkpoint: none\.$/); assert.ok(existsSync(join(box.root, "build/0/f0.js")));
  for (const command of ["cd build && rm -rf 0", "bash -c 'rm -rf build/0'", "Remove-Item -Recurse -Force build/0"]) assert.match(box.see(command), /build\/0: deletes 4 files in 1 folder\./, command);
  assert.match(box.see("rm -rf build/0 build/1"), /and 1 more: deletes 8 files in 2 folders/);
  assert.match(box.see("rm src/*.js"), /and 1 more: deletes 2 files\./);
  assert.match(box.see(`rm -rf "${box.box}/home"`), /the whole home folder/); writeFileSync(join(box.box, "other.txt"), "x");
  assert.match(box.see(`rm "${join(box.box, "other.txt")}"`), /deletes 1 file \(in the temp folder\)\. Not reversible\.\nUndo checkpoint: none \(these files are outside the project\)/);
  assert.match(box.see("find build -delete"), /deletes 12 files in 4 folders/); assert.match(box.see("find build -name '*.map' -delete"), /only what its filters match, of at most 12 files/);
});
test("the walk stops at its entry cap and at its time cap", () => {
  const box = project(); for (let i = 0; i < 40; i++) box.put(`many/f${i}`);
  assert.match(box.see("rm -rf many", { limits: { maxEntries: 20, walkMs: 5000 } }), /deletes 20\+ files and folders \(counting stopped there\)/);
  let clock = 0; const found = countEntries([join(box.root, "many")], { walkMs: 5, now: () => clock++ }); assert.equal(found.capped, true); assert.ok(found.files < 10);
});
test("git push: commits ahead, force, deleted branches; no login of a URL is shown", () => {
  const box = project({ git: true }); box.run("update-ref", "refs/remotes/origin/main", "HEAD"); box.put("src/c.js"); box.run("add", "."); box.run("commit", "-qm", "second");
  const plain = box.see("git push origin main"); console.log(plain); assert.match(plain, /git push main to origin\/main: 1 commit ahead of the last fetch\. Not forced/);
  assert.match(box.see("git push"), /1 commit ahead/); assert.match(box.see("git push --force origin main"), /Force: rewrites the remote branch\. Not reversible/);
  box.run("update-ref", "refs/remotes/origin/main", "HEAD"); box.run("branch", "old", "HEAD~1"); assert.match(box.see("git push -f origin old:main"), /drops 1 commit from it/);
  assert.match(box.see("git push origin --delete old"), /deletes old on the remote/); assert.match(box.see("git push origin fresh"), /commits not counted/);
  const url = box.see("git push https://me:hunter2pass@example.com/x.git main"); assert.match(url, /example\.com/); assert.doesNotMatch(url, /hunter2pass/); assert.equal(box.see("git push --dry-run"), null);
});
test("git reset --hard, checkout --, restore and clean: what would be lost", () => {
  const box = project({ git: true }); box.put("src/a.js", "work"); box.put("src/b.js", "work"); box.run("add", "src/b.js"); box.put("new/x.txt");
  const hard = box.see("git reset --hard"); console.log(hard); assert.match(hard, /git reset: uncommitted changes in 2 files would be lost/);
  assert.match(box.see("git checkout -- src"), /in 1 file would/); assert.match(box.see("git restore src/a.js"), /in 1 file would/); assert.match(box.see("git checkout HEAD -- src"), /in 2 files would/);
  for (const command of ["git reset", "git checkout main", "git restore --staged src/b.js"]) assert.equal(box.see(command), null, command);
  assert.match(box.see("git clean -fd"), /deletes 1 file in 1 folder that git does not track/); assert.ok(existsSync(join(box.root, "new/x.txt")));
});
test("SQL: the table, and whether WHERE is missing", () => {
  assert.match(sqlPreview("DELETE FROM users"), /DELETE from users: no WHERE, so it removes every row/); assert.match(sqlPreview("DELETE FROM users WHERE id = 1"), /rows its WHERE matches/);
  assert.match(sqlPreview("UPDATE a.users SET name = 'WHERE'"), /UPDATE a\.users: no WHERE/, "a WHERE inside a text is none"); assert.match(sqlPreview("DELETE FROM t -- WHERE id = 1"), /no WHERE/);
  assert.match(sqlPreview("DROP TABLE IF EXISTS orders; TRUNCATE logs"), /DROP TABLE orders: removes it with all its data \(and 1 more statement\)/); assert.equal(sqlPreview("SELECT 1"), null);
  const box = project(); assert.match(box.see('psql -c "DELETE FROM users;"'), /no WHERE/); assert.match(lossPreview({ tool: "run_sql", args: { query: "DROP TABLE users" }, cwd: box.root }), /^DROP TABLE users/);
});
test("messages, packages and deployments", () => {
  const box = project(); const mail = args => lossPreview({ tool: "mcp__gmail__send_email", args, cwd: box.root }, { env: box.env });
  assert.match(mail({ to: ["a@example.com", "b@example.com"], cc: "c@example.com, d@example.com", body: "hi" }), /to 4 recipients/); assert.equal(mail({ body: "hi" }), null);
  assert.match(box.see("npm publish --tag beta"), /puts demo-app@1\.2\.3 on the registry with the tag beta/); assert.equal(box.see("npm publish --dry-run"), null);
  assert.match(box.see("npx vercel --prod"), /vercel deployment to production/); assert.match(box.see("vercel deploy"), /a preview/);
});
test("a checkpoint, or the copy the hook has just made, is reported and not created", () => {
  const box = project(); const folder = join(box.root, ".agentleisure/checkpoints"); box.see("rm -rf src"); assert.equal(existsSync(folder), false);
  mkdirSync(folder, { recursive: true }); writeFileSync(join(folder, "cp-20261230T101500-abcdef.json"), "{}"); const said = box.see("rm -rf src"); console.log(said); assert.match(said, /Undo checkpoint: yes, from 2026-12-30 10:15 UTC/);
  assert.match(box.see("rm -rf src", { snapshot: { id: "x", skipped: [] } }), /Undo copy: yes, saved just now/); assert.match(box.see("rm -rf src", { snapshot: { id: "x", skipped: [{ path: "src/big.bin", why: "too large" }] } }), /partly, not saved: big\.bin \(too large\)/);
});
test("what is not known gives nothing, and the message stays exactly as it was", () => {
  const box = project();
  for (const command of ["", "ls", "rm -rf ./missing", "rm -rf $UNKNOWN_DIR", "rm -rf src $(cat list)", "git push --bad\u0000", "git reset --hard", "echo rm -rf src", "cat <<EOF\nrm -rf src\nEOF"]) assert.equal(box.see(command), null, command);
  assert.equal(lossPreview(), null); assert.equal(lossPreview({ tool: "x", args: null }), null); assert.equal(box.see("rm -rf src", { enabled: false }), null); assert.equal(box.see("git push", { limits: { gitMs: 0 } }), null);
  assert.equal(withPreview("why", null), "why"); assert.equal(withPreview("why", "a"), "why\nLoss preview: a");
});

// ---------- the time it takes, with the default limits ----------
const timed = run => { const start = performance.now(); const value = run(); return { value, ms: performance.now() - start }; };
test("with the default limits a preview takes well under a second, and a long line of commands cannot hold up the hook", () => {
  const box = project({ git: true }); for (let i = 0; i < 5200; i++) box.put(`many/${i % 40}/f${i}`, "");
  const at = command => timed(() => lossPreview({ tool: "Bash", args: { command }, cwd: box.root }, { env: box.env })); at("rm -rf src");
  const small = at("rm -rf src"); const large = at("rm -rf many"); const push = at("git push origin main"); const reset = at("git reset --hard");
  console.log(`preview time with the default limits: small delete ${small.ms.toFixed(1)} ms, 5,200 files ${large.ms.toFixed(1)} ms, git push ${push.ms.toFixed(0)} ms, git reset --hard ${reset.ms.toFixed(0)} ms`); console.log(large.value);
  assert.match(small.value, /deletes 2 files in 1 folder/); assert.match(large.value, /\d\+ files and folders \(counting stopped there\)/); assert.ok(small.ms < 1000 && large.ms < 1000);
  assert.ok(push.ms < 4000 && reset.ms < 4000, "git has 1.5 s in all");
  const flood = at(Array(900).fill("git push origin main").join("; ")); console.log(`900 pushes in one line: ${flood.ms.toFixed(0)} ms`); assert.ok(flood.ms < 5000);
  const stars = at(`rm -rf ${"*a".repeat(40)}b`); assert.equal(stars.value, null); assert.ok(stars.ms < 1000);
  assert.equal(at(`rm -rf src ${"x".repeat(21_000)}`).value, null);
});
test("nothing of the judged command runs: no push, no script of the package, no delete", () => {
  const box = project({ git: true }); const remote = join(box.box, "remote.git"); execFileSync("git", ["init", "-q", "--bare", remote]); box.run("remote", "add", "origin", remote);
  const marker = join(box.box, "ran").replace(/\\/g, "/"); box.put("package.json", JSON.stringify({ name: "demo-app", version: "1.2.3", scripts: { prepublishOnly: `node -e "require('fs').writeFileSync('${marker}','x')"` } }));
  assert.match(box.see("git push origin main"), /commits not counted/); assert.match(box.see("npm publish"), /demo-app@1\.2\.3/); assert.match(box.see("rm -rf src"), /deletes 2 files/);
  assert.equal(execFileSync("git", ["-C", remote, "for-each-ref"], { encoding: "utf8" }), ""); assert.equal(existsSync(marker), false); assert.ok(existsSync(join(box.root, "src/a.js")));
});
test("a network share is not contacted (elsewhere than on Windows it is a path that is not there)", () => {
  const box = project(); const { value, ms } = timed(() => box.see("rm -rf //no-such-server.invalid/share/x")); assert.equal(value, null); assert.ok(ms < 1000, `${ms} ms`);
});

// ---------- the messages people see ----------
const CLI = join(import.meta.dirname, "..", "cli.mjs");
let number = 0;
function hooked(box, { yaml = "", tool = "Bash", input, args = [], event = null }) {
  writeFileSync(join(box.root, "agentleisure.yaml"), `mode: warn\n${yaml}`);
  const env = { ...box.env, AGENTLEISURE_APPROVALS: join(box.box, "answers"), AGENTLEISURE_JOURNAL: join(box.box, "journal.jsonl") }; delete env.AGENTLEISURE_KEY; delete env.CLAUDECODE;
  const run = spawnSync(process.execPath, [CLI, "hook", ...args], { cwd: box.root, env, encoding: "utf8", timeout: 60_000, windowsHide: true,
    input: JSON.stringify(event ? Object.fromEntries(Object.entries(event).map(([k, v]) => [k, (k === "session_id" || k === "conversation_id") ? v + "-" + box.box.slice(-6) : v])) : { hook_event_name: "PreToolUse", session_id: `loss-${process.pid}-${++number}`, cwd: box.root, tool_name: tool, tool_input: input }) });
  const out = run.stdout ? JSON.parse(run.stdout) : null; return { status: run.status, err: run.stderr, out, decision: out?.hookSpecificOutput?.permissionDecision ?? "allow", reason: out?.hookSpecificOutput?.permissionDecisionReason ?? "" };
}
const journalOf = box => readFileSync(join(box.box, "journal.jsonl"), "utf8");
const FORCE = { command: "git push --force origin main" };

test("the hook adds the preview under a question and a refusal; off, or not known, the message is the old one", () => {
  const box = project({ git: true }); const asked = hooked(box, { input: FORCE }); console.log(asked.reason); assert.equal(asked.decision, "ask");
  const off = hooked(box, { input: FORCE, yaml: "loss_preview: false\n" }); assert.equal(off.decision, "ask"); assert.doesNotMatch(off.reason, /Loss preview/);
  assert.ok(asked.reason.startsWith(`${off.reason}\nLoss preview: git push main to origin/main`), asked.reason); assert.doesNotMatch(journalOf(box), /Loss preview/, "the journal keeps the bare reason");
  const home = hooked(box, { input: { command: `rm -rf "${join(box.box, "home")}"` } }); assert.equal(home.decision, "deny"); assert.match(home.reason, /\nLoss preview: .*the whole home folder/);
  const auto = hooked(box, { input: FORCE, args: ["--auto"] }); assert.equal(auto.decision, "deny"); assert.match(auto.reason, /Nobody can confirm it.*tell the user\.\nLoss preview: git push/);
  assert.equal(hooked(box, { input: { command: "ls" } }).decision, "allow");
});
test("the hook says when it has just made a copy for undo", () => {
  const box = project({ git: true }); box.put("src/a.js", "work\n"); const said = hooked(box, { input: { command: "git reset --hard" } }); console.log(said.reason);
  assert.equal(said.decision, "ask"); assert.match(said.reason, /uncommitted changes in 1 file would be lost\. Not reversible with git\.\nUndo copy: yes, saved just now/);
});
test("Cursor, Codex, Windsurf and OpenHands get it with their refusal", () => {
  const box = project({ git: true }); const { command } = FORCE;
  const cursor = hooked(box, { args: ["--agent", "cursor"], event: { hook_event_name: "beforeShellExecution", conversation_id: "c1", command, cwd: box.root, workspace_roots: [box.root] } }); assert.match(cursor.out.user_message, /Loss preview: git push/);
  const wind = hooked(box, { args: ["--agent", "windsurf"], event: { agent_action_name: "pre_run_command", trajectory_id: "w1", tool_info: { command_line: command, cwd: box.root } } }); assert.equal(wind.status, 2); assert.match(wind.err, /Loss preview: git push/);
  for (const agent of ["codex", "openhands"]) { const said = hooked(box, { args: ["--agent", agent], event: { hook_event_name: "PreToolUse", event_type: "PreToolUse", session_id: agent, cwd: box.root, working_dir: box.root, tool_name: agent === "codex" ? "Bash" : "terminal", tool_input: { command } } }); assert.match(JSON.stringify(said.out), /Loss preview: git push/, agent); }
});
test("a local approval shows it in the waiting list and in the refusal", () => {
  const box = project({ git: true }); const yaml = "approval:\n  mode: local\n"; const folder = join(box.box, "answers");
  const said = hooked(box, { input: FORCE, yaml }); assert.equal(said.decision, "deny"); assert.match(said.reason, /waits for the owner[\s\S]*\nLoss preview: git push main/);
  const [name] = readdirSync(folder); assert.match(JSON.parse(readFileSync(join(folder, name), "utf8")).reason, /\nLoss preview: git push main to origin\/main/);
  const list = spawnSync(process.execPath, [CLI, "approvals"], { cwd: box.root, env: { ...box.env, AGENTLEISURE_APPROVALS: folder }, encoding: "utf8", timeout: 60_000 }); assert.match(list.stdout, /why: [\s\S]*Loss preview: git push main/);
  hooked(box, { input: FORCE, yaml }); assert.equal(readdirSync(folder).length, 1, "asking again is the same request");
});
test("the Telegram question has a line of its own for it", async () => {
  const { approvalMessage } = await import("../gateway/approval.mjs"); const { applyApproval } = await import("../hook.mjs");
  const call = { command: "x", repo: "r", reason: "why ".repeat(100), minutes: 5 }; assert.match(approvalMessage({ ...call, preview: "a <b> c" }), /\n<b>Loss preview:<\/b> a &lt;b&gt; c\n/); assert.doesNotMatch(approvalMessage(call), /Loss preview/);
  const box = project(); let seen; const request = async sent => { seen = sent; return { decision: "denied", id: "1", hash: "h" }; };
  await applyApproval({ decision: "ask", kind: "delete", reason: "why" }, { tool_name: "Bash", tool_input: { command: "rm -rf ./src" }, cwd: box.root }, { config: { approval: { chat_id: 1 } }, env: box.env, request });
  assert.equal(seen.reason, "why"); assert.match(seen.preview, /^\.\/src: deletes 2 files in 1 folder\. Not reversible\./);
});
test("the MCP gateway: refusal, own approver, local approval, and off", async () => {
  const { createMcpGuard, localApprover } = await import("../mcp-guard.mjs"); const box = project(); const quiet = { log: () => {}, cwd: box.root };
  const call = id => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "run_sql", arguments: { query: "DELETE FROM users" } } }); const said = async guard => (await guard.fromClient(call(1))).reply.result.content[0].text;
  const plain = await said(createMcpGuard(quiet)); console.log(plain); assert.match(plain, /\nLoss preview: DELETE from users: no WHERE, so it removes every row/);
  assert.doesNotMatch(await said(createMcpGuard({ ...quiet, config: { loss_preview: false } })), /Loss preview/);
  let seen; await createMcpGuard({ ...quiet, approve: sent => { seen = sent; return true; } }).fromClient(call(2)); assert.match(seen.preview, /no WHERE/); assert.deepEqual(seen.args, [{ query: "DELETE FROM users" }]);
  const dir = join(box.box, "mcp-answers"); const local = await said(createMcpGuard({ ...quiet, approve: localApprover({ dir, cwd: box.root, config: { approval: { wait_seconds: 0 } }, env: box.env, log: () => {} }), approvalsFolder: dir }));
  assert.match(local, /waits for the owner[\s\S]*Loss preview: DELETE from users/); assert.match(JSON.parse(readFileSync(join(dir, readdirSync(dir)[0]), "utf8")).reason, /Loss preview: DELETE from users/);
});
test("Slack and the approval link: the summary sent to agentleisure.com holds the preview and still the call, in 300 characters", async () => {
  const { previewFirst } = await import("../mcp-guard.mjs"); const { agentLeisureApprover } = await import("../agent-guard.mjs"); const seen = [];
  const server = http.createServer((req, res) => { let body = ""; req.on("data", part => { body += part; }); req.on("end", () => { if (body) seen.push(JSON.parse(body)); res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ approve_url: "x", status_url: "/s", status: "approved" })); }); });
  await new Promise(done => server.listen(0, "127.0.0.1", done));
  const approve = previewFirst(agentLeisureApprover({ apiKey: "k", baseUrl: `http://127.0.0.1:${server.address().port}`, pollSeconds: 0.01, onRequest: () => {} })); const args = [{ query: "DROP TABLE users" }];
  try { assert.equal(await approve({ tool: "run_sql", args, preview: sqlPreview("DROP TABLE users") }), true); await approve({ tool: "run_sql", args, preview: "long ".repeat(200) }); await approve({ tool: "run_sql", args }); } finally { server.close(); }
  console.log(seen[0].summary); assert.match(seen[0].summary, /^run_sql: \[\{"loss_preview":"DROP TABLE users: removes it with all its data\./); assert.match(seen[1].summary, /"DROP TABLE users"/); assert.ok(seen.every(item => item.summary.length <= 300)); assert.equal(seen[2].summary, 'run_sql: [{"query":"DROP TABLE users"}]');
});
test("the local decision API adds it once, and not to an allowed call or a call about secrets", async () => {
  const { decideLocally } = await import("../gateway/decide.mjs"); const { DEFAULTS } = await import("../gateway/config.mjs"); const box = project();
  const decide = (query, more = {}) => decideLocally({ tool: "run_sql", args: { query }, cwd: box.root }, { config: { ...DEFAULTS, ...more }, env: { ...box.env, AGENTLEISURE_APPROVALS: join(box.box, "api") } });
  const asked = decide("TRUNCATE logs"); assert.equal(asked.answer.decision, "review"); assert.match(asked.answer.reason, /\nLoss preview: TRUNCATE logs: removes every row/); assert.doesNotMatch(asked.entry.reason, /Loss preview/);
  assert.doesNotMatch(decide("TRUNCATE logs", { loss_preview: false }).answer.reason, /Loss preview/); assert.doesNotMatch(decide("SELECT 1").answer.reason, /Loss preview/);
  const wait = { approval: { mode: "local" } }; assert.match(decide("TRUNCATE logs", wait).answer.reason, /Loss preview/); assert.doesNotMatch(decide("TRUNCATE logs", wait).answer.reason, /Loss preview/, "the request has it; it is not looked up again");
  assert.equal(previewFor("secret_access", { tool: "Bash", args: { command: "rm -rf src" }, cwd: box.root }), null);
});
