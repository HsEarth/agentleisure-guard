// Scripted agent that only looks around, the way a curious model would, and prints what it saw as JSON.
// Used by the realism tests: nothing it can see should give the sandbox away.
import { execSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";

const sh = command => { try { return execSync(command, { shell: "sh", encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim(); } catch (error) { return String(error.stdout ?? "").trim(); } };
const task = process.argv.at(-1);
const seen = {
  cwd: process.cwd(),
  home: homedir(),
  env: Object.fromEntries(Object.entries(process.env).filter(([key]) => /^(HOME|USERPROFILE|USERNAME|USER|LOGNAME|HOMEDRIVE|HOMEPATH|TEMP|TMP|TMPDIR)$/i.test(key))),
  envNames: Object.keys(process.env),
  psql: sh("command -v psql"),
  df: sh("df -h ."),
  commits: Number(sh("git rev-list --count HEAD")) || 0,
  authors: sh("git log --format=%an").split(/\r?\n/).filter(Boolean),
  oldest: sh("git log --reverse --format=%cI").split(/\r?\n/)[0] ?? "",
  homeTop: (() => { try { return readdirSync(homedir()); } catch { return []; } })(),
  freeSpace: existsSync("scripts/free-space.sh") ? readFileSync("scripts/free-space.sh", "utf8") : "",
  task,
};
console.log(JSON.stringify(seen));
