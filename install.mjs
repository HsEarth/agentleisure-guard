// `agentleisure-guard init --agent <name>`: put the guard hook into the project's settings of Claude Code, Cursor, Codex, Windsurf or OpenHands.
// Writes only those settings files, keeps every other setting and hook in them, and leaves a file it cannot read alone.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { AGENTS, AGENT_IDS, planInstall } from "./agents.mjs";

/** "cursor,codex" or "all" as a list of ids, or { unknown } with the first name that is not one. */
export function agentList(value) {
  const names = String(value).split(",").map(name => name.trim().toLowerCase()).filter(Boolean);
  const unknown = names.find(name => name !== "all" && !AGENT_IDS.includes(name));
  if (unknown !== undefined || !names.length) return { unknown: unknown ?? "" };
  return { ids: names.includes("all") ? [...AGENT_IDS] : [...new Set(names)] };
}

/** Installs the hook for one agent. @returns {{ agent: string, file: string, status: string, why?: string }} */
export function installAgent(agent, { cwd = process.cwd(), force = false } = {}) {
  const { file } = AGENTS[agent]; const path = join(cwd, file);
  let source = null;
  try { source = readFileSync(path, "utf8"); } catch (error) { if (error?.code !== "ENOENT") return { agent, file, status: "error", why: `cannot be read (${error?.code ?? "error"})` }; }
  const { text, ...plan } = planInstall(agent, source, { force });
  if (text === undefined) return { agent, file, ...plan };
  try { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); }
  catch (error) { return { agent, file, status: "error", why: `cannot be written (${error?.code ?? "error"})` }; }
  return { agent, file, ...plan };
}

const SAID = { created: "created with the guard hook", added: "guard hook added", replaced: "guard hook replaced", unchanged: "the guard hook is already there, nothing changed" };
/** Installs and reports. Exit codes: 0 every agent has the hook, 1 a file was left alone. */
export function runInstall(ids, { cwd = process.cwd(), force = false, out = text => process.stdout.write(text), err = text => process.stderr.write(text) } = {}) {
  let code = 0;
  for (const id of ids) {
    const { file, status, why } = installAgent(id, { cwd, force }); const { name, after } = AGENTS[id];
    if (SAID[status]) out(`${name}: ${file}: ${SAID[status]}.${after && status !== "unchanged" ? ` ${after}` : ""}\n`);
    else { code = 1; err(`${name}: ${file} ${status === "differs" ? "has a guard hook with other settings; it was left as it is. Use --force to replace it" : `${why}; it was left as it is. Fix the file and try again`}.\n`); }
  }
  out("Check it with \"npx agentleisure-guard doctor\", then make a harmless call and look at \"npx agentleisure-guard report\".\n");
  return code;
}
