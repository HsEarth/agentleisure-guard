import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { parseYaml } from "./gateway/presets.mjs";

const SAFE = "# Added by agentleisure-guard init --agent: asks before pushes, publishes and other external actions, and limits subagents.\nconfirm_external_actions: true\nsubagents:\n  max_concurrent: 4\n  max_total: 12\n";

/** Adds the 0.11 protections to agentleisure.yaml when init --agent runs, without changing settings the user already wrote. */
export function ensureAgentDefaults(file) {
  if (!existsSync(file)) {
    writeFileSync(file, SAFE);
    return "created";
  }
  const source = readFileSync(file, "utf8");
  let parsed;
  try { parsed = parseYaml(source); } catch { return "unchanged"; }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return "unchanged";
  const lines = source.split(/\r?\n/);
  const nl = source.includes("\r\n") ? "\r\n" : "\n";
  const additions = [];
  if (!Object.prototype.hasOwnProperty.call(parsed, "confirm_external_actions")) additions.push("confirm_external_actions: true");
  const sub = parsed.subagents;
  if (!Object.prototype.hasOwnProperty.call(parsed, "subagents")) {
    additions.push("subagents:", "  max_concurrent: 4", "  max_total: 12");
  } else if (sub && typeof sub === "object" && !Array.isArray(sub)) {
    const missing = [];
    if (!Object.prototype.hasOwnProperty.call(sub, "max_concurrent")) missing.push("  max_concurrent: 4");
    if (!Object.prototype.hasOwnProperty.call(sub, "max_total")) missing.push("  max_total: 12");
    if (missing.length) {
      const at = lines.findIndex(line => /^subagents:\s*(#.*)?$/.test(line));
      if (at < 0) return additions.length ? append(lines, additions, nl, file, source) : "unchanged";
      let insert = at + 1;
      while (insert < lines.length && /^\s+\S/.test(lines[insert])) insert++;
      lines.splice(insert, 0, ...missing);
      if (additions.length) {
        const tail = lines.length && lines[lines.length - 1] === "" ? lines.length - 1 : lines.length;
        lines.splice(tail, 0, ...additions);
      }
      writeFileSync(file, lines.join(nl));
      return "merged";
    }
  }
  if (!additions.length) return "unchanged";
  return append(lines, additions, nl, file, source);
}

function append(lines, additions, nl, file, source) {
  const body = source.endsWith("\n") || source === "" ? lines : [...lines];
  if (body.length && body[body.length - 1] === "") body.splice(body.length - 1, 0, ...additions);
  else body.push(...additions);
  writeFileSync(file, body.join(nl) + (source.endsWith("\n") || source === "" ? "" : nl));
  return "merged";
}
