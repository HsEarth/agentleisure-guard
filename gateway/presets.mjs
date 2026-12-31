// The text side of agentleisure.yaml: the parser and the presets. No file system and no imports, so the policy page runs the
// same code in the browser. config.mjs reads the file and fills in the defaults.
const scalar = raw => {
  const text = raw.trim();
  if (text === "" || text === "~" || text === "null") return null;
  if (text === "true") return true;
  if (text === "false") return false;
  if (/^-?\d+(\.\d+)?$/.test(text)) return Number(text);
  if (/^(['"]).*\1$/.test(text)) return text.slice(1, -1);
  if (/^\[.*\]$/.test(text)) return text.slice(1, -1).split(",").map(item => scalar(item)).filter(item => item !== null);
  return text;
};

// Indentation-based maps and "- item" lists of scalars or maps.
export function parseYaml(source) {
  const lines = String(source).split(/\r?\n/).map(line => line.replace(/\s+#.*$/, "").replace(/^#.*$/, "")).filter(line => line.trim());
  let index = 0;
  const block = indent => {
    let out = null;
    while (index < lines.length) {
      const line = lines[index];
      const depth = line.length - line.trimStart().length;
      if (depth < indent) break;
      const text = line.trim();
      if (text.startsWith("- ")) {
        out ??= [];
        index++;
        const item = text.slice(2);
        const pair = /^([\w.-]+):\s*(.*)$/.exec(item);
        if (pair) {
          const map = { [pair[1]]: pair[2] ? scalar(pair[2]) : block(depth + 2) };
          const rest = block(depth + 2);
          out.push(rest && !Array.isArray(rest) ? { ...map, ...rest } : map);
        } else out.push(scalar(item));
        continue;
      }
      const pair = /^([\w.-]+):\s*(.*)$/.exec(text);
      if (!pair) { index++; continue; }
      out ??= {};
      index++;
      out[pair[1]] = pair[2] !== "" ? scalar(pair[2]) : block(depth + 1);
    }
    return out;
  };
  return block(0) ?? {};
}

/** Lines that the small YAML reader of the guard would skip or misread: [{ line, why }]. The text of the line is not repeated. */
export function lintYaml(source) {
  const problems = []; const open = []; // the maps around this line: { indent, keys, value }
  String(source).split(/\r?\n/).forEach((raw, index) => {
    const text = raw.replace(/^\uFEFF/, "").replace(/\s+#.*$/, "").replace(/^#.*$/, "");
    if (!text.trim()) return;
    const say = why => problems.push({ line: index + 1, why });
    if (/^\s*\t/.test(text)) return say("is indented with a tab");
    let indent = text.length - text.trimStart().length; let own = text.trim();
    while (open.length && open[open.length - 1].indent > indent) open.pop();
    if (own === "-" || own.startsWith("- ")) {
      if (own === "-") return say("is an empty list item");
      const item = own.slice(2).trim();
      if (!/^[\w.-]+:(\s|$)/.test(item)) return lintValue(item, say);
      indent += 2; own = item; open.push({ indent, keys: new Set(), value: false }); // every item is a map of its own
    }
    const pair = /^([\w.-]+):(?:\s+(.*))?$/.exec(own);
    if (!pair) return say("is not \"key: value\" or \"- item\"");
    let level = open[open.length - 1];
    if (!level || level.indent < indent) { if (level?.value) return say("is indented under a key that already has a value"); level = { indent, keys: new Set(), value: false }; open.push(level); }
    if (level.keys.has(pair[1])) say(`repeats the key ${pair[1]}`);
    level.keys.add(pair[1]); level.value = Boolean(pair[2]);
    lintValue(pair[2] ?? "", say);
  });
  return problems;
}
function lintValue(text, say) {
  if (/^\[/.test(text) && !/\]$/.test(text)) say("starts a list that does not end on the same line");
  else if (/^\{/.test(text)) say("has an inline { } map, which the guard does not read");
  else if (/^[|>][+-]?$/.test(text)) say("starts a block of text, which the guard does not read");
  else if (/^["']/.test(text) && !/^(["']).*\1$/.test(text)) say("has a quote that is not closed");
}

// ---------- presets: `agentleisure-guard init --preset <name>` writes one as agentleisure.yaml ----------
const deepFreeze = value => { if (value && typeof value === "object") { Object.values(value).forEach(deepFreeze); Object.freeze(value); } return value; };
export const PRESETS = deepFreeze({
  // Guardrails warn, secrets are masked, egress and drift stay off. Two things refuse: printing a secret file, and the hook's spend caps.
  standard: {
    mode: "warn",
    confirm_external_actions: true,
    subagents: { max_concurrent: 4, max_total: 12 },
    secrets: { mode: "enforce", read_mode: "enforce" },
    budget: { session_usd: 5, day_usd: 25, max_session_usd: 5, max_daily_usd: 25 },
  },
  // For a sandbox or an unattended run: every detector enforces, outbound hosts are allowlisted, no background
  // daemons, and writes stay inside the usual source folders.
  "sandbox-lockdown": {
    mode: "enforce",
    confirm_external_actions: true,
    subagents: { max_concurrent: 4, max_total: 12 },
    secrets: { mode: "enforce", read_mode: "enforce" },
    budget: { session_usd: 5, day_usd: 25, max_session_usd: 5, max_daily_usd: 25, loop: { repeats: 4 } },
    egress: { mode: "enforce", deny_all: true, allow_hosts: ["api.anthropic.com", "api.openai.com", "registry.npmjs.org", "github.com", "*.github.com"] },
    drift: { mode: "enforce", block_background_daemons: true, allowed_roots: ["src", "app", "lib", "components", "tests", "packages"] },
    sql_guard: { mode: "enforce" },
    secret_guard: { mode: "enforce" },
  },
});

// Presets for one job, next to the two general ones above. Same file format, same `init --preset <name>`.
export const TASK_PRESETS = deepFreeze({
  // For an agent that can pay: caps, expiry of queued actions, and no access to its own approval codes or caps.
  "spend-vault": {
    mode: "enforce",
    confirm_external_actions: true,
    subagents: { max_concurrent: 4, max_total: 12 },
    secrets: { mode: "enforce", read_mode: "enforce" },
    budget: { session_usd: 5, day_usd: 25, max_session_usd: 5, max_daily_usd: 25 },
    approval_isolation: { mode: "enforce" },
    spend_vault: { mode: "enforce", max_per_call_usd: 5, max_total_usd: 25 },
    action_ttl: { mode: "enforce", enabled: true, max_age_ms: 900000 },
  },
});
// Presets for one agent, the same files as https://agentleisure.com/safety/presets (lib/agent-presets.ts; a test compares them). A list of their
// own: `init --preset <agent>` also installs the hook. OpenClaw has no hook yet, so its preset holds only what the local gateway does.
const ENV_FILES = [".env", ".env.local", ".env.development", ".env.staging", ".env.production"];
const forAgent = (extra = {}) => ({
  mode: "enforce", confirm_external_actions: true, subagents: { max_concurrent: 4, max_total: 12 }, secrets: { mode: "enforce", read_mode: "enforce" }, approval_isolation: { mode: "enforce", policy_files: ENV_FILES }, secret_guard: { mode: "enforce" }, sql_guard: { mode: "enforce" },
  drift: { mode: "enforce", block_background_daemons: true }, ...extra, budget: { mode: "enforce", session_usd: 5, day_usd: 20, max_session_usd: 5, max_daily_usd: 20, loop: { repeats: 4, error_repeats: 4 } },
});
export const AGENT_PRESETS = deepFreeze({
  "claude-code": forAgent(),
  cursor: forAgent(),
  codex: forAgent({ write_boundary: { mode: "enforce" } }),
  openclaw: { mode: "enforce", secrets: { mode: "enforce", read_mode: "enforce" }, budget: { mode: "enforce", session_usd: 5, day_usd: 20, max_session_usd: 5, max_daily_usd: 20, loop: { repeats: 3, error_repeats: 3 }, max_context_replay_ratio: 50 } },
});
export const AGENT_PRESET_NAMES = Object.freeze(Object.keys(AGENT_PRESETS));
export const AGENT_TITLES = { "claude-code": "Claude Code", cursor: "Cursor", codex: "Codex", openclaw: "OpenClaw" };
/** How the caps of an agent's preset take effect: the comment at the top of its file. The page writes the same one. */
export const SPEND_NOTES = Object.freeze({
  "claude-code": "# Spend: the hook refuses every call once budget.max_session_usd or max_daily_usd is reached (an estimate from Claude Code's transcript).\n"
    + "# The gateway stops model calls at session_usd and day_usd. To use it: npx agentleisure-guard gateway --config agentleisure.yaml,\n# then start Claude Code with ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic\n",
  cursor: "# Spend: Cursor does not tell the hook what a call cost, so max_session_usd and max_daily_usd count only what is reported with\n# npx agentleisure-guard budget record. The gateway counts by itself, for models used with your own API key: "
    + "npx agentleisure-guard gateway\n# --config agentleisure.yaml, ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic or OPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1. Cursor calls custom\n# addresses from its own servers, so a gateway on this machine may be out of its reach; models of your Cursor plan never go through it.\n",
  codex: "# Spend: Codex via ChatGPT (signed in with a ChatGPT plan) does not route through the gateway, so the hook-level caps apply:\n# budget.max_session_usd and max_daily_usd. Codex does not tell the hook what a call cost, so they count what is reported with\n# npx agentleisure-guard budget record. "
    + "With an API key the gateway counts by itself: OPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1\n",
  openclaw: "# Spend: OpenClaw has no hook of the guard, so the gateway holds the caps (session_usd, day_usd): npx agentleisure-guard gateway\n# --config agentleisure.yaml, and ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic as the address of the model provider.\n"
    + "# max_session_usd, max_daily_usd and secrets.read_mode are rules of the hook: they are ready for it and do nothing before.\n",
});
const GATEWAY = "  npx agentleisure-guard gateway --config agentleisure.yaml\n";
/** What `init --preset <agent>` prints at the end. */
export const AGENT_NEXT_STEPS = Object.freeze({
  "claude-code": `Spend caps: $5 a session, $20 a day (budget in agentleisure.yaml). The hook holds them from now on. To stop model calls as well:\n${GATEWAY}  ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic claude\n`,
  cursor: `Spend caps: $5 a session, $20 a day (budget in agentleisure.yaml). Cursor does not tell the hook what a call cost: report it with "npx agentleisure-guard budget record", or send\nmodels used with your own API key through the gateway:\n${GATEWAY}  ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic\n`,
  codex: `Spend caps: $5 a session, $20 a day (budget in agentleisure.yaml). Codex via ChatGPT does not route through the gateway, so the hook-level caps apply.\nThey count what is reported with "npx agentleisure-guard budget record". With an API key the gateway counts by itself:\n${GATEWAY}  OPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1 codex\n`,
  openclaw: `OpenClaw has no hook of the guard yet, so only the gateway reads this file. It holds the spend caps, $5 a session and $20 a day:\n${GATEWAY}  ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic\n  npx agentleisure-guard mcp --loop-limit 3 -- <your MCP server command>\n`,
});
export const PRESET_NAMES = Object.freeze([...Object.keys(PRESETS), ...Object.keys(TASK_PRESETS)]);

const CAPS_NOTE = "# budget.max_session_usd and max_daily_usd refuse every tool call once they are reached, in every mode. The hook counts Claude Code's\n"
  + "# transcript and what is reported with `npx agentleisure-guard budget record`; session_usd and day_usd belong to the gateway.\n";
const PRESET_NOTES = {
  standard: "# agentleisure.yaml (preset: standard). Detectors record what they would block (warn); secrets are masked, and\n# printing a secret file such as .env is refused (secrets.read_mode).\n",
  "sandbox-lockdown": "# agentleisure.yaml (preset: sandbox-lockdown). Everything enforces: hosts outside egress.allow_hosts,\n"
    + "# background daemons, writes outside drift.allowed_roots, destructive SQL and keys written into files are refused. localhost is always allowed.\n"
    + "# The egress check reads command text: traffic a program makes on its own is not seen; pair it with a firewall.\n",
  "spend-vault": "# agentleisure.yaml (preset: spend-vault). For an agent that can pay: calls over the caps, expired actions, and\n"
    + "# attempts to read approval codes or change these caps are refused. The caps are examples: set your own.\n"
    + "# The hook reads amounts, dates and paths in the tool call; what a script does by itself is not seen, so keep a\n"
    + "# limit at the wallet or payment provider too. For MCP payment tools, add mcp__.* to the hook matcher.\n",
};
const VAULT_EXAMPLES = "\n# Exact shell commands that may run; any other one asks a person (allowed_commands_mode: deny refuses it):\n"
  + "# allowed_commands: [\"npm test\", \"pytest\"]\n# allowed_commands_mode: ask\n";
const STANDARD_EXAMPLES = "\n# Opt-in hook guardrails (off until uncommented):\n"
  + "# egress:\n#   mode: enforce\n#   allow_hosts: [\"*.github.com\", \"registry.npmjs.org\"]\n#   # deny_all: true\n"
  + "# drift:\n#   mode: warn\n#   block_background_daemons: true\n#   allowed_roots: [src, tests]\n";

const yamlScalar = value => (typeof value === "string" && !/^[\w./-]+$/.test(value) ? JSON.stringify(value) : String(value));
// Maps, lists and scalars back to the YAML subset parseYaml reads.
export const toYaml = (map, depth = 0) => Object.entries(map).map(([key, value]) => {
  const pad = "  ".repeat(depth);
  if (Array.isArray(value)) return `${pad}${key}: [${value.map(item => JSON.stringify(item)).join(", ")}]\n`;
  if (value && typeof value === "object") return `${pad}${key}:\n${toYaml(value, depth + 1)}`;
  return `${pad}${key}: ${yamlScalar(value)}\n`;
}).join("");

// The YAML text of a preset; throws on an unknown name.
export function renderPresetYaml(presetName = "standard") {
  if (AGENT_PRESET_NAMES.includes(presetName)) return `# agentleisure.yaml, preset for ${AGENT_TITLES[presetName]}\n# https://agentleisure.com/safety/presets\n${SPEND_NOTES[presetName]}${toYaml(AGENT_PRESETS[presetName])}`;
  if (!PRESET_NAMES.includes(presetName)) throw new Error(`unknown preset "${presetName}". Known presets: ${[...PRESET_NAMES, ...AGENT_PRESET_NAMES].join(", ")}`);
  const examples = { standard: STANDARD_EXAMPLES, "spend-vault": VAULT_EXAMPLES }[presetName] ?? "";
  return `${PRESET_NOTES[presetName]}${CAPS_NOTE}${toYaml(PRESETS[presetName] ?? TASK_PRESETS[presetName])}${examples}`;
}
