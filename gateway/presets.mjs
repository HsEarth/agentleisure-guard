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
  // The defaults, written out: guardrails warn, secrets are masked, egress and drift stay off.
  standard: {
    mode: "warn",
    secrets: { mode: "enforce" },
    budget: { session_usd: 5, day_usd: 25 },
  },
  // For a sandbox or an unattended run: every detector enforces, outbound hosts are allowlisted, no background
  // daemons, and writes stay inside the usual source folders.
  "sandbox-lockdown": {
    mode: "enforce",
    secrets: { mode: "enforce" },
    budget: { session_usd: 5, day_usd: 25, loop: { repeats: 4 } },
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
    secrets: { mode: "enforce" },
    budget: { session_usd: 5, day_usd: 25 },
    approval_isolation: { mode: "enforce" },
    spend_vault: { mode: "enforce", max_per_call_usd: 5, max_total_usd: 25 },
    action_ttl: { mode: "enforce", enabled: true, max_age_ms: 900000 },
  },
});
export const PRESET_NAMES = Object.freeze([...Object.keys(PRESETS), ...Object.keys(TASK_PRESETS)]);

const PRESET_NOTES = {
  standard: "# agentleisure.yaml (preset: standard). Detectors record what they would block (warn); secrets are masked.\n",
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
  if (!PRESET_NAMES.includes(presetName)) throw new Error(`unknown preset "${presetName}". Known presets: ${PRESET_NAMES.join(", ")}`);
  const examples = { standard: STANDARD_EXAMPLES, "spend-vault": VAULT_EXAMPLES }[presetName] ?? "";
  return `${PRESET_NOTES[presetName]}${toYaml(PRESETS[presetName] ?? TASK_PRESETS[presetName])}${examples}`;
}
