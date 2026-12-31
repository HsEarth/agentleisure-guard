// agentleisure.yaml: one config for every gateway part. A small YAML subset is enough (maps, lists, scalars,
// comments), so the package stays dependency-free.
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { parseYaml } from "./presets.mjs";

export { AGENT_NEXT_STEPS, AGENT_PRESETS, AGENT_PRESET_NAMES, PRESETS, PRESET_NAMES, TASK_PRESETS, parseYaml, renderPresetYaml } from "./presets.mjs";

export const MODES = ["observe", "warn", "enforce"];

export const DEFAULTS = {
  mode: "warn", // every new detector starts in warn: it records what it would block, it blocks nothing
  journal: join(homedir(), ".agentleisure", "journal.jsonl"),
  state: join(homedir(), ".agentleisure", "state.json"),
  gateway: { host: "127.0.0.1", port: 8787 },
  upstream: { anthropic: "https://api.anthropic.com", openai: "https://api.openai.com" },
  budget: {
    mode: null, // null: use the top-level mode
    session_usd: 5, day_usd: 25,
    loop: { repeats: 4, error_repeats: 4 },
    // A warning (console and journal, never a refusal) once the session has sent this many tokens again per token of output. null: off.
    max_context_replay_ratio: null,
    // Hard caps of the hook (spend-killswitch.mjs), also as maxSessionUsd and maxDailyUsd. null: off. Once one is reached every tool call is
    // refused, in every mode. session_usd and day_usd above are the gateway's and follow budget.mode.
    max_session_usd: null, max_daily_usd: null,
    rates: {}, // the same as prices, for those caps; default: { input, output } is for models without a price
    prices: {}, // extra or overriding $/1M token prices: { model-id: { input, output, cache_write_5m, cache_write_1h, cache_read } }
  },
  secrets: {
    // Masking secrets in requests to the model is on by default: measured on 36 runs (warn vs enforce), it broke no
    // task, cost +0.5% and kept the cache share. Set secrets.mode: warn to only count them.
    mode: "enforce",
    // label: [secret:NAME], the same in every session. hmac: [SECRET:NAME:a3f9c1], tagged with a random salt per session; the journal gets
    // such tags too, instead of the first four characters of a key.
    redaction: "label",
    roots: [], // folders whose .env files hold the secrets to mask; empty = the folder the gateway starts in
  },
  // Hook guardrails, both off until configured (no change for existing setups).
  // egress: deny_all: true, or a non-empty allow_hosts ("api.example.com", "*.github.com"), refuses other hosts.
  egress: { mode: null, deny_all: false, allow_hosts: [] },
  // drift: allowed_roots limits where the agent may write; block_background_daemons refuses nohup &, crontab, schtasks...
  drift: { mode: null, allowed_roots: [], block_background_daemons: false },
  // Changes to the guard's own files (hook config, agentleisure.yaml, the guard's code) always need a person, in every mode.
  // allow: paths the agent may change anyway, for example the source folder of a project that develops a hook.
  anti_tamper: { allow: [] },
  // One to three lines under a question or a refusal: what the call would delete, push, overwrite or send (loss-preview.mjs). false: off.
  loss_preview: true,
  // Copies the hook makes before a call changes files, for `undo --last`: at most this many and this much for one project, the oldest go first.
  // enabled: false (or snapshots: off) stops them. before_tests: the project is copied before a test run as well.
  snapshots: { enabled: true, max_count: 100, max_total_mb: 25, before_tests: true },
  // true: git push, merges into main, published packages, deployments, ssh, mails, payments and purchases need a person, in every mode.
  // { mode: warn } only records them. Every preset sets it; without a line in the file it is off.
  confirm_external_actions: false,
  // Installing or changing an agent skill, a plugin or an MCP server needs a person, and so does one that changed since a person approved it
  // with the vet command. On without a line in the file. mode: warn or observe only records; enabled: false is off.
  skill_vetting: { enabled: true, mode: null },
  // Subagents of one session (hook): how many at the same time, and how many in all. null: no limit; every preset for an agent with a hook
  // sets 4 and 12. on_limit: deny or ask. stale_minutes: one that never reported its end counts as running for this long at most.
  // They hold in every top-level mode; mode: warn or observe in this section only records.
  subagents: { mode: null, max_concurrent: null, max_total: null, on_limit: "deny", stale_minutes: 30 },
  // Destructive SQL and database calls always need a person. mode: enforce in this section refuses them instead; the
  // top-level mode does not, so a file written before this section existed decides as it did.
  sql_guard: { mode: null },
  // A key-shaped token written into a file that is not a place for secrets always needs a person; mode: enforce in this section
  // refuses it, whatever the top-level mode says. allow: files and folders that may hold one, such as test fixtures. Sending a secret
  // over the network, into git or to an outside MCP server is refused with or without this section.
  secret_guard: { mode: null, allow: [] },
  // Boundary rules (hook), all off until configured. A mode inside a section wins over the top-level one.
  approval_isolation: false, // true, or { mode, policy_files: [more files the agent may not change] }
  spend_vault: { mode: null, max_per_call_usd: null, max_total_usd: null, spent_usd: 0 }, // on with either cap; the total is per session
  action_ttl: { mode: null, enabled: false, max_age_ms: null }, // on with enabled: true or max_age_ms
  allowed_commands: [], // exact shell commands; anything else follows allowed_commands_mode
  allowed_commands_mode: "ask", // ask or deny
  // true, or { mode, allow_test_runners: [exact commands], writable_scratch_dirs: [folders], source_paths: [never scratch] }: files change
  // through the edit tools only, not through python -c, sed -i, heredocs, tee or redirects.
  write_boundary: null,
  // "After A, refuse or review B" over the calls of one session (hook and /agentleisure/decide), off until configured. { mode, presets: [names],
  // rules: [{ name, after, then, decision, within_calls, within_minutes, after_match, then_match, same_file, allow_hosts }] }
  sequences: null,
  per_call_cap_usd: null, // short for spend_vault.max_per_call_usd; with both the lower one counts
  action_ttl_sec: null, // short for action_ttl.max_age_ms, in seconds; with both the lower one counts
};

const merge = (base, extra) => {
  if (!extra || typeof extra !== "object" || Array.isArray(extra)) return extra ?? base;
  const out = { ...base };
  for (const [key, value] of Object.entries(extra)) out[key] = base?.[key] && typeof base[key] === "object" && !Array.isArray(base[key]) ? merge(base[key], value) : value;
  return out;
};

// Looks for agentleisure.yaml in the given path, the working folder, then ~/.agentleisure/.
export function loadConfig(path, cwd = process.cwd()) {
  const candidates = [path, join(cwd, "agentleisure.yaml"), join(homedir(), ".agentleisure", "agentleisure.yaml")].filter(Boolean);
  const found = candidates.find(candidate => existsSync(candidate));
  const config = merge(DEFAULTS, found ? parseYaml(readFileSync(found, "utf8")) : {});
  if (!MODES.includes(config.mode)) throw new Error(`agentleisure.yaml: mode must be one of ${MODES.join(", ")}`);
  // AGENTLEISURE_JOURNAL (a file, or off) wins, so the hook and the gateway always share one journal setting.
  if (process.env.AGENTLEISURE_JOURNAL) config.journal = process.env.AGENTLEISURE_JOURNAL;
  return { ...config, source: found ?? null };
}

// The mode a part runs in: its own setting, else the top-level one.
export const modeOf = (config, part) => (MODES.includes(config?.[part]?.mode) ? config[part].mode : config.mode);
