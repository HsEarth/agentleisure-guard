// What differs between the agents the hook guards: where their hook settings are, what an entry looks like, what an event carries, and how a
// refusal has to be written. No file access and no network here: install.mjs writes the settings, doctor.mjs reads them, hook.mjs answers.
//
// Only Claude Code reliably turns "ask" into a question. Codex reports it as unsupported and runs the call, Cursor lets the call through in
// several modes, Windsurf and OpenHands have no such answer. For these four a question becomes a refusal with the reason.

const isMap = value => value !== null && typeof value === "object" && !Array.isArray(value);
const withoutBom = source => (source.charCodeAt(0) === 0xfeff ? source.slice(1) : source);
const HOOK = "npx -y agentleisure-guard hook";
/** A hook command that runs the guard. */
export const GUARD_HOOK = /agentleisure-guard[^\s"']*["']?\s+hook(?![\w-])|agent-guard-claude-hook\.mjs/;
/** @param {string} matcher @param {string} command @param {object} [more] */
const group = (matcher, command, more = {}) => ({ matcher, hooks: [{ type: "command", command, ...more }] });
/** An entry of an event that has no matcher. @param {string} command */
const always = command => ({ hooks: [{ type: "command", command }] });
const cursor = { command: `${HOOK} --agent cursor` };
// Windsurf runs `powershell` on Windows and `command` elsewhere. powershell -Command ends with 1, not 2, unless the code is passed on.
const windsurf = { command: `${HOOK} --agent windsurf`, powershell: "npx.cmd -y agentleisure-guard hook --agent windsurf; exit $LASTEXITCODE", show_output: true };

/** The agents by id: `file` is written by init --agent, `files` (project) and `home` are read by doctor, `events` is what init adds. */
export const AGENTS = Object.freeze({
  claude: { name: "Claude Code", file: ".claude/settings.json", files: [".claude/settings.json", ".claude/settings.local.json"], home: [".claude/settings.json", ".claude/settings.local.json"],
    // Stop checks "done" against the tests. The starts of subagents are counted before, their ends after (--track: nothing else happens there).
    events: { PreToolUse: [group("Bash|PowerShell|Read|Write|Edit|MultiEdit|NotebookEdit|WebFetch|mcp__.*", HOOK), group("Task|Agent", HOOK)], PostToolUse: [group("Task|Agent", `${HOOK} --track`)],
      Stop: [always(HOOK)], SubagentStop: [always(`${HOOK} --track`)] } },
  cursor: { name: "Cursor", file: ".cursor/hooks.json", files: [".cursor/hooks.json"], home: [".cursor/hooks.json"], top: { version: 1 },
    events: { beforeShellExecution: [cursor], beforeMCPExecution: [cursor], beforeReadFile: [cursor], preToolUse: [{ ...cursor, matcher: "Write|Delete" }] } },
  codex: { name: "Codex", file: ".codex/hooks.json", files: [".codex/hooks.json", ".codex/config.toml"], home: [".codex/hooks.json", ".codex/config.toml"],
    after: "Codex skips new hooks until you trust them: open /hooks in Codex.",
    events: { PreToolUse: [group("Bash|apply_patch|mcp__.*", `${HOOK} --agent codex`)], Stop: [always(`${HOOK} --agent codex`)] } },
  windsurf: { name: "Windsurf", file: ".windsurf/hooks.json", files: [".windsurf/hooks.json"], home: [".codeium/windsurf/hooks.json"],
    events: { pre_run_command: [windsurf], pre_write_code: [windsurf], pre_read_code: [windsurf], pre_mcp_tool_use: [windsurf] } },
  openhands: { name: "OpenHands", file: ".openhands/hooks.json", files: [".openhands/hooks.json"], home: [".openhands/hooks.json"],
    events: { PreToolUse: [group("*", `${HOOK} --agent openhands`, { timeout: 60 })] } },
});
export const AGENT_IDS = Object.freeze(Object.keys(AGENTS));

/** The map of events in a settings file, and the name an event has there. OpenHands takes them with or without "hooks" around, in both spellings. */
export function hookMap(id, settings) {
  if (id !== "openhands") return { hooks: settings.hooks, key: event => event };
  const hooks = settings.hooks === undefined ? settings : settings.hooks;
  return { hooks, key: event => (isMap(hooks) && Object.hasOwn(hooks, event) ? event : event.replace(/(?!^)[A-Z]/g, letter => `_${letter}`).toLowerCase()) };
}

const runsGuard = item => isMap(item) && GUARD_HOOK.test([item.command, item.powershell, ...(Array.isArray(item.args) ? item.args : [])].join(" "));
/** The guard's part of an event's list, and the rest of it. */
export function splitGuard(list) {
  const own = []; const rest = [];
  for (const item of list) {
    if (!isMap(item) || !Array.isArray(item.hooks)) { (runsGuard(item) ? own : rest).push(item); continue; }
    const mine = item.hooks.filter(runsGuard); const others = item.hooks.filter(hook => !runsGuard(hook));
    if (mine.length) own.push({ ...item, hooks: mine });
    if (others.length || !mine.length) rest.push(mine.length ? { ...item, hooks: others } : item);
  }
  return { own, rest };
}

// The order of keys does not matter when two entries are compared.
const stable = value => JSON.stringify(value, (_, item) => (isMap(item) ? Object.fromEntries(Object.entries(item).sort(([a], [b]) => (a < b ? -1 : 1))) : item));

/** What init --agent would do to a settings file. `source` is its content, null when there is none. Other settings and hooks stay as they are.
 *  @param {string} id @param {string | null} source @param {{ force?: boolean }} [options]
 *  @returns {{ status: "created" | "added" | "replaced" | "unchanged" | "differs" | "error", text?: string, why?: string }} */
export function planInstall(id, source, { force = false } = {}) {
  const { events, top = {} } = AGENTS[id];
  let settings = {};
  if (source !== null && withoutBom(source).trim()) {
    try { settings = JSON.parse(withoutBom(source)); } catch { return { status: "error", why: "is not valid JSON (comments are not allowed either)" }; }
    if (!isMap(settings)) return { status: "error", why: "is not a map of settings" };
  }
  const { hooks: found, key } = hookMap(id, settings);
  if (found !== undefined && !isMap(found)) return { status: "error", why: "has a \"hooks\" that is not a map" };
  const hooks = { ...found }; let present = 0; let same = true;
  for (const [event, wanted] of Object.entries(events)) {
    const name = key(event); const list = hooks[name] ?? [];
    if (!Array.isArray(list)) return { status: "error", why: `has a "${name}" that is not a list` };
    const { own, rest } = splitGuard(list);
    present += own.length; same &&= stable(own) === stable(wanted);
    hooks[name] = [...rest, ...wanted];
  }
  if (same) return { status: "unchanged" };
  if (present && !force) return { status: "differs" };
  const next = id === "openhands" && settings.hooks === undefined ? hooks : { ...top, ...settings, hooks };
  return { status: source === null ? "created" : present ? "replaced" : "added", text: `${JSON.stringify(next, null, 2)}\n` };
}

// ---------- events ----------
const quoted = path => `'${String(path).replace(/'/g, "'\\''")}'`;
const words = value => String(value ?? "").replace(/[^\w.-]+/g, "_");
const filled = value => typeof value === "string" && value.trim() !== "";
// Cursor writes workspace folders on Windows as /c:/work.
const folder = path => (filled(path) ? path.replace(/^\/(?=[A-Za-z]:)/, "") : null);
function fields(value) { if (typeof value !== "string") return value ?? {}; try { return JSON.parse(value) ?? {}; } catch { return value; } }

/** The agent an event comes from, when its shape alone says so. Claude Code, Codex and Cursor's preToolUse look alike: null. */
export function agentOfEvent(event) {
  if (filled(event?.agent_action_name)) return "windsurf";
  if (/^before(ShellExecution|MCPExecution|ReadFile)$/.test(event?.hook_event_name ?? "")) return "cursor";
  return filled(event?.event_type) && event.hook_event_name === undefined && event.working_dir !== undefined ? "openhands" : null;
}

// Each returns [tool, input] as Claude Code names them, false for a call it cannot read, null for an event that is no tool call to come.
const READERS = {
  cursor(event) {
    const input = fields(event.tool_input); const kind = event.hook_event_name;
    if (kind === "beforeShellExecution") return filled(event.command) && ["Bash", { command: event.command }];
    if (kind === "beforeMCPExecution") return filled(event.tool_name) && [`mcp__${words(event.mcp_server_name) || "server"}__${words(event.tool_name.replace(/^MCP:/i, ""))}`, input];
    if (kind === "beforeReadFile") return filled(event.file_path) && ["Read", { file_path: event.file_path }];
    if (kind !== "preToolUse") return null;
    const path = input.file_path ?? input.path ?? input.target_file;
    if (event.tool_name === "Shell") return filled(input.command) && ["Bash", { command: input.command }];
    if (event.tool_name === "Delete") return filled(path) && ["Bash", { command: `rm -rf -- ${quoted(path)}` }];
    if (event.tool_name === "Write") {
      if (!filled(path)) return false;
      const part = input.old_string !== undefined || input.edits !== undefined;
      return part ? ["MultiEdit", { ...input, file_path: path }] : ["Write", { file_path: path, content: String(input.content ?? input.contents ?? input.new_string ?? "") }];
    }
    return filled(event.tool_name) && [event.tool_name, isMap(input) && filled(path) ? { ...input, file_path: path } : input];
  },
  windsurf(event) {
    const info = isMap(event.tool_info) ? event.tool_info : {};
    switch (event.agent_action_name) {
      case "pre_run_command": return filled(info.command_line) && ["Bash", { command: info.command_line }];
      case "pre_write_code": return filled(info.file_path) && ["MultiEdit", { file_path: info.file_path, edits: Array.isArray(info.edits) ? info.edits : [] }];
      case "pre_read_code": return filled(info.file_path) && ["Read", { file_path: info.file_path }];
      case "pre_mcp_tool_use": return filled(info.mcp_tool_name) && [`mcp__${words(info.mcp_server_name) || "server"}__${words(info.mcp_tool_name)}`, fields(info.mcp_tool_arguments)];
      default: return event.agent_action_name === undefined ? false : null;
    }
  },
  openhands(event) {
    if (event.event_type === undefined) return false;
    if (!/^(PreToolUse|pre_tool_use)$/.test(event.event_type)) return null;
    const input = fields(event.tool_input); const tool = event.tool_name;
    if (!filled(tool)) return false;
    if (/^(terminal|bash|execute_bash)$/.test(tool)) return typeof input.command === "string" && ["Bash", { command: input.command }];
    if (/^(file_editor|str_replace_editor)$/.test(tool)) {
      if (!filled(input.path)) return false;
      if (input.command === "view") return ["Read", { file_path: input.path }];
      if (input.command === "create") return ["Write", { file_path: input.path, content: String(input.file_text ?? "") }];
      return ["Edit", { file_path: input.path, old_string: String(input.old_str ?? ""), new_string: String(input.new_str ?? "") }];
    }
    // Any other tool, those of MCP servers included: paths, commands and addresses are found by field name.
    return [`mcp__openhands__${words(tool)}`, input];
  },
};

/** An event as Claude Code would send it: { event }, { skip: true } for one that is no tool call to come, or { unreadable: true }. */
export function readEvent(id, event, cwd = process.cwd()) {
  if (!isMap(event)) return { unreadable: true };
  if (id === "claude" || id === "codex") return filled(event.tool_name) || /^(Subagent)?Stop$/.test(event.hook_event_name ?? "") ? { event } : { unreadable: true };
  if (id === "cursor" && event.hook_event_name === undefined) return { unreadable: true };
  const call = READERS[id](event);
  if (call === null) return { skip: true };
  if (!call) return { unreadable: true };
  const session = event.conversation_id ?? event.trajectory_id ?? event.session_id;
  const place = [event.cwd, event.tool_info?.cwd, event.tool_input?.working_directory, event.working_dir, event.workspace_roots?.[0]].map(folder).find(Boolean) ?? cwd;
  return { event: { hook_event_name: "PreToolUse", ...(session ? { session_id: `${id}-${session}` } : {}), cwd: place, tool_name: call[0], tool_input: call[1] } };
}

/** How each agent is told no. Nothing is written for a call that may go ahead, so the agent's own questions still come.
 *  @returns {{ code: 0 | 2, out?: string, err?: string }} */
export function refusal(id, reason) {
  if (id === "cursor") return { code: 0, out: JSON.stringify({ permission: "deny", user_message: reason, agent_message: reason }) };
  if (id === "windsurf") return { code: 2, err: `${reason}\n` };
  if (id === "openhands") return { code: 2, out: JSON.stringify({ decision: "deny", reason }), err: `${reason}\n` };
  return { code: 0, out: JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason } }) };
}
