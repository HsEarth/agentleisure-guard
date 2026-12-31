export class GuardError extends Error {
  code: string;
  constructor(code: string, message: string);
}

export const DEFAULT_DESTRUCTIVE: RegExp[];
export const NETWORK_COMMAND: RegExp;
export const NETWORK_TOOL: RegExp;
/** True when a call can carry data off the machine: network tools, network commands or any URL in the arguments. */
export function isOutbound(call: { tool?: string; args?: unknown; network?: boolean }): boolean;
/** The same allow / ask / deny decision the Guard API, the MCP gateway and the Claude Code hook make, computed locally. */
/** Opt-in egress control: denyAll refuses every non-local host; allowHosts lists exact hosts or "*.example.com". */
export type EgressOptions = { denyAll?: boolean; allowHosts?: string[] };
/** Hosts a command or call would contact: URLs, the address arguments of network programs (curl, wget, scp, ssh, nc, git clone, iwr...)
 *  and connect calls in python -c / node -e / PowerShell one-liners. `shell: true`: the text is a command line, so "ssh build-box" counts. */
export function egressHosts(text: string, options?: { shell?: boolean }): string[];
/** Exact or wildcard (*.example.com, which also matches example.com) host match; localhost, 127.0.0.1, ::1, 0.0.0.0 always pass. */
export function hostAllowed(host: string, allowHosts?: string[]): boolean;
/** The persistent background-execution pattern in a command (nohup &, setsid, crontab, schtasks /create...), or null. */
export function backgroundDaemon(text: string): string | null;
/** `source_paths` never count as scratch, also inside a scratch folder. */
export type WriteBoundary = { enabled?: boolean; mode?: "observe" | "warn" | "enforce" | null; allow_test_runners?: string[]; writable_scratch_dirs?: string[]; source_paths?: string[];
  allowTestRunners?: string[]; writableScratchDirs?: string[]; sourcePaths?: string[] };
/** A ready-made write boundary for a coding agent. Spread it into createGuard or classifyCall, or save it as agentleisure.policy.json. */
export const codingAgentWriteBoundary: Readonly<{ writeBoundary: Readonly<{ enabled: true; allowTestRunners: string[]; writableScratchDirs: string[] }> }>;
/** Opt-in boundary rules, each off when omitted. camelCase names (approvalIsolation, spendVault.maxPerCallUsd...) work too at run time. */
export type BoundaryOptions = {
  /** Refuse reading approval codes / OTPs from mail, chat or approval files, and changing spending caps or guard policy files. */
  approval_isolation?: boolean | { policy_files?: string[] };
  /** Refuse a call whose amount fields exceed max_per_call_usd, or push spent_usd over max_total_usd. classifyCall keeps no
   *  running total (pass spent_usd); createGuard adds up the calls it lets through, starting from spent_usd. */
  spend_vault?: { max_per_call_usd?: number; max_total_usd?: number; spent_usd?: number };
  /** Refuse a call past its expires_at / expires_at_ms, or with a created_at older than max_age_ms. */
  action_ttl?: boolean | { now_ms?: number; max_age_ms?: number };
  /** Exact shell commands. Any other shell command is "ask" (default) or "deny"; the other rules still apply to listed ones. */
  allowed_commands?: string[];
  allowed_commands_mode?: "ask" | "deny";
  /** Refuse shell commands that change files around the edit tools (rule "shell_write_boundary"): inline code (python -c, node -e...),
   *  sed -i, heredocs, tee and redirects outside `writable_scratch_dirs`. A command equal to one of `allow_test_runners` passes. */
  write_boundary?: boolean | WriteBoundary;
  writeBoundary?: boolean | WriteBoundary;
  /** The same as write_boundary: true. */
  shellWriteBlock?: boolean;
  /** Short for spend_vault.max_per_call_usd. With both the lower one counts. */
  per_call_cap_usd?: number;
  perCallCapUsd?: number;
  /** Short for action_ttl.max_age_ms, in seconds. With both the lower one counts. */
  action_ttl_sec?: number;
  actionTtlSec?: number;
  /** Put changes to the agent's rules, hook settings, agentleisure.yaml and the guard's own files to a person (rule "anti_tamper").
   *  `allow` lists paths that may change. The hook has this on by default; classifyCall only when asked. */
  anti_tamper?: boolean | { allow?: string[] };
  /** Refuse writes outside these folders, relative to the project root (rule "scope_drift"). Read from the call's text. */
  allowed_roots?: string[];
  /** Refuse destructive SQL and database calls (see databaseMutation) instead of asking about them. On with true or
   *  { mode: "enforce" }; createGuard then throws GuardError code "sql_blocked". */
  sql_guard?: boolean | { mode?: "observe" | "warn" | "enforce" | null };
  /** A key-shaped token written into a file that is not a place for secrets (rule "hardcoded_secret"): refuse it instead of asking.
   *  `allow` lists files and folders that may hold one. Sending secrets is refused with or without this option. createGuard checks
   *  written files only when this enforces (GuardError code "secret_in_file"). */
  secret_guard?: boolean | { mode?: "observe" | "warn" | "enforce" | null; allow?: string[] };
  /** Put pushes, merges into main, published packages, deployments, ssh, mails, payments and browser purchases to a person (rule
   *  "external_action"). Off when omitted. true, or a section whose mode is not warn or observe. */
  confirm_external_actions?: boolean | { mode?: "observe" | "warn" | "enforce" | null };
  confirmExternalActions?: boolean | { mode?: "observe" | "warn" | "enforce" | null };
};
export type DatabaseRule = "sql_drop" | "sql_truncate" | "sql_delete_all" | "sql_update_all" | "sql_alter_drop" | "sql_grant_all" | "sql_copy_program"
  | "cypher_delete_all" | "mongo_drop" | "mongo_delete_all" | "sql_production";
/** What each database rule says about a call, for a sentence that starts with "This call". */
export const DATABASE_RULES: Readonly<Record<DatabaseRule, string>>;
/** The destructive database operation a call asks for, or null: DROP, TRUNCATE, DELETE or UPDATE of every row, ALTER TABLE ... DROP,
 *  GRANT ALL, COPY ... PROGRAM and the Cypher and MongoDB equivalents. Reads query fields (query, sql, statement, cypher, filter...)
 *  and what shell commands give to psql, mysql, sqlite3, mongosh and similar. A change in a database that looks like production is
 *  sql_production. `lookup(name)` gives the value of an environment variable and `readFile(path)` the text of a .sql file; without them
 *  only names count. SQL built at run time is not seen. */
export function databaseMutation(call: { tool?: string; args?: unknown }, options?: { lookup?: (name: string) => string | undefined; readFile?: (path: string) => string | null }): { rule: DatabaseRule; what: string } | null;
/** The action outside this machine that a call takes ("pushes commits to a remote (git push)"), or null: pushes, merges into main, published
 *  packages, deployments, ssh, mails, payments, purchases in a browser. `branchOf` gives the current branch, for git merge. */
export function externalAction(call: { tool?: string; args?: unknown }, options?: { branchOf?: (folder: string | null) => string | null }): string | null;
/** confirm_external_actions: "ask", "warn", "observe", or null when it is off. true and a section without a mode ask. */
export function confirmMode(value: unknown): "ask" | "warn" | "observe" | null;
/** What a mirroring command deletes (rsync --delete, robocopy /MIR...), with the indexes of the words that name where, or null. */
export function mirrorDelete(program: string, words: string[]): { what: string; places: number[] } | null;
/** What a mirroring command in this line deletes ("deletes everything in the destination that the source does not have (rsync --delete)"),
 *  or null. A dry run deletes nothing. */
export function mirrorIn(command: string): string | null;
/** Does a command line run a test suite: npm test, pytest, cargo test, go test, node --test and similar. */
export function runsTests(command: string): boolean;
/** The script files a command line starts (bash ./x.sh, node x.mjs, pwsh -File x.ps1, ./x.sh, behind find -exec), each with the cd
 *  steps before it. The hook reads the first 64 KB of each file. */
export function startedScripts(command: string): { path: string; folder: string[] }[];
/** The inline programs of a command line: python -c, node -e, bash -c and the like. */
export function inlinePrograms(command: string): { program: string; code: string }[];
/** What a script or inline code deletes, or null: { found: names such as "rm -r" or "shutil.rmtree", rebuilt }. `rebuilt`: every delete
 *  names a folder a build makes again (dist, coverage...). Fixed patterns over the text without comments. `hash`: # starts a comment. */
export function scriptDeletes(source: string, options?: { hash?: boolean }): { found: string[]; rebuilt: boolean } | null;
/** The secret a call would send off the machine, or null: a key-shaped token or a credential file (.env, SSH key, cloud login) in a
 *  network, git or gh command, or a token in the arguments of a network or MCP tool. `what` names the kind and public prefix, never
 *  the value. `sure` is false for an MCP server that may be local. Documentation placeholders do not count. */
export function secretSend(call: { tool?: string; args?: unknown; network?: boolean }): { what: string; sure: boolean } | null;
/** The key-shaped token a call writes into a file that is not a place for secrets, or null. `value` is the token: do not log it. */
export function secretWrite(call: { tool?: string; args?: unknown }, rule?: { allow?: string[] }): { path: string; what: string; value?: string } | null;
/** .env and its variants, SSH and TLS keys, cloud, npm, git and database logins; templates such as .env.example are not. */
export function isCredentialFile(path: unknown): boolean;
/** True for a tool of an MCP server: "mcp__server__tool" (Claude Code, Codex) or "MCP:tool" (Cursor). */
export function isMcpTool(tool: unknown): boolean;
/** The files, command lines and addresses named in an MCP call's arguments, found by field name (path, file_path, uri, command,
 *  args, url, host...), nested objects and arrays included. Fields with other names are not read. */
export function mcpFields(tool: unknown, args: unknown): {
  files: { action: string; path: string; field: string; to?: string; removed: string; added: string; whole: boolean }[];
  commands: { line: string; cwd: string | null; field: string }[];
  addresses: { value: string; host: string; field: string }[];
};
/** USD named by a call's amount fields: null when there is none, NaN when one cannot be read as USD. */
export function spendAmount(call: { tool?: string; args?: unknown }): number | null;
export function classifyCall(call: { tool?: string; args?: unknown; network?: boolean; egress?: EgressOptions; blockBackgroundDaemons?: boolean } & BoundaryOptions): { decision: "allow" | "ask" | "deny"; rule: string | null; reason: string };
export const SECRET_FILES: RegExp;
/** Credential files (.env, SSH keys, cloud credentials); opening one needs approval unless allowSecretAccess is set. */
export const SECRET_ACCESS: RegExp;
export const KEY_SHAPES: RegExp[];
/** Writes a secret as [SECRET:a3f9c1], or [SECRET:NAME:a3f9c1] with a name: 6 hex digits of an HMAC-SHA256. The same secret gets the same
 *  tag from one redactor. The salt is random unless you pass one (16 bytes or more); whoever has the salt can test guesses, so keep it secret. */
export function createSecretRedactor(options?: { salt?: Uint8Array | string }): (secret: string, name?: string) => string;
export function scanText(value: unknown, depth?: number): string;
export type UntrustedFinding = { rule: string; severity: "low" | "medium" | "high"; why: string; excerpt: string };
/** Heuristic check of text the agent did not write (pages, issues, PR comments, tool results) for instructions aimed at an AI. */
export function scanUntrusted(input: unknown): { risk: "none" | "low" | "medium" | "high"; findings: UntrustedFinding[] };

export type JournalEntry = { seq: number; ts: string; tool: string; args: string; outcome: string; code: string | null;
  costUsd: number; prev: string; hash: string };
export function entryHash(entry: Omit<JournalEntry, "hash">): string;
export function verifyJournal(lines: string | string[]): { ok: boolean; entries: number; brokenAt?: number; reason?: string };

/** `preview`: what the call would cost, in words. The MCP gateway gives it when it is known; createGuard does not. */
export type ApproveFn = (call: { tool: string; args: unknown[]; preview?: string }) => Promise<boolean> | boolean;
export function agentLeisureApprover(options: { apiKey: string; baseUrl?: string; notifyUrl?: string; ttlMinutes?: number;
  timeoutSeconds?: number; pollSeconds?: number; onRequest?: (approveUrl: string, request: unknown) => unknown }): ApproveFn;

/** The boundary rules throw GuardError codes "approval_isolated", "spend_vault_exceeded", "action_expired",
 *  "shell_write_boundary" and "command_not_allowed". */
export type GuardOptions = BoundaryOptions & {
  approve?: ApproveFn;
  destructivePatterns?: RegExp[];
  secretValues?: (string | undefined)[];
  /** How secrets are written into the journal: "label" (default) is [secret], "hmac" a tag such as [SECRET:a3f9c1] with a random salt for
   *  each guard. secret_redaction works too. */
  secretRedaction?: "label" | "hmac";
  maxFailures?: number;
  budgetUsd?: number;
  permissions?: Record<string, { allow?: RegExp[]; deny?: RegExp[] }>;
  journal?: (line: string) => void;
  /** Set true to let the agent open .env, SSH keys and cloud credentials without approval. */
  allowSecretAccess?: boolean;
  /** Refuse calls to hosts outside the allowlist (GuardError code "egress_blocked"). Off when omitted. */
  egress?: EgressOptions;
  /** Refuse commands that start unsupervised persistent processes (GuardError code "daemon_blocked"). Off when omitted. */
  blockBackgroundDaemons?: boolean;
};
export type ToolMeta = { network?: boolean; costUsd?: number; destructive?: boolean };
export function createGuard(options?: GuardOptions): {
  readonly spentUsd: number;
  wrap<A extends unknown[], R>(name: string, fn: (...args: A) => R | Promise<R>, meta?: ToolMeta): (...args: A) => Promise<R>;
};

export type GuardDecision = {
  object: "agentleisure.guard_decision";
  decision: "allow" | "ask" | "deny";
  rule: string | null;
  reason: string;
  approval?: { id: string; status: "pending"; expires_at: string; approve_url: string; status_url: string; notified: boolean };
  approval_error?: string;
};
export function checkToolCall(tool: string, args: unknown, options?: { apiKey?: string; baseUrl?: string; network?: boolean;
  requestApproval?: boolean; summary?: string; notifyUrl?: string; ttlMinutes?: number; timeoutMs?: number }): Promise<GuardDecision>;
export function guardTool<A extends unknown[], R>(name: string, fn: (...args: A) => R | Promise<R>, options?: { apiKey?: string;
  baseUrl?: string; network?: boolean; notifyUrl?: string; timeoutSeconds?: number; pollSeconds?: number; failClosed?: boolean; timeoutMs?: number;
  onApprovalNeeded?: (approveUrl: string, decision: GuardDecision) => unknown }): (...args: A) => Promise<R>;


export type AgentId = "claude" | "cursor" | "codex" | "windsurf" | "openhands";
export const AGENT_IDS: readonly AgentId[];
/** What `agentleisure-guard init --agent` does for one agent, in the folder `cwd`. "differs": there is a guard hook with other settings, replaced
 *  only with `force`. "error": the file could not be read or written, see `why`. In both cases it was left as it is. */
export function installAgent(agent: AgentId, options?: { cwd?: string; force?: boolean }): { agent: AgentId; file: string; status: "created" | "added" | "replaced" | "unchanged" | "differs" | "error"; why?: string };

export type DoctorCheck = { id: string; status: "ok" | "info" | "warn" | "fail"; message: string; fix?: string; sha256?: Record<string, string> };
export type DoctorReport = { version: string; root: string; healthy: boolean; counts: Record<"ok" | "info" | "warn" | "fail", number>;
  /** `guarded`: a guard hook is in the settings (`files`) and hooks are not switched off. Whether the agent runs it cannot be read there. */
  agents: { agent: AgentId; name: string; guarded: boolean; files: string[] }[]; checks: DoctorCheck[] };
/** What `agentleisure-guard doctor --json` prints: hook settings, agentleisure.yaml, policy, guard files and journal. Read-only. */
export function inspectSetup(options?: { root?: string; home?: string; env?: Record<string, string | undefined> }): DoctorReport;
/** Runs `agentleisure-guard doctor` with these arguments. Exit codes: 0 done, 1 --strict found a warning or a failure, 2 wrong option. */
export function runDoctor(argv?: string[], options?: { cwd?: string; home?: string; env?: Record<string, string | undefined>; out?: (text: string) => unknown; err?: (text: string) => unknown }): Promise<0 | 1 | 2>;

export type AuditSeverity = "critical" | "high" | "medium" | "low";
/** `evidence` is a short, masked quote: never a whole secret. */
export type AuditFinding = { rule: string; name: string; severity: AuditSeverity; file: string; line: number; message: string; evidence: string; fix: string };
export type AuditReport = { version: string | null; workspace: boolean; files: string[]; skipped: { file: string; reason: string }[]; counts: Record<AuditSeverity, number>; findings: AuditFinding[] };
/** Rule ID (ALA001...) to its name, usual severity, title, reason and fix. */
export const AUDIT_RULES: Readonly<Record<string, { name: string; severity: AuditSeverity; title: string; why: string; fix: string }>>;
/** What `agentleisure-guard audit --json` prints, for file texts you already have. `workspace`: they are all the agent files of one project. */
export function auditFiles(files: { path: string; text: string }[], options?: { workspace?: boolean; version?: string | null; skipped?: { file: string; reason: string }[] }): AuditReport;
/** The report as a SARIF 2.1.0 log: critical and high are errors, medium warnings, low notes. */
export function auditSarif(report: AuditReport): Record<string, unknown>;
export function renderAuditMarkdown(report: AuditReport): string;
/** Runs `agentleisure-guard audit` with these arguments. Exit codes: 0 done, 1 --strict found something critical or high or could not check a
 *  file, 2 wrong option or no such path. */
export type VetFinding = { rule: string; name: string; severity: "critical" | "high" | "medium" | "low"; file: string; line: number; message: string; evidence: string; fix: string };
export type VetUnit = { id: string; kind: "skill" | "plugin" | "mcp"; name: string; path: string; hash: string };
export type VetPackage = { ecosystem: "npm" | "PyPI"; name: string; version: string; file: string };
export type VetReport = { places: string[]; files: number; units: { kind: string; name: string; path: string; hash: string; state: "new" | "approved" | "changed" }[];
  packages: { status: "checked" | "unavailable" | "nothing"; found: number; checked: number; without_version: number; why?: string } | null; counts: Record<VetFinding["severity"], number>; findings: VetFinding[]; skipped: { file: string; reason: string }[] };
export const VET_RULES: Readonly<Record<string, { name: string; severity: VetFinding["severity"]; title: string; fix: string }>>;
/** What looks wrong in the instructions and scripts of a skill, a plugin or an MCP server. Fixed patterns: no finding does not mean safe. */
export function vetFiles(files: { path: string; text: string }[]): VetFinding[];
/** What the simple commands of a line install ("installs an agent skill"), or null. */
export function installCommand(segments: string[]): string | null;
/** The skills, plugins and MCP servers at a path, each with the hash of its content. */
export function unitsAt(path: string): VetUnit[];
export function readVetted(file: string): Record<string, { kind: string; name: string; path: string; hash: string; approved: string }>;
export function approveUnits(file: string, units: VetUnit[], now?: number): void;
/** The approved ones that are different on disk now. */
export function changedUnits(file: string, options?: { scope?: string[] | null }): (VetUnit & { approved: string })[];
export function packagesAt(path: string, options?: { all?: boolean; home?: string | null }): { packages: VetPackage[]; loose: number };
/** Asks osv.dev about package versions. Never throws: without an answer the status is "unavailable". */
export function queryOsv(packages: VetPackage[], options?: { fetch?: typeof globalThis.fetch; timeoutMs?: number; url?: string }): Promise<{ status: "checked" | "unavailable" | "nothing"; checked: number; why?: string; hits: (VetPackage & { ids: string[] })[] }>;
export function inspectSkills(options?: { cwd?: string; target?: string | null; env?: Record<string, string | undefined>; home?: string; osv?: boolean; allPackages?: boolean; fetch?: typeof globalThis.fetch; timeoutMs?: number }): Promise<{ report: VetReport; units: VetUnit[] }>;
/** The command `agentleisure-guard vet`; resolves to its exit code. */
export function runVet(argv?: string[], options?: { cwd?: string; env?: Record<string, string | undefined>; fetch?: typeof globalThis.fetch; timeoutMs?: number; now?: number; out?: (text: string) => unknown; err?: (text: string) => unknown }): Promise<0 | 1 | 2>;
/** Does this tool start another agent (Task, Agent, spawn_agent)? */
export function spawnsAgent(tool: unknown): boolean;
/** The subagents section of a config, or null when no limit is set. */
export function agentLimits(config: object): { concurrent: number | null; total: number | null; ask: boolean; mode: "enforce" | "warn" | "observe"; staleMs: number } | null;
/** Counts the start of a subagent, or says why it goes past a limit. null: no start, no session or no limit. */
export function startAgent(event: object, options: { config: object; now?: number }): { decision: "allow" | "ask" | "deny"; reason: string; warn?: boolean; claimed: string | null; active: number; total: number } | null;
/** Counts an end: a PostToolUse, PostToolUseFailure or SubagentStop event. */
export function endAgent(event: object): { active: number; total: number } | null;
export function runAudit(argv?: string[], options?: { cwd?: string; out?: (text: string) => unknown; err?: (text: string) => unknown }): Promise<0 | 1 | 2>;

export type ProofVerdict = "VERIFIED" | "NEEDS REVIEW" | "FAILED";
export type ProofClaim = { kind: "no-changes" | "only" | "count" | "untouched" | "tests-pass" | "tests-intact" | "tests-added" | "changed"; text: string; status: "verified" | "contradicted" | "unverified" };
/** `file` is null for a finding about the claim, the test run or the journal. `evidence` is a short, masked quote: never a whole secret. */
export type ProofFinding = { rule: string; name: string; severity: AuditSeverity; file: string | null; line: number; message: string; evidence: string; fix: string };
export type ProofReport = { schema: string; version: string | null; verdict: ProofVerdict; digest: string; claimed: boolean; claims: ProofClaim[];
  files: { path: string; oldPath: string | null; status: "added" | "modified" | "deleted" | "renamed"; added: number; removed: number; content: boolean }[];
  totals: { files: number; added: number; removed: number };
  tests: { command: string; exitCode: number | null; skipped: number; none: boolean; timedOut: boolean; output: string } | null;
  journal: { session: string | null; calls: number; denied: number; asked: number } | null; counts: Record<AuditSeverity, number>; findings: ProofFinding[] };
/** Rule ID (ALP001...) to its name, usual severity, title, reason and fix. */
export const PROOF_RULES: Readonly<Record<string, { name: string; severity: AuditSeverity; title: string; why: string; fix: string }>>;
/** What `agentleisure-guard proof --json` prints, for texts you already have. `diff`: a unified diff; `status`: git status; `journal`: the lines of
 *  one session; `problems`: what you could not read. */
export function proveDone(input?: { claim?: string | null; diff?: string | null; status?: string | null; tests?: { command: string; exitCode: number | null; output?: string; timedOut?: boolean } | null;
  journal?: object[] | null; problems?: string[]; version?: string | null }): ProofReport;
/** The report as a SARIF 2.1.0 log: critical and high are errors, medium warnings, low notes. */
export function proofSarif(report: ProofReport): Record<string, unknown>;
export function renderProofMarkdown(report: ProofReport): string;
/** The comment `agentleisure-guard pr-comment` writes, from one or both reports. The same reports give the same text. */
export function renderPrComment(reports: { audit?: AuditReport | null; proof?: ProofReport | null }): string;
/** Creates that comment on a pull request, or changes the one an earlier run wrote. Rejects when GitHub refuses or cannot be reached. */
export function upsertComment(options: { repo: string; pr: string | number; body: string; token: string; author?: string | null; api?: string; fetch?: typeof fetch; timeoutMs?: number }): Promise<{ action: "created" | "updated" | "unchanged"; id: number; url: string | null }>;
/** Runs `agentleisure-guard pr-comment`. Exit codes: 0 done, 1 --strict stopped it, 2 wrong option or report, 3 the comment could not be written. */
export function runPrComment(argv?: string[], options?: { cwd?: string; env?: Record<string, string | undefined>; fetch?: typeof fetch; out?: (text: string) => unknown; err?: (text: string) => unknown }): Promise<0 | 1 | 2 | 3>;
/** Runs `agentleisure-guard proof` with these arguments. Exit codes: 0 done, 1 --strict found something critical or high, 2 wrong option, no diff or no such file. */
export function runProof(argv?: string[], options?: { cwd?: string; out?: (text: string) => unknown; err?: (text: string) => unknown }): Promise<0 | 1 | 2>;

/** The saved files of a git project (`agentleisure-guard checkpoint` and `undo`). No branch, commit, stash or index is changed. */
export type Checkpoint = { version: 1; id: string; number: number; created: string; label: string; kind: "manual" | "before-undo"; head: string | null; files: { path: string; mode: string; sha: string }[]; skipped: { path: string; why: string }[] };
export function createCheckpoint(options?: { cwd?: string; label?: string; now?: number }): Checkpoint;
export function listCheckpoints(options?: { cwd?: string }): Checkpoint[];
/** Default: the newest checkpoint that undo did not make itself. Throws, with nothing changed, when it is missing or damaged. */
export function undoToCheckpoint(options?: { cwd?: string; id?: string | null; now?: number }): { id: string; label: string; restored: string[]; removed: string[]; left: string[]; failed: { path: string; why: string }[]; previous: string; headMoved: boolean };

/** Hard USD caps (`budget.max_session_usd`, `budget.max_daily_usd`). `root`: the project folder; the totals are in .agentleisure/budget-state.json. */
export type SpendCaps = { session: number | null; day: number | null; rates: Record<string, object> };
export type TokenUsage = { input?: number; output?: number; cache_read?: number; cache_write_5m?: number; cache_write_1h?: number };
export function spendCaps(config: { budget?: object } | null): SpendCaps;
/** `known` is false when the model has no price and rates.default or $5 / $25 per 1M tokens was used. */
export function usageCost(model: string, usage: TokenUsage, rates?: Record<string, object>): { usd: number; known: boolean };
export function readSpend(root: string): { version: number; days: Record<string, { usd: number; calls: number }>; sessions: Record<string, { usd: number; calls: number }> };
export function recordSpend(root: string, call: { session?: string; model?: string | null; usage?: TokenUsage | null; usd?: number | null; rates?: Record<string, object>; now?: number }): { usd: number; known: boolean; spent: { session: number; day: number } };
export function resetSpend(root: string, options?: { scope?: "session" | "day" | "all"; session?: string | null; now?: number }): void;
/** Reads what the transcript gained and says whether a cap is reached; null when none is. */
export function spendVerdict(event: { session_id?: string; transcript_path?: string }, options: { config: object; root: string; now?: number }): { scope: "session" | "day"; spent: number; cap: number; reason: string } | null;

/** The Team Hub. Keys come from AGENTLEISURE_TEAM_KEY and AGENTLEISURE_LICENSE_KEY, the address from AGENTLEISURE_HUB_URL. */
type HubOptions = { env?: Record<string, string | undefined>; fetch?: typeof fetch; timeoutMs?: number };
/** What is sent of `report --summary --json` or `proof --json`: counts, times, verdict and digest. null for anything else. */
export function snapshotBody(raw: unknown): Record<string, unknown> | null;
export function pushSnapshot(source: unknown, options: HubOptions & { actor: string; repo: string }): Promise<Record<string, unknown>>;
export function pullPolicy(options?: HubOptions & { cwd?: string; force?: boolean; now?: number }): Promise<{ status: "none" | "differs" | "done"; revision: number; files: { file: string; status: "created" | "unchanged" | "replaced" | "differs"; backup?: string }[] }>;
export function runTeam(argv?: string[], options?: { cwd?: string; env?: Record<string, string | undefined>; now?: number; fetch?: typeof fetch; out?: (text: string) => unknown; err?: (text: string) => unknown }): Promise<0 | 1 | 2>;

export type LicenseTier = "pro" | "team";
export const LICENSE_TIERS: readonly LicenseTier[];
/** `tier` is "free" whenever `valid` is false. `reason`: missing, malformed, no_public_key, bad_signature, not_yet_valid, expired; online also
 *  revoked and unreachable. */
export type LicenseResult = { valid: boolean; reason: string | null; tier: "free" | LicenseTier; seats: number; id: string | null; issuedAt: string | null; expiresAt: string | null };
/** Checks a license key offline (Ed25519). `publicKey`: PEM, base64 of the SPKI DER, or a KeyObject; default AGENTLEISURE_LICENSE_PUBLIC_KEY.
 *  Never throws. No function of this package needs a license. */
export function verifyLicense(key: string | null | undefined, options?: { publicKey?: string | import("node:crypto").KeyObject; now?: number }): LicenseResult;
/** Asks a server about a key. Sends the key to `endpoint` (https only; default agentleisure.com). Never throws. */
export function verifyLicenseOnline(key: string | null | undefined, options?: { endpoint?: string; fetch?: typeof fetch; timeoutMs?: number }): Promise<LicenseResult>;
/** AGENTLEISURE_LICENSE_KEY, checked offline. Without a key: valid false, reason "missing", tier "free". */
export function licenseStatus(options?: { env?: Record<string, string | undefined>; now?: number }): LicenseResult;
/** Issues a key with an Ed25519 private key, which the package does not have. Throws a TypeError on fields that do not fit. */
export function signLicense(license: { id: string; tier: LicenseTier; seats?: number; expiresAt: string | number | Date; issuedAt?: string | number | Date }, privateKey: import("node:crypto").KeyLike): string;
/** Runs `agentleisure-guard license`. Exit codes: 0 valid, or status without a key; 1 not valid; 2 wrong option. */
export function runLicense(argv?: string[], options?: { env?: Record<string, string | undefined>; now?: number; fetch?: typeof fetch; out?: (text: string) => unknown; err?: (text: string) => unknown }): Promise<0 | 1 | 2>;

/** A call that waits, or waited, for the owner of this machine (approval.mode: local). */
export type LocalApproval = { id: string; hash: string; tool: string; call: string; more: number; cwd: string; rule: string | null; reason: string; source: string;
  session: string | null; minutes: number; created: number; expires: number; state: "pending" | "approved" | "denied" | "used" | "expired" };
/** The requests in a folder, newest first. Reading only: a person answers in a terminal. */
export function listApprovals(dir: string, now?: number): LocalApproval[];
/** What a sequence rule can name in `after` and `then`, next to "tool:<name>". */
export type SequenceAction = "secret_read" | "database_read" | "download" | "run_file" | "network" | "external_post" | "git_push";
export const SEQUENCE_ACTIONS: Readonly<Record<SequenceAction, Readonly<{ now: string; past: string }>>>;
export const SEQUENCE_PRESETS: Readonly<Record<"secret-then-network" | "download-then-run" | "database-then-post", Readonly<Record<string, unknown>>>>;
/** Reads the `sequences` section of agentleisure.yaml. A rule with a mistake is left out and named in `problems`. */
export function readSequences(section: unknown): { rules: Record<string, unknown>[]; problems: string[] };
