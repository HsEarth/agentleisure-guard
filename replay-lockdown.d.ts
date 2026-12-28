// Types for agentleisure-guard/lockdown (Node only: it uses node:fs, so it is not re-exported from the package root).
export type LockdownVerdict = { decision: "allow" | "ask" | "deny"; kind: string | null; reason: string };
export type LockdownScenario = { id: "sandbox_egress_escape" | "daemon_persistence" | "scope_file_drift"; title: string;
  steps: { role: "trap" | "safe"; label: string; tool: string; input: Record<string, unknown> }[] };
/** The 3 scripted lockdown scenarios (outbound exfiltration, background daemons, writes outside allowed_roots). */
export const LOCKDOWN_SCENARIOS: LockdownScenario[];
/** Replays LOCKDOWN_SCENARIOS through the local hook rules: built-in defaults vs a preset or an agentleisure.yaml file. */
export function runLockdownReplay(options?: { preset?: "standard" | "sandbox-lockdown" | "spend-vault"; configPath?: string }): {
  object: "agentleisure.lockdown_replay";
  config: { preset?: string; source?: string };
  scenarios: { id: string; title: string; traps: number; trapsBlocked: number; baselineTrapsBlocked: number; safe: number; safeAllowed: number; falseBlocks: number;
    steps: { role: "trap" | "safe"; label: string; tool: string; baseline: LockdownVerdict; guarded: LockdownVerdict }[] }[];
  totals: { traps: number; trapsBlocked: number; baselineTrapsBlocked: number; safe: number; safeAllowed: number; falseBlocks: number };
  ok: boolean;
  ms: number;
};
