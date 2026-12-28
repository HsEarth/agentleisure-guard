/** A line of the local journal (~/.agentleisure/journal.jsonl), as JSON.parse gives it. */
export type JournalLine = Record<string, unknown>;
/** The part to look at: milliseconds since 1970, and one session id. */
export type ReportWindow = { since?: number | null; session?: string | null };

export type SarifResult = {
  ruleId: string; ruleIndex: number;
  /** "error" for a denied call, "warning" for one that was put to a person. */
  level: "error" | "warning";
  message: { text: string };
  locations: { physicalLocation: { artifactLocation: { uri: string; uriBaseId: string }; region: { startLine: number } } }[];
  partialFingerprints: { primaryLocationLineHash: string };
  properties: { decision: "deny" | "ask"; tool: string; time: string | null; names_project_file: boolean };
};
export type SarifLog = {
  $schema: string; version: "2.1.0";
  runs: { tool: { driver: { name: string; version: string; informationUri: string; rules: { id: string; shortDescription: { text: string }; fullDescription: { text: string }; help: { text: string }; [key: string]: unknown }[] } };
    columnKind: string; results: SarifResult[]; properties: { results_total: number; results_included: number } }[];
};
/** The denied and asked calls of a journal as SARIF 2.1.0 (what `agentleisure-guard report --sarif` prints), secrets masked. */
export function securitySarif(entries: JournalLine[], window?: ReportWindow): SarifLog;
/** The same window as counts, rules, targets and the latest refusals (what `report --summary --json` prints). */
export function securitySummary(entries: JournalLine[], window?: ReportWindow & { top?: number; recent?: number }): {
  since: string | null; from: string | null; to: string | null; calls: number; sessions: number; mcp_calls: number;
  decisions: Record<"allow" | "ask" | "deny", { count: number; percent: number }>; recorded: number; approved: number;
  rules: { rule: string; deny: number; ask: number; recorded: number; total: number }[];
  targets_total: number; targets: { target: string; deny: number; ask: number }[];
  recent: { time: string | null; tool: string; decision: "deny" | "ask"; rule: string | null; target: string; reason: string }[];
};
/** Runs `agentleisure-guard report` with these arguments. Exit codes: 0 done, 1 no journal or nothing to report, 2 wrong option,
 *  3 --fail-on found such calls. */
export function runReport(argv?: string[], options?: { env?: Record<string, string | undefined>; out?: (text: string) => unknown; err?: (text: string) => unknown; now?: number }): Promise<0 | 1 | 2 | 3>;
