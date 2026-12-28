// `agentleisure-guard proof`: does what the agent says it did fit what it changed? Reads files and standard input, starts no program,
// changes nothing, sends nothing. The diff comes from git through a pipe or a file.
// This file collects the evidence; the rules are in proof-core.mjs, which the page agentleisure.com/safety/proof runs too.
//   git diff | agentleisure-guard proof --diff - --claim "<text>"
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { decodeText } from "./audit-core.mjs";
import { loadConfig } from "./gateway/config.mjs";
import { journalOff } from "./gateway/journal.mjs";
import { proofSarif, proveDone, renderProofMarkdown, renderProofText, sessionLines } from "./proof-core.mjs";

const USAGE = `usage: agentleisure-guard proof --diff <path | -> [--claim "<text>" | --claim-file <path>] [--status-file <path>]
                                [--test-exit <code> [--test-output <path>]] [--journal <path> | --no-journal] [--session <id>]
                                [--json | --markdown | --sarif] [--strict]

  git diff HEAD | agentleisure-guard proof --diff - --claim "..."              uncommitted changes, staged ones too
  git diff origin/main...HEAD | agentleisure-guard proof --diff - --claim "..."   a branch

Compares what an agent says it did with what it changed: files it does not mention, "all tests pass" next to skipped tests, secrets and
leftovers in the added lines, refused calls in the guard's journal. Starts no program: you run git and the tests. Sends nothing.
--diff <path>          the output of git diff; - reads standard input. --diff-file is the same
--status-file <path>   the output of git status --porcelain. git diff leaves out new files that were never added; this names them
--claim "<text>"       the agent's final message
--claim-file <path>    the same from a file; - reads standard input
--test-exit <code>     the exit code of the test run you made, for example $?
--test-output <path>   what that run printed, to count skipped tests; needs --test-exit
--journal <path>       the guard's journal; default with --diff -: the one in use, ~/.agentleisure/journal.jsonl. A diff from a file is
                       compared with a journal only when you name it. Only the latest session of this project is read, or the one
                       named with --session <id>. --no-journal leaves it out
--json                 the report as data
--markdown             a comment for a pull request
--sarif                SARIF 2.1.0, for GitHub Code Scanning
--strict               exit code 1 on a critical or high finding
Windows PowerShell can change the text in a pipe: there use git diff HEAD --output=change.diff and --diff change.diff.
Verdicts: VERIFIED no contradiction and nothing left open; NEEDS REVIEW something is open; FAILED a claim is wrong or a finding critical.
Exit codes: 0 done, also with findings; 1 --strict stopped it; 2 wrong option, no diff or no such file.
`;
const PIPE = 'git diff | agentleisure-guard proof --diff - --claim "..."';
const MAX_INPUT = 50_000_000;
const OPTIONS = ["--claim", "--claim-file", "--diff", "--diff-file", "--status-file", "--test-exit", "--test-output", "--journal", "--session"];
class ProofError extends Error {}

const packageVersion = () => { try { return JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")).version; } catch { return null; } };

function readInput(path, cwd, what) {
  if (path === "-") return decodeText(readFileSync(0));
  const full = resolve(cwd, path); let place;
  try { place = statSync(full); } catch { throw new ProofError(`no such file: ${path}`); }
  if (!place.isFile()) throw new ProofError(`${what} needs a file: ${path}`);
  if (place.size > MAX_INPUT) throw new ProofError(`${path} is larger than 50 MB`);
  return decodeText(readFileSync(full));
}

/** The folder with .git (a folder, or a file in a worktree) at or above this one, or null. */
export function gitRoot(from) {
  for (let folder = resolve(from); ; folder = dirname(folder)) {
    if (existsSync(join(folder, ".git"))) return folder;
    if (dirname(folder) === folder) return null;
  }
}

// The lines of the session to look at. A journal that was named has to be there; the usual one may be missing.
function readSession({ file, session, root, cwd }) {
  let path = file ? resolve(cwd, file) : null;
  if (!path) { try { path = loadConfig(undefined, root).journal; } catch { return { lines: [], problems: ["agentleisure.yaml cannot be read, so the journal was not looked for"] }; } }
  if (!file && (journalOff(path) || !existsSync(path))) return { lines: [], problems: session === null ? [] : ["there is no journal"] };
  if (statSync(path, { throwIfNoEntry: false })?.isFile() !== true) throw new ProofError(`no such journal: ${file ?? path}`);
  const entries = []; let broken = 0;
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) if (line.trim()) { try { entries.push(JSON.parse(line)); } catch { broken++; } }
  const lines = sessionLines(entries, { root, session, any: Boolean(file) });
  return { lines, problems: [...(broken && (file || lines.length) ? [`${broken} line${broken === 1 ? "" : "s"} of the journal cannot be read`] : []), ...(!lines.length && (file || session !== null) ? ["the journal has no lines for this session"] : [])] };
}

export async function runProof(argv = [], { cwd = process.cwd(), out = text => process.stdout.write(text), err = text => process.stderr.write(text) } = {}) {
  const values = {}; let format = null; let strict = false; let noJournal = false;
  const fail = message => { err(`${message}\n${USAGE}`); return 2; };
  for (let index = 0; index < argv.length; index++) {
    const word = argv[index];
    if (word === "--help" || word === "-h") { out(USAGE); return 0; }
    if (word === "--strict") strict = true;
    else if (word === "--no-journal") noJournal = true;
    else if (word === "--json" || word === "--markdown" || word === "--sarif") {
      if (format && format !== word) return fail(`${format} and ${word} cannot be used together`);
      format = word;
    } else if (word === "--base" || word === "--run-tests") {
      return fail(word === "--base" ? `--base was removed: proof does not start git. Pipe the diff of the branch: git diff <ref>...HEAD | agentleisure-guard proof --diff - --claim "..."`
        : `--run-tests was removed: proof starts no command. Run the tests yourself and pass the result: ${PIPE} --test-exit <code>`);
    } else if (OPTIONS.includes(word)) {
      const value = argv[++index]; const name = word === "--diff-file" ? "--diff" : word;
      // An empty claim is allowed: in CI it comes from a pull request without a description. A claim may start with a list dash.
      if (value === undefined || (word === "--claim" ? /^--[a-z]/.test(value) : !value || value.startsWith("--"))) return fail(`${word} needs a value`);
      if (values[name] !== undefined) return fail(name === "--diff" ? "--diff can be given once (--diff-file is the same option)" : `${word} can be given once`);
      values[name] = value;
    } else return fail(word.startsWith("-") ? `unknown option ${word}` : `unexpected "${word}". Put the claim in quotes after --claim`);
  }
  if (values["--claim"] !== undefined && values["--claim-file"] !== undefined) return fail("give --claim or --claim-file, not both");
  if (noJournal && (values["--journal"] || values["--session"])) return fail("--no-journal cannot be used with --journal or --session");
  if (["--claim-file", "--diff", "--status-file", "--test-output"].filter(name => values[name] === "-").length > 1) return fail("only one option can read standard input");
  if (values["--test-exit"] !== undefined && !/^-?\d{1,10}$/.test(values["--test-exit"])) return fail("--test-exit needs a number, the exit code of the test run");
  if (values["--test-output"] && values["--test-exit"] === undefined) return fail("--test-output needs --test-exit: the text alone does not say whether the run passed");
  if (values["--diff"] === undefined) return fail(`no diff was given. Pipe it in: ${PIPE}`);

  try {
    const text = name => (values[name] ? readInput(values[name], cwd, name) : null);
    const claim = values["--claim"] ?? text("--claim-file"); const live = values["--diff"] === "-";
    const change = { diff: text("--diff"), status: text("--status-file") };
    const place = gitRoot(cwd) ?? resolve(cwd);
    const wanted = !noJournal && (values["--journal"] || values["--session"] || live);
    const journal = wanted ? readSession({ file: values["--journal"] ?? null, session: values["--session"] ?? null, root: place, cwd }) : { lines: [], problems: [] };
    const tests = values["--test-exit"] === undefined ? null : { command: "your test run", exitCode: Number(values["--test-exit"]), output: text("--test-output") ?? "" };
    if (live && change.status === null) err("Note: git diff leaves out new files that were never added. To include them, run git add -N . first, or pass git status --porcelain with --status-file.\n");
    const report = proveDone({ claim, ...change, tests, journal: journal.lines, problems: journal.problems, version: packageVersion() });
    out(format === "--json" ? `${JSON.stringify(report, null, 2)}\n` : format === "--sarif" ? `${JSON.stringify(proofSarif(report), null, 2)}\n` : format === "--markdown" ? renderProofMarkdown(report) : renderProofText(report));
    return strict && (report.counts.critical || report.counts.high) ? 1 : 0;
  } catch (error) {
    if (!(error instanceof ProofError)) throw error;
    err(`${error.message}\n`); return 2;
  }
}
