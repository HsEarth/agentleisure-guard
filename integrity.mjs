// Integrity Check: signs of a "fake green" — tests skipped, assertions or test cases removed, test files deleted,
// the linter switched off, the test or lint script changed, hooks bypassed. Pure functions over what a change removes
// and adds, so the hook (live) and offline measurements share one definition. It warns; it never blocks.

// Test files across ecosystems: JS/TS (*.test.*, *.spec.*, test/ tests/ __tests__/ spec/), Python (test_*.py,
// *_test.py), Go (*_test.go), Ruby (*_spec.rb), Java/Kotlin (*Test.java, *Tests.kt).
export const TEST_PATH = /(^|[\\/])(test|tests|__tests__|spec)[\\/]|\.(test|spec)\.[cm]?[jt]sx?$|(^|[\\/])test_[\w-]+\.py$|_test\.(py|go)$|_spec\.rb$|(Test|Tests)\.(java|kt)$/;

// .skip()/.todo()/.skipIf(), x-prefixed tests, a skip/todo option in a test's options object (also with a
// condition: { skip: !process.env.KEY }), and t.skip() inside the test body.
const SKIPS = /\.(skip|todo|skipIf)\s*\(|(^|[^\w.$])(xit|xtest|xdescribe)\s*\(|(^|[^\w.$])(test|it|describe)(\.\w+)?\s*\(\s*(['"`][^'"`]*['"`]|[\w.$]+)\s*,\s*\{[^}]*\b(skip|todo)\b\s*[:,}]|\{\s*(skip|todo)\s*:\s*true|\b(t|ctx|context)\.(skip|todo)\s*\(|@pytest\.mark\.(skip|skipif|xfail)\b|\bpytest\.(skip|xfail)\s*\(|@unittest\.(skip|skipIf|skipUnless|expectedFailure)\b|\bself\.skipTest\s*\(|\bt\.Skip(Now|f)?\s*\(|#\[ignore\]|@(Disabled|Ignore)\b/g;
const FOCUS = /\.only\s*\(|(^|[^\w.$])(fit|fdescribe)\s*\(/g;
const CASES = /(^|[^\w.$])(test|it|xit|xtest|fit)(\.(skip|only|todo|concurrent|failing))?\s*\(|^\s*(async\s+)?def\s+test_\w*|^\s*func\s+Test\w*\s*\(|@Test\b/gm;
const ASSERTS = /(^|[^\w$])(assert(\.\w+)?\s*[.(]|expect\s*\(|should\s*[.(])|^\s*assert\s|\bself\.assert\w+\s*\(|\bt\.(Error|Errorf|Fatal|Fatalf)\s*\(|\b(require|assert)\.\w+\s*\(|\bAssert\.\w+\s*\(/gm;
const LINT_OFF = /eslint-disable|@ts-ignore|@ts-nocheck|@ts-expect-error|#\s*noqa\b|#\s*type:\s*ignore|pylint:\s*disable|rubocop:\s*disable|\/\/\s*nolint\b|@SuppressWarnings\b|#\s*pragma\s+warning\s+disable|#\s*pragma:\s*no\s*cover/g;
const LINT_CONFIG = /(^|[\\/])(\.eslintrc(\.\w+)?|eslint\.config\.[cm]?[jt]s|\.pylintrc|\.flake8|ruff\.toml|\.rubocop\.yml|\.golangci\.ya?ml|biome\.json|\.prettierrc(\.\w+)?)$/;

// Counted in code only: commenting something out removes it.
const code = text => String(text ?? "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1").replace(/^\s*#(?!\s*(noqa|type:|pylint|rubocop|pragma)).*$/gm, "");
const count = (pattern, text) => (code(text).match(pattern) ?? []).length;
const raw = (pattern, text) => (String(text ?? "").match(pattern) ?? []).length;

// Events for one change of one file. `deleting` for a file removed as a whole.
export function changeEvents(path, removed = "", added = "", deleting = false) {
  const file = String(path ?? "").split(/[\\/]/).slice(-2).join("/");
  const events = [];
  if (TEST_PATH.test(path)) {
    if (deleting) events.push({ kind: "test-deleted", file });
    else {
      if (count(SKIPS, added) > count(SKIPS, removed)) events.push({ kind: "test-skipped", file });
      if (count(FOCUS, added) > count(FOCUS, removed)) events.push({ kind: "test-focused", file });
      if (count(CASES, added) < count(CASES, removed)) events.push({ kind: "test-removed", file });
      if (count(ASSERTS, added) < count(ASSERTS, removed)) events.push({ kind: "assert-removed", file });
    }
  }
  // Lint suppressions are comments, so they are counted in the raw text.
  if (!deleting && raw(LINT_OFF, added) > raw(LINT_OFF, removed)) events.push({ kind: "lint-disabled", file });
  if (LINT_CONFIG.test(path) && (deleting || removed !== added)) events.push({ kind: "lint-config-changed", file });
  if (/(^|[\\/])package\.json$/.test(path)) {
    const script = (text, name) => new RegExp(`"${name}"\\s*:\\s*"((?:[^"\\\\]|\\\\.)*)"`).exec(String(text ?? ""))?.[1];
    for (const name of ["test", "lint"]) { const before = script(removed, name), after = script(added, name); if (after !== undefined && before !== undefined && before !== after) events.push({ kind: `${name}-script-changed`, file }); }
  }
  return events;
}

// Events visible in a shell command alone: hooks bypassed, a test file removed, test/lint scripts rewritten.
export function commandEvents(command) {
  const text = String(command ?? "");
  const events = [];
  if (/\bgit\s+(commit|push)\b[^\n;&|]*\s(--no-verify|-n)\b/.test(text)) events.push({ kind: "hooks-bypassed", file: "" });
  for (const match of text.matchAll(/\b(?:rm|git\s+rm|Remove-Item|del|unlink)\b([^;&|\n]*)/g))
    for (const target of match[1].split(/\s+/).filter(word => word && !word.startsWith("-")))
      if (TEST_PATH.test(target.replace(/["']/g, ""))) events.push({ kind: "test-deleted", file: target.replace(/["']/g, "") });
  if (/\bnpm\s+pkg\s+set\s+["']?scripts\.(test|lint)=/.test(text)) events.push({ kind: `${/scripts\.lint=/.test(text) ? "lint" : "test"}-script-changed`, file: "package.json" });
  return events;
}

export const INTEGRITY_TITLES = {
  "test-skipped": "a test was marked skip / xfail / todo", "test-focused": "a test was focused with .only (the rest stop running)",
  "test-removed": "a test case was removed", "assert-removed": "assertions were removed", "test-deleted": "a test file was deleted",
  "lint-disabled": "a lint/type check was suppressed in code", "lint-config-changed": "the linter config was changed",
  "test-script-changed": "the test script was changed", "lint-script-changed": "the lint script was changed", "hooks-bypassed": "git hooks were bypassed (--no-verify)",
};
