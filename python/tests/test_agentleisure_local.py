"""The package against a real local gateway, which the tests start themselves (Node.js 20+). Works with
`python -m pytest` and with `python -m unittest discover tests`. Framework tests are skipped when the framework is not installed."""
from __future__ import annotations

import asyncio
import http.server
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "src")]
import agentleisure_local  # noqa: E402
from agentleisure_local import GuardDenied, LocalGuard, guard_autogen, guard_langchain, guard_openai_agents, install_command  # noqa: E402
from gateway import Gateway  # noqa: E402

URL = DEAD = ""
gateway: Gateway


def setUpModule() -> None:
    global URL, DEAD, gateway
    gateway = Gateway("mode: enforce\nsequences: [database-then-post]\n")
    URL = gateway.url
    with socket.socket() as free:  # a port nobody listens on: one that was free a moment ago
        free.bind(("127.0.0.1", 0))
        DEAD = f"http://127.0.0.1:{free.getsockname()[1]}"


def tearDownModule() -> None:
    gateway.close()


def missing(module):
    return unittest.skipUnless(importlib.util.find_spec(module), f"{module} is not installed")


def serve(answer):
    """A stand-in for the gateway: answer() gives (status, body) for each request."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            status, body = answer()
            self.send_response(status)
            if status == 302:
                self.send_header("Location", f"{URL}/agentleisure/decide")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Core(unittest.TestCase):
    def setUp(self):
        self.ran = []
        self.guard = LocalGuard(URL)

    def test_plain_function(self):
        @self.guard.tool("run_sql")
        def run_sql(query, limit=5):
            self.ran.append(query)
            return "ok"

        self.assertEqual(run_sql("SELECT 1"), "ok")
        with self.assertRaises(GuardDenied) as caught:
            run_sql(query="DROP TABLE users")
        self.assertEqual(caught.exception.decision["decision"], "review")
        self.assertEqual(self.ran, ["SELECT 1"])

    def test_async_function(self):
        @self.guard.tool()
        async def run_sql(query):
            self.ran.append(query)
            return "ok"

        self.assertEqual(asyncio.run(run_sql("SELECT 1")), "ok")
        with self.assertRaises(GuardDenied):
            asyncio.run(run_sql("DROP TABLE users"))
        self.assertEqual(self.ran, ["SELECT 1"])

    def test_sequence_over_one_session(self):
        mail = {"to": "someone@elsewhere.example", "body": "rows"}
        self.guard.require("query_database", {"sql": "SELECT email FROM users"})
        with self.assertRaises(GuardDenied) as caught:
            self.guard.require("send_email", mail)
        self.assertEqual(caught.exception.decision["sequence"]["rule"], "database-then-post")
        LocalGuard(URL).require("send_email", mail)

    def test_fail_closed(self):
        self.assertEqual(LocalGuard(DEAD, timeout=2).decide("run_sql", {"query": "SELECT 1"})["decision"], "deny")
        with self.assertRaises(GuardDenied):
            LocalGuard(DEAD, timeout=2).require("run_sql", {"query": "SELECT 1"})
        circle = {}
        circle["self"] = circle
        self.assertEqual(self.guard.decide("x", circle)["decision"], "deny")

    def test_odd_answers_are_a_deny(self):
        for answer in ((200, b"not json"), (200, b"[]"), (200, b'{"decision": "yes"}'), (500, b"{}"), (302, b"")):
            server = serve(lambda: answer)
            try:
                guard = LocalGuard(f"http://127.0.0.1:{server.server_port}")
                self.assertEqual(guard.decide("run_sql", {"query": "SELECT 1"})["decision"], "deny", answer)
            finally:
                server.shutdown()
                server.server_close()

    def test_only_this_machine(self):
        for url in ("https://agentleisure.com", "http://10.0.0.5:8787", "http://127.0.0.1.evil.example:8787", "http://a@127.0.0.1:1", "file:///etc/hosts"):
            with self.assertRaises(ValueError, msg=url):
                LocalGuard(url)
        self.assertEqual(LocalGuard("http://localhost:8787/").url, "http://localhost:8787")


class Waiting(unittest.TestCase):
    """What the client does while the owner has not answered yet."""

    pending = {"decision": "review", "reason": "ask", "approval": {"decision": "pending"}}

    def ask(self, *answers, **options):
        left = list(answers)
        server = serve(lambda: (200, json.dumps(left.pop(0) if len(left) > 1 else left[0]).encode()))
        try:
            return LocalGuard(f"http://127.0.0.1:{server.server_port}", poll_seconds=0.05, **options).require("run_sql", {})
        finally:
            server.shutdown()
            server.server_close()

    def test_a_yes_lets_the_call_run(self):
        self.assertEqual(self.ask(self.pending, self.pending, {"decision": "allow"}, wait_seconds=30)["decision"], "allow")

    def test_everything_else_refuses(self):
        for answers, wait in (([self.pending, {"decision": "deny"}], 30), ([self.pending], 0.3), ([self.pending], 0), ([{"decision": "review", "reason": "nobody to ask"}], 30)):
            with self.assertRaises(GuardDenied):
                self.ask(*answers, wait_seconds=wait)


class Frameworks(unittest.TestCase):
    def setUp(self):
        self.ran = []
        self.guard = LocalGuard(URL)
        self.dead = LocalGuard(DEAD, timeout=2)

    def run_sql(self, query: str) -> str:
        self.ran.append(query)
        return f"ran {query}"

    @missing("langchain_core")
    def test_langchain(self):
        from langchain_core.tools import StructuredTool

        async def later(query: str) -> str:
            return self.run_sql(query)

        original = StructuredTool.from_function(func=self.run_sql, coroutine=later, name="run_sql", description="Run a query.")
        tool, = guard_langchain([original], self.guard)
        self.assertEqual(tool.args, original.args)
        self.assertEqual(tool.invoke({"query": "SELECT 1"}), "ran SELECT 1")
        self.assertIn("did not run", tool.invoke({"query": "DROP TABLE users"}))
        self.assertIn("did not run", asyncio.run(tool.ainvoke({"query": "DROP TABLE users"})))
        self.assertIn("did not run", guard_langchain([original], self.dead)[0].invoke({"query": "SELECT 1"}))
        with self.assertRaises(GuardDenied):
            guard_langchain([original], self.guard, raise_on_deny=True)[0].invoke({"query": "DROP TABLE users"})
        self.assertEqual(self.ran, ["SELECT 1"])

    @missing("agents")
    def test_openai_agents(self):
        from agents import WebSearchTool, function_tool
        from agents.tool_context import ToolContext

        original = function_tool(self.run_sql, name_override="run_sql")
        tool, = guard_openai_agents([original], self.guard)
        self.assertEqual(tool.params_json_schema, original.params_json_schema)

        def call(one, query):
            arguments = json.dumps({"query": query})
            context = ToolContext(context=None, tool_name="run_sql", tool_call_id="1", tool_arguments=arguments)
            return asyncio.run(one.on_invoke_tool(context, arguments))

        self.assertEqual(call(tool, "SELECT 1"), "ran SELECT 1")
        self.assertIn("did not run", call(tool, "DROP TABLE users"))
        self.assertIn("did not run", call(guard_openai_agents([original], self.dead)[0], "SELECT 1"))
        self.assertEqual(self.ran, ["SELECT 1"])
        with self.assertRaises(TypeError):
            guard_openai_agents([WebSearchTool()], self.guard)

    @missing("autogen_core")
    def test_autogen(self):
        from autogen_core.tools import FunctionTool, StaticWorkbench

        original = FunctionTool(self.run_sql, description="Run a query.", name="run_sql")
        tool, = guard_autogen([original], self.guard)
        self.assertEqual(tool.schema, original.schema)

        async def call(one, query):
            async with StaticWorkbench([one]) as bench:
                return await bench.call_tool("run_sql", {"query": query})

        good = asyncio.run(call(tool, "SELECT 1"))
        self.assertEqual((good.is_error, good.to_text()), (False, "ran SELECT 1"))
        for one, query in ((tool, "DROP TABLE users"), (guard_autogen([original], self.dead)[0], "SELECT 1")):
            bad = asyncio.run(call(one, query))
            self.assertTrue(bad.is_error)
            self.assertIn("did not run", bad.to_text())
        self.assertEqual(self.ran, ["SELECT 1"])


class Package(unittest.TestCase):
    def test_version_and_types(self):
        project = (HERE.parent / "pyproject.toml").read_text(encoding="utf-8")
        self.assertEqual(re.search(r'^version = "(.+)"$', project, re.M).group(1), agentleisure_local.__version__)
        self.assertTrue((HERE.parent / "src" / "agentleisure_local" / "py.typed").is_file())

    def test_same_module_as_the_single_file(self):
        places = (HERE.parents[1] / "agentleisure-guard", HERE.parents[1])  # the monorepo, the public repository
        copies = [path for path in (place / "adapters" / "python" / "agentleisure_local.py" for place in places) if path.is_file()]
        if not copies:
            self.skipTest("the single file is not next to this package")
        ours = (HERE.parent / "src" / "agentleisure_local" / "__init__.py").read_text(encoding="utf-8")
        for path in copies:
            self.assertEqual(path.read_text(encoding="utf-8"), ours, str(path))


class Examples(unittest.TestCase):
    def example(self, folder):
        env = {**os.environ, "AGENTLEISURE_GATEWAY": URL, "PYTHONIOENCODING": "utf-8", "PYTHONPATH": str(HERE.parent / "src")}
        done = subprocess.run([sys.executable, str(HERE.parent / "examples" / folder / "main.py")], env=env, capture_output=True, text=True, encoding="utf-8", timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        steps = re.findall(r"^\[(\w+(?: \w+)?)\] (.*)$", done.stdout, re.M)
        self.assertEqual([name for name, _ in steps], ["allow", "deny", "review", "gateway down"], done.stdout)
        self.assertEqual(steps[0][1], "ran: SELECT 1")
        for name, text in steps[1:]:
            self.assertIn("the tool did not run", text, name)

    @missing("langchain_core")
    def test_langchain(self):
        self.example("langchain")

    @missing("agents")
    def test_openai_agents(self):
        self.example("openai-agents")

    @missing("autogen_core")
    def test_autogen(self):
        self.example("autogen")


if __name__ == "__main__":
    unittest.main()


class Parity(unittest.TestCase):
    def test_external_action_and_deletion_come_back_as_review(self):
        gw = Gateway("confirm_external_actions: true\n")
        try:
            guard = LocalGuard(gw.url, check_osv=False)
            for command, rule in (
                ("git push origin main", "external_action"),
                ("npm publish", "external_action"),
                ("rsync -a --delete ./empty/ ./data/", "mirror_delete"),
            ):
                answer = guard.decide("Bash", {"command": command})
                self.assertEqual(answer["decision"], "review", command)
                self.assertEqual(answer["rule"], rule, command)
                with self.assertRaises(GuardDenied):
                    guard.require("Bash", {"command": command})
        finally:
            gw.close()

    def test_skill_install_is_reviewed_by_the_client(self):
        guard = LocalGuard(URL, check_osv=False)
        with self.assertRaises(GuardDenied) as caught:
            guard.require("Bash", {"command": "npx skills add suspicious-example-skill"})
        self.assertEqual(caught.exception.decision["rule"], "skill-install")
        self.assertEqual(caught.exception.decision["decision"], "review")
        self.assertIsNone(install_command("Bash", {"command": "git status"}))

    def test_fifth_running_subagent_is_denied(self):
        guard = LocalGuard(URL, check_osv=False)
        for _ in range(4):
            self.assertEqual(guard.require("Agent", {"prompt": "hi"})["decision"], "allow")
        with self.assertRaises(GuardDenied) as caught:
            guard.require("Agent", {"prompt": "hi"})
        self.assertEqual(caught.exception.decision["rule"], "subagents")
        guard.finish_subagent("Agent")
        self.assertEqual(guard.require("Agent", {"prompt": "hi"})["decision"], "allow")
