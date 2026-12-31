"""AgentLeisure Guard, local client: ask the gateway on this machine before a tool runs.

Single module, Python 3.9+, standard library only. MIT. `pip install agentleisure-guard`, or copy this file. No account, no key; the arguments stay on this machine.

    npx agentleisure-guard gateway            # in the folder with agentleisure.yaml

    from agentleisure_local import LocalGuard
    guard = LocalGuard(session="support-bot-42")

    @guard.tool("run_sql")
    def run_sql(query): ...

    run_sql(query="DROP TABLE users")         # raises GuardDenied, the function does not run

Adapters: guard_langchain(tools, guard), guard_openai_agents(tools, guard), guard_autogen(tools, guard).
None of the frameworks is imported here.

Fail closed: no gateway, a timeout, an HTTP error or an answer that is not understood all count as "deny".
What it cannot do: it only sees calls that go through the wrapped tools. It does not see what a tool does once it
runs, and code in the same process can call the original function. It is an extra layer, not a sandbox.
"""
from __future__ import annotations

import asyncio
import copy
import dataclasses
import functools
import inspect
import ipaddress
import json
import re
import threading
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Callable, Iterable, TypeVar

__all__ = ["LocalGuard", "GuardDenied", "guard_langchain", "guard_openai_agents", "guard_autogen", "install_command", "osv_findings"]
__version__ = "0.2.0"

DECIDE_PATH = "/agentleisure/decide"
DECISIONS = ("allow", "deny", "review")
Function = TypeVar("Function", bound=Callable[..., Any])


class GuardDenied(Exception):
    """The call was not allowed. `decision` is the whole answer of the guard."""

    def __init__(self, decision: dict[str, Any]) -> None:
        super().__init__(decision.get("reason") or "The guard did not allow this call.")
        self.decision: dict[str, Any] = decision


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _loopback(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    try:
        local = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = False
    if parts.scheme != "http" or not local or parts.username or parts.path.strip("/") or parts.query:
        raise ValueError("LocalGuard only talks to a gateway on this machine, such as http://127.0.0.1:8787")
    return f"http://{parts.netloc}"


class LocalGuard:
    """session: calls with the same session are looked at together by the sequence rules; made up when left out.
    timeout: seconds for one question. wait_seconds: how long to wait for the owner when the answer is "review"
    and agentleisure.yaml has approval.mode: local; 0 refuses at once and names the request."""

    def __init__(self, url: str = "http://127.0.0.1:8787", session: str | None = None, timeout: float = 5.0,
                 wait_seconds: float = 0.0, poll_seconds: float = 1.0, vet_installs: bool = True, check_osv: bool = True,
                 max_concurrent_subagents: int | None = 4, max_total_subagents: int | None = 12) -> None:
        self.url = _loopback(url)
        self.session = session or f"py-{uuid.uuid4().hex}"
        self.timeout = timeout
        self.wait_seconds = wait_seconds
        self.poll_seconds = max(0.05, poll_seconds)
        self.vet_installs = vet_installs
        self.check_osv = check_osv
        self.max_concurrent_subagents = max_concurrent_subagents
        self.max_total_subagents = max_total_subagents
        self._sub_lock = threading.Lock()
        self._sub_active = 0
        self._sub_total = 0
        # No proxy and no redirect: the arguments of a tool must not leave this machine.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def decide(self, tool: str, args: Any = None) -> dict[str, Any]:
        """One question. Returns a dict with "decision" and "reason"; a failed request is a "deny", not an exception."""
        try:
            body = json.dumps({"tool": tool, "args": {} if args is None else args, "session": self.session, "cwd": os.getcwd()}, default=str)
            request = urllib.request.Request(self.url + DECIDE_PATH, data=body.encode("utf-8"),
                                             headers={"Content-Type": "application/json"}, method="POST")
            with self._opener.open(request, timeout=self.timeout) as response:
                answer = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            return self._closed(f"the gateway answered HTTP {error.code}{self._why(error)}")
        except Exception as error:  # refused, timed out, not JSON, arguments that cannot be sent: all the same here
            return self._closed(f"the local gateway could not be asked ({type(error).__name__}). "
                                f"Is `npx agentleisure-guard gateway` running at {self.url}?")
        if not isinstance(answer, dict) or answer.get("decision") not in DECISIONS:
            return self._closed("the answer of the gateway was not understood")
        return answer

    def _local(self, tool: str, args: Any) -> dict[str, Any] | None:
        """A decision this client makes itself, or None to ask the gateway."""
        if self.vet_installs:
            command = install_command(tool, args)
            if command:
                extra = ""
                if self.check_osv:
                    hits = osv_findings(_command_text(tool, args))
                    if hits:
                        extra = " osv.dev: " + "; ".join(hits) + "."
                return {"decision": "review", "rule": "skill-install",
                        "reason": "This installs or changes an agent skill, plugin or MCP server (" + command + "). A human must approve it before it runs." + extra}
        if _SPAWN.match(str(tool).strip()):
            with self._sub_lock:
                if self.max_concurrent_subagents is not None and self._sub_active >= self.max_concurrent_subagents:
                    return {"decision": "deny", "rule": "subagents",
                            "reason": f"{self._sub_active} subagents are running, and the limit is {self.max_concurrent_subagents} at the same time."}
                if self.max_total_subagents is not None and self._sub_total >= self.max_total_subagents:
                    return {"decision": "deny", "rule": "subagents",
                            "reason": f"{self._sub_total} subagents were started, and the limit is {self.max_total_subagents} in all."}
                self._sub_active += 1
                self._sub_total += 1
        return None

    def finish_subagent(self, tool: str) -> None:
        """Marks a subagent start as finished, so its slot can be used again. The wrappers call this when the tool returns."""
        self._sub_done(tool)

    def _sub_done(self, tool: str) -> None:
        if _SPAWN.match(str(tool).strip()):
            with self._sub_lock:
                self._sub_active = max(0, self._sub_active - 1)

    def require(self, tool: str, args: Any = None) -> dict[str, Any]:
        """Returns the answer when the call may run, else raises GuardDenied."""
        local = self._local(tool, args)
        if local is not None and local["decision"] != "review":
            raise GuardDenied(local)
        started = local is None and bool(_SPAWN.match(str(tool).strip()))
        try:
            answer = self._require_gateway(tool, args)
        except BaseException:
            if started:
                self._sub_done(tool)
            raise
        if local is not None and answer.get("decision") == "allow":
            if started:
                self._sub_done(tool)
            raise GuardDenied(local)
        return answer

    def _require_gateway(self, tool: str, args: Any = None) -> dict[str, Any]:
        deadline = time.monotonic() + self.wait_seconds
        while True:
            answer = self.decide(tool, args)
            left = self._left(answer, deadline)
            if left is None:
                return answer
            time.sleep(min(self.poll_seconds, left))

    async def require_async(self, tool: str, args: Any = None) -> dict[str, Any]:
        """The same without blocking the event loop."""
        local = await asyncio.to_thread(self._local, tool, args)
        if local is not None and local["decision"] != "review":
            raise GuardDenied(local)
        started = local is None and bool(_SPAWN.match(str(tool).strip()))
        try:
            answer = await self._require_gateway_async(tool, args)
        except BaseException:
            if started:
                self._sub_done(tool)
            raise
        if local is not None and answer.get("decision") == "allow":
            if started:
                self._sub_done(tool)
            raise GuardDenied(local)
        return answer

    async def _require_gateway_async(self, tool: str, args: Any = None) -> dict[str, Any]:
        deadline = time.monotonic() + self.wait_seconds
        while True:
            answer = await asyncio.to_thread(self.decide, tool, args)
            left = self._left(answer, deadline)
            if left is None:
                return answer
            await asyncio.sleep(min(self.poll_seconds, left))

    def tool(self, name: str | None = None) -> Callable[[Function], Function]:
        """Decorator for a plain or async function. The guard sees the arguments by their names."""
        def wrap(function: Function) -> Function:
            label = name or function.__name__
            signature = inspect.signature(function)

            def named(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
                return dict(signature.bind(*args, **kwargs).arguments)

            if inspect.iscoroutinefunction(function):
                @functools.wraps(function)
                async def guarded(*args: Any, **kwargs: Any) -> Any:
                    await self.require_async(label, named(args, kwargs))
                    try:
                        return await function(*args, **kwargs)
                    finally:
                        self.finish_subagent(label)
            else:
                @functools.wraps(function)
                def guarded(*args: Any, **kwargs: Any) -> Any:
                    self.require(label, named(args, kwargs))
                    try:
                        return function(*args, **kwargs)
                    finally:
                        self.finish_subagent(label)
            return guarded  # type: ignore[return-value]
        return wrap

    @staticmethod
    def _left(answer: dict[str, Any], deadline: float) -> float | None:
        """None: allowed. A number: seconds left to wait for the owner. Otherwise raises."""
        if answer["decision"] == "allow":
            return None
        approval = answer.get("approval")
        pending = answer["decision"] == "review" and isinstance(approval, dict) and approval.get("decision") == "pending"
        left = deadline - time.monotonic()
        if pending and left > 0:
            return left
        raise GuardDenied(answer)

    @staticmethod
    def _closed(why: str) -> dict[str, Any]:
        return {"decision": "deny", "rule": "guard_unreachable", "reason": f"Refused, because {why}"}

    @staticmethod
    def _why(error: urllib.error.HTTPError) -> str:
        try:
            return f": {json.loads(error.read(4000).decode('utf-8'))['reason']}"
        except Exception:
            return ""


def _refusal(denied: GuardDenied) -> str:
    return f"Blocked by agentleisure-guard, the tool did not run. {denied}"


def guard_langchain(tools: Iterable[Any], guard: LocalGuard, raise_on_deny: bool = False) -> list[Any]:
    """Copies of LangChain tools made with @tool or StructuredTool that ask first. The model reads the refusal as the
    result of the tool; raise_on_deny=True raises GuardDenied instead."""
    return [_langchain(tool, guard, raise_on_deny) for tool in tools]


def _langchain(tool: Any, guard: LocalGuard, raise_on_deny: bool) -> Any:
    function, coroutine = getattr(tool, "func", None), getattr(tool, "coroutine", None)
    if not (function or coroutine) or not hasattr(tool, "model_copy"):
        raise TypeError(f"{getattr(tool, 'name', tool)!r} is not a function tool: use guard.tool() on what it calls")
    pair = getattr(tool, "response_format", "content") == "content_and_artifact"

    def refused(denied: GuardDenied) -> Any:
        if raise_on_deny:
            raise denied
        return (_refusal(denied), None) if pair else _refusal(denied)

    def seen(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
        # LangChain adds these itself; the model did not choose them.
        plain = {key: value for key, value in kwargs.items() if key not in ("callbacks", "config", "run_manager")}
        return {**plain, "args": list(args)} if args else plain

    update: dict[str, Any] = {}
    if function:
        @functools.wraps(function)
        def run(*args: Any, **kwargs: Any) -> Any:
            try:
                guard.require(tool.name, seen(args, kwargs))
            except GuardDenied as denied:
                return refused(denied)
            try:
                return function(*args, **kwargs)
            finally:
                guard.finish_subagent(tool.name)
        update["func"] = run
    if coroutine:
        @functools.wraps(coroutine)
        async def arun(*args: Any, **kwargs: Any) -> Any:
            try:
                await guard.require_async(tool.name, seen(args, kwargs))
            except GuardDenied as denied:
                return refused(denied)
            try:
                return await coroutine(*args, **kwargs)
            finally:
                guard.finish_subagent(tool.name)
        update["coroutine"] = arun
    return tool.model_copy(update=update)


def guard_openai_agents(tools: Iterable[Any], guard: LocalGuard, raise_on_deny: bool = False) -> list[Any]:
    """Copies of OpenAI Agents SDK function tools that ask first. Tools that OpenAI runs on its own servers never pass
    through this process, so they raise a TypeError here instead of looking guarded."""
    return [_openai_agents(tool, guard, raise_on_deny) for tool in tools]


def _openai_agents(tool: Any, guard: LocalGuard, raise_on_deny: bool) -> Any:
    invoke = getattr(tool, "on_invoke_tool", None)
    if invoke is None or not dataclasses.is_dataclass(type(tool)):
        raise TypeError(f"{getattr(tool, 'name', tool)!r} is not a function tool, so this process cannot stop it")

    async def on_invoke_tool(context: Any, arguments: str) -> Any:
        try:
            args = json.loads(arguments) if arguments else {}
        except ValueError:
            args = arguments
        try:
            await guard.require_async(tool.name, args)
        except GuardDenied as denied:
            if raise_on_deny:
                raise
            return _refusal(denied)
        try:
            return await invoke(context, arguments)
        finally:
            guard.finish_subagent(tool.name)

    return dataclasses.replace(tool, on_invoke_tool=on_invoke_tool)


def guard_autogen(tools: Iterable[Any], guard: LocalGuard) -> list[Any]:
    """Copies of AutoGen (autogen-core) tools that ask first. A refusal is raised: AutoGen hands its text to the model
    as a failed tool call."""
    return [_autogen(tool, guard) for tool in tools]


def _autogen(tool: Any, guard: LocalGuard) -> Any:
    original = getattr(tool, "run_json", None)
    if original is None:
        raise TypeError(f"{tool!r} is not an AutoGen tool: make a FunctionTool of the function first")

    async def run_json(args: Any, cancellation_token: Any, *rest: Any, **kwargs: Any) -> Any:
        try:
            await guard.require_async(tool.name, dict(args))
        except GuardDenied as denied:
            raise GuardDenied({**denied.decision, "reason": _refusal(denied)}) from None
        try:
            return await original(args, cancellation_token, *rest, **kwargs)
        finally:
            guard.finish_subagent(tool.name)

    guarded = copy.copy(tool)
    guarded.run_json = run_json
    return guarded

# 0.2.0: skill, plugin and MCP installs, and the names Python agents use to start a subagent.
_INSTALL = re.compile(
    r"(?:^|[\s;&|])(?:npx\s+(?:-y\s+)?skills\s+add|claude\s+mcp\s+add|claude\s+plugin\s+install|codex\s+mcp\s+add)\b",
    re.I,
)
_SPAWN = re.compile(r"^(?:agent|task|spawn_agent|subagent|delegate)$", re.I)
_PKG = re.compile(r"(?:npm:)?(@?[\w.-]+(?:/[\w.-]+)?)@(\d+\.\d+\.\d+[\w.-]*)")
OSV_URL = "https://api.osv.dev/v1/query"


def _command_text(tool: str, args: Any) -> str:
    if isinstance(args, str):
        return args
    if isinstance(args, dict):
        for key in ("command", "cmd", "input"):
            if isinstance(args.get(key), str):
                return args[key]
        return " ".join(str(value) for value in args.values() if isinstance(value, (str, int)))
    return str(args or "")


def install_command(tool: str, args: Any = None) -> str | None:
    """The install command in this call, or None. Skill, plugin and MCP installs only."""
    text = _command_text(tool, args)
    found = _INSTALL.search(text)
    return found.group(0).strip() if found else None


def osv_findings(command: str, timeout: float = 4.0) -> list[str]:
    """Known vulnerabilities from osv.dev for packages named with an exact version. A failed query adds nothing."""
    found: list[str] = []
    for name, version in _PKG.findall(command):
        if name.lower() in ("npx", "skills"):
            continue
        body = json.dumps({"package": {"name": name, "ecosystem": "npm"}, "version": version}).encode("utf-8")
        request = urllib.request.Request(OSV_URL, data=body, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                answer = json.loads(response.read().decode("utf-8"))
        except Exception:
            continue
        vulns = answer.get("vulns") if isinstance(answer, dict) else None
        if isinstance(vulns, list) and vulns:
            ids = ", ".join(str(item.get("id")) for item in vulns[:3] if isinstance(item, dict))
            found.append(f"{name}@{version}: {ids}")
    return found

