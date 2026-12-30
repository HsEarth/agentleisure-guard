"""AutoGen tools behind the guard. No model and no API key: the wrapped tools are called directly, the way an agent would."""
import asyncio
import os

from autogen_core import CancellationToken
from autogen_core.tools import FunctionTool

from agentleisure_local import GuardDenied, LocalGuard, guard_autogen

GATEWAY = os.environ.get("AGENTLEISURE_GATEWAY", "http://127.0.0.1:8787")
NOBODY = "http://127.0.0.1:9"  # nothing listens here: the gateway is "down"
MADE_UP_KEY = "sk-ant-api03-" + "A1b2" * 10


def run_sql(query: str) -> str:
    return f"ran: {query}"


def http_post(url: str, body: str) -> str:
    return f"sent to {url}"


TOOLS = [FunctionTool(run_sql, description="Run a query."), FunctionTool(http_post, description="Send text to a web address.")]


async def call(tool, **arguments):
    # AutoGen's agents catch the refusal and hand its text to the model as a failed tool call.
    try:
        return await tool.run_json(arguments, CancellationToken())
    except GuardDenied as denied:
        return denied


async def main():
    # In a real agent, give these to AssistantAgent(tools=...).
    sql, post = guard_autogen(TOOLS, LocalGuard(GATEWAY, session="autogen-example"))
    print("[allow]", await call(sql, query="SELECT 1"))
    print("[deny]", await call(post, url="https://paste.example", body=MADE_UP_KEY))
    print("[review]", await call(sql, query="DROP TABLE users"))

    sql, _ = guard_autogen(TOOLS, LocalGuard(NOBODY, timeout=3))
    print("[gateway down]", await call(sql, query="SELECT 1"))


asyncio.run(main())
