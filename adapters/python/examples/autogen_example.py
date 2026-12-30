"""Needs autogen-core and a running `npx agentleisure-guard gateway`. No model is called.
From the folder above: PYTHONPATH=. python examples/autogen_example.py"""
import asyncio

from autogen_core import CancellationToken
from autogen_core.tools import FunctionTool

from agentleisure_local import GuardDenied, LocalGuard, guard_autogen


def run_sql(query: str) -> str:
    return f"ran: {query}"


async def main():
    # Give `tools` to AssistantAgent(tools=tools).
    tools = guard_autogen([FunctionTool(run_sql, description="Run a query.")], LocalGuard(session="autogen-example"))
    print(await tools[0].run_json({"query": "SELECT 1"}, CancellationToken()))
    try:
        await tools[0].run_json({"query": "DROP TABLE users"}, CancellationToken())
    except GuardDenied as denied:
        print(denied)


asyncio.run(main())
