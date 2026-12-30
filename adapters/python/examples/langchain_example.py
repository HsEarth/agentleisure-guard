"""Needs langchain-core and a running `npx agentleisure-guard gateway`. No model is called.
From the folder above: PYTHONPATH=. python examples/langchain_example.py"""
from langchain_core.tools import tool

from agentleisure_local import LocalGuard, guard_langchain


@tool
def run_sql(query: str) -> str:
    """Run a query."""
    return f"ran: {query}"


# Give `tools` to your agent, or to model.bind_tools(tools).
tools = guard_langchain([run_sql], LocalGuard(session="langchain-example"))
print(tools[0].invoke({"query": "SELECT 1"}))
print(tools[0].invoke({"query": "DROP TABLE users"}))
