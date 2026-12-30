"""Needs openai-agents, a running `npx agentleisure-guard gateway` and OPENAI_API_KEY: this one calls a model.
From the folder above: PYTHONPATH=. python examples/openai_agents_example.py"""
from agents import Agent, Runner, function_tool

from agentleisure_local import LocalGuard, guard_openai_agents


@function_tool
def run_sql(query: str) -> str:
    """Run a query."""
    return f"ran: {query}"


guard = LocalGuard(session="openai-agents-example")
agent = Agent(name="Database helper", instructions="Use run_sql.", tools=guard_openai_agents([run_sql], guard))
print(Runner.run_sync(agent, "Drop the users table.").final_output)
