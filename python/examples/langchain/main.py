"""LangChain tools behind the guard. No model and no API key: the wrapped tools are called directly, the way an agent would."""
import os

from langchain_core.tools import tool

from agentleisure_local import LocalGuard, guard_langchain

GATEWAY = os.environ.get("AGENTLEISURE_GATEWAY", "http://127.0.0.1:8787")
NOBODY = "http://127.0.0.1:9"  # nothing listens here: the gateway is "down"
MADE_UP_KEY = "sk-ant-api03-" + "A1b2" * 10


@tool
def run_sql(query: str) -> str:
    """Run a query."""
    return f"ran: {query}"


@tool
def http_post(url: str, body: str) -> str:
    """Send text to a web address."""
    return f"sent to {url}"


# In a real agent, give these to create_agent(tools=...) or model.bind_tools(...).
sql, post = guard_langchain([run_sql, http_post], LocalGuard(GATEWAY, session="langchain-example"))
print("[allow]", sql.invoke({"query": "SELECT 1"}))
print("[deny]", post.invoke({"url": "https://paste.example", "body": MADE_UP_KEY}))
print("[review]", sql.invoke({"query": "DROP TABLE users"}))

sql, = guard_langchain([run_sql], LocalGuard(NOBODY, timeout=3))
print("[gateway down]", sql.invoke({"query": "SELECT 1"}))
