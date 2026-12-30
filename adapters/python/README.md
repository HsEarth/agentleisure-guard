# Python: LangChain, OpenAI Agents SDK, AutoGen

`agentleisure_local.py` is one file for Python 3.9+, standard library only. It asks the gateway on your machine before a tool runs. No account and no key.

```bash
npx agentleisure-guard gateway        # in the folder with agentleisure.yaml; listens on 127.0.0.1:8787
```

This needs 0.10.0 or later: older gateways do not know the address and would pass the question on to the model provider. Update the package before you use the client.

`pip install agentleisure-guard`, or copy `agentleisure_local.py` next to your code; the import is the same. Then wrap your tools:

```python
from agentleisure_local import LocalGuard, guard_langchain, guard_openai_agents, guard_autogen

guard = LocalGuard(session="support-bot-42")    # one session per conversation

tools = guard_langchain([run_sql], guard)       # @tool or StructuredTool
tools = guard_openai_agents([run_sql], guard)   # @function_tool
tools = guard_autogen([run_sql], guard)         # autogen_core.tools.FunctionTool

@guard.tool("run_sql")                          # or any function, sync or async
def run_sql(query): ...
```

| Answer | What happens |
| --- | --- |
| `allow` | The tool runs. |
| `deny` | The tool does not run. |
| `review` | The tool does not run, unless `approval.mode` is `local` and the owner says yes within `wait_seconds` (default 0). |

LangChain and OpenAI Agents hand the refusal to the model as the result of the tool; `raise_on_deny=True` raises instead. AutoGen and `@guard.tool` raise `GuardDenied`.

**Fail closed.** When the gateway is not running, is too slow or answers something unknown, the tool does not run.

## Limits

- Only wrapped tools are checked. Tools that OpenAI runs on its own servers cannot be stopped from here and raise a `TypeError`.
- The guard judges the name and the arguments of a call. It does not see what the tool does afterwards, and code in the same process can call the original function.
- Sequence rules need a stable `session`. Calls sent at the same moment can miss each other.

Examples are in `examples/`. Checked with langchain-core 1.9.8, openai-agents 0.30.0 and autogen-core 0.7.5.
