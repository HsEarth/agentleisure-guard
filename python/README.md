# agentleisure-guard for Python

Ask a guard on your own machine before a Python agent runs a tool. The answer is allow, deny or review. Adapters for LangChain, OpenAI Agents SDK and AutoGen, and a decorator for any function. Python 3.9+, standard library only, typed. No account and no key.

```bash
pip install agentleisure-guard
```

The rules live in the [agentleisure-guard](https://www.npmjs.com/package/agentleisure-guard) gateway, a Node.js 20+ program that this package asks over `127.0.0.1`. Start it in the folder with your `agentleisure.yaml`; without that file it uses its defaults:

```bash
npx agentleisure-guard@latest gateway
```

The gateway has to be 0.10.0 or newer. Older ones do not know the question and would pass it on to the model provider.

## Use

```python
from agentleisure_local import LocalGuard, GuardDenied

guard = LocalGuard(session="support-bot-42")    # one session per conversation

@guard.tool("run_sql")                          # any function, sync or async
def run_sql(query):
    ...

run_sql("SELECT 1")                             # runs
run_sql("DROP TABLE users")                     # raises GuardDenied, the function does not run
```

The import name is `agentleisure_local`. With a framework:

```python
from agentleisure_local import guard_langchain, guard_openai_agents, guard_autogen

tools = guard_langchain([run_sql], guard)       # @tool or StructuredTool
tools = guard_openai_agents([run_sql], guard)   # @function_tool
tools = guard_autogen([run_sql], guard)         # autogen_core.tools.FunctionTool
```

None of the frameworks is required. The extras `agentleisure-guard[langchain]`, `[openai-agents]` and `[autogen]` install one along with it; the frameworks may need a newer Python than this package.

| Answer | What happens |
| --- | --- |
| `allow` | The tool runs. |
| `deny` | The tool does not run. |
| `review` | The tool does not run, unless `approval.mode` is `local` in `agentleisure.yaml` and the owner says yes within `wait_seconds` (default 0). |

LangChain and OpenAI Agents hand the refusal to the model as the result of the tool; `raise_on_deny=True` raises instead. AutoGen and `@guard.tool` raise `GuardDenied`, and its `decision` has the whole answer.

**Fail closed.** When the gateway is not running, is too slow or answers something unknown, the tool does not run.

## Examples

Each one runs without a model and without an API key, and shows allow, deny, review and a gateway that is down: [LangChain](https://github.com/HsEarth/agentleisure-guard/tree/main/python/examples/langchain), [OpenAI Agents SDK](https://github.com/HsEarth/agentleisure-guard/tree/main/python/examples/openai-agents), [AutoGen](https://github.com/HsEarth/agentleisure-guard/tree/main/python/examples/autogen).

## Limits

- It is an extra layer, not a sandbox. The guard judges the name and the arguments of a call. It does not see what the tool does afterwards, and code in the same process can call the original function.
- Only wrapped tools are checked. Tools that OpenAI runs on its own servers cannot be stopped from here and raise a `TypeError`.
- The rules are fixed patterns, so a disguised or new kind of call can get through, and a harmless one can be refused.
- Sequence rules need a stable `session`. Calls sent at the same moment can miss each other.

## Tests

`python -m unittest discover tests` starts a gateway of its own and needs Node.js. The tests of a framework are skipped when it is not installed. Checked with langchain-core 1.9.8, openai-agents 0.30.0 and autogen-core 0.7.5.

MIT licensed. [Documentation](https://agentleisure.com/docs#python)
