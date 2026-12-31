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

## 0.2.0

The client asks the local gateway, so the gateway rules apply to wrapped tools. With agentleisure-guard 0.11.0 or newer, and confirm_external_actions in agentleisure.yaml, a push, a publish and similar external actions come back as review. Copies that delete, such as rsync --delete, also come back as review.

Two checks are in this package, because the gateway decision API does not make them:

- Install vetting. npx skills add, claude mcp add, claude plugin install and codex mcp add are review (rule skill-install). If the command names a package with an exact version, the client asks osv.dev and adds known vulnerability ids to the reason. A failed osv.dev query does not allow the install. Turn this off with vet_installs=False, or skip osv.dev with check_osv=False.
- Subagent limits. A tool named Agent, Task, spawn_agent, subagent or delegate is counted while it runs. The default limits are 4 at the same time and 12 in all. The next start is denied. Set max_concurrent_subagents=None or max_total_subagents=None to turn a limit off. A background start that returns before the subagent finishes is counted only until that tool returns.

Proof-of-done is the Claude Code and Codex end-of-turn hook. It is not part of this Python client: a library that wraps a tool call does not see the agent's final claim or rerun the project's tests.
