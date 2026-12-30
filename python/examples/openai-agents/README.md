# OpenAI Agents SDK with a local guard

`main.py` wraps two tools and calls them directly. It needs no model and no API key.

In one terminal, in this folder (Node.js 20+):

```bash
npx agentleisure-guard@latest gateway
```

In another:

```bash
pip install -r requirements.txt
python main.py
```

| Line | Call | What happens |
| --- | --- | --- |
| `[allow]` | a plain `SELECT` | The tool runs. |
| `[deny]` | a post with a made-up API key in it | Refused: the arguments carry something shaped like a secret. |
| `[review]` | a statement that drops a table | Refused here, because a person would have to agree and nobody is asked. |
| `[gateway down]` | the plain `SELECT`, with no gateway at that address | Refused: a guard that cannot be asked counts as a no. |

The refusal is the result of the tool, so the model reads it. Tools that OpenAI runs on its own servers, such as web search, cannot be wrapped and raise a `TypeError`. Set `AGENTLEISURE_GATEWAY` if the gateway is not at `http://127.0.0.1:8787`.
