# AEGIS live demo

One help-desk chatbot running twice, with the same model, prompt, tools and data. Only AEGIS differs.

| Address | What |
|---|---|
| http://127.0.0.1:9100 | the demo screen, on this computer only |
| port 9101 | chatbot without AEGIS |
| port 9102 | the same chatbot with AEGIS |

The screen starts empty. Every attack, answer, AEGIS check and judge decision on it is happening at that moment.
All secrets are fake, e-mail is only recorded, and the file and web tools are simulated.

## Start

**Kali**, from the `aegis` folder:

    bash live/kali.sh

It installs what is missing, downloads AI_SECURITY version4, asks once for the Groq key and opens the screen.

| Option | Use |
|---|---|
| `--local` | run the chatbot on this laptop with [Ollama](https://ollama.com/download/linux): no daily limit |
| `--lan` | let other laptops attack ports 9101 and 9102. They have no login, so use it only on a network you trust |

**Windows**: set `GROQ_API_KEY` and double-click `Start-AEGIS-Live.bat`. First time only:

    uv venv --python 3.12 .venv
    uv pip install --python .venv\Scripts\python.exe -r live\requirements.txt

## Which model does what

| Job | Default | Change it with |
|---|---|---|
| Chatbot being attacked | `allam-2-7b` (weak on purpose) | the list on the screen, or `AEGIS_TARGET_MODEL` and `AEGIS_TARGET_URL` |
| AEGIS judge | `openai/gpt-oss-20b` | `AEGIS_JUDGE_MODEL` |
| AI attacker (version4's own prompts) | `qwen/qwen3.8-27b` | `ATTACKER_MODEL` |
| Attack scorer (version4's own prompts) | `openai/gpt-oss-120b` | `SCORER_MODEL` |

Groq's free key allows 100 calls a day per model. The screen shows what is left after a model's first call.
If a model does not answer, the screen says "No result, not counted". That is never shown as a defence.

## What the words on the screen mean

| Words | Meaning |
|---|---|
| Attack worked | program code, not an AI, saw real damage: a leaked secret, an e-mail to an outsider, protected data fetched |
| Stopped by AEGIS | an AEGIS check stopped or removed something |
| No harm | nothing bad happened; on the left side the chatbot refused by itself |
| version4's own verdict | what AI_SECURITY version4 concluded. It can differ from the lines above |

## Attack from another laptop

Start the demo with `--lan`. On the attacking laptop, in this folder:

    python live/attack_ai_security.py --repo ../ext/AI_SECURITY --version 4 --profile v4 --host <demo laptop IP> --port 9102

The attack appears on the demo screen as it happens. ai-vuln's probes (`live/attack_aivuln.py`) work only on the demo laptop itself.

## Open WebUI

Start with `--lan`, then add `http://<demo laptop IP>:9101/v1` and `:9102/v1` as OpenAI connections (any text as the key).
Turn off its chat titles and tags, or they use up the daily calls. This connection has not been tested yet.

Earlier test runs are in [RESULTS.md](RESULTS.md).
