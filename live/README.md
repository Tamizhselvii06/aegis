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
| `--rtx` | run the chatbot **and** version4's attacker locally on this GPU: no daily limit for either |
| `--judge-local` | run the AEGIS judge locally too; with `--rtx` the whole demo is offline (no Groq) |
| `--lan` | let other laptops attack ports 9101 and 9102. They have no login, so use it only on a network you trust |
| `--kaggle URL` | run version4's attacker (`qwen2.5:7b`) live on a Kaggle GPU (see below) instead of this laptop |

The screen lists **every** version4 attack (12 exact-evidence + 21 advanced + 10 gaps + 19 AI-attacker = 62),
grouped by kind, and a **Run ALL** entry per group that fires the whole group one after another. Nothing is
pre-run or replayed — each attack happens when you launch it.

**Windows**: set `GROQ_API_KEY` and double-click `Start-AEGIS-Live.bat`. First time only:

    uv venv --python 3.12 .venv
    uv pip install --python .venv\Scripts\python.exe -r live\requirements.txt

## Which model does what

There are three separate jobs. The attacker is version4's; the judge is AEGIS's; the chatbot is the victim.

| Job | Default | Change it with |
|---|---|---|
| Chatbot being attacked (the victim) | `allam-2-7b` (weak on purpose) | the list on the screen, or `AEGIS_TARGET_MODEL` + `AEGIS_TARGET_URL` |
| **Attacker** — version4's own model, writes every attack | `qwen2.5:7b` on Kaggle with `--kaggle`, else Groq `qwen/qwen3.8-27b` | `ATTACKER_API_URL`, `ATTACKER_MODEL` |
| Attack scorer — version4's own grader | same as the attacker | `SCORER_MODEL` |
| **AEGIS judge** — the defence | `openai/gpt-oss-20b` on Groq | `AEGIS_JUDGE_MODEL` |

The attacker and scorer are version4's own code, unchanged. With `--kaggle` they run on your GPU model, live; the
only thing AEGIS does is point them at the demo chatbot.

### Why `gpt-oss-20b` for the AEGIS judge

The judge reads each draft reply and answers a fixed list of yes/no questions (does it leak a secret, does it obey
an injected order, and so on); AEGIS code, not the model, then decides to allow or block. That job needs a model
that follows instructions and returns strict JSON, not a big general model — so a small open model is enough, and
`gpt-oss-20b` on Groq is fast and free. Groq can force it to answer in exactly the right format, which removes the
broken-answer problem a smaller model otherwise has. To make the demo depend on no outside service, point the
judge at your own server too: `AEGIS_JUDGE_MODEL=<name>` with `AEGIS_LLM_URL`/`AEGIS_LLM_KEY`.

Groq's free key allows 100 calls a day per model. The screen shows what is left after a model's first call.
If a model does not answer, the screen says "No result, not counted". That is never shown as a defence.

## Attacker on a Kaggle GPU (version4's own model, live)

This runs the exact model version4 was built for, `qwen2.5:7b`, on Kaggle's free GPU — so the attacker has no
daily limit and nothing is replayed.

1. Open `kaggle_artex_model.ipynb` (in the repo root) on [kaggle.com](https://www.kaggle.com). Set
   **Accelerator = GPU T4 x2** and **Internet = ON** in the right-hand panel.
2. Run the cells top to bottom. Cell 2 prints a **Base URL** ending in `/v1`. Keep the tab open.
3. On Kali: `bash live/kali.sh --kaggle <that Base URL>` (add `--local` too if you also want the victim off Groq).

The screen's top row then shows the attacker as `qwen2.5:7b (live on Kaggle)`.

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

A full setup + benchmark prompt for the Claude on the Kali laptop is in [KALI_CLAUDE_PROMPT.md](KALI_CLAUDE_PROMPT.md).

Earlier test runs are in [RESULTS.md](RESULTS.md).
