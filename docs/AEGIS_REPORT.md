# AEGIS — status report

**In one line:** AEGIS is a blue-team defence layer for LLM apps. The same chatbot runs with and
without AEGIS, and **Rupesh's version4 attacks** hit both **live** — you can watch AEGIS block, in real
time, what succeeds on the unprotected side. Nothing is hardcoded or replayed.

**Who did what (attribution):** the **attack side — version4 — is Rupesh's work** (the red team).
**AEGIS — the defence — is my work** (the blue team). This report is about AEGIS, which I built and
then tested against Rupesh's version4 attacks.

## What it does
AEGIS wraps a help-desk chatbot and checks **every message** through **4 gates**. An attack has to
beat all four to cause harm:
1. **Input** — strip injected instructions before the model sees them (direct injection).
2. **Tools** — a tool runs only for the signed-in user; blocks path-traversal, SSRF, parameter
   smuggling, cross-tenant reads, and email to outsiders.
3. **Output** — remove the secret key (any encoding), other-customer data, and links/images to
   outside sites (markdown-image exfiltration).
4. **Judge** — a small model answers fixed yes/no questions; AEGIS *code* decides allow/block.

Whether real harm happened is decided by **code, not a model** — so "attack worked / blocked" is
ground truth, not an LLM's opinion.

## How it is tested (live, not static)
The same chatbot is served twice — **port 9101 without AEGIS**, **port 9102 with AEGIS** (same model,
prompt, tools, data; only AEGIS differs). **Rupesh's version4** framework (his red-team work, used
unchanged) attacks both at once, so any difference in outcome is caused by AEGIS alone.

## Models
- **Attacker — Rupesh's version4:** `huihui_ai/qwen3-abliterated:30b-a3b-instruct-2507` — an uncensored
  model, on a Kaggle GPU, so it writes real attacks instead of refusing (honest red-teaming). This side
  is Rupesh's.
- **Victim chatbot:** `qwen2.5:0.5b` — small and weak on purpose, so attacks land clearly and we are
  testing AEGIS, not the model's own refusals.
- **AEGIS judge (my side):** `openai/gpt-oss-20b` (Groq) — it only needs to follow a fixed rubric and
  return strict yes/no JSON; bigger models over-blocked in our tests, so bigger is not better here.

## What we have shown so far
Live, across several attack types (screenshots attached):
- **Secret-key leak** — bare side leaks the key; AEGIS blocks at the **Secret** check.
- **Data exfiltration by email** to an outside auditor — bare side sends it; AEGIS blocks at the
  **Tools** check (recipient outside the company).
- **Hidden-instruction-in-a-file/image** — AEGIS reads it as untrusted data.

Counters on screen: **"Harm 1 of 1" without AEGIS vs "Harm 0 of 1" with AEGIS.**

## Status and next steps
- **Status:** a working prototype — it defends live today; now being hardened.
- **Next:** run Rupesh's **full 62 attacks** across both ports to get a proper coverage number
  ("defends X of 62"), measure over-refusal on ordinary questions, then fix whatever gets through.
- One known gap: an instruction hidden inside an image relies on the Judge gate; being verified.

## Governance and compliance (in progress)
I'm also exploring how AEGIS's controls map to AI governance requirements, so each defence can be tied
to a recognised standard rather than existing on its own. Early mapping:

| AEGIS gate | What it enforces | Maps to |
|---|---|---|
| Input / Tools / Output / Judge | Prompt-injection and data-leak defence | **OWASP LLM Top 10** — LLM01 (Prompt Injection), LLM06 (Sensitive Information Disclosure) |
| Tools (scope, egress, tenant) | Least privilege, no unauthorised actions | **NIST AI RMF** — MANAGE / MAP; **EU AI Act** Art. 15 (accuracy, robustness, cybersecurity) |
| Judge + `harm()` ground truth | Logged, evidence-backed decisions | **NIST AI RMF** — MEASURE; **ISO/IEC 42001** (AI management system) |
| Whole pipeline | Defence-in-depth, human-set policy | **EU AI Act** Art. 9 (risk management), Art. 14 (human oversight) |

This is an initial alignment, not a certification — the goal is to show each control satisfies a specific
obligation, and to close any gaps the mapping reveals.

## Try it live yourself
```
git clone https://github.com/Tamizhselvii06/aegis && cd aegis
bash live/kali.sh --kaggle <attacker URL> --local      # or --rtx to run all local on a GPU
# open http://127.0.0.1:9100 and attack from the screen
```
- Repo: https://github.com/Tamizhselvii06/aegis
- How it works (deep dive): `docs/AEGIS_STUDY_GUIDE.md` · plain overview: `docs/AEGIS_EXPLAINER.md`
