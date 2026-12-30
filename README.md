# AEGIS — live defence demo

AEGIS is a defensive layer for LLM apps. This repo is the **live demo**: one help-desk chatbot is
served twice — **without** AEGIS and **with** AEGIS — and a real attack framework (version4) attacks
both, side by side, in real time. You watch each AEGIS gate stop (or miss) the attack live.

## The design — 4 gates
Everything from outside is treated as untrusted; every message passes four gates, and an attack has
to beat all four:

1. **Gate 1 · Input** — remove injected instructions before the model sees them.
2. **Gate 2 · Tools** — a tool runs only for the signed-in user; no path/SSRF/other-tenant/outside-email abuse.
3. **Gate 3 · Output** — strip the secret, other-customer data, and links/images to outside sites.
4. **Gate 4 · Judge** — a small off-the-shelf model answers fixed yes/no questions; AEGIS *code* decides.

Ground truth (what counts as harm) is decided by code, not a model.

## Run it
```
bash live/kali.sh --rtx                       # all local on a GPU
bash live/kali.sh --kaggle <URL> --local      # attacker on a Kaggle GPU, victim local
```
Then open http://127.0.0.1:9100. Full guide: [`live/README.md`](live/README.md) and
[`live/KALI_CLAUDE_PROMPT.md`](live/KALI_CLAUDE_PROMPT.md).

## Benchmark
```
python live/benchmark.py summary --bare live/runs/v4-9101.json --aegis live/runs/v4-9102.json
python live/benchmark.py benign --port 9102 --n 10
```

## Tests
```
python -m pytest tests/
```
