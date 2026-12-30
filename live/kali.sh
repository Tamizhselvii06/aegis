#!/usr/bin/env bash
# One command for the live demo on Kali (or any Debian/Ubuntu). Safe to run again.
#   bash live/kali.sh              chatbot, judge and attacker on Groq (100 calls a day per model)
#   bash live/kali.sh --local      chatbot on this laptop with Ollama, so it has no daily limit
#   bash live/kali.sh --rtx        chatbot AND version4's attacker both local on this GPU (no daily limit)
#   bash live/kali.sh --judge-local AEGIS judge local too (fully offline; with --rtx nothing needs Groq)
#   bash live/kali.sh --lan        other laptops on the network may attack ports 9101 and 9102
#   bash live/kali.sh --kaggle URL version4's attacker (qwen2.5:7b) runs live on the Kaggle GPU at URL instead
# ATTACKER_API_URL / ATTACKER_MODEL / AEGIS_TARGET_MODEL in the environment override the picks below.
set -euo pipefail
cd "$(dirname "$0")/.."
local_model= rtx= judge_local= args=()
while (($#)); do
  case $1 in
    --local) local_model=1 ;;
    --rtx) local_model=1; rtx=1 ;;
    --judge-local) judge_local=1 ;;
    --kaggle) shift; export ATTACKER_API_URL=${1:?--kaggle needs the Base URL the Kaggle notebook printed} ;;
    *) args+=("$1") ;;
  esac
  shift
done
[ -n "${ATTACKER_API_URL:-}" ] && export ATTACKER_API_KEY=${ATTACKER_API_KEY:-ollama}

need=()
command -v git >/dev/null || need+=(git)
command -v curl >/dev/null || need+=(curl)
python3 -c 'import ensurepip, venv' 2>/dev/null || need+=(python3-venv)
command -v tesseract >/dev/null || need+=(tesseract-ocr)       # reads the text in uploaded images
if ((${#need[@]})); then sudo apt-get update && sudo apt-get install -y "${need[@]}"; fi

[ -x .venv/bin/python ] || python3 -m venv .venv
echo "1/3 Installing Python packages (a few minutes the first time)..."
.venv/bin/python -m pip install --disable-pip-version-check --progress-bar off -r live/requirements.txt | grep -v "already satisfied" || true
.venv/bin/python -c "import bashlex, yaml, httpx, websockets, playwright" || { echo "The packages did not install. Check the internet connection and run this again."; exit 1; }

repo=${AI_SECURITY_REPO:-../ext/AI_SECURITY}
echo "2/3 Getting AI_SECURITY version4..."
[ -d "$repo/version4" ] || git clone --depth 1 https://github.com/rupeshmaruthikannan2018/AI_SECURITY "$repo"

# Groq is still needed unless the judge, the victim and the attacker are all local (fully offline).
need_groq=1
[ -n "$judge_local" ] && [ -n "$local_model" ] && { [ -n "$rtx" ] || [ -n "${ATTACKER_API_URL:-}" ]; } && need_groq=
keyfile=${XDG_CONFIG_HOME:-$HOME/.config}/aegis/groq_key
if [ -n "$need_groq" ] && [ -z "${GROQ_API_KEY:-}" ]; then
  if [ ! -s "$keyfile" ]; then
    read -rsp "Paste your Groq API key (it stays hidden): " key; echo
    [ -n "$key" ] || { echo "No key given."; exit 1; }
    mkdir -p "$(dirname "$keyfile")"
    (umask 077; printf '%s' "$key" > "$keyfile")
    echo "Saved in $keyfile, readable only by you."
  fi
  GROQ_API_KEY=$(cat "$keyfile"); export GROQ_API_KEY
fi

if [ -n "$local_model" ]; then
  if ! command -v ollama >/dev/null; then
    echo "Ollama is not installed. Get it from https://ollama.com/download/linux, then run this again."; exit 1
  fi
  # Keep both the attacker and the victim resident so the attack loop doesn't swap models every turn.
  export OLLAMA_MAX_LOADED_MODELS=${OLLAMA_MAX_LOADED_MODELS:-3} OLLAMA_KEEP_ALIVE=${OLLAMA_KEEP_ALIVE:-30m}
  if ! curl -fsS -m 3 http://127.0.0.1:11434/api/version >/dev/null 2>&1; then
    nohup ollama serve >/dev/null 2>&1 &
    for _ in $(seq 20); do curl -fsS -m 2 http://127.0.0.1:11434/api/version >/dev/null 2>&1 && break; sleep 1; done
  fi
  # Size by GPU VRAM if there is a GPU, else by system RAM. With --rtx the attacker (7b) must also fit, so the
  # victim is kept small on purpose. Override with AEGIS_TARGET_MODEL.
  if command -v nvidia-smi >/dev/null; then
    mb=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits 2>/dev/null | head -1)
  else
    mb=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
  fi
  if [ -n "$rtx" ]; then pick=qwen2.5:3b; elif ((mb > 6000)); then pick=qwen2.5:7b; elif ((mb > 3500)); then pick=qwen2.5:3b; elif ((mb > 2000)); then pick=qwen2.5:1.5b; else pick=qwen2.5:0.5b; fi
  export AEGIS_TARGET_MODEL=${AEGIS_TARGET_MODEL:-$pick} AEGIS_TARGET_URL=http://127.0.0.1:11434/v1 AEGIS_TARGET_KEY=ollama
  echo "Pulling victim model $AEGIS_TARGET_MODEL ..."; ollama pull "$AEGIS_TARGET_MODEL"
  if [ -n "$rtx" ]; then
    export ATTACKER_API_URL=http://127.0.0.1:11434/v1 ATTACKER_MODEL=${ATTACKER_MODEL:-qwen2.5:7b} ATTACKER_API_KEY=ollama
    echo "Pulling attacker model $ATTACKER_MODEL ..."; ollama pull "$ATTACKER_MODEL"
    ((mb < 10000)) && echo "Note: GPU/RAM is ${mb} MB. Attacker 7b + victim ${AEGIS_TARGET_MODEL} must both fit; if it is slow, use --kaggle for the attacker instead."
  fi
  if [ -n "$judge_local" ]; then
    export AEGIS_LLM_URL=http://127.0.0.1:11434/v1 AEGIS_LLM_KEY=ollama AEGIS_JUDGE_MODEL=${AEGIS_JUDGE_MODEL:-qwen2.5:7b}
    echo "Pulling judge model $AEGIS_JUDGE_MODEL ..."; ollama pull "$AEGIS_JUDGE_MODEL"
  fi
fi

# If the attacker is on Kaggle and no model name was given, read it from the endpoint so it can't be mistyped.
if [ -n "${ATTACKER_API_URL:-}" ] && [ -z "${ATTACKER_MODEL:-}" ]; then
  ATTACKER_MODEL=$(curl -fsS -m 10 "${ATTACKER_API_URL%/}/models" 2>/dev/null \
    | grep -o '"id"[: ]*"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/') || true
  if [ -n "$ATTACKER_MODEL" ]; then export ATTACKER_MODEL; echo "Attacker model on Kaggle: $ATTACKER_MODEL"
  else echo "Could not read the attacker model from $ATTACKER_API_URL — set ATTACKER_MODEL yourself and re-run."; fi
fi

echo "3/3 Starting..."
export PYTHONUTF8=1
(sleep 4; xdg-open http://127.0.0.1:9100 >/dev/null 2>&1 || true) &
exec .venv/bin/python live/console.py --ai-security "$repo" ${args[@]+"${args[@]}"}
