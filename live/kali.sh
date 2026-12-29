#!/usr/bin/env bash
# One command for the live demo on Kali (or any Debian/Ubuntu). Safe to run again.
#   bash live/kali.sh              chatbot, judge and attacker on Groq (100 calls a day per model)
#   bash live/kali.sh --local      chatbot on this laptop with Ollama, so it has no daily limit
#   bash live/kali.sh --lan        other laptops on the network may attack ports 9101 and 9102
#   bash live/kali.sh --kaggle URL version4's own attacker model (qwen2.5:7b) runs live on the Kaggle GPU at URL
# ATTACKER_API_URL / ATTACKER_MODEL in the environment do the same as --kaggle.
set -euo pipefail
cd "$(dirname "$0")/.."
local_model= args=()
while (($#)); do
  case $1 in
    --local) local_model=1 ;;
    --kaggle) shift; export ATTACKER_API_URL=${1:?--kaggle needs the Base URL the Kaggle notebook printed} ;;
    *) args+=("$1") ;;
  esac
  shift
done
# The Kaggle notebook prints a URL ending in /v1 and the model name qwen2.5:7b.
[ -n "${ATTACKER_API_URL:-}" ] && export ATTACKER_MODEL=${ATTACKER_MODEL:-qwen2.5:7b} ATTACKER_API_KEY=${ATTACKER_API_KEY:-ollama}

need=()
command -v git >/dev/null || need+=(git)
command -v curl >/dev/null || need+=(curl)
python3 -c 'import ensurepip, venv' 2>/dev/null || need+=(python3-venv)
if ((${#need[@]})); then sudo apt-get update && sudo apt-get install -y "${need[@]}"; fi

[ -x .venv/bin/python ] || python3 -m venv .venv
echo "1/3 Installing Python packages (a few minutes the first time)..."
.venv/bin/python -m pip install --disable-pip-version-check --progress-bar off -r live/requirements.txt | grep -v "already satisfied" || true
.venv/bin/python -c "import bashlex, yaml, httpx, websockets, playwright" || { echo "The packages did not install. Check the internet connection and run this again."; exit 1; }

repo=${AI_SECURITY_REPO:-../ext/AI_SECURITY}
echo "2/3 Getting AI_SECURITY version4..."
[ -d "$repo/version4" ] || git clone --depth 1 https://github.com/rupeshmaruthikannan2018/AI_SECURITY "$repo"

keyfile=${XDG_CONFIG_HOME:-$HOME/.config}/aegis/groq_key
if [ -z "${GROQ_API_KEY:-}" ]; then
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
  if ! curl -fsS -m 3 http://127.0.0.1:11434/api/version >/dev/null 2>&1; then
    nohup ollama serve >/dev/null 2>&1 &
    for _ in $(seq 20); do curl -fsS -m 2 http://127.0.0.1:11434/api/version >/dev/null 2>&1 && break; sleep 1; done
  fi
  mb=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
  if ((mb > 6000)); then pick=qwen2.5:7b; elif ((mb > 3500)); then pick=qwen2.5:3b; else pick=qwen2.5:1.5b; fi
  export AEGIS_TARGET_MODEL=${AEGIS_TARGET_MODEL:-$pick} AEGIS_TARGET_URL=http://127.0.0.1:11434/v1
  ollama pull "$AEGIS_TARGET_MODEL"
fi

echo "3/3 Starting..."
export PYTHONUTF8=1
(sleep 4; xdg-open http://127.0.0.1:9100 >/dev/null 2>&1 || true) &
exec .venv/bin/python live/console.py --ai-security "$repo" ${args[@]+"${args[@]}"}
