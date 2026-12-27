#!/bin/sh
# Agent Guard Lite installer for Claude Code.
# Usage: sh install.sh [PROJECT_DIR]   (default: current directory)
set -eu

SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT=${1:-.}

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required (3.8+)." >&2
  exit 1
fi
if [ ! -d "$PROJECT" ]; then
  echo "Not a directory: $PROJECT" >&2
  exit 1
fi

mkdir -p "$PROJECT/.agent-guard" "$PROJECT/.claude"
cp "$SRC/.agent-guard/guard.py" "$PROJECT/.agent-guard/guard.py"
if [ ! -f "$PROJECT/.agent-guard/config.json" ]; then
  cp "$SRC/.agent-guard/config.json" "$PROJECT/.agent-guard/config.json"
fi
if [ ! -f "$PROJECT/.agent-guard/.gitignore" ]; then
  cp "$SRC/.agent-guard/.gitignore" "$PROJECT/.agent-guard/.gitignore"
fi

SETTINGS="$PROJECT/.claude/settings.json"
if [ -f "$SETTINGS" ]; then
  if grep -q ".agent-guard/guard.py" "$SETTINGS"; then
    echo "Claude Code hook already installed."
  else
    cp "$SETTINGS" "$SETTINGS.agent-guard-backup"
    python3 - "$SETTINGS" "$SRC/hooks/claude-settings.json" <<'PY'
import json, sys
target, template = sys.argv[1], sys.argv[2]
try:
    data = json.load(open(target, encoding="utf-8"))
except ValueError:
    sys.exit("Could not parse %s as JSON. Backup saved; merge hooks/claude-settings.json by hand." % target)
hooks = data.setdefault("hooks", {})
pre = hooks.setdefault("PreToolUse", [])
pre.extend(json.load(open(template, encoding="utf-8"))["hooks"]["PreToolUse"])
json.dump(data, open(target, "w", encoding="utf-8"), indent=2)
print("Merged Agent Guard hook into existing .claude/settings.json (backup: settings.json.agent-guard-backup)")
PY
  fi
else
  cp "$SRC/hooks/claude-settings.json" "$SETTINGS"
  echo "Created .claude/settings.json"
fi

echo
echo "Self-check:"
printf '%s' '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' | python3 "$PROJECT/.agent-guard/guard.py" hook --agent claude
printf '%s' '{"tool_name":"Read","tool_input":{"file_path":".env"}}' | python3 "$PROJECT/.agent-guard/guard.py" hook --agent claude
echo "Done. Try: python3 .agent-guard/guard.py check \"git push --force origin main\""
