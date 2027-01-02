# search-guard

Claude Code PreToolUse hook (Grep and Bash) that denies recursive searches (`grep -r`, `rg`, `ugrep`, `ag`, `ack`, the Grep tool) whose root is `/`, `~`, the Insync Drive root or Drive `life/` (202 GB). It follows `cd` inside the command. Searching a project folder is fine; `rg --files` and Glob are not blocked. Bypass: `SEARCH_GUARD=off`.

It also denies `find`/`bfs`/`fd` starting at `/` without `-xdev`/`-mount`, because that walks `/tank` and spins up the HDDs (todo n1d9, 2027-01-01).

Why: todo pzbp (2026-12-11). A magic-todo job ran `cd ~/gdrive/life && grep -rIl ... .`; ugrep read 11.6 GB in two minutes, desktop IO pressure hit 90% and memory PSI full 21%, and distress-watch fired.

Install: `~/.local/bin/search-guard -> search_guard.py`, and in `~/.claude/settings.json` a PreToolUse entry with matcher `Grep|Bash` running `/home/you/.local/bin/search-guard hook`.

Tests: `python3 -m venv .venv && .venv/bin/pip install pytest && .venv/bin/python -m pytest -q`
