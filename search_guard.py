#!/usr/bin/env python3
"""search-guard: Claude Code PreToolUse hook that stops recursive searches over huge roots.

Todo pzbp (2026-12-11): a magic-todo job (xnn7) ran its Grep tool with path = Drive life/ (202 GB, ~13 GB of
text archives, venvs, backups). ugrep read 11.6 GB in two minutes, pushed the
desktop's IO pressure to 90% and memory PSI full to 21%, and tripped distress-watch.

Denied (with a message pointing at narrower routes):
  - Grep tool whose search root is one of ROOTS (no path = the session cwd).
  - Bash commands whose first word is a recursive searcher (rg, ugrep, ag, ack, grep/egrep -r/-R) aimed at a
    root, or run with no path from a root cwd.
  - find/bfs/fd starting at / without -xdev/-mount: they cross into /tank and spin up its HDDs (todo n1d9).
Searching a project folder under life/ (life/projects/demo, ...) is fine. Glob is not blocked (names only).
Bypass: SEARCH_GUARD=off in the command or the environment.

  search-guard hook      read the hook JSON on stdin, print a deny decision or nothing
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys

HOME = os.path.expanduser("~")
DRIVE = os.path.join(HOME, "Insync", "you@example.com", "Google Drive")
ROOTS = {
    "/",
    HOME,
    os.path.join(HOME, "Insync"),
    os.path.join(HOME, "Insync", "you@example.com"),
    DRIVE,
    os.path.join(DRIVE, "life"),
}
SEARCHERS = {"rg", "ugrep", "ug", "ag", "ack"}
GREPS = {"grep", "egrep", "fgrep"}
WALKERS = {"find", "bfs", "fd", "fdfind"}

REASON = (
    "search-guard: that recursive search covers {root}, which is hundreds of GB (Drive life/ alone is 202 GB); "
    "it reads for minutes and slows the whole desktop (todo pzbp). Search the project folder it lives in "
    "(e.g. life/projects/demo), use `todo search <words>` for past tasks, or `claude-history` for past sessions. "
    "If you really need the whole tree, run it with SEARCH_GUARD=off in a subagent and say why."
)


FIND_REASON = (
    "search-guard: a file search starting at / also walks the /tank HDD pool and spins the drives up, which "
    "Alex can hear (todo n1d9). Name the folders (e.g. `find /home /etc -xdev ...`), add -xdev, or use "
    "`locate`. If you really need the pool too, run it with SEARCH_GUARD=off and say why."
)


def _canon(path: str, cwd: str) -> str:
    p = os.path.expanduser(path)
    if not os.path.isabs(p):
        p = os.path.join(cwd or "/", p)
    try:
        return os.path.realpath(p)
    except OSError:
        return os.path.normpath(p)


ROOTS_REAL = {_canon(r, "/") for r in ROOTS} | {os.path.normpath(r) for r in ROOTS}


def is_root(path: str, cwd: str) -> bool:
    return _canon(path, cwd) in ROOTS_REAL


def check_grep_tool(tool_input: dict, cwd: str) -> str | None:
    path = tool_input.get("path") or cwd
    return path if path and is_root(path, cwd) else None


def _segments(command: str):
    for seg in re.split(r"\|\||&&|\$\(|[;|&\n`]", command):
        try:
            toks = shlex.split(seg)
        except ValueError:
            toks = seg.split()
        while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
            toks = toks[1:]
        while toks and toks[0] in ("sudo", "nice", "ionice", "timeout", "command", "exec", "env"):
            toks = toks[1:]
            while toks and (toks[0].startswith("-") or re.match(r"^\d+[smh]?$", toks[0])):
                toks = toks[1:]
        if toks:
            yield toks


def check_bash(command: str, cwd: str) -> str | None:
    if "SEARCH_GUARD=off" in command:
        return None
    for toks in _segments(command):
        prog = os.path.basename(toks[0])
        args = toks[1:]
        if prog in ("cd", "pushd"):  # `cd ~/gdrive/life && grep -r x .` was the pzbp incident
            cwd = _canon(args[0] if args else HOME, cwd)
            continue
        if prog in WALKERS:
            if not {"-xdev", "-mount", "--one-file-system", "--xdev", "--mount"} & set(args) and any(
                    a.startswith("/") and os.path.normpath(a.rstrip(")") or "/") in ("/", "//") for a in args):
                return "/"
            continue
        flags = [a for a in args if a.startswith("-") and not a.startswith("--")]
        if prog in GREPS:
            recursive = any(("r" in f[1:] or "R" in f[1:]) for f in flags) or any(
                a in ("--recursive", "--dereference-recursive") for a in args)
            if not recursive:
                continue
        elif prog not in SEARCHERS:
            continue
        if "--files" in args:  # rg --files only lists names
            continue
        operands = [a for a in args if not a.startswith("-")]
        # Operand 0 is usually the pattern; any later operand that is a root counts, and so does a lone
        # operand that is a root (rg PATTERN ~ vs rg ~ is ambiguous; a root path is never a sane pattern).
        for a in operands:
            if a.startswith(("/", "~", ".")) and is_root(a, cwd):
                return _canon(a, cwd)
        if len(operands) <= 1 and cwd and is_root(cwd, cwd):
            return cwd
    return None


def decide(event: dict) -> str | None:
    if os.environ.get("SEARCH_GUARD") == "off":
        return None
    tool = event.get("tool_name")
    ti = event.get("tool_input") or {}
    cwd = event.get("cwd") or os.getcwd()
    if tool == "Grep":
        return check_grep_tool(ti, cwd)
    if tool == "Bash":
        return check_bash(ti.get("command") or "", cwd)
    return None


def _walks_slash(event: dict) -> bool:
    if event.get("tool_name") != "Bash":
        return False
    command = (event.get("tool_input") or {}).get("command") or ""
    return any(os.path.basename(t[0]) in WALKERS for t in _segments(command))


def hook() -> int:
    try:
        event = json.load(sys.stdin)
    except (ValueError, OSError):
        return 0
    root = decide(event)
    if root:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": (
                FIND_REASON if _walks_slash(event) else REASON.format(root=root)),
        }}))
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["hook"]:
        sys.exit(hook())
    print(__doc__)
    sys.exit(2)
