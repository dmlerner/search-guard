import os

import pytest

import search_guard as sg

LIFE = os.path.join(sg.DRIVE, "life")
PROJ = os.path.join(LIFE, "health", "coffee")
WORK = os.path.expanduser("~/.local/share/magic-todo/work/xnn7")


def ev(tool, cwd=WORK, **ti):
    return {"tool_name": tool, "cwd": cwd, "tool_input": ti}


@pytest.mark.parametrize("event", [
    ev("Grep", pattern="wipe every leaf", path=LIFE),          # the pzbp incident
    ev("Grep", pattern="x", path=os.path.expanduser("~/gdrive/life")),
    ev("Grep", pattern="x", path=sg.DRIVE),
    ev("Grep", pattern="x", path=os.path.expanduser("~")),
    ev("Grep", pattern="x", cwd=LIFE),                          # no path = cwd
    ev("Bash", command=f"rg -l 'wipe every' '{LIFE}'"),
    ev("Bash", command="grep -rIl foo ~/gdrive/life | head"),
    ev("Bash", command="cd /tmp && grep -R foo /"),
    ev("Bash", command="timeout 60 ugrep -rl foo ~", cwd=WORK),
    ev("Bash", command="rg foo", cwd=LIFE),
    ev("Bash", command="grep -rn foo .", cwd=os.path.expanduser("~")),
    ev("Bash", command="cd ~/gdrive/life && grep -rIl 'wipe every leaf' . | head"),  # the real pzbp command shape
    ev("Bash", command=f"cd '{PROJ}' && cd .. && cd .. && rg foo"),
    ev("Bash", command="find / -name metrics.db -path '*magic-todo*' 2>/dev/null"),  # n1d9
    ev("Bash", command="DB=$(find / -name metrics.db | head -1)"),
    ev("Bash", command="sudo bfs -S dfs / -name x"),
    ev("Bash", command="fd metrics.db /"),
])
def test_denied(event):
    assert sg.decide(event)


@pytest.mark.parametrize("event", [
    ev("Grep", pattern="x", path=PROJ),
    ev("Grep", pattern="x"),                                    # work dir cwd
    ev("Glob", pattern="**/*.py", path=LIFE),
    ev("Bash", command=f"rg foo '{PROJ}'"),
    ev("Bash", command="grep foo ~/notes.txt"),                 # not recursive
    ev("Bash", command="grep -n foo file.txt", cwd=LIFE),
    ev("Bash", command="rg --files", cwd=LIFE),
    ev("Bash", command=f"SEARCH_GUARD=off rg foo '{LIFE}'"),
    ev("Bash", command="ls ~ | grep foo"),
    ev("Bash", command="grep -r foo src/", cwd=LIFE),
    ev("Bash", command="cd ~/gdrive/life/health && grep -r foo ."),
    ev("Bash", command="find / -xdev -name x"),
    ev("Bash", command="find /home /etc -name x"),
    ev("Bash", command="find . -name x"),
])
def test_allowed(event):
    assert not sg.decide(event)
