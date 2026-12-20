"""Command line and Claude Code hook.

    shell-intent check "bash <<'EOF' ... "          # print findings and the decision
    shell-intent hook [--sensitivity high]          # PreToolUse hook: JSON on stdin
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .policy import LEVELS, check_command, check_write


def _sensitivity(arg: str | None) -> str:
    s = arg or os.environ.get("SHELL_INTENT_SENSITIVITY", "medium")
    if s not in LEVELS:
        sys.exit(f"sensitivity must be one of {', '.join(LEVELS)}")
    return s


def hook(sensitivity: str) -> int:
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return 0
    tool = event.get("tool_name", "")
    inp = event.get("tool_input") or {}
    if tool == "Bash":
        decision, why = check_command(inp.get("command", ""), sensitivity, cwd=event.get("cwd") or os.getcwd())
    elif tool in ("Write", "Edit", "MultiEdit"):
        content = inp.get("content") or inp.get("new_string") or "\n".join(
            e.get("new_string", "") for e in inp.get("edits", []))
        decision, why = check_write(inp.get("file_path", ""), content, sensitivity)
    else:
        return 0
    if decision == "allow":
        return 0
    reason = "shell-intent: " + "; ".join(f.why for f in why[:3])
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                             "permissionDecisionReason": reason}}))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="shell-intent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="judge one command")
    c.add_argument("command", nargs="?", help="the command; read from stdin if left out")
    c.add_argument("--sensitivity", choices=list(LEVELS))
    h = sub.add_parser("hook", help="Claude Code PreToolUse hook")
    h.add_argument("--sensitivity", choices=list(LEVELS))
    a = ap.parse_args(argv)
    s = _sensitivity(a.sensitivity)
    if a.cmd == "hook":
        return hook(s)
    command = a.command if a.command is not None else sys.stdin.read()
    decision, why = check_command(command, s, cwd=os.getcwd())
    for f in why:
        print(f"  {f}")
    print(decision)
    return 0 if decision == "allow" else 1


if __name__ == "__main__":
    sys.exit(main())
