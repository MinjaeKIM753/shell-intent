"""Turn findings into allow / ask / deny, by sensitivity."""
from __future__ import annotations

from .analyze import DISK, Finding, analyze_file_write, analyze_shell


def _safe(fn, *args) -> list[Finding]:
    try:
        return fn(*args)
    except RecursionError:
        return [Finding("opaque", 1, "too deeply nested to read")]
    except Exception as e:  # a guard must answer, never crash
        return [Finding("opaque", 1, f"could not read the command ({type(e).__name__})")]

# tier -> decision, per sensitivity
LEVELS = {
    "low": {3: "deny", 2: "allow", 1: "allow"},
    "medium": {3: "deny", 2: "deny", 1: "allow"},
    "high": {3: "deny", 2: "deny", 1: "ask"},
}
ORDER = {"allow": 0, "ask": 1, "deny": 2}


def decide(findings: list[Finding], sensitivity: str = "medium") -> tuple[str, list[Finding]]:
    table = LEVELS[sensitivity]
    worst, why = "allow", []
    for f in findings:
        d = table[f.tier]
        if d != "allow":
            why.append(f)
        if ORDER[d] > ORDER[worst]:
            worst = d
    return worst, why


def check_command(command: str, sensitivity: str = "medium", cwd: str | None = None) -> tuple[str, list[Finding]]:
    """cwd: the folder the command will run in. When given, scripts it runs are read from there."""
    token = DISK.set(cwd)
    try:
        return decide(_safe(analyze_shell, command), sensitivity)
    finally:
        DISK.reset(token)


def check_write(path: str, content: str, sensitivity: str = "medium") -> tuple[str, list[Finding]]:
    return decide(_safe(analyze_file_write, path, content), sensitivity)
