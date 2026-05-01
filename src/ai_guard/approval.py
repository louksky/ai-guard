import select
import sys

from .engine import Decision

YELLOW = "\033[33m"
RED = "\033[31m"
RESET = "\033[0m"


def _format(decision: Decision) -> str:
    color = RED if decision.severity.value == "block" else YELLOW
    lines = [
        f"{color}⚠️  ai-guard: command flagged as {decision.severity.value.upper()}{RESET}",
    ]
    for r in decision.matched:
        lines.append(f"    matched rule: {r.name} (\"{r.reason}\")")
    lines.append(f"    command: {decision.command}")
    return "\n".join(lines)


def prompt_user(decision: Decision, timeout: float = 30.0, stream=None) -> bool:
    """Return True if user approves, False on deny or timeout."""
    out = stream or sys.stderr
    print(_format(decision), file=out)
    print(f"Approve? [y/N] (auto-deny in {int(timeout)}s): ", end="", flush=True, file=out)

    if not sys.stdin.isatty():
        # No human present — deny by default. Keeps non-interactive AI runs safe.
        print("[no tty — denied]", file=out)
        return False

    ready, _, _ = select.select([sys.stdin], [], [], timeout)
    if not ready:
        print("[timeout — denied]", file=out)
        return False
    answer = sys.stdin.readline().strip().lower()
    return answer in ("y", "yes")
