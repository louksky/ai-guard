from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .engine import Decision

AUDIT_PATH = Path(os.environ.get("AI_GUARD_AUDIT", "~/.ai-guard/audit.log")).expanduser()


def record(event: str, decision: Decision, extra: dict | None = None) -> None:
    AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": time.time(),
        "event": event,
        "command": decision.command,
        "severity": decision.severity.value,
        "matched": [r.name for r in decision.matched],
    }
    if extra:
        entry.update(extra)
    with AUDIT_PATH.open("a") as f:
        f.write(json.dumps(entry) + "\n")
