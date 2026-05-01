"""Public API: guard.run / guard.check."""
from __future__ import annotations

import subprocess

from . import approval, audit, executor
from .config import load as load_config
from .engine import Decision, RiskEngine

# Filled in by ai_guard/__init__.py to avoid circular import.
BlockedCommandError: type = RuntimeError  # type: ignore[assignment]

_engine: RiskEngine | None = None
_timeout: float | None = None


def _get_engine() -> tuple[RiskEngine, float]:
    global _engine, _timeout
    if _engine is None:
        cfg = load_config()
        _engine = RiskEngine(cfg.rules)
        _timeout = cfg.timeout_seconds
    return _engine, _timeout  # type: ignore[return-value]


def check(command: str | list[str]) -> Decision:
    engine, _ = _get_engine()
    return engine.classify(executor.to_string(command))


def run(command: str | list[str], timeout: float | None = None) -> subprocess.CompletedProcess:
    engine, default_timeout = _get_engine()
    cmd_str = executor.to_string(command)
    decision = engine.classify(cmd_str)
    audit.record("requested", decision)

    if decision.needs_approval:
        approved = approval.prompt_user(decision, timeout=timeout or default_timeout)
        if not approved:
            audit.record("denied", decision)
            raise BlockedCommandError(decision)
        audit.record("approved", decision)

    result = executor.run(command)
    audit.record("executed", decision, {"returncode": result.returncode})
    return result
