import os
from unittest.mock import patch

from ai_guard import cli


def test_safe_command_runs(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_GUARD_AUDIT", str(tmp_path / "audit.log"))
    # Reset cached engine
    from ai_guard import guard
    guard._engine = None
    rc = cli.main(["echo", "hello"])
    assert rc == 0


def test_blocked_command_denied_without_tty(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_GUARD_AUDIT", str(tmp_path / "audit.log"))
    from ai_guard import guard
    guard._engine = None
    # No tty in pytest → approval auto-denies → exit 2.
    rc = cli.main(["rm", "-rf", str(tmp_path / "nope")])
    assert rc == 2


def test_no_args():
    assert cli.main([]) == 3
