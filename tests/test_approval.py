import io
import sys
from unittest.mock import patch

from ai_guard import approval
from ai_guard.engine import RiskEngine


def _decision(cmd="rm -rf /tmp/x"):
    return RiskEngine().classify(cmd)


def test_no_tty_denies():
    with patch.object(sys.stdin, "isatty", return_value=False):
        assert approval.prompt_user(_decision(), timeout=1, stream=io.StringIO()) is False


def test_timeout_denies():
    with patch.object(sys.stdin, "isatty", return_value=True), \
         patch.object(approval, "select") as sel:
        sel.select.return_value = ([], [], [])
        assert approval.prompt_user(_decision(), timeout=0.01, stream=io.StringIO()) is False


def test_yes_approves():
    with patch.object(sys.stdin, "isatty", return_value=True), \
         patch.object(approval, "select") as sel, \
         patch.object(sys.stdin, "readline", return_value="y\n"):
        sel.select.return_value = ([sys.stdin], [], [])
        assert approval.prompt_user(_decision(), timeout=1, stream=io.StringIO()) is True


def test_n_denies():
    with patch.object(sys.stdin, "isatty", return_value=True), \
         patch.object(approval, "select") as sel, \
         patch.object(sys.stdin, "readline", return_value="n\n"):
        sel.select.return_value = ([sys.stdin], [], [])
        assert approval.prompt_user(_decision(), timeout=1, stream=io.StringIO()) is False
