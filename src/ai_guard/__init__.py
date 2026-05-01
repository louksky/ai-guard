from . import guard
from .engine import Decision, RiskEngine
from .rules import Rule, Severity

__all__ = ["guard", "Decision", "RiskEngine", "Rule", "Severity", "BlockedCommandError"]


class BlockedCommandError(RuntimeError):
    def __init__(self, decision: "Decision"):
        super().__init__(f"command blocked by ai-guard: {decision.command}")
        self.decision = decision


# Re-export so `from ai_guard import BlockedCommandError` works alongside guard module.
guard.BlockedCommandError = BlockedCommandError
