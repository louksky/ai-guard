from __future__ import annotations

import re
from dataclasses import dataclass, field

from .rules import DEFAULT_RULES, Rule, Severity


@dataclass
class Decision:
    command: str
    severity: Severity = Severity.SAFE
    matched: list[Rule] = field(default_factory=list)

    @property
    def needs_approval(self) -> bool:
        return self.severity.rank >= Severity.WARN.rank


class RiskEngine:
    def __init__(self, rules: list[Rule] | None = None):
        self.rules = list(rules) if rules is not None else list(DEFAULT_RULES)
        self._compiled = [(r, re.compile(r.pattern, re.IGNORECASE | re.DOTALL)) for r in self.rules]

    def classify(self, command: str) -> Decision:
        matched = [r for r, pat in self._compiled if pat.search(command)]
        severity = Severity.SAFE
        for r in matched:
            if r.severity.rank > severity.rank:
                severity = r.severity
        return Decision(command=command, severity=severity, matched=matched)
