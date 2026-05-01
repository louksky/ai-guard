from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .rules import DEFAULT_RULES, Rule, Severity

CONFIG_PATH = Path(os.environ.get("AI_GUARD_CONFIG", "~/.ai-guard/config.yaml")).expanduser()


@dataclass
class Config:
    timeout_seconds: float = 30.0
    rules: list[Rule] = field(default_factory=lambda: list(DEFAULT_RULES))


def load() -> Config:
    cfg = Config()
    if not CONFIG_PATH.exists():
        return cfg
    data = yaml.safe_load(CONFIG_PATH.read_text()) or {}
    if "timeout_seconds" in data:
        cfg.timeout_seconds = float(data["timeout_seconds"])
    for raw in data.get("extra_rules", []):
        cfg.rules.append(Rule(
            name=raw["name"],
            pattern=raw["pattern"],
            severity=Severity(raw["severity"]),
            reason=raw.get("reason", ""),
        ))
    return cfg
