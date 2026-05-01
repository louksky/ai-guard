from __future__ import annotations

import shlex
import subprocess


def run(command: str | list[str]) -> subprocess.CompletedProcess:
    if isinstance(command, str):
        return subprocess.run(command, shell=True)
    return subprocess.run(command)


def to_string(command) -> str:
    if isinstance(command, str):
        return command
    return " ".join(shlex.quote(c) for c in command)
