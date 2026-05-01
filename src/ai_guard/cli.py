from __future__ import annotations

import sys

from . import BlockedCommandError, guard


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("usage: ai-guard <command> [args...]", file=sys.stderr)
        return 3
    command = " ".join(args)
    try:
        result = guard.run(command)
    except BlockedCommandError:
        return 2
    except Exception as e:  # noqa: BLE001
        print(f"ai-guard internal error: {e}", file=sys.stderr)
        return 3
    return 0 if result.returncode == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
