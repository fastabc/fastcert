#!/usr/bin/env python3
"""Repository tooling dispatcher; no publication or network writes by default."""
from __future__ import annotations

import importlib
from pathlib import Path
import subprocess
import sys

# CLI invocations must not leave caches in a clean release worktree.
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
COMMANDS = {
    "modules": "inventory",
    "candidate": "candidate",
    "check": "checks",
    "dist": "dist",
    "release": "release",
    "release-notes": "release",
}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print("usage: python3 tools/fastcert.py {modules,candidate,check,dist,release,release-notes} ...")
        print("Run a command with --help; see tools/README.md. Release writes require explicit approval and --apply.")
        return 0
    command = args.pop(0)
    if command not in COMMANDS:
        print(f"unknown tooling command: {command}", file=sys.stderr)
        return 2
    if command == "release-notes":
        args.insert(0, "notes")
    try:
        module = importlib.import_module(COMMANDS[command])
        return int(module.main(args, ROOT) or 0)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"{command}: {exc}", file=sys.stderr)
        return exc.returncode if isinstance(exc, subprocess.CalledProcessError) and exc.returncode > 0 else 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
