"""Build a standalone portable executable for Scout using PyInstaller."""

from __future__ import annotations

import subprocess
import sys


def main() -> None:
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--onefile",
        "--name",
        "scout",
        "--collect-all",
        "scout",
        "src/scout/__main__.py",
    ]
    raise SystemExit(subprocess.call(cmd))


if __name__ == "__main__":
    main()
