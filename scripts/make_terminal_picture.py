"""Runs the reviewer on samples/demo.py and saves what it prints as docs/offline_run.svg.

    python -m scripts.make_terminal_picture

The picture is the real output. Nothing in it is written by hand.
"""
from __future__ import annotations
import io
import sys
from pathlib import Path

from rich.console import Console

from src.main import main
from src.sandbox_executor import unavailable

ARGUMENTS = ["--offline", "--spec", "samples/demo.spec.json", "samples/demo.py"]
PICTURE = Path("docs/offline_run.svg")


if __name__ == "__main__":
    if unavailable():
        sys.exit(f"The picture shows the sandbox too: {unavailable()}")
    console = Console(record=True, width=108, file=io.StringIO(), highlight=False, force_terminal=True)
    command = f"python -m src.main {' '.join(ARGUMENTS)}"
    console.print(f"$ {command}", style="bold green")
    main(ARGUMENTS, console)
    PICTURE.parent.mkdir(exist_ok=True)
    console.save_svg(str(PICTURE), title="AI code reviewer, offline mode")
    print(f"{PICTURE} written")
