import argparse
import json
import re
import sqlite3
import sys

from .recovery import PRIVATE, PilotError, prepare, require
from .session import review, summary


def main():
    parser = argparse.ArgumentParser(description="Local provisional email review pilot")
    parser.add_argument("action", choices=("prepare", "review", "summary"))
    parser.add_argument("--run", default="pilot-v1")
    parser.add_argument("--size", type=int, default=50)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--reviewer", choices=("A", "B"))
    options = parser.parse_args()
    try:
        require(re.fullmatch("[a-z][a-z0-9-]{0,39}", options.run), "Invalid run name")
        require(
            PRIVATE.is_dir() and not PRIVATE.is_symlink() and not PRIVATE.is_junction(),
            "Use the PowerShell wrapper to provision the restricted private directory",
        )
        run = PRIVATE / options.run
        if options.action == "review":
            require(options.reviewer, "Choose reviewer A or B")
            review(run, options.reviewer)
        else:
            result = (
                prepare(run, options.size, options.seed)
                if options.action == "prepare"
                else (summary(run))
            )
            print(json.dumps(result, indent=2, sort_keys=True))
    except (EOFError, KeyboardInterrupt):
        print("\nSession ended. Saved answers can be resumed.")
    except PilotError as error:
        print(f"Pilot stopped. {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, sqlite3.Error):
        print(
            "Pilot stopped. Check local files and integrity. No record details shown.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
