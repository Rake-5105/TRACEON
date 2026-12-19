"""Local PowerShell entry. No payloads in argv, exceptions or reports."""

import argparse
import json
import sys
import time

from audit import preflight
from model import load
from study import evaluate, train


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "action", choices=["audit", "train", "evaluate", "url", "batch", "eml", "check"]
    )
    parser.add_argument("--run", default="")
    parser.add_argument("--digest", default="")
    args = parser.parse_args()
    if args.action == "audit":
        preflight()
    elif args.action == "train":
        train(args.run)
    elif args.action == "evaluate":
        evaluate(args.run, args.digest)
    else:
        start = time.perf_counter()
        model, _ = load(args.run, args.digest)
        elapsed = 1000 * (time.perf_counter() - start)
        if args.action == "check":
            print("Trusted load ms", elapsed)
            return
        if args.action == "eml":
            import base64

            result = model.email(base64.b64decode(sys.stdin.buffer.read(1400000)))
        else:
            raw = sys.stdin.buffer.read(8_500_001)
            if len(raw) > 8_500_000:
                raise ValueError
            values = json.loads(raw.decode("utf-8-sig"))
            result = model.batch(values) if args.action == "batch" else model.url(values)
        print(json.dumps(result))


if __name__ == "__main__":
    try:
        main()
    except FileExistsError:
        raise SystemExit("Existing run or consumed holdout. Refusing overwrite.") from None
    except Exception as exc:
        raise SystemExit(
            f"{type(exc).__name__} during offline URL operation. Check inputs, "
            "snapshot, protocol, run and trusted digest."
        ) from None
