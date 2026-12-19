"""Publish and verify one actual broker-to-worker diagnostic round trip."""

import argparse
import sys
import uuid

from app.workers.tasks import diagnostic_echo


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("message", nargs="?", default="phase-01-worker-check")
    args = parser.parse_args()
    task_id = str(uuid.uuid4())
    result = diagnostic_echo.apply_async(args=(args.message,), task_id=task_id)
    payload = result.get(timeout=35, propagate=True)
    if payload.get("task_id") != task_id or payload.get("status") != "completed":
        print("Celery result did not match the published task.", file=sys.stderr)
        return 1
    print(f"Celery round trip passed; task_id={task_id}; worker={payload['worker']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
