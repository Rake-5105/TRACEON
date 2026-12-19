"""Keep one trusted Phase 05 engine loaded in a dedicated local process."""

import atexit
import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from threading import Lock

from app.connectors.analysis import LOCK
from app.connectors.contract import Secret

SERVE = """
import json, sys
from pathlib import Path
from threadpoolctl import threadpool_limits
from weak_email.engine import restore

threadpool_limits(1)
engine = restore(Path(sys.argv[1]), sys.argv[2])
while length := sys.stdin.buffer.read(4):
    size = int.from_bytes(length, "big")
    if not 1 <= size <= 1048576:
        break
    raw = sys.stdin.buffer.read(size)
    if len(raw) != size:
        break
    print(json.dumps(engine.eml(raw), allow_nan=False), flush=True)
"""


def research_analyser(project: Path, python: Path) -> Callable[[bytes], Secret]:
    lock = Lock()
    process: subprocess.Popen[bytes] | None = None

    def close() -> None:
        nonlocal process
        if process is not None:
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=2)
            process = None

    atexit.register(close)

    def analyse(raw: bytes) -> Secret:
        nonlocal process
        with lock:
            try:
                cold = False
                if process is None or process.poll() is not None:
                    cold = True
                    close()
                    paths = ("backend", "machine_learning", "machine_learning/url_lab")
                    env = {
                        "PATH": os.defpath,
                        "PYTHONPATH": os.pathsep.join(str(project / path) for path in paths),
                        "OPENBLAS_NUM_THREADS": "1",
                        "OMP_NUM_THREADS": "1",
                    }
                    model = project / "datasets/private/phase045b/experiments/weak-v1"
                    process = subprocess.Popen(
                        [str(python), "-B", "-c", SERVE, str(model), LOCK],
                        cwd=project,
                        env=env,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                    )
                if process.stdin is None or process.stdout is None:
                    raise ValueError
                process.stdin.write(len(raw).to_bytes(4, "big") + raw)
                process.stdin.flush()
                result = json.loads(process.stdout.readline(32769))
                if result.get("profile") != "meajor_weak_v1" or (
                    result.get("production_eligible") is not False
                ):
                    raise ValueError
                return {
                    "status": "experimental",
                    "prediction": result,
                    "runtime": "cold" if cold else "warm",
                }
            except Exception:
                close()
                return {"status": "unavailable", "reason": "trusted_model_unavailable"}

    return analyse
