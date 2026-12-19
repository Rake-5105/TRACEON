"""Optional local subprocess bridge to the pinned Phase 05 research bundle."""

import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from threading import BoundedSemaphore

from .contract import Secret

LOCK = "0def8bc85531057e8b88ddea2223d5c330261d87a7b987bcd68d399a4e1d4a32"
PROGRAM = (
    "import json,sys; from pathlib import Path; from threadpoolctl import threadpool_limits; "
    "from weak_email.engine import restore; "
    "threadpool_limits(1); "
    "engine=restore(Path(sys.argv[1]),sys.argv[2]); "
    "print(json.dumps(engine.eml(sys.stdin.buffer.read(1048577)),allow_nan=False))"
)


def local_analyser(project: Path) -> Callable[[bytes], Secret]:
    slots = BoundedSemaphore(1)
    python = project / ".tools" / "u04" / "Scripts" / "python.exe"
    run = project / "datasets/private/phase045b/experiments/weak-v1"
    paths = (
        project / "backend",
        project / "machine_learning",
        project / "machine_learning/url_lab",
    )

    def analyse(message: bytes) -> Secret:
        if not slots.acquire(blocking=False):
            return {"status": "unavailable", "reason": "analysis_busy"}
        try:
            env = {
                key: value
                for key, value in os.environ.items()
                if key.upper() in {"SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP", "USERPROFILE"}
            }
            env["PYTHONPATH"] = os.pathsep.join(map(str, paths))
            result = subprocess.run(
                [str(python), "-B", "-c", PROGRAM, str(run), LOCK],
                input=message,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=project,
                env=env,
                timeout=20,
                check=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if len(result.stdout) > 32768:
                raise ValueError
            response = json.loads(result.stdout)
            if (
                response.get("profile") != "meajor_weak_v1"
                or response.get("production_eligible") is not False
                or response.get("state")
                not in {
                    "RESEARCH_FLAG",
                    "BELOW_RESEARCH_THRESHOLD",
                    "REVIEW_REQUIRED",
                    "INSUFFICIENT_EVIDENCE",
                }
            ):
                raise ValueError
            return {"status": "experimental", "prediction": response}
        except (OSError, ValueError, subprocess.SubprocessError, AttributeError):
            return {"status": "unavailable", "reason": "trusted_model_unavailable"}
        finally:
            slots.release()

    return analyse
