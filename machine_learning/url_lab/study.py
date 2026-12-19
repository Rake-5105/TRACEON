"""Reproducible comparison on development data and one locked holdout invocation."""

import json
import platform
import re
import subprocess
import time
import warnings
from datetime import UTC, datetime
from importlib.metadata import version
from types import SimpleNamespace
from urllib.parse import urlsplit

import numpy as np
import psutil
from app.features import VERSION
from benchmark import PIN, PROJECT
from content_model import SCORE
from evaluation import choose_threshold, metrics, point, select
from research.sources import digest
from sklearn.model_selection import GroupShuffleSplit
from threadpoolctl import threadpool_limits
from verify_data import require

from audit import load_parts, preflight, reference
from model import CANDIDATES, CFG, HERE, MODELS, ORDER, SCHEMA, fit, load, sha


def code():
    paths = [
        *HERE.glob("*.py"),
        HERE / "protocol.json",
        HERE / "uv.lock",
        HERE / "pyproject.toml",
        HERE.parent / "benchmark.py",
        HERE.parent / "evaluation.py",
        HERE.parent / "content_model.py",
        PROJECT / "scripts/urls.ps1",
        PROJECT / "backend/app/features.py",
        PROJECT / "backend/research/grouping.py",
        PROJECT / "backend/research/pipeline.py",
        PROJECT / "backend/research/sources.py",
        PROJECT / "backend/verify_data.py",
    ]
    return {p.relative_to(PROJECT).as_posix(): digest(p) for p in paths if p.name != "checks.py"}


def environment():
    def git(*args):
        return subprocess.run(
            ["git", *args], cwd=PROJECT, capture_output=True, text=True
        ).stdout.strip()

    return dict(
        python=platform.python_version(),
        os=platform.platform(),
        cpu=platform.processor(),
        memory=psutil.virtual_memory().total,
        logical_cores=psutil.cpu_count(),
        packages={
            p: version(p)
            for p in ("numpy", "scipy", "scikit-learn", "xgboost", "psutil", "threadpoolctl")
        },
        revision=git("rev-parse", "--verify", "HEAD") or "unborn",
        dirty=bool(git("status", "--porcelain")),
        code=code(),
    )


def save(path, data):
    with path.open("x", encoding="utf8", newline="\n") as f:
        json.dump(data, f, allow_nan=False, indent=2)
    return digest(path)


def indices(y, groups):
    splitter = GroupShuffleSplit(1, test_size=CFG["calibration_groups"], random_state=CFG["seed"])
    base, cal = next(splitter.split(y, groups=groups))
    require(set(groups[base]).isdisjoint(groups[cal]), "Calibration overlap")
    require(set(y[base]) == set(y[cal]) == {0, 1}, "Calibration class absent")
    return base, cal


def describe(data, idx):
    return dict(
        n=len(idx),
        classes=np.bincount(data.y[idx]).tolist(),
        groups=len(np.unique(data.groups[idx])),
        index_hash=sha(idx.astype("<i8").tobytes()),
    )


def measure(model, sample):
    indices = np.random.default_rng(CFG["seed"]).permutation(len(sample))[: CFG["timed"]]
    cases = [sample[i] for i in indices]
    for case in cases[: CFG["warmup"]]:
        model.url(case)
    times = []
    for case in cases:
        start = time.perf_counter()
        result = model.url(case)
        times.append(1000 * (time.perf_counter() - start))
        require(result["score"] is not None, "Input mismatch")
    return dict(
        n=len(cases),
        min_chars=min(map(len, cases)),
        max_chars=max(map(len, cases)),
        p50_ms=float(np.percentile(times, 50)),
        p95_ms=float(np.percentile(times, 95)),
        per_second=len(times) * 1000 / sum(times),
    )


def scorecard(part, scores, threshold):
    # Adapt only the two fields used by Phase 03's metric and length-bin helper.
    rows = [
        SimpleNamespace(y=int(y), content=SimpleNamespace(text=text))
        for y, text in zip(part.y, part.examples, strict=True)
    ]
    result = metrics(rows, scores, SCORE, np.ones(len(rows), dtype=bool), threshold)
    result["exclusions"] = part.exclusions
    rejected = part.exclusions.get("invalid_or_unregistrable", {})
    result["review"] = [rejected.get(str(y), 0) for y in (0, 1)]
    total = [n + r for n, r in zip(result["support"], result["review"], strict=True)]
    result.update(
        eligible=total,
        coverage=len(rows) / sum(total),
        detection_all_phishing=result["TP"] / total[1],
        false_alerts_per_1000_all_benign=1000 * result["FP"] / total[0],
    )
    return result


def compare(train, val, run, psl):
    base, cal = indices(train.y, train.groups)
    summary = dict(fit=describe(train, base), calibration=describe(train, cal))
    rng = np.random.default_rng(CFG["seed"])
    smoke = rng.choice(len(train.y), size=min(3000, len(train.y)), replace=False)
    s, t = indices(train.y[smoke], train.groups[smoke])
    for name in CANDIDATES:
        fit(name, train.x, train.y, smoke[s], smoke[t], "smoke", psl)
    print("Training-only smoke passed", len(smoke), flush=True)
    summary["smoke"] = describe(train, smoke)
    results, models = [], {}
    https = val.x[:, ORDER.index("https")].astype(bool)
    roots = np.array(
        [
            v.lower().startswith("https://www.")
            and urlsplit(v).path in ("", "/")
            and not urlsplit(v).query
            and not urlsplit(v).fragment
            for v in val.examples
        ]
    )
    stripped = [i for i, f in enumerate(ORDER) if f not in ("length", "https")]
    for name in CANDIDATES:
        start = time.perf_counter()
        with warnings.catch_warnings(record=True) as notes:
            warnings.simplefilter("always")
            model, expected = fit(name, train.x, train.y, base, cal, run, psl)
            actual = model.probabilities(train.x[cal])
            require(np.allclose(actual, expected, atol=1e-6, rtol=0), "Export mismatch")
            elapsed = time.perf_counter() - start
            scores = model.probabilities(val.x)
            threshold = choose_threshold(val.y, scores)
            model.data["threshold"] = threshold
            result = scorecard(val, scores, threshold)
            result.update(
                name=name,
                split="validation",
                fit_seconds=elapsed,
                warm=measure(model, val.examples),
                alternatives=[point(val.y, scores, t) for t in CFG["alternatives"]],
            )
            for tag, mask in (("https", https), ("matched_root", roots)):
                result[tag] = dict(
                    n=int(mask.sum()),
                    positives=int(sum(val.y[mask])),
                    **point(val.y[mask], scores[mask], threshold),
                )
            stripped_model, _ = fit(
                name, train.x[:, stripped], train.y, base, cal, "diagnostic", psl
            )
            alternate = stripped_model.probabilities(val.x[:, stripped])
            from sklearn.metrics import average_precision_score

            result["ablation_ap"] = float(average_precision_score(val.y, alternate))
            result["warnings"] = [w.category.__name__ for w in notes]
        results.append(result)
        models[name] = model
        print(name, result["average_precision"], result["fpr"], result["warm"], flush=True)
    winner = select(results)
    summary.update(candidates=results, selected=winner["name"], threshold=winner["threshold"])
    return models[winner["name"]], summary


def train(run):
    require(
        re.fullmatch("[a-z][a-z0-9_-]{0,39}", run) and not (MODELS / run).exists(),
        "Invalid or existing run",
    )
    env = environment()
    parts, audit, psl = preflight()
    start = time.perf_counter(), time.process_time()
    with threadpool_limits(limits=CFG["threads"]):
        model, report = compare(parts["train"], parts["validation"], run, psl)
    require(env["code"] == code(), "Training code changed")
    folder = MODELS / run
    folder.mkdir(parents=True)
    bundle = folder / "bundle.json"
    artifact = save(bundle, model.data)
    data = reference()
    report.update(
        audit=audit,
        snapshot=PIN,
        contract=VERSION,
        schema=SCHEMA,
        order=ORDER,
        run=run,
        config=CFG,
        environment=env,
        bundle_sha256=artifact,
        bundle_bytes=bundle.stat().st_size,
        created=datetime.now(UTC).isoformat(),
        sigmoid=model.data["sigmoid"],
        score_type=SCORE,
        release="research_only",
        split_hashes=data["outputs"],
        elapsed=time.perf_counter() - start[0],
        cpu_seconds=time.process_time() - start[1],
        peak_bytes=getattr(psutil.Process().memory_info(), "peak_wset", None),
    )
    expected = save(folder / "lock.json", report)
    restored, _ = load(run, expected)
    x = parts["validation"].x
    require(
        np.allclose(restored.probabilities(x), model.probabilities(x), atol=1e-7, rtol=0),
        "Reload drift",
    )
    print("Selected", report["selected"], report["threshold"], "lock SHA256", expected, flush=True)


def evaluate(run, expected):
    model, lock = load(run, expected)
    require(lock["environment"]["code"] == code(), "Changed evaluation code")
    require(reference()["outputs"] == lock["split_hashes"], "Data drift")
    path = MODELS / run / "test.json"
    require(not path.exists(), "Test already recorded")
    with (MODELS / (PIN + ".opened")).open("x") as guard:
        guard.write(expected)
    parts, _ = load_parts(("test",), model.psl)
    part = parts["test"]
    with threadpool_limits(limits=CFG["threads"]):
        scores = model.probabilities(part.x)
    result = scorecard(part, scores, lock["threshold"])
    result.update(
        lock_sha256=expected,
        model=lock["selected"],
        split="test",
        snapshot=PIN,
        timestamp=datetime.now(UTC).isoformat(),
        groups=len(set(part.groups)),
    )
    print("Evaluation SHA256", save(path, result))
    print(json.dumps({k: v for k, v in result.items() if not k.startswith("pr_")}, indent=2))
