"""Offline Phase 03 runner. Persist only the winner and aggregate statistics."""

import hashlib
import json
import os
import platform
import subprocess
import sys
import time
import warnings
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

import numpy as np
import psutil
from app.features import VERSION
from research.grouping import key
from research.sources import digest
from sklearn.model_selection import GroupShuffleSplit
from threadpoolctl import threadpool_limits
from verify_data import require

from benchmark import CLASSES, PIN, PROJECT, REVIEW_SHA256
from content_model import CONFIG, SCORE, fit, load, prepared
from evaluation import benchmark, choose_threshold, metrics, point, predict_rows, select
from fixtures import DEMOS

HERE = Path(__file__).parent


def write(path, data):
    with path.open("x", encoding="utf8") as f:
        json.dump(data, f, indent=2, allow_nan=False)


def provenance():
    def git(*args):
        return subprocess.run(["git", *args], cwd=PROJECT, capture_output=True, text=True)

    paths = [
        *HERE.glob("*.py"),
        HERE / "protocol.json",
        HERE / "uv.lock",
        PROJECT / "backend/app/features.py",
        PROJECT / "scripts/content.ps1",
    ]
    return dict(
        revision=git("rev-parse", "--verify", "HEAD").stdout.strip() or "unborn",
        dirty=bool(git("status", "--porcelain").stdout),
        hashes={p.relative_to(PROJECT).as_posix(): digest(p) for p in paths},
        python=sys.version,
        os=platform.platform(),
        cpu=platform.processor(),
        logical_cpus=os.cpu_count(),
        memory_bytes=psutil.virtual_memory().total,
        packages={
            p: version(p) for p in ["numpy", "scipy", "scikit-learn", "psutil", "threadpoolctl"]
        },
    )


def disjoint(*parts):
    ids, groups, content = set(), set(), set()
    for rows in parts:
        require({r.y for r in rows} == {0, 1}, "Empty or one-class partition")
        current = {r.group for r in rows}
        require(groups.isdisjoint(current), "Group leakage")
        groups.update(current)
        for r in rows:
            identity = key(r.content.text)
            require(r.uid not in ids and identity not in content, "Repeated ID or content")
            ids.add(r.uid)
            content.add(identity)


def subdivide(train, cfg):
    splitter = GroupShuffleSplit(
        n_splits=32, test_size=cfg["calibration_fraction"], random_state=cfg["seed"]
    )
    for fit_idx, cal_idx in splitter.split(train, groups=[r.group for r in train]):
        np.random.default_rng(cfg["seed"]).shuffle(fit_idx)
        parts = [[train[i] for i in index] for index in (fit_idx, cal_idx)]
        if all({r.y for r in part} == {0, 1} for part in parts):
            disjoint(*parts)
            return parts
    raise ValueError("No two-class group-disjoint calibration subset in 32 draws")


def membership(rows):
    return dict(
        sha256=key("\n".join(r.uid for r in rows)),
        groups=len({r.group for r in rows}),
        support=np.bincount([r.y for r in rows], minlength=2).tolist(),
    )


def smoke(rows, cfg):
    # Fit tiny models without opening validation or test.
    sample = []
    for y in (0, 1):
        sample.extend([r for r in rows if r.y == y][:128])
    base, cal = subdivide(sample, cfg)
    for name in cfg["candidates"]:
        model, _ = fit(name, base, cal, cfg, "smoke")
        scores, _, _ = predict_rows(model, cal)
        require(np.isfinite(scores).all(), "Smoke failed")
    return membership(sample)


def compare(train, validation, cfg, run_id):
    disjoint(train, validation)
    base, cal = subdivide(train, cfg)
    models, results = {}, []
    for name in cfg["candidates"]:
        with warnings.catch_warnings(record=True) as notes:
            warnings.simplefilter("always")
            start = time.perf_counter()
            model, details = fit(name, base, cal, cfg, run_id)
            duration = time.perf_counter() - start
        scores, kind, mask = predict_rows(model, validation)
        y = np.array([r.y for r in validation])[mask]
        model.threshold = choose_threshold(y, scores[mask])
        alternatives = cfg["alternative_thresholds"] if kind == SCORE else [-0.5, 0.5]
        report = metrics(validation, scores, kind, mask, model.threshold)
        report.update(
            name=name,
            split="validation",
            fit_seconds=duration,
            **details,
            warnings=[n.category.__name__ for n in notes],
            alternatives=[point(y, scores[mask], t) for t in alternatives],
            warm=benchmark(model, validation, cfg),
        )
        models[name] = model
        results.append(report)
    return models[select(results)["name"]], results, membership(base), membership(cal)


def train_run(folder, train, validation_reader, fixture, cfg=CONFIG):
    require(fixture or bool(REVIEW_SHA256), "Unverified labels")
    folder.mkdir(parents=True, exist_ok=False)
    require(0 < cfg["max_chars"] <= 16384 and cfg["threads"] == 1, "Resource bound")
    metadata = provenance()
    started = time.process_time(), time.perf_counter()
    with threadpool_limits(limits=cfg["threads"]):
        smoke_result = smoke(train, cfg)
        validation = validation_reader()
        model, results, base, cal = compare(train, validation, cfg, folder.name)
        bundle = folder / "bundle.json"
        sha = model.save(bundle)
        start = time.perf_counter()
        restored = load(bundle, sha)
        load_ms = (time.perf_counter() - start) * 1000
        texts = [prepared(r.content, model.limit) for r in validation[:128]]
        require(
            np.allclose(model.scores(texts)[0], restored.scores(texts)[0], rtol=0, atol=1e-7),
            "Round-trip drift",
        )
        demos = [restored.predict(m) for m in DEMOS]
    process = psutil.Process()
    mem = process.memory_info()
    runtime = dict(
        load_ms=load_ms,
        bundle_bytes=bundle.stat().st_size,
        peak_working_set_bytes=getattr(mem, "peak_wset", None),
        cpu_seconds=time.process_time() - started[0],
        elapsed_seconds=time.perf_counter() - started[1],
    )
    source = "synthetic-fixtures-v1" if fixture else PIN
    reference = json.loads((PROJECT / "docs/phase02-manifest.json").read_bytes())
    hashes = (
        {}
        if fixture
        else {k: v for k, v in reference["outputs"].items() if k.startswith("meajor/")}
    )
    require(metadata["hashes"] == provenance()["hashes"], "Source changed during training")
    lock = dict(
        dataset=source,
        review=None if fixture else REVIEW_SHA256,
        frozen_file_hashes=hashes,
        feature_schema=VERSION,
        class_order=CLASSES,
        positive=CLASSES[1],
        run=folder.name,
        config=cfg,
        environment=metadata,
        created=datetime.now(UTC).isoformat(),
        smoke=smoke_result,
        fit=base,
        calibration=cal,
        validation=membership(validation),
        candidates=results,
        selected=model.name,
        threshold=model.threshold,
        sigmoid=model.sigmoid,
        bundle_sha256=sha,
        resources=runtime,
        fixture_predictions=demos,
        release="fixture-only" if fixture else "research-only",
    )
    path = folder / "lock.json"
    write(path, lock)
    return digest(path)


def trusted(folder, expected):
    path = folder / "lock.json"
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, "Untrusted run")
    lock = json.loads(raw)
    require(
        lock["run"] == folder.name
        and lock["feature_schema"] == VERSION
        and lock["config"] == CONFIG,
        "Incompatible run",
    )
    model = load(folder / "bundle.json", lock["bundle_sha256"])
    require(
        model.version == folder.name
        and model.threshold == lock["threshold"]
        and model.name == lock["selected"],
        "Bundle disagrees with run",
    )
    return lock, model


def evaluate_once(folder, expected, reader, fixture):
    lock, model = trusted(folder, expected)
    require(lock["dataset"] == ("synthetic-fixtures-v1" if fixture else PIN), "Wrong dataset")
    require(lock["environment"]["hashes"] == provenance()["hashes"], "Code changed after lock")
    require(fixture or (REVIEW_SHA256 and lock["review"] == REVIEW_SHA256), "Unverified labels")
    # Exclusive creation before reading a single holdout row, shared across real runs.
    guard = folder / "opened" if fixture else folder.parent / (PIN + ".opened")
    with guard.open("x") as f:
        f.write(expected)
    rows = reader()
    with threadpool_limits(limits=1):
        scores, kind, mask = predict_rows(model, rows)
    report = metrics(rows, scores, kind, mask, model.threshold)
    report.update(
        lock_sha256=expected,
        dataset=lock["dataset"],
        split="test",
        model=model.name,
        positive=CLASSES[1],
        membership=membership(rows),
    )
    write(folder / "test.json", report)
    return report
