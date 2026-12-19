import argparse
import json
import platform
import re
import sys
import time
import warnings
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import psutil
import sklearn
from app.features import VERSION
from research.sources import ROOT, digest
from sklearn.metrics import average_precision_score, brier_score_loss, confusion_matrix
from threadpoolctl import threadpool_limits
from verify_data import require

from benchmark import PIN, PROJECT, REVIEW_SHA256
from content_model import CONFIG
from content_model import load as verified_bundle
from review_pilot.recovery import EXPECTED, baseline

from .data import (
    CLASSES,
    PROFILE,
    PROTOCOL,
    assign,
    email_rows,
    exposure,
    link_keys,
    sidecar,
    source_keys,
)
from .engine import (
    FEATURES,
    URL_PIN,
    UrlCache,
    content_payload,
    content_scores,
    file_pins,
    forest,
    fusion_scores,
    load_content,
    models_for,
    numerics,
    restore,
    selection_threshold,
    train_fusion,
)

RUNS = ROOT / "private" / "phase045b" / "experiments"


def save(path, data):
    with path.open("x", encoding="utf8") as stream:
        json.dump(data, stream, indent=2, allow_nan=False)


def outcome(y, scores, threshold, calibrated=True):
    valid = np.isfinite(scores)
    sy, ss = y[valid], scores[valid]
    tn, fp, fn, tp = map(int, confusion_matrix(sy, ss >= threshold, labels=[0, 1]).ravel())
    n, k = len(y), len(sy)
    benign, positives = int(sum(y == 0)), int(sum(y == 1))
    result = dict(
        n=n,
        scored=k,
        unscored=n - k,
        benign=benign,
        positive=positives,
        TN=tn,
        FP=fp,
        FN=fn,
        TP=tp,
        precision=tp / (tp + fp) if tp + fp else None,
        recall=tp / (tp + fn) if tp + fn else None,
        detected_over_all_positives=tp / positives if positives else None,
        f1=2 * tp / (2 * tp + fn + fp) if 2 * tp + fn + fp else None,
        average_precision=float(average_precision_score(sy, ss)) if len(set(sy)) == 2 else None,
        coverage=k / n if n else None,
        abstention=(n - k) / n if n else None,
        flags_per_1000_all_reported_benign=1000 * fp / benign if benign else None,
        threshold=threshold,
    )
    if calibrated and k:
        result["brier"] = float(brier_score_loss(sy, ss))
        bins = np.minimum((ss * 10).astype(int), 9)
        result["reliability"] = [
            [int(sum(mask)), float(ss[mask].mean()), float(sy[mask].mean())]
            if mask.any()
            else [0, None, None]
            for mask in (bins == i for i in range(10))
        ]
    return result


def latency(items, call):
    warmup = min(12, len(items))
    for item in items[:warmup]:
        call(item)
    elapsed = []
    for item in items:
        start = time.perf_counter()
        call(item)
        elapsed.append(1000 * (time.perf_counter() - start))
    return dict(
        count=len(items),
        warmup=warmup,
        p50_ms=float(np.percentile(elapsed, 50)),
        p95_ms=float(np.percentile(elapsed, 95)),
    )


def cohort(rows, indices):
    subset = [rows[i] for i in indices]
    eligible = [r for r in subset if not r["flags"]]
    return dict(
        before_cue_screen=dict(Counter(r["y"] for r in subset)),
        eligible=dict(Counter(r["y"] for r in eligible)),
        groups=len({r["group"] for r in eligible}),
        cue_exclusions=len(subset) - len(eligible),
    )


def subsets(rows, seed, count):
    return [rows[int(i)] for i in np.random.default_rng(seed).permutation(len(rows))[:count]]


def encode_sources(model, cache, rows):
    probabilities = content_scores(model, rows)
    cache.prefill(r["side"]["links"] for r in rows)
    linkscores = [cache.score(r["side"]["links"]) for r in rows]
    values = [
        numerics(p, links, row["side"])
        for p, links, row in zip(probabilities, linkscores, rows, strict=True)
    ]
    url = np.array([s["max"] if s["max"] is not None else np.nan for s in linkscores])
    # Apply the same corpus leakage eligibility screen to the matched URL comparator.
    url[np.array([bool(r["flags"]) for r in rows])] = np.nan
    return probabilities, url, values


def fit_content(rows, folds, version):
    d = [rows[i] for i in folds["D_select"]]
    dy = np.array([r["y"] for r in d])
    candidates, results = {}, []
    texts = [r["text"] for r in subsets(d, PROTOCOL["seed"], PROTOCOL["benchmark_messages"])]
    with warnings.catch_warnings(record=True) as notes:
        warnings.simplefilter("always")
        for name, model, details in models_for(rows, folds, version):
            yhat = content_scores(model, d)
            seen = np.isfinite(yhat)
            require(set(dy[seen]) == {0, 1}, "Internal selection lacks two scored classes")
            warm = latency(texts, lambda text, candidate=model: candidate.scores([text]))
            reports = dict(
                name=name,
                average_precision=float(average_precision_score(dy[seen], yhat[seen])),
                scoreable=int(sum(seen)),
                **details,
                latency=warm,
                warnings=[w.category.__name__ for w in notes],
            )
            notes.clear()
            results.append(reports)
            candidates[name] = model
            print(f"Content candidate {name} complete", flush=True)
    require(len(candidates) >= 2, "Fewer than two fitted content candidates")
    pick = min(results, key=lambda r: (-r["average_precision"], r["latency"]["p95_ms"]))
    return candidates[pick["name"]], results


def get_metrics(y, scores, thresholds, subset):
    return {
        name: outcome(y[subset], p[subset], thresholds[name], name != "url_only")
        for name, p in scores.items()
    }


def evaluation(rows, model, fusion, url, threshold, email_keys, url_sites):
    start = time.perf_counter()
    cache = UrlCache(url)
    content, link, values = encode_sources(model, cache, rows)
    y = np.asarray([r["y"] for r in rows])
    scores = {"content": content, **{k: fusion_scores(m, values) for k, m in fusion.items()}}
    thresholds = {"content": model.threshold, **{k: m["threshold"] for k, m in fusion.items()}}
    matched = np.isfinite(link) & np.isfinite(content)
    every = np.ones(len(rows), dtype=bool)
    linked = get_metrics(
        y,
        {"url_only": link, "content": content},
        {"content": model.threshold, "url_only": threshold},
        matched,
    )
    raw_url = outcome(y, link, threshold, calibrated=False)
    marks = [exposure(r, *email_keys, url_sites) for r in rows]
    slices = {}
    for tag in marks[0]:
        for level in sorted({r[tag] for r in marks}, key=str):
            subset = np.asarray([r[tag] == level for r in marks])
            slices[f"{tag}/{level}"] = get_metrics(y, scores, thresholds, subset)
    clean_linked = matched & np.asarray([r["clean"] for r in marks])
    policy_review = np.array(
        [
            v["url_partial"] or r["side"]["links"]["status"] in ("invalid_only", "placeholder")
            for v, r in zip(values, rows, strict=True)
        ]
    ) | ((scores["combined"] >= thresholds["combined"]) != (content >= model.threshold))
    policy = outcome(y, np.where(policy_review, np.nan, scores["combined"]), thresholds["combined"])
    return dict(
        all=get_metrics(y, scores, thresholds, every),
        linked_matched=linked,
        url_only_all=raw_url,
        clean_linked=get_metrics(y, scores, thresholds, clean_linked),
        slices=slices,
        combined_review_policy=policy,
        seconds=time.perf_counter() - start,
    )


def run_experiment(dest):
    started = time.perf_counter()
    require(not dest.exists(), "Run already exists")
    all_side, side_digest, base = sidecar()
    train, train_audit = email_rows("train", all_side)
    folds, components, largest = assign(train)
    dest.mkdir(exist_ok=False)
    provenance = {
        p.relative_to(PROJECT).as_posix(): digest(p)
        for p in (
            *Path(__file__).parent.glob("*.py"),
            Path(__file__).with_name("protocol.json"),
            PROJECT / "machine_learning/uv.lock",
            PROJECT / "machine_learning/url_lab/uv.lock",
            PROJECT / "machine_learning/content_model.py",
            PROJECT / "backend/app/features.py",
            PROJECT / "scripts/weak-email.ps1",
        )
    }
    stages = {name: cohort(train, ids) for name, ids in folds.items()}
    save(
        dest / "membership.json",
        {
            name: [{"id": train[i]["uid"], "eligible": not train[i]["flags"]} for i in ids]
            for name, ids in folds.items()
        },
    )
    plan = dict(
        profile=PROFILE,
        snapshot=PIN,
        sidecar_sha256=side_digest,
        protocol=PROTOCOL,
        content_config=CONFIG,
        classes=CLASSES,
        stages=stages,
        train_audit=train_audit,
        merged_components=components,
        largest_component=largest,
        hashes=provenance,
        membership_sha256=digest(dest / "membership.json"),
        environment=dict(
            python=sys.version,
            sklearn=sklearn.__version__,
            numpy=np.__version__,
            platform=platform.platform(),
            cpu=platform.processor(),
            logical_cpus=psutil.cpu_count(),
        ),
        approval_pins_present=bool(REVIEW_SHA256),
        created=datetime.now(UTC).isoformat(),
        production_eligible=False,
        feature_schema=VERSION,
        fused_features=FEATURES,
    )
    save(dest / "plan.json", plan)
    print("Pinned development data and internal folds validated", flush=True)
    selected, candidates = fit_content(train, folds, dest.name)
    d = [train[i] for i in folds["D_threshold"]]
    c = [train[i] for i in folds["C"]]
    dy = np.array([r["y"] for r in d])
    dt = content_scores(selected, d)
    selected.threshold = selection_threshold(dy, dt)
    save(dest / "content.json", content_payload(selected))
    restored = load_content(dest / "content.json", digest(dest / "content.json"))
    require(
        np.allclose(dt, content_scores(restored, d), rtol=0, atol=1e-7, equal_nan=True),
        "Experimental content reload drift",
    )
    try:
        verified_bundle(dest / "content.json", digest(dest / "content.json"))
    except (ValueError, KeyError):
        pass
    else:
        raise ValueError("Verified loader accepted a weak artifact")
    cy = np.array([r["y"] for r in c])
    cs = content_scores(restored, c)
    require(set(cy[np.isfinite(cs)]) == {0, 1}, "Fusion handoff scores lack both classes")
    save(
        dest / "handoff.json",
        dict(
            candidates=candidates,
            selected=restored.name,
            threshold=restored.threshold,
            c_independent_scores=int(sum(np.isfinite(cs))),
            reload_tolerance=1e-7,
        ),
    )
    print("Phase 04.5C handoff passed. Fitting Phase 05", flush=True)
    url = forest()
    cache = UrlCache(url)
    _, _, cv = encode_sources(restored, cache, c)
    _, dl, dv = encode_sources(restored, cache, d)
    fusion = {}
    for name in PROTOCOL["fusion_variants"]:
        fused = train_fusion(name, cv, cy)
        fused["threshold"] = selection_threshold(dy, fusion_scores(fused, dv))
        fusion[name] = fused
    url_threshold = selection_threshold(dy, dl)
    save(dest / "fusion.json", fusion)
    lock = dict(
        profile=PROFILE,
        protocol=PROTOCOL,
        run=dest.name,
        classes=CLASSES,
        snapshot=PIN,
        selected=restored.name,
        threshold=restored.threshold,
        url_lock=URL_PIN,
        url_comparator_threshold=url_threshold,
        production_eligible=False,
        artifacts=file_pins(dest),
        plan_sha256=digest(dest / "plan.json"),
    )
    save(dest / "lock.json", lock)
    pin = digest(dest / "lock.json")
    start = time.perf_counter()
    analyzer = restore(dest, pin)
    cold = 1000 * (time.perf_counter() - start)
    require(
        all(
            np.allclose(
                fusion_scores(m, dv),
                fusion_scores(analyzer.fusion[k], dv),
                equal_nan=True,
                atol=1e-9,
            )
            for k, m in fusion.items()
        ),
        "Fusion drift",
    )
    all_train_sites, all_train_fps = set(), set()
    for r in train:
        sites, fp = link_keys(r["side"])
        all_train_sites.update(sites)
        all_train_fps.update(fp)
    url_sites, url_fps = source_keys(url.psl)
    # Seal selection and thresholds before loading validation labels or text.
    with (dest / "comparison.opened").open("x") as marker:
        marker.write(pin + "\n")
    print("Models locked. Running sole TREC6 development comparison", flush=True)
    val, val_audit = email_rows("validation", all_side)
    require(
        train_audit["intersection"] + val_audit["intersection"] == EXPECTED["complete"],
        "Complete feature intersection discrepancy",
    )
    val_sites, val_fps = set(), set()
    for r in val:
        sites, fp = link_keys(r["side"])
        val_sites.update(sites)
        val_fps.update(fp)
    comparison = evaluation(
        val, restored, fusion, url, url_threshold, (all_train_sites, all_train_fps), url_sites
    )
    sample = subsets(val, PROTOCOL["seed"], PROTOCOL["benchmark_messages"])
    warm = latency(sample, lambda r: analyzer.evidence(r["text"], r["side"]))
    warm.update(
        text_chars=[
            min(map(lambda r: len(r["text"]), sample)),
            max(map(lambda r: len(r["text"]), sample)),
        ],
        with_accepted_links=sum(bool(r["side"]["links"]["accepted"]) for r in sample),
    )
    require(base == baseline(), "Original artifacts changed during run")
    require(
        digest(dest / "lock.json") == pin and file_pins(dest) == lock["artifacts"],
        "Experimental artifact changed",
    )
    comparison.update(
        profile=PROFILE,
        target=CLASSES,
        cohort="TREC6 validation",
        lock_sha256=pin,
        train_audit=train_audit,
        validation_audit=val_audit,
        selected=restored.name,
        benchmarks=dict(
            warm=warm,
            cold_load_ms=cold,
            peak_working_set_bytes=getattr(psutil.Process().memory_info(), "peak_wset", None),
            whole_run_seconds=time.perf_counter() - started,
        ),
        stored_sidecar_overlap=dict(
            email_fingerprints=len(all_train_fps & val_fps),
            email_sites=len(all_train_sites & val_sites),
            url_training_sites=len((all_train_sites | val_sites) & url_sites),
            url_training_fingerprints=len((all_train_fps | val_fps) & url_fps),
        ),
    )
    save(dest / "comparison.json", comparison)
    print(
        json.dumps(
            {
                k: comparison[k]
                for k in ("profile", "lock_sha256", "benchmarks", "stored_sidecar_overlap")
            }
        ),
        flush=True,
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("run", "eml", "report"))
    parser.add_argument("--profile", choices=(PROFILE,), required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--digest")
    parser.add_argument("--eml", type=Path)
    options = parser.parse_args()
    try:
        require(re.fullmatch(r"[a-z][a-z0-9-]{0,39}", options.run), "Invalid run ID")
        folder = RUNS / options.run
        with threadpool_limits(limits=PROTOCOL["threads"]):
            if options.action == "run":
                run_experiment(folder)
            elif options.action == "report":
                report = json.loads((folder / "comparison.json").read_bytes())
                keep = (
                    "profile",
                    "cohort",
                    "selected",
                    "all",
                    "linked_matched",
                    "benchmarks",
                    "lock_sha256",
                )
                print(json.dumps({k: report[k] for k in keep}, indent=2))
            else:
                require(
                    options.digest
                    and options.eml
                    and options.eml.suffix.lower() == ".eml"
                    and not options.eml.is_symlink()
                    and options.eml.is_file(),
                    "Expected a trusted lock digest and a local EML file",
                )
                analyzer = restore(folder, options.digest)
                with options.eml.open("rb") as f:
                    raw = f.read(1_048_577)
                print(json.dumps(analyzer.eml(raw), indent=2, allow_nan=False))
    except (OSError, ValueError, KeyError, TypeError, ArithmeticError) as error:
        # All own require() messages are fixed. Unexpected I/O/library detail is private.
        print(f"Experimental action stopped ({type(error).__name__}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
