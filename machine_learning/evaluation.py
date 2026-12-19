"""Selection uses validation only. Metrics on recognized messages include coverage context."""

from time import perf_counter

import numpy as np
from app.features import Message
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    precision_recall_curve,
    roc_auc_score,
)
from verify_data import require

from content_model import SCORE, prepared


def predict_rows(model, rows):
    batches = []
    masks = []
    for start in range(0, len(rows), 256):
        texts = [prepared(r.content, model.limit) for r in rows[start : start + 256]]
        scores, kind, seen = model.scores(texts)
        batches.append(scores)
        masks.append(seen)
    return np.concatenate(batches), kind, np.concatenate(masks)


def choose_threshold(y, scores):
    require(set(y) == {0, 1}, "Validation needs both recognized classes")
    # Consider ties as one block, with score >= threshold.
    order = np.argsort(-scores)
    last = np.r_[np.diff(scores[order]) != 0, True]
    tp = np.cumsum(y[order])[last]
    fp = np.cumsum(1 - y[order])[last]
    f1 = 2 * tp / (sum(y) + tp + fp)
    return float(scores[order][last][np.lexsort((fp, -f1))[0]])


def select(validation):
    require(
        validation and all(v["split"] == "validation" for v in validation),
        "Selection requires validation results only",
    )
    return min(validation, key=lambda v: (-v["average_precision"], v["fpr"], v["warm"]["p95_ms"]))


def point(y, scores, threshold):
    tn, fp, fn, tp = map(int, confusion_matrix(y, scores >= threshold, labels=[0, 1]).ravel())
    fpr = fp / (tn + fp) if tn + fp else None
    return dict(
        threshold=threshold,
        TN=tn,
        FP=fp,
        FN=fn,
        TP=tp,
        fpr=fpr,
        fnr=fn / (tp + fn) if tp + fn else None,
        phishing_f1=2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None,
        false_alerts_per_1000_scored_benign=1000 * fpr if fpr is not None else None,
    )


def metrics(rows, scores, kind, mask, threshold):
    labels = np.array([r.y for r in rows])
    y, s = labels[mask], scores[mask]
    result = point(y, s, threshold)
    tn, fp, fn, tp = (result[k] for k in ("TN", "FP", "FN", "TP"))
    support = np.bincount(labels, minlength=2).tolist()
    review = np.bincount(labels[~mask], minlength=2).tolist()
    both = set(y) == {0, 1}
    result.update(
        support=support,
        review=review,
        score_type=kind,
        coverage=float(mask.mean()),
        detection_all_phishing=tp / support[1] if support[1] else None,
        false_alerts_per_1000_all_benign=1000 * fp / support[0] if support[0] else None,
        accuracy=(tp + tn) / len(y) if len(y) else None,
        roc_auc=float(roc_auc_score(y, s)) if both else None,
        average_precision=float(average_precision_score(y, s)) if both else None,
        undefined_reason="Null ratios lack support or predictions. Ranking requires both classes.",
    )
    f1s = []
    for name, correct, wrong, missed in (("BENIGN", tn, fn, fp), ("PHISHING", tp, fp, fn)):
        denom = 2 * correct + wrong + missed
        f1 = 2 * correct / denom if denom else None
        result[name] = dict(
            support=correct + missed,
            f1=f1,
            precision=correct / (correct + wrong) if correct + wrong else None,
            recall=correct / (correct + missed) if correct + missed else None,
        )
        f1s.append(f1)
    result["macro_f1"] = sum(f1s) / 2 if None not in f1s else None
    if both:
        precision, recall, _ = precision_recall_curve(y, s)
        indices = np.linspace(0, len(recall) - 1, min(101, len(recall)), dtype=int)
        result["pr_recall_precision"] = np.c_[recall[indices], precision[indices]].tolist()
    if kind == SCORE and len(y):
        result["brier"] = float(brier_score_loss(y, s))
        bins = np.minimum((s * 10).astype(int), 9)
        result["reliability"] = [
            [int(sum(bins == i)), float(s[bins == i].mean()), float(y[bins == i].mean())]
            if np.any(bins == i)
            else [0, None, None]
            for i in range(10)
        ]
    errors = {}
    for name, subset in (("FP", (y == 0) & (s >= threshold)), ("FN", (y == 1) & (s < threshold))):
        lengths = np.array([len(r.content.text) for r in rows])[mask][subset]
        errors[name] = np.histogram(lengths, bins=[0, 100, 1000, np.inf])[0].tolist()
    result["error_lengths_under100_under1000_rest"] = errors
    return result


def benchmark(model, rows, cfg):
    messages = []
    for i in np.random.default_rng(cfg["seed"]).permutation(len(rows))[: cfg["samples"]]:
        c = rows[i].content
        n = c.subject_length or 0
        messages.append(Message(c.text[:n], c.text[n:].lstrip()))
    sizes = [len(m.subject) + len(m.body) for m in messages]
    for i in range(cfg["warmup"]):
        model.predict(messages[i % len(messages)])
    timings = []
    for i in range(cfg["samples"]):
        msg = messages[i % len(messages)]
        start = perf_counter()
        model.predict(msg)
        timings.append((perf_counter() - start) * 1000)
    return dict(
        n=len(timings),
        distinct_inputs=len(messages),
        chars=[min(sizes), max(sizes)],
        warmup=cfg["warmup"],
        p50_ms=float(np.percentile(timings, 50)),
        p95_ms=float(np.percentile(timings, 95)),
        per_second=1000 * len(timings) / sum(timings),
    )
