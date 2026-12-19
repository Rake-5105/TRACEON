"""Data-only export and offline inference. No deserialization of Python objects."""

import base64
import hashlib
import json
from collections import OrderedDict
from dataclasses import asdict
from itertools import islice
from pathlib import Path

import numpy as np
from app.features import VERSION
from benchmark import PIN, PROJECT
from scipy.special import expit, logit
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from verify_data import require

from metadata import observations
from signals import BATCH_LIMIT, ORDER, SCHEMA, fingerprint, lexical, suffixes

HERE = Path(__file__).resolve().parent
MODELS = PROJECT / "models" / "url"
CFG = json.loads((HERE / "protocol.json").read_bytes())
CLASSES = ["BENIGN", "PHISHING"]
CANDIDATES = ("logistic", "forest", "xgboost")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def log_odds(p):
    return logit(np.clip(np.asarray(p, dtype=float), 1e-6, 1 - 1e-6))


def forest_data(estimator):
    trees = []
    for tree in estimator.estimators_:
        t = tree.tree_
        p = t.value[:, 0, 1] / t.value[:, 0, :].sum(axis=1)
        trees.append(
            [a.tolist() for a in (t.children_left, t.children_right, t.feature, t.threshold, p)]
        )
    return trees


def fit(name, x, y, base, calibration, version, psl):
    seed, jobs = CFG["seed"], CFG["threads"]
    require(set(y[base]) == set(y[calibration]) == {0, 1}, "Insufficient classes")
    params = CFG[name]
    payload = dict(
        name=name, version=version, schema=SCHEMA, classes=CLASSES, features=ORDER, threshold=0.5
    )
    if name == "logistic":
        scaler = StandardScaler().fit(x[base].astype(float))
        x = scaler.transform(x.astype(float))
        estimator = LogisticRegression(random_state=seed, **params).fit(x[base], y[base])
        payload.update(
            mean=scaler.mean_.tolist(),
            scale=scaler.scale_.tolist(),
            weights=estimator.coef_[0].tolist(),
            bias=float(estimator.intercept_[0]),
        )
    elif name == "forest":
        estimator = RandomForestClassifier(random_state=seed, n_jobs=jobs, **params)
        estimator.fit(x[base], y[base])
        payload["trees"] = forest_data(estimator)
    else:
        from xgboost import XGBClassifier

        estimator = XGBClassifier(random_state=seed, n_jobs=jobs, **params)
        estimator.fit(x[base], y[base])
        raw = estimator.get_booster().save_raw(raw_format="ubj")
        payload["ubj"] = base64.b64encode(raw).decode("ascii")
    require(list(estimator.classes_) == [0, 1], "Wrong positive class")
    scores = log_odds(estimator.predict_proba(x[calibration])[:, 1])
    sigmoid = LogisticRegression(max_iter=1000).fit(scores[:, None], y[calibration])
    payload["sigmoid"] = [float(sigmoid.coef_[0, 0]), float(sigmoid.intercept_[0])]
    return Predictor(payload, psl), sigmoid.predict_proba(scores[:, None])[:, 1]


class Predictor:
    def __init__(self, payload, psl):
        require(
            payload["schema"] == SCHEMA
            and payload["features"] == ORDER
            and payload["classes"] == CLASSES
            and payload["name"] in CANDIDATES
            and 0 <= payload["threshold"] <= 1,
            "Incompatible URL bundle",
        )
        self.data = payload
        self.psl = psl
        if payload["name"] == "xgboost":
            from xgboost import Booster

            self.booster = Booster(params={"nthread": CFG["threads"], "device": "cpu"})
            self.booster.load_model(bytearray(base64.b64decode(payload["ubj"], validate=True)))
            self.booster.set_param({"nthread": CFG["threads"], "device": "cpu"})
        if payload["name"] == "forest":
            self.trees = [[np.asarray(a) for a in tree] for tree in payload["trees"]]

    def forest(self, x):
        total = np.zeros(len(x))
        for left, right, feature, threshold, p in self.trees:
            if len(x) == 1:
                i = 0
                for _ in range(CFG["forest"]["max_depth"]):
                    if left[i] < 0:
                        break
                    i = left[i] if float(x[0, feature[i]]) <= threshold[i] else right[i]
                total[0] += p[i]
            else:
                index = np.zeros(len(x), dtype=int)
                for _ in range(CFG["forest"]["max_depth"]):
                    active = np.flatnonzero(left[index] >= 0)
                    if not len(active):
                        break
                    i = index[active]
                    index[active] = np.where(
                        x[active, feature[i]] <= threshold[i], left[i], right[i]
                    )
                total += p[index]
        return total / len(self.trees)

    def probabilities(self, x):
        d = self.data
        if d["name"] == "logistic":
            p = expit(((x - d["mean"]) / d["scale"]) @ d["weights"] + d["bias"])
        elif d["name"] == "forest":
            p = self.forest(x)
        else:
            p = self.booster.inplace_predict(np.ascontiguousarray(x))
        a, b = d["sigmoid"]
        scores = expit(a * log_odds(p) + b)
        require(np.isfinite(scores).all(), "Nonfinite scores")
        return scores

    def url(self, value):
        d = self.data
        result = dict(
            model_version=d["version"],
            threshold=d["threshold"],
            score_type="calibrated_probability",
            score=None,
            verdict=None,
            reason=None,
        )
        try:
            vector, _, _ = lexical(value, self.psl)
        except ValueError as exc:
            return dict(result, reason=str(exc))
        score = float(self.probabilities(np.asarray([vector], dtype=np.float32))[0])
        return dict(result, score=score, verdict=CLASSES[int(score >= d["threshold"])])

    def batch(self, values):
        if isinstance(values, (str, bytes)):
            raise ValueError("Expected URL sequence")
        limited = list(islice(values, BATCH_LIMIT + 1))
        require(len(limited) <= BATCH_LIMIT, "Batch limit")
        return [dict(self.url(value), id=f"u{i}") for i, value in enumerate(limited, 1)]

    def email(self, raw, limit=64):
        require(1 <= limit <= BATCH_LIMIT, "Link limit")
        try:
            links, findings = observations(raw, self.psl)
        except (ValueError, IndexError, TypeError, AttributeError, RecursionError):
            return dict(
                status="extraction_failure",
                counts=None,
                links=[],
                metadata=None,
                metadata_model=None,
            )
        groups = OrderedDict()
        for link in links:
            fp = fingerprint(link)
            if fp not in groups:
                groups[fp] = [link, 0]
            groups[fp][1] += 1
        results = [
            dict(self.url(v), id=f"u{i}", occurrences=n)
            for i, (v, n) in enumerate(islice(groups.values(), limit), 1)
        ]
        analysed = sum(r["score"] is not None for r in results)
        flagged = sum(r["verdict"] == "PHISHING" for r in results)
        counts = dict(
            total=len(links),
            unique=len(groups),
            analysed=analysed,
            flagged=flagged,
            skipped=len(results) - analysed,
            truncated=len(groups) - len(results),
        )
        if not links:
            status = "no_links"
        elif analysed < len(groups):
            status = "partial_analysis"
        else:
            status = "flagged_links" if flagged else "no_detected_url_risks"
        return dict(
            status=status,
            counts=counts,
            links=results,
            metadata=[asdict(f) for f in findings],
            metadata_model=None,
        )


def checked(path, expected, limit):
    with path.open("rb") as f:
        raw = f.read(limit + 1)
    require(len(raw) <= limit and sha(raw) == expected, "Untrusted artifact")
    return json.loads(raw)


def load(run, expected, root=MODELS):
    import re

    require(re.fullmatch("[a-z][a-z0-9_-]{0,39}", run) is not None, "Invalid run ID")
    folder = root / run
    lock = checked(folder / "lock.json", expected, 2_000_000)
    require(
        lock["snapshot"] == PIN
        and lock["contract"] == VERSION
        and lock["schema"] == SCHEMA
        and lock["config"] == CFG
        and lock["order"] == ORDER
        and lock["run"] == run,
        "Incompatible experiment",
    )
    payload = checked(folder / "bundle.json", lock["bundle_sha256"], 32_000_000)
    require(
        payload["version"] == run
        and payload["name"] == lock["selected"]
        and payload["threshold"] == lock["threshold"]
        and payload["sigmoid"] == lock["sigmoid"],
        "Wrong model",
    )
    return Predictor(payload, suffixes()), lock
