import json
from collections import OrderedDict
from dataclasses import asdict
from time import perf_counter

import numpy as np
import sklearn
from app.features import VERSION, extract, parse_message
from metadata import VERSION as META_VERSION
from metadata import observations
from model import CLASSES as URL_CLASSES
from model import load as load_forest
from research.sources import digest
from scipy.special import expit
from signals import SCHEMA as URL_SCHEMA
from signals import lexical
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from verify_data import require

from content_model import CONFIG, Model, fit_vectors, matrix, prepared, vectorizer
from evaluation import choose_threshold

from .data import CLASSES, PROFILE, PROTOCOL, text_cues

URL_PIN = "56f61b32baaf30dac2bb4dacb1c85dd49b273b4a85e058293fc4a7dde46c20f0"
URL_BUNDLE = "6d9813b210540d5babad99aefe873901cf42cd98fcf2fece975b51658812d0e8"
CAP = PROTOCOL["links_per_email"]
CACHE_LIMIT = 60000
BASE = ("content_score",)
LINK = (
    "url_max",
    "url_mean",
    "url_available",
    "url_accepted",
    "url_unique",
    "url_rejected",
    "url_partial",
    "url_absent",
)
META = ("attachment_count", "attachment_known")
FEATURES = {
    "content_url": BASE + LINK,
    "content_metadata": BASE + META,
    "combined": BASE + LINK + META,
}


def logistic():
    return LogisticRegression(
        alpha=1 / CONFIG["C"], random_state=PROTOCOL["seed"], max_iter=CONFIG["iterations"]
    )


def forest():
    model, lock = load_forest("phi-v1", URL_PIN)
    require(
        URL_CLASSES == ["BENIGN", "PHISHING"]
        and model.data["classes"] == URL_CLASSES
        and lock["bundle_sha256"] == URL_BUNDLE
        and model.data["name"] == "forest",
        "Wrong URL model or score polarity",
    )
    return model


def models_for(rows, folds, version):
    """Fit and transform the sparse word vocabulary once."""
    fit_text = [rows[i]["text"] for i in folds["A"]]
    vectors = fit_vectors(fit_text, ["word"], CONFIG)
    x = matrix(vectors, fit_text)
    y = np.array([rows[i]["y"] for i in folds["A"]])
    mask = x.getnnz(axis=1) > 0
    cal = matrix(vectors, [rows[i]["text"] for i in folds["B"]])
    cy = np.array([rows[i]["y"] for i in folds["B"]])
    cm = cal.getnnz(axis=1) > 0
    require(set(y[mask]) == set(cy[cm]) == {0, 1}, "Missing recognized fit/calibration classes")
    candidates = {
        "nb": MultinomialNB(alpha=CONFIG["alpha"]),
        "lr": logistic(),
        "svm": LinearSVC(
            C=CONFIG["C"], max_iter=CONFIG["iterations"], random_state=PROTOCOL["seed"]
        ),
    }
    for name, candidate in candidates.items():
        started = perf_counter()
        candidate.fit(x[mask], y[mask])
        require(list(candidate.classes_) == [0, 1], "Unexpected fitted class order")
        if name == "nb":
            weights = candidate.feature_log_prob_[1] - candidate.feature_log_prob_[0]
            bias = float(np.diff(candidate.class_log_prior_)[0])
            expected = candidate.predict_log_proba(x[:16])
            ref = expected[:, 1] - expected[:, 0]
        else:
            weights = candidate.coef_[0].astype(float)
            bias = float(candidate.intercept_[0])
            ref = candidate.decision_function(x[:16])
        require(np.allclose(x[:16] @ weights + bias, ref, atol=1e-5), "Content export drift")
        margin = cal @ weights + bias
        sig = logistic().fit(margin[cm, None], cy[cm])
        model = Model(
            name,
            version,
            vectors,
            weights,
            bias,
            (float(sig.coef_[0, 0]), float(sig.intercept_[0])),
            0.5,
            CONFIG["max_chars"],
        )
        yield (
            name,
            model,
            dict(
                fit_seconds=perf_counter() - started,
                vocabulary=len(vectors[0].vocabulary_),
                fit_unscorable=int(sum(~mask)),
                calibration_unscorable=int(sum(~cm)),
                native="decision_margin" if name == "svm" else "log_odds",
            ),
        )


def content_scores(model, rows):
    result = np.full(len(rows), np.nan)
    for start in range(0, len(rows), 256):
        batch = rows[start : start + 256]
        scores, _, known = model.scores([r["text"] for r in batch])
        result[start : start + len(batch)] = np.where(known, scores, np.nan)
    return result


def content_payload(model):
    v = model.vectors[0]
    return dict(
        profile=PROFILE,
        format="weak-content-1",
        release="experimental-only",
        classes=CLASSES,
        schema=VERSION,
        sklearn=sklearn.__version__,
        name=model.name,
        version=model.version,
        limit=model.limit,
        bias=model.bias,
        weights=model.weights.tolist(),
        sigmoid=model.sigmoid,
        threshold=model.threshold,
        idf=v.idf_.tolist(),
        vocabulary=v.vocabulary_,
    )


def checked(path, pin, limit=32_000_000):
    with path.open("rb") as handle:
        blob = handle.read(limit + 1)
    import hashlib

    require(len(blob) <= limit and hashlib.sha256(blob).hexdigest() == pin, "Untrusted artifact")
    return json.loads(blob)


def load_content(path, pin):
    p = checked(path, pin)
    require(
        p["profile"] == PROFILE
        and p["format"] == "weak-content-1"
        and p["release"] == "experimental-only"
        and tuple(p["classes"]) == CLASSES
        and p["schema"] == VERSION
        and p["sklearn"] == sklearn.__version__
        and p["name"] in PROTOCOL["content_candidates"]
        and p["limit"] == CONFIG["max_chars"],
        "Incompatible experiment",
    )
    vocab = p["vocabulary"]
    n = len(vocab)
    weights = np.asarray(p["weights"], dtype=float)
    idf = np.asarray(p["idf"], dtype=np.float32)
    require(
        0 < n <= CONFIG["word_limit"]
        and sorted(vocab.values()) == list(range(n))
        and weights.shape == idf.shape == (n,)
        and np.isfinite(weights).all()
        and np.isfinite(idf).all()
        and np.all(idf > 0)
        and len(p["sigmoid"]) == 2
        and np.isfinite([*p["sigmoid"], p["bias"], p["threshold"]]).all()
        and 0 <= p["threshold"] <= 1,
        "Invalid content artifact",
    )
    v = vectorizer("word", vocab)
    v.idf_ = idf
    return Model(
        p["name"],
        p["version"],
        [v],
        weights,
        p["bias"],
        tuple(p["sigmoid"]),
        p["threshold"],
        p["limit"],
    )


class UrlCache:
    def __init__(self, predictor):
        self.predictor = predictor
        self.values = OrderedDict()

    def key(self, o):
        # The conservative fingerprint can group slightly different lexical encodings.
        return URL_SCHEMA, URL_BUNDLE, o["fingerprint"], tuple(o["vector"])

    def store(self, key, score):
        self.values[key] = float(score)
        if len(self.values) > CACHE_LIMIT:
            self.values.popitem(last=False)

    def prefill(self, inputs):
        pending = {}
        for link in inputs:
            for o in bounded(link):
                key = self.key(o)
                if key not in self.values:
                    pending[key] = o["vector"]
                if len(pending) >= 1024:
                    self.flush(pending)
        self.flush(pending)

    def flush(self, pending):
        if pending:
            for key, p in zip(
                pending,
                self.predictor.probabilities(np.asarray(list(pending.values()), dtype=np.float32)),
                strict=True,
            ):
                self.store(key, p)
            pending.clear()

    def score(self, link):
        items = bounded(link)
        missing = {self.key(o): o["vector"] for o in items if self.key(o) not in self.values}
        self.flush(missing)
        probabilities = []
        for o in items:
            key = self.key(o)
            probabilities.append(self.values[key])
            self.values.move_to_end(key)
        return dict(
            status=link["status"],
            max=max(probabilities, default=None),
            mean=float(np.mean(probabilities)) if probabilities else None,
            accepted=link["accepted"],
            rejected=link["rejected"],
            unique=link["unique"],
            evaluated=len(items),
            truncated=link["unique"] - len(items),
            omitted_occurrences=link["truncated"],
            coverage=len(items) / link["unique"] if link["unique"] else None,
            parser_failures=link["parser_failures"],
        )


def bounded(link):
    seen, items = set(), []
    for occurrence in link["occurrences"]:
        fingerprint = occurrence["fingerprint"]
        if fingerprint not in seen:
            seen.add(fingerprint)
            items.append(occurrence)
            if len(items) == CAP:
                break
    return items


def eml_links(values, psl):
    occurrences, rejected = [], 0
    for position, value in enumerate(values or (), 1):
        try:
            vector, fp, site = lexical(value, psl)
            occurrences.append(dict(vector=vector, fingerprint=fp, site=site, position=position))
        except ValueError:
            rejected += 1
    status = (
        "unavailable"
        if values is None
        else "accepted"
        if occurrences
        else "invalid_only"
        if rejected
        else "absent"
    )
    return dict(
        status=status,
        occurrences=occurrences,
        accepted=len(occurrences),
        rejected=rejected,
        unique=len({o["fingerprint"] for o in occurrences}),
        truncated=0,
        parser_failures=0,
    )


def numerics(score, links, metadata):
    attach = metadata["attachment"]["count"]
    return dict(
        content_score=score,
        url_max=0 if links["max"] is None else links["max"],
        url_mean=0 if links["mean"] is None else links["mean"],
        url_available=links["max"] is not None,
        url_accepted=np.log1p(links["accepted"]),
        url_unique=np.log1p(links["unique"]),
        url_rejected=np.log1p(links["rejected"]),
        url_partial=bool(
            links["rejected"]
            or links["truncated"]
            or links["omitted_occurrences"]
            or links["parser_failures"]
            or links["status"] == "unavailable"
        ),
        url_absent=links["status"] == "absent",
        attachment_count=np.log1p(attach or 0),
        attachment_known=attach is not None,
        sender_proxy_available=metadata["sender_domain_proxy"] == "usable",
    )


def frame(items, names):
    return np.asarray([[r[name] for name in names] for r in items], dtype=float)


def selection_threshold(y, scores):
    valid = np.isfinite(scores)
    return choose_threshold(y[valid], scores[valid])


def train_fusion(name, c, targets):
    features = FEATURES[name]
    x = frame(c, features)
    valid = np.isfinite(x[:, 0])
    require(set(targets[valid]) == {0, 1}, "Missing eligible fusion classes")
    scaler = StandardScaler().fit(x[valid])
    fit = logistic().fit(scaler.transform(x[valid]), targets[valid])
    require(list(fit.classes_) == [0, 1], "Fusion class polarity")
    return dict(
        features=list(features),
        mean=scaler.mean_.tolist(),
        scale=scaler.scale_.tolist(),
        weights=fit.coef_[0].tolist(),
        intercept=float(fit.intercept_[0]),
        threshold=None,
    )


def contributions(fusion, values):
    x = frame(values, fusion["features"])
    return ((x - fusion["mean"]) / fusion["scale"]) * fusion["weights"]


def fusion_scores(fusion, values):
    return expit(contributions(fusion, values).sum(axis=1) + fusion["intercept"])


def explain_fusion(fusion, values):
    signed = contributions(fusion, [values])[0]
    intercept = fusion["intercept"]
    decision = float(signed.sum() + intercept)
    top = np.argsort(-np.abs(signed), kind="stable")[:5]
    return dict(
        unit="publisher_target_log_odds",
        intercept=intercept,
        raw_decision=decision,
        top=[dict(feature=fusion["features"][i], contribution=float(signed[i])) for i in top],
        remaining_contribution=float(signed.sum() - signed[top].sum()),
    )


def explain_content(model, text):
    x = matrix(model.vectors, [text])
    if not x.nnz:
        return None
    signed = x.data * model.weights[x.indices]
    head = signed[np.argsort(-np.abs(signed), kind="stable")[:5]]
    return dict(
        unit="decision_margin" if model.name == "svm" else "native_log_odds",
        intercept=model.bias,
        raw_decision=float(signed.sum() + model.bias),
        top_anonymized_contributions=head.tolist(),
        remaining_contribution=float(signed.sum() - head.sum()),
        sigmoid=model.sigmoid,
    )


class Analyzer:
    def __init__(self, model, fusion, url, version):
        self.content = model
        self.fusion = fusion
        self.urls = UrlCache(url)
        self.version = version

    def evidence(self, text, side, rules=None, missing_reason=None):
        result = dict(
            profile=PROFILE,
            production_eligible=False,
            run=self.version,
            target=list(CLASSES),
            state="INSUFFICIENT_EVIDENCE",
            content=dict(
                score=None,
                threshold=self.content.threshold,
                model=self.content.name,
                version=self.content.version,
                schema=VERSION,
                kind="sigmoid_publisher_target",
                reason=missing_reason or "no_recognized_text",
            ),
            url=None,
            metadata=None,
            fusion=None,
        )
        scores, _, known = self.content.scores([text])
        score = float(scores[0]) if known[0] else float("nan")
        if known[0]:
            result["content"].update(
                score=score, reason=None, explanation=explain_content(self.content, text)
            )
        try:
            urls = self.urls.score(side["links"])
        except (ValueError, ArithmeticError):
            result.update(
                state="REVIEW_REQUIRED",
                url=dict(status="scoring_failure", model="phi-v1", schema=URL_SCHEMA),
            )
            return result
        result["url"] = dict(
            urls, model="phi-v1", schema=URL_SCHEMA, score_target="PhiUSIIL publisher phishing URL"
        )
        result["metadata"] = dict(
            sender_domain_proxy=side["sender_domain_proxy"],
            attachment=side["attachment"],
            observations=rules,
            transport_verified=False,
            rules_version=META_VERSION,
        )
        if not known[0]:
            return result
        fusion = self.fusion.get("combined")
        if fusion is None:
            result["state"] = "REVIEW_REQUIRED"
            return result
        values = numerics(score, urls, side)
        explanation = explain_fusion(fusion, values)
        probability = float(expit(explanation["raw_decision"]))
        flag = probability >= fusion["threshold"]
        mixed = flag != (score >= self.content.threshold)
        if mixed or values["url_partial"] or urls["status"] in ("invalid_only", "placeholder"):
            result.update(state="REVIEW_REQUIRED", decision_reason="conflict_or_partial_links")
        else:
            result["state"] = "RESEARCH_FLAG" if flag else "BELOW_RESEARCH_THRESHOLD"
        result["fusion"] = dict(
            score=probability,
            threshold=fusion["threshold"],
            explanation=explanation,
            model="combined",
        )
        return result

    def eml(self, raw):
        unknown = dict(
            links=eml_links(None, self.urls.predictor.psl),
            sender_domain_proxy="missing",
            attachment=dict(count=None, status="unavailable"),
        )
        try:
            msg = parse_message(raw)
            urls, rules = observations(raw, self.urls.predictor.psl)
            findings = {r.rule_id: r for r in rules}
            side = dict(
                links=eml_links(urls, self.urls.predictor.psl),
                # Corpus proxy availability and From syntax are not equivalent.
                sender_domain_proxy="unavailable_csv_proxy",
                attachment=dict(count=findings["attachment_present"].count, status="observed_mime"),
            )
        except (ValueError, TypeError, IndexError, AttributeError, RecursionError):
            return self.evidence("", unknown, missing_reason="invalid_or_oversize_eml")
        try:
            content = extract(msg)
        except ValueError:
            text, reason = "", "empty_or_unusable_text"
        else:
            flags = text_cues(content)
            text = "" if flags else prepared(content, self.content.limit)
            reason = "filter_or_corpus_cue" if flags else None
        return self.evidence(text, side, [asdict(r) for r in rules], reason)


def restore(run, pin):
    lock = checked(run / "lock.json", pin, 2_000_000)
    require(
        lock["profile"] == PROFILE
        and lock["run"] == run.name
        and lock["protocol"] == PROTOCOL
        and lock["url_lock"] == URL_PIN
        and lock["production_eligible"] is False,
        "Invalid experimental lock",
    )
    content = load_content(run / "content.json", lock["artifacts"]["content.json"])
    require(
        content.version == run.name
        and content.name == lock["selected"]
        and content.threshold == lock["threshold"],
        "Experimental content mismatch",
    )
    fusion = checked(run / "fusion.json", lock["artifacts"]["fusion.json"])
    require(set(fusion) == set(FEATURES), "Missing fusion model")
    for name, m in fusion.items():
        size = len(FEATURES[name])
        shape = [np.asarray(m[k], dtype=float) for k in ("weights", "mean", "scale")]
        require(
            tuple(m["features"]) == FEATURES[name]
            and all(x.shape == (size,) and np.isfinite(x).all() for x in shape)
            and np.all(shape[-1] > 0)
            and np.isfinite(m["intercept"])
            and 0 <= m["threshold"] <= 1,
            "Invalid fusion parameter",
        )
    return Analyzer(content, fusion, forest(), run.name)


def file_pins(run):
    return {name: digest(run / name) for name in ("content.json", "fusion.json")}
