"""Offline sparse text classification. Only numeric parameters and vocabularies persist."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import sklearn
from app.features import VERSION, Content, Message, extract, parse_message
from scipy.sparse import hstack
from scipy.special import expit
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.svm import LinearSVC
from verify_data import require

from benchmark import CLASSES

CONFIG = json.loads(Path(__file__).with_name("protocol.json").read_bytes())
SCORE = "calibrated_probability"
RAW = "decision_margin"


def prepared(content: Content, limit):
    # Phase 02 stores the normalized subject followed by a single space and body.
    # Reserve some room for the body of messages with unusually long subjects.
    n = content.subject_length or 0
    subject = content.text[:n][: limit // 2]
    body = content.text[n:].lstrip()
    return f"{subject} {body}".strip()[:limit].replace("[redacted]", " ").strip()


def vectorizer(kind, vocabulary=None):
    return TfidfVectorizer(
        analyzer=kind,
        ngram_range=(1, 2) if kind == "word" else (3, 5),
        lowercase=False,
        dtype=np.float32,
        vocabulary=vocabulary,
    )


def fit_vectors(texts, kinds, cfg):
    vectors = []
    for kind in kinds:
        # Bound the dictionary even while fitting. First-seen order after seeded shuffle.
        analyze = vectorizer(kind).build_analyzer()
        vocab = {}
        cap = cfg[kind + "_limit"]
        require(1 <= cap <= 100_000, "Invalid vocabulary budget")
        for text in texts:
            for term in analyze(text):
                vocab.setdefault(term, len(vocab))
                if len(vocab) == cap:
                    break
            if len(vocab) == cap:
                break
        require(bool(vocab), "No recognized training features")
        vectors.append(vectorizer(kind, vocab).fit(texts))
    return vectors


def matrix(vectors, texts):
    return hstack([v.transform(texts) for v in vectors], format="csr")


@dataclass
class Model:
    name: str
    version: str
    vectors: list
    weights: np.ndarray
    bias: float
    sigmoid: tuple[float, float] | None
    threshold: float
    limit: int

    def scores(self, texts):
        x = matrix(self.vectors, texts)
        margins = x @ self.weights + self.bias
        if self.sigmoid is None:
            return margins, RAW, x.getnnz(axis=1) > 0
        a, b = self.sigmoid
        return expit(a * margins + b), SCORE, x.getnnz(axis=1) > 0

    def predict(self, message: Message | bytes):
        result = dict(
            label=None,
            status="insufficient_evidence",
            review=True,
            score=None,
            score_type=SCORE if self.sigmoid is not None else RAW,
            threshold=self.threshold,
            model_version=self.version,
            reason=None,
        )
        try:
            msg = parse_message(message) if isinstance(message, bytes) else message
            content = extract(msg)
        except ValueError as error:
            return dict(result, reason="empty" if str(error) == "empty" else "invalid_or_oversize")
        scores, _, known = self.scores([prepared(content, self.limit)])
        if not known[0]:
            return dict(result, reason="no_recognised_features")
        value = float(scores[0])
        return dict(
            result,
            status="scored",
            review=False,
            score=value,
            label=CLASSES[int(value >= self.threshold)],
        )

    def save(self, path):
        payload = dict(
            schema=VERSION,
            sklearn=sklearn.__version__,
            classes=CLASSES,
            format=CONFIG["version"],
            version=self.version,
            name=self.name,
            weights=self.weights.tolist(),
            bias=self.bias,
            sigmoid=self.sigmoid,
            threshold=self.threshold,
            limit=self.limit,
            vectors=[
                dict(kind=v.analyzer, vocabulary=v.vocabulary_, idf=v.idf_.tolist())
                for v in self.vectors
            ],
        )
        raw = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode()
        with path.open("xb") as f:
            f.write(raw)
        return hashlib.sha256(raw).hexdigest()


def load(path, trusted_sha256):
    """The caller supplies a digest from an independently trusted run record."""
    with path.open("rb") as f:
        raw = f.read(32_000_001)
    require(
        len(raw) <= 32_000_000 and hashlib.sha256(raw).hexdigest() == trusted_sha256,
        "Untrusted bundle",
    )
    data = json.loads(raw)
    require(
        data["schema"] == VERSION
        and data["format"] == CONFIG["version"]
        and data["sklearn"] == sklearn.__version__
        and tuple(data["classes"]) == CLASSES,
        "Incompatible schema or runtime",
    )
    require(
        data["name"] in CONFIG["candidates"] and 0 < data["limit"] <= 16384,
        "Invalid model configuration",
    )
    kinds = ["word", "char"] if data["name"] == "lr_char" else ["word"]
    vectors = []
    size = 0
    for kind, item in zip(kinds, data["vectors"], strict=True):
        vocab = item["vocabulary"]
        require(
            item["kind"] == kind
            and 0 < len(vocab) <= 100_000
            and sorted(vocab.values()) == list(range(len(vocab))),
            "Invalid vocabulary",
        )
        v = vectorizer(kind, vocab)
        idf = np.asarray(item["idf"], dtype=np.float32)
        require(
            idf.shape == (len(vocab),) and np.isfinite(idf).all() and min(idf) > 0,
            "Invalid inverse document frequencies",
        )
        v.idf_ = idf
        vectors.append(v)
        size += len(vocab)
    weights = np.asarray(data["weights"], dtype=float)
    sigmoid = data["sigmoid"]
    require(
        weights.shape == (size,)
        and np.isfinite(weights).all()
        and np.isfinite([data["bias"], data["threshold"]]).all(),
        "Invalid coefficients",
    )
    if sigmoid is not None:
        require(
            len(sigmoid) == 2 and np.isfinite(sigmoid).all() and 0 <= data["threshold"] <= 1,
            "Invalid calibration",
        )
    return Model(
        data["name"],
        data["version"],
        vectors,
        weights,
        data["bias"],
        sigmoid,
        data["threshold"],
        data["limit"],
    )


def fit(name, rows, calibration, cfg, version):
    texts = [prepared(r.content, cfg["max_chars"]) for r in rows]
    y = np.array([r.y for r in rows])
    kinds = ["word", "char"] if name == "lr_char" else ["word"]
    vectors = fit_vectors(texts, kinds, cfg)
    x = matrix(vectors, texts)
    mask = x.getnnz(axis=1) > 0
    require(set(y[mask]) == {0, 1}, "Insufficient recognized training classes")
    kwargs = dict(random_state=cfg["seed"], max_iter=cfg["iterations"])
    regularization = 1.0 / cfg["C"]
    classifier = {
        "nb": MultinomialNB(alpha=cfg["alpha"]),
        "svm": LinearSVC(C=cfg["C"], **kwargs),
        "lr": LogisticRegression(alpha=regularization, **kwargs),
        "lr_char": LogisticRegression(alpha=regularization, **kwargs),
    }[name]
    classifier.fit(x[mask], y[mask])
    require(list(classifier.classes_) == [0, 1], "Unexpected class order")
    if name == "nb":
        weights = classifier.feature_log_prob_[1] - classifier.feature_log_prob_[0]
        bias = float(np.diff(classifier.class_log_prior_)[0])
        expected = classifier.predict_log_proba(x[:32])
        reference = expected[:, 1] - expected[:, 0]
    else:
        weights = classifier.coef_[0].astype(float)
        bias = float(classifier.intercept_[0])
        reference = classifier.decision_function(x[:32])
    require(np.allclose(x[:32] @ weights + bias, reference, atol=1e-5), "Export parity failed")
    model = Model(name, version, vectors, weights, bias, None, 0.0, cfg["max_chars"])
    margins, _, seen = model.scores([prepared(r.content, model.limit) for r in calibration])
    labels = np.array([r.y for r in calibration])[seen]
    reason = None
    if set(labels) != {0, 1}:
        reason = "Training calibration subset lacks two recognized classes"
    else:
        sigmoid = LogisticRegression(alpha=regularization, **kwargs).fit(
            margins[seen, None], labels
        )
        model.sigmoid = (float(sigmoid.coef_[0, 0]), float(sigmoid.intercept_[0]))
    return model, dict(
        fit_unrecognized=int(sum(~mask)),
        calibration_unrecognized=int(sum(~seen)),
        calibration_blocker=reason,
        vocabulary=[len(v.vocabulary_) for v in vectors],
    )
