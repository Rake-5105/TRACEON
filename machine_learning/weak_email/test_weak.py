import hashlib
import json
import socket

import numpy as np
import pytest
from research.grouping import Suffixes

from benchmark import reviewed
from content_model import Model, fit_vectors
from content_model import load as verified_load

from .data import CLASSES, PROFILE, WEAK, assign, email_rows, exposure
from .engine import (
    Analyzer,
    UrlCache,
    content_payload,
    eml_links,
    explain_fusion,
    fusion_scores,
    load_content,
    numerics,
    train_fusion,
)
from .run import main, outcome


class LocalForest:
    def __init__(self, psl):
        self.psl = psl
        self.queries = 0

    def probabilities(self, vectors):
        self.queries += len(vectors)
        return np.repeat(0.7, len(vectors))


@pytest.fixture
def url(tmp_path):
    path = tmp_path / "suffix.dat"
    path.write_text("org\ncom\n", encoding="utf8")
    return LocalForest(Suffixes(path))


def content():
    model = Model(
        "lr",
        "unit-v1",
        fit_vectors(["normal meeting", "fake account"], ["word"], {"word_limit": 20}),
        np.ones(6),
        -0.5,
        (0.8, 0.2),
        0.5,
        4096,
    )
    model.weights = np.ones(len(model.vectors[0].vocabulary_))
    return model


def test_profile_and_polarity():
    assert CLASSES == ("REPORTED_BENIGN", "REPORTED_POSITIVE")
    assert WEAK == {"reported_benign": 0, "reported_phishing": 1}
    with pytest.raises(ValueError):
        email_rows("test", {})


def test_explicit_profile_required(monkeypatch):
    monkeypatch.setattr("sys.argv", ["weak", "run", "--run", "fixture"])
    with pytest.raises(SystemExit) as err:
        main()
    assert err.value.code == 2


def test_groups_and_fingerprints_reproducible():
    rows = [
        dict(group=i // 2, y=i % 2, side={"links": {"occurrences": [{"fingerprint": str(i // 4)}]}})
        for i in range(120)
    ]
    folds, count, largest = assign(rows)
    assert (folds, count, largest) == assign(rows)
    assert count == 30 and largest == 4
    observed = {}
    for name, indices in folds.items():
        assert {rows[i]["y"] for i in indices} == {0, 1}
        for i in indices:
            assert observed.setdefault(i // 4, name) == name
    assert sum(map(len, folds.values())) == len(rows)


def test_dedup_and_offline(url, monkeypatch):
    def fail(*_):
        pytest.fail("network access in offline scoring")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(socket.socket, "connect", fail)
    raw = ["https://www.example.org/a", "https://www.example.org/a", "/relative"]
    link = eml_links(raw, url.psl)
    cached = UrlCache(url)
    stats = cached.score(link)
    assert (stats["accepted"], stats["unique"], stats["evaluated"], stats["rejected"]) == (
        2,
        1,
        1,
        1,
    )
    assert stats["max"] == stats["mean"] == 0.7
    cached.score(link)
    assert url.queries == 1


@pytest.mark.parametrize(
    ("raw", "state"), [(None, "unavailable"), ([], "absent"), (["bad"], "invalid_only")]
)
def test_missing_url_is_distinct(raw, state, url):
    side = {"attachment": {"count": None}, "sender_domain_proxy": "missing"}
    score = UrlCache(url).score(eml_links(raw, url.psl))
    values = numerics(0.5, score, side)
    assert score["status"] == state and score["max"] is None
    assert not values["url_available"] and not values["attachment_known"]
    assert values["url_absent"] == (state == "absent")


def test_mixed_sites_and_repeat(url):
    side = dict(links=eml_links(["https://example.org/", "https://elsewhere.org/deep"], url.psl))
    first = side["links"]["occurrences"][0]
    result = exposure({"side": side}, {first["site"]}, {first["fingerprint"]}, set())
    assert result["site_type"] == "mixed" and result["path"] == "deep_present"
    assert result["repeated_email_url"] and not result["clean"]


def test_explanation_reconstructs(url):
    side = {"attachment": {"count": 0}, "sender_domain_proxy": "missing"}
    links = UrlCache(url).score(eml_links([], url.psl))
    values = [numerics(p, links, side) for p in [0.1, 0.2, 0.7, 0.9]]
    fitted = train_fusion("combined", values, np.array([0, 0, 1, 1]))
    output = explain_fusion(fitted, values[0])
    total = sum(t["contribution"] for t in output["top"]) + output["remaining_contribution"]
    assert output["intercept"] + total == pytest.approx(output["raw_decision"], rel=1e-12)
    assert 1 / (1 + np.exp(-output["raw_decision"])) == pytest.approx(
        fusion_scores(fitted, values)[0]
    )


def test_artifact_hash_and_verified_boundary(tmp_path, monkeypatch):
    model = content()
    raw = json.dumps(content_payload(model)).encode()
    path = tmp_path / "bundle.json"
    path.write_bytes(raw)
    pin = hashlib.sha256(raw).hexdigest()
    loaded = load_content(path, pin)
    assert np.allclose(loaded.scores(["normal meeting"])[0], model.scores(["normal meeting"])[0])
    with pytest.raises(ValueError):
        load_content(path, "0" * 64)
    with pytest.raises(ValueError):
        verified_load(path, pin)
    monkeypatch.setattr("benchmark.REVIEW_SHA256", {})
    with pytest.raises(ValueError, match="approved independent"):
        reviewed("train")


def test_eml_experimental_redaction_and_unscorable(url):
    analyzer = Analyzer(content(), {}, url, "unit-v1")
    raw = (
        b"From: Analyst <analyst@example.org>\r\nSubject: Normal meeting\r\n\r\n"
        b"Normal meeting https://example.org/a?token=fixture-secret\r\n"
    )
    result = analyzer.eml(raw)
    assert result["profile"] == PROFILE and not result["production_eligible"]
    assert result["state"] == "REVIEW_REQUIRED" and len(result["metadata"]["observations"]) == 11
    text = json.dumps(result)
    assert (
        "fixture-secret" not in text and "example.org" not in text and "Normal meeting" not in text
    )
    assert analyzer.eml(b"Subject: \r\n\r\n")["state"] == "INSUFFICIENT_EVIDENCE"
    assert analyzer.eml(b"x" * 1_048_577)["state"] == "INSUFFICIENT_EVIDENCE"


def test_false_alert_denominator():
    result = outcome(np.array([0, 0, 1, 1]), np.array([np.nan, 0.9, 0.8, 0.1]), 0.5)
    assert (result["FP"], result["TP"], result["FN"]) == (1, 1, 1)
    assert result["flags_per_1000_all_reported_benign"] == 500
    assert result["coverage"] == 0.75 and result["abstention"] == 0.25
