"""All ML tests are synthetic and offline."""

import hashlib
import json
import socket
from dataclasses import replace

import numpy as np
import pytest
from app.features import MAX_TEXT, Message, extract, parse_message

from benchmark import check_membership, reviewed, target, verify_manifest
from cli import render
from content_model import CONFIG, RAW, SCORE, fit, load, prepared
from evaluation import choose_threshold, metrics, select
from experiment import compare, disjoint, evaluate_once, membership, subdivide, train_run, trusted
from fixtures import DEMOS, examples


@pytest.fixture
def model():
    return fit("lr", *subdivide(examples()["train"], CONFIG), CONFIG, "demo")[0]


def test_dispositions():
    assert target("BENIGN") == 0 and target("PHISHING") == 1
    for name in [
        "reported_phishing",
        "reported_benign",
        "SPAM",
        "SYNTHETIC",
        "CONFLICT",
        "OTHER",
        "UNKNOWN",
        None,
    ]:
        assert target(name) is None


def test_no_adjudication(monkeypatch):
    monkeypatch.setattr("benchmark.REVIEW_SHA256", {})
    with pytest.raises(ValueError, match="PARTIAL"):
        reviewed("train")


def test_manifest_tamper(tmp_path):
    (tmp_path / "manifest.json").write_text("{}")
    with pytest.raises(ValueError, match="Manifest"):
        verify_manifest(tmp_path)


def test_overlay_scoped_to_requested_split(tmp_path, monkeypatch):
    data = {"a": "BENIGN", "b": "PHISHING", "c": "PHISHING", "d": "SPAM"}
    raw = json.dumps(data).encode()
    path = tmp_path / "train.json"
    path.write_bytes(raw)
    pins = dict.fromkeys(["train", "validation", "test"], hashlib.sha256(raw).hexdigest())
    monkeypatch.setattr("benchmark.REVIEW_SHA256", pins)
    monkeypatch.setattr("benchmark.REVIEW", tmp_path)

    def read(folder, split):
        assert split == "train"
        for i, uid in enumerate("abcde"):
            text = "x-spam-status: yes" if uid == "c" else "hello"
            yield {"id": uid, "group": i}, extract(Message(None, text)), "reported_benign"

    monkeypatch.setattr("benchmark.read_split", read)
    assert [(r.uid, r.y) for r in reviewed("train")] == [("a", 0), ("b", 1)]
    path.write_bytes(b"{}")
    with pytest.raises(ValueError, match="Untrusted"):
        reviewed("train")


def test_membership():
    items = [
        dict(id=i, split=part, source=f"trec{i + 5}", group=i)
        for i, part in enumerate(["train", "validation", "test"])
    ]
    assert sum(check_membership(items).values()) == 3
    with pytest.raises(ValueError, match="Group"):
        check_membership([*items[:2], dict(items[2], group=0)])
    with pytest.raises(ValueError, match="Duplicate"):
        check_membership([*items, items[0]])


@pytest.mark.parametrize("field", ["uid", "content", "group"])
def test_leakage(field):
    data = examples()
    val = data["validation"]
    val[0] = replace(val[0], **{field: getattr(data["train"][0], field)})
    with pytest.raises(ValueError):
        disjoint(data["train"], val)


def test_empty_one_class():
    for rows in ([], examples()["train"][::2]):
        with pytest.raises(ValueError, match="one-class"):
            disjoint(rows)
    with pytest.raises(ValueError, match="both"):
        choose_threshold(np.array([1, 1]), np.array([1.0, 0.5]))


def test_group_holdback():
    a, b = subdivide(examples()["train"], CONFIG)
    assert {r.group for r in a}.isdisjoint(r.group for r in b)
    assert {r.y for r in a} == {r.y for r in b} == {0, 1}
    assert [membership(a), membership(b)] == [
        membership(rows) for rows in subdivide(examples()["train"], CONFIG)
    ]


def test_validation_only():
    data = examples()
    data["validation"][0] = replace(
        data["validation"][0], content=extract(Message(None, "meeting sentinelxyz"))
    )
    cfg = dict(CONFIG, candidates=["lr_char"], samples=2)
    winner, *_ = compare(data["train"], data["validation"], cfg, "demo")
    for vector in winner.vectors:
        assert "sentinelxyz" not in vector.vocabulary_
        assert "xyz" not in vector.vocabulary_
    with pytest.raises(ValueError, match="validation"):
        select([dict(split="test")])


@pytest.mark.parametrize("name", CONFIG["candidates"])
def test_reproduce_and_reload(tmp_path, name):
    train, cal = subdivide(examples()["train"], CONFIG)
    a, b = [fit(name, train, cal, CONFIG, "demo")[0] for _ in range(2)]
    path = tmp_path / "test.json"
    c = load(path, a.save(path))
    texts = [r.content.text for r in examples()["validation"]]
    scores, kind, mask = a.scores(texts)
    assert kind == SCORE and mask.any() and ((scores >= 0) & (scores <= 1)).all()
    for m in [b, c]:
        np.testing.assert_allclose(scores, m.scores(texts)[0], atol=1e-7, rtol=0)
    a.sigmoid = None
    assert a.predict(Message("", "lunch"))["score_type"] == RAW


def test_threshold_mapping(model):
    message = Message(None, "meeting lunch password")
    value = model.predict(message)["score"]
    model.threshold = value
    assert model.predict(message)["label"] == "PHISHING"
    model.threshold = value + 0.01
    assert model.predict(message)["label"] == "BENIGN"
    y = np.array([1, 0, 0, 1])
    assert choose_threshold(y, np.array([0.9, 0.8, 0.7, 0.6])) == 0.9


def test_trust_before_loading(tmp_path, model):
    path = tmp_path / "bundle"
    sha = model.save(path)
    data = json.loads(path.read_bytes())
    path.write_bytes(b"invalid")
    with pytest.raises(ValueError, match="Untrusted"):
        load(path, sha)
    path.write_text(json.dumps(dict(data, schema="other")))
    with pytest.raises(ValueError, match="Incompatible"):
        load(path, hashlib.sha256(path.read_bytes()).hexdigest())


def test_normalize_boundary_and_html(model):
    raw = b"Subject: Team\r\nContent-Type: text/html\r\n\r\n<b>Lunch</b>"
    decoded = Message("Ｔｅａｍ", "Lu\u200bnch")
    assert prepared(extract(parse_message(raw)), 4096) == prepared(extract(decoded), 4096)
    assert model.predict(raw) == model.predict(decoded)
    assert model.predict(raw)["score"] is not None
    for msg in [Message("Lunch", ""), Message(None, "Lunch"), Message("", "lunch " * 20000)]:
        assert model.predict(msg)["status"] == "scored"


def test_review(model):
    for msg in [DEMOS[2], Message("", "unseenzzz"), Message(None, "a" * (MAX_TEXT + 1)), b""]:
        result = model.predict(msg)
        assert result["review"] and result["score"] is None and result["reason"]
        assert result["label"] is None


def test_denominators():
    values = metrics(
        examples()["validation"][:4],
        np.array([0.1, 0.2, 0.7, 0.8]),
        SCORE,
        np.array([False, False, True, True]),
        0.5,
    )
    assert values["coverage"] == 0.5 and values["review"] == [1, 1]
    assert values["TP"] == values["FP"] == 1 and values["detection_all_phishing"] == 0.5
    assert values["false_alerts_per_1000_all_benign"] == 500
    assert sum(b[0] for b in values["reliability"]) == 2


def test_end_to_end(tmp_path, monkeypatch, capsys, caplog):
    def forbidden(*args, **kwargs):
        pytest.fail("Network attempted")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    parts = examples()
    folder = tmp_path / "demo"
    sha = train_run(folder, parts["train"], lambda: parts["validation"], True)
    with pytest.raises(ValueError, match="Untrusted"):
        trusted(folder, "0" * 64)
    lock, model = trusted(folder, sha)
    assert lock["release"] == "fixture-only"
    model.predict(Message("", "SENSITIVE_CANARY"))
    result = evaluate_once(folder, sha, lambda: parts["test"], True)
    assert result["model"] == lock["selected"]
    render(folder, sha)
    assert (folder / "evaluated.html").is_file()
    with pytest.raises(FileExistsError):
        evaluate_once(folder, sha, lambda: pytest.fail("reopen"), True)
    with pytest.raises(FileExistsError):
        train_run(folder, [], lambda: [], True)
    captured = capsys.readouterr()
    assert "SENSITIVE_CANARY" not in captured.out + captured.err + caplog.text
