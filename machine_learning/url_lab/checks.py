"""No external inputs or network. All messages and URL values are synthetic."""

import json
import socket
from dataclasses import astuple
from email.message import EmailMessage

import numpy as np
import pytest
from app.features import VERSION, parse_url
from benchmark import PIN
from research.grouping import Suffixes

from audit import ownership, partition, target
from metadata import observations
from model import CANDIDATES, CFG, CLASSES, ORDER, SCHEMA, Predictor, fit, load
from signals import fingerprint, lexical
from study import indices, save


@pytest.fixture
def psl(tmp_path):
    path = tmp_path / "suffix"
    path.write_text("com\norg\nco.uk\nexample.invalid\n*.ck\n!www.ck\n")
    return Suffixes(path)


@pytest.fixture
def predictor(psl):
    return Predictor(
        dict(
            name="logistic",
            version="unit",
            schema=SCHEMA,
            classes=CLASSES,
            threshold=0.5,
            weights=[0] * len(ORDER),
            bias=0,
            mean=[0] * len(ORDER),
            scale=[1] * len(ORDER),
            sigmoid=[1, 0],
            features=ORDER,
        ),
        psl,
    )


@pytest.mark.parametrize(
    "url",
    [
        "",
        None,
        "/login",
        "ftp://example.org",
        "https://localhost",
        "https://bad..example.org",
        "https://example.org:99999",
        "https://example.org:",
        "https://example.org:0",
        "http://co.uk",
        "https://[::1]extra",
        "https://example.org/" + "a" * 8192,
    ],
)
def test_unscored(predictor, url):
    answer = predictor.url(url)
    assert answer["score"] is None and answer["verdict"] is None and answer["reason"]


def test_parity(psl):
    url = "https://user:pass@a.b.münich.example.org:8443/a%2Fb?x=1&y=2"
    vector, _, _ = lexical(url, psl)
    assert vector[:11] == astuple(parse_url(url)[1])
    values = dict(zip(ORDER, vector, strict=True))
    assert values["query_fields"] == 2 and values["escapes"] == 1 and values["path_length"] == 6
    assert values["unusual_port"] and values["unicode"] and values["punycode"]
    assert values["subdomain_depth"] == 3 and values["userinfo"]
    assert lexical("https://[2001:db8::1]/", psl)[0][9]
    assert lexical("https://192.0.2.1/", psl)[0][9]


def test_fingerprint():
    a = fingerprint("https://EXAMPLE.org:443/a%2Fb?v=1")
    assert a == fingerprint("HTTPS://example.org/a%2Fb?v=1")
    assert a != fingerprint("https://example.org/a/b?v=1")
    assert a != fingerprint("https://example.org/a%2Fb?v=2")


def test_groups_and_labels():
    assert target("phishing_url") == 1 and target("legitimate_url") == 0
    for label in ("ambiguous", "reported_phishing", "spam", "malware", "synthetic", None):
        assert target(label) is None
    with pytest.raises(ValueError, match="overlap"):
        ownership({"key": "train"}, "key", "test")
    part = partition(
        [
            ([1], 0, 1, "a", "a"),
            ([1], 1, 1, "a", "a"),
            ([1], 1, 2, "b", "b"),
            ([1], 0, 3, "c", "c"),
            ([1], 0, 3, "c", "c"),
            (None, 1, 4, "d", "d"),
        ]
    )
    assert part.y.tolist() == [1, 0] and sum(part.exclusions["ambiguous"].values()) == 2
    assert (
        part.exclusions["duplicate"]["0"] == part.exclusions["invalid_or_unregistrable"]["1"] == 1
    )


def test_offline_and_threshold(monkeypatch, predictor, capsys, caplog):
    def forbidden(*a, **k):
        pytest.fail("Network activity")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    arg = "https://u:secret@example.org/a?q=secret"
    result = predictor.batch([arg, "invalid"])
    assert result[0]["score"] == 0.5 and result[0]["verdict"] == "PHISHING"
    predictor.data["threshold"] = 0.51
    assert predictor.url(arg)["verdict"] == "BENIGN"
    assert predictor.email(b"Subject: hi\n\n" + arg.encode())["status"] == "no_detected_url_risks"
    out = capsys.readouterr()
    assert "secret" not in json.dumps(result) + out.out + out.err + caplog.text
    with pytest.raises(ValueError):
        predictor.batch([arg] * 257)


@pytest.mark.parametrize("name", CANDIDATES)
def test_fit_reload(name, psl, tmp_path, monkeypatch):
    x = np.random.default_rng(4).random((400, len(ORDER)), dtype=np.float32)
    y = np.arange(400) % 2
    groups = np.arange(400) // 2
    base, cal = indices(y, groups)
    assert set(groups[base]).isdisjoint(groups[cal])
    model, expected = fit(name, x, y, base, cal, "unit", psl)
    folder = tmp_path / "unit"
    folder.mkdir()
    bundle = folder / "bundle.json"
    sha = save(bundle, model.data)
    lock = dict(
        run="unit",
        snapshot=PIN,
        contract=VERSION,
        schema=SCHEMA,
        order=ORDER,
        config=CFG,
        selected=name,
        sigmoid=model.data["sigmoid"],
        threshold=0.5,
        bundle_sha256=sha,
    )
    digest = save(folder / "lock.json", lock)
    monkeypatch.setattr("model.suffixes", lambda: psl)
    restored, _ = load("unit", digest, tmp_path)
    np.testing.assert_allclose(restored.probabilities(x[cal]), expected, atol=1e-6, rtol=0)
    np.testing.assert_allclose(restored.probabilities(x[cal[:1]]), expected[:1], atol=1e-6)
    with pytest.raises(ValueError):
        load("unit", "0" * 64, tmp_path)
    bundle.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="Untrusted"):
        load("unit", digest, tmp_path)
    with pytest.raises(ValueError, match="Incompatible"):
        Predictor(dict(model.data, schema="old"), psl)


def findings(raw, psl):
    return {f.rule_id: f for f in observations(raw, psl)[1]}


def test_headers(psl):
    result = findings(
        b"From: test@a.example.org\r\nReply-To: r@b.example.org\r\n"
        b"Return-Path: <t@example.com>\r\nReceived: hop\r\nReceived: hop2\r\n"
        b"Authentication-Results: fake; spf=pass; dkim=fail; dmarc=pass; arc=none\r\n"
        b"\r\nhi",
        psl,
    )
    assert result["reply_host_difference"].status == "match"
    assert result["reply_site_difference"].status == "no_match"
    assert result["return_site_difference"].status == "match"
    assert result["received_present"].count == 2
    assert result["reported_spf"].reason == "reported_pass"
    assert result["reported_dkim"].reason == "reported_fail"
    assert all(
        v.trust == "untrusted_report" and v.provenance and v.version for v in result.values()
    )


def test_missing_and_malformed(psl):
    assert findings(b"Subject: empty\n\nhi", psl)["from_single"].status == "missing"
    for sender in (b"bad", b"a@example.com,b@example.org", b"a@example.com\nFrom: b@example.org"):
        assert findings(b"From: " + sender + b"\n\nhi", psl)["from_single"].status == "invalid"


def test_forwarding(psl):
    raw = b"From: a@example.com\nReply-To: list@example.org\nList-Id: group\nReturn-Path: <>\n\nhi"
    result = findings(raw, psl)
    assert result["reply_site_difference"].reason == "list_or_forwarding_possible"
    assert result["return_site_difference"].status == "not_applicable"


def test_attachments(predictor):
    mail = EmailMessage()
    mail.set_content("ordinary text")
    mail.add_attachment(b"https://example.org/", maintype="text", subtype="plain", filename="a.txt")
    result = predictor.email(mail.as_bytes())
    assert result["status"] == "no_links" and result["metadata_model"] is None
    assert next(f["count"] for f in result["metadata"] if f["rule_id"] == "attachment_present") == 1
    assert predictor.email(b"Subject: x\n\n" + b"a" * 130000)["status"] == "extraction_failure"


def test_link_accounting(predictor):
    raw = (
        b"Subject: sample\n\nhttps://example.org/a https://EXAMPLE.org:443/a "
        b"https://example.com/b http://example.org:99999/ https://example.org/c"
    )
    r = predictor.email(raw, 3)
    assert r["status"] == "partial_analysis"
    assert r["counts"] == dict(total=5, unique=4, analysed=2, flagged=2, skipped=1, truncated=1)
    assert r["links"][0]["occurrences"] == 2 and "example" not in json.dumps(r)
    html = b'Content-Type: text/html\n\n<a href="https://example.org">one</a>'
    assert predictor.email(html)["status"] == "flagged_links"
