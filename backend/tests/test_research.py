"""No network or downloaded datasets are needed to run these synthetic fixtures."""

import csv
import json
from dataclasses import replace

import pytest

from app.features import VERSION, Message, extract, standardize
from research.grouping import (
    Groups,
    Record,
    Suffixes,
    allocate,
    audit,
    mail_keys,
    sketch,
    template,
)
from research.pipeline import build, fit_train, mail_row, records, resolve, url_row
from research.sources import verify


def sample(n, label="reported_benign", source="trec5", content=None, keys=()):
    return Record(n, label, source, 2001, content or str(n), keys, n)


def test_source_specific_labels_and_missing_headers(tmp_path):
    path = tmp_path / "suffixes.dat"
    path.write_text("invalid\n")
    source = {
        "date": "2001-01-01",
        "subject": "hello",
        "body": "some sample text here",
        "label": "0.0",
        "source": "trec5",
        "sender": "ignored",
        "url_count": "150",
    }
    email, fields, _ = mail_row(3, source)
    link, url_fields = url_row(4, {"URL": "https://a.invalid/", "label": "0"}, Suffixes(path))
    assert email.label == "reported_benign" and link.label == "phishing_url"
    assert fields["received_count"] is None and fields["link_count"] is None
    for feature in fields, url_fields:
        assert set(feature).isdisjoint(
            {"row", "label", "source", "date", "sender", "URL", "url_count"}
        )
    with pytest.raises(ValueError, match="unknown_label"):
        mail_row(5, {**source, "label": "spam"})
    with pytest.raises(ValueError, match="outside_time_window"):
        mail_row(6, {**source, "date": "2007-01-01"})


def test_group_closure_with_near_template_and_thread():
    rows = [
        sample(1, keys=("body:a",)),
        sample(2, keys=("body:a", "thread:b")),
        sample(3, keys=("thread:b",)),
        sample(4),
    ]
    groups = Groups()
    groups.add(rows[0])
    groups.add(rows[1])
    groups.add(rows[2], tuple(range(12)))
    groups.add(rows[3], tuple([22, 23, 24, *range(3, 12)]))
    assert len({groups.root(r.group) for r in rows}) == 1
    assert groups.links["near"] == 1
    assert template("Receipt #123") == template("Receipt #678")
    assert mail_keys("re: receipt for the project", "body") == mail_keys(
        "receipt for the project", "body"
    )
    assert sketch("short") is None
    text = " ".join(f"token{chr(97 + i % 26)}" for i in range(80))
    assert sketch(text) is not None


def test_conflicts_duplicate_and_source_purge():
    rows = [
        sample(1, content="same"),
        sample(2, "reported_phishing", content="same"),
        sample(3, content="unique"),
        sample(4, content="unique"),
        sample(5, keys=("body:common",)),
        sample(6, source="trec7", keys=("body:common",)),
    ]
    groups = Groups()
    for r in rows:
        groups.add(r)
    rejected = {}
    kept, conflicts = resolve(rows, groups, True, rejected)
    assert conflicts == 1 and [r.number for r in kept] == [3, 6]
    assert rejected == {
        1: "label_conflict",
        2: "label_conflict",
        4: "duplicate",
        5: "source_bridge",
    }


def test_stratification_deterministic_and_audit_fails_closed():
    rows = [sample(i, str(i % 2), keys=(f"site:{i // 2}",)) for i in range(200)]
    for r in rows:
        r.group = r.number // 2
    assignment = allocate(rows)
    assert assignment == allocate(list(reversed(rows)))
    assert list(assignment.values()).count("train") == 70
    assert audit(rows, assignment)["cross_split_keys"] == 0
    other = next(r for r in rows if assignment[r.group] != assignment[0])
    with pytest.raises(ValueError, match="leakage"):
        audit([rows[0], replace(other, keys=rows[0].keys)], assignment)
    with pytest.raises(ValueError, match="Duplicate"):
        audit([rows[0], rows[0]], assignment)


def test_url_families(tmp_path):
    p = tmp_path / "psl"
    p.write_text("co.uk\n*.ck\n!www.ck\nblogspot.com\n")
    s = Suffixes(p)
    assert s.site("a.b.example.co.uk") == "example.co.uk"
    assert s.site("a.www.ck") == "www.ck"
    assert s.site("www.a.b.ck") == "a.b.ck"
    assert s.site("a.b.blogspot.com") == "b.blogspot.com"
    a, b = [
        url_row(i, {"URL": f"https://{host}/this/is/a/long/shared/path/{i}", "label": "1"}, s)[0]
        for i, host in enumerate(["one.invalid", "two.invalid"])
    ]
    assert a.keys[0] != b.keys[0] and a.keys[1] == b.keys[1]


def test_train_statistics_and_shared_transform(tmp_path):
    train = tmp_path / "train.features.jsonl"
    train.write_text('{"features":{"words":2,"missing":null}}\n{"features":{"words":4}}\n')
    test = tmp_path / "test.features.jsonl"
    test.write_text('{"features":{"words":9999}}')
    with pytest.raises(ValueError, match="training"):
        fit_train(test)
    moments = fit_train(train)
    assert moments == {"words": {"mean": 3.0, "count": 2, "scale": 1.0}}
    msg = extract(Message(None, "one two three four"))
    assert standardize(msg, moments, VERSION)["words"] == 1.0
    assert standardize(msg, moments, VERSION)["link_count"] is None
    with pytest.raises(ValueError, match="schema"):
        standardize(msg, moments, "0.0")


def test_snapshot_and_schema_integrity(tmp_path):
    p = tmp_path / "input"
    p.write_text("label,label\n0,1\n")
    with pytest.raises(ValueError, match="snapshot"):
        verify("meajor.csv", p)
    with pytest.raises(ValueError, match="schema"):
        list(records(p, {"label"}))
    p.write_text("label,URL\n0\n")
    with pytest.raises(ValueError, match="Malformed"):
        list(records(p, {"label", "URL"}))


def test_email_build_is_reproducible_and_holdout_isolated(tmp_path):
    (tmp_path / "suffixes.dat").write_text("invalid\n")
    p = tmp_path / "meajor.csv"
    with p.open("w", newline="") as fp:
        writer = csv.writer(fp)
        writer.writerow(["subject", "body", "date", "source", "label"])
        for i, word in enumerate(["spring", "summer", "autumn", "winter", "morning", "evening"]):
            writer.writerow(
                [
                    "Note",
                    word + " notes to review",
                    "2007-01-01" if i >= 4 else "2001-01-01",
                    "trec" + str(i // 2 + 5),
                    f"{i % 2}.0",
                ]
            )
    a, b = tmp_path / "a", tmp_path / "b"
    assert build("meajor", a, tmp_path) == build("meajor", b, tmp_path)
    assert {x.name: x.read_bytes() for x in a.iterdir()} == {
        x.name: x.read_bytes() for x in b.iterdir()
    }
    assert all(
        set(json.loads(s)) == {"features", "id"}
        for s in (a / "test.features.jsonl").read_text().splitlines()
    )
    p.write_text(p.read_text().replace("evening", "late evening"))
    build("meajor", tmp_path / "c", tmp_path)
    assert (a / "preprocessing.json").read_bytes() == (
        tmp_path / "c" / "preprocessing.json"
    ).read_bytes()
