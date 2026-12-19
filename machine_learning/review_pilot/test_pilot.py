import csv
import hashlib
import json
import socket
import sqlite3
from contextlib import closing

import pytest
from app.features import Message, extract
from research.grouping import Suffixes, key

from . import recovery, session
from .cli import main
from .recovery import PilotError


def message(**fields):
    return (
        dict.fromkeys(recovery.FIELDS, "")
        | {
            "subject": "Example notice",
            "body": "Safe fixture.\nSecond line.",
            "source": "trec5",
            "label": "0.0",
        }
        | fields
    )


def member(number, row, group=1, split="train"):
    content = extract(Message(row["subject"], row["body"]))
    return dict(
        row=number,
        id=key(f"meajor:{number}:{key(content.text)}"),
        group=group,
        source=row["source"],
        split=split,
    )


def csv_file(path, rows):
    with path.open("w", encoding="utf8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=sorted(recovery.FIELDS))
        writer.writeheader()
        writer.writerows(rows)
    return path


@pytest.fixture
def psl(tmp_path):
    path = tmp_path / "suffix.dat"
    path.write_text("org\ncom\n", encoding="utf8")
    return Suffixes(path)


def test_multiline_same_row_and_holdout_excluded(tmp_path):
    train = message(urls="https://example.org/\nhttps://example.org/a")
    holdout = message(source="trec7", urls="https://example.org/held-out")
    valid = message(source="trec6", subject="Validation")
    src = csv_file(tmp_path / "data.csv", [train, holdout, valid])
    idx = tmp_path / "membership.jsonl"
    entries = [member(1, train), member(2, holdout, 2, "test"), member(3, valid, 3, "validation")]
    idx.write_text("\n".join(map(json.dumps, entries)), encoding="utf8")
    members = recovery.index_members(idx)
    result = list(recovery.joined_rows(src, members))
    assert [item[0] for item in result] == [1, 3]
    assert result[0][1]["urls"] == train["urls"]
    assert result[0][1]["body"] == train["body"]


def test_bad_hash(tmp_path):
    path = tmp_path / "content"
    path.write_bytes(b"fixture")
    recovery.matched_hash(path, hashlib.sha256(b"fixture").hexdigest())
    with pytest.raises(PilotError, match="digest"):
        recovery.matched_hash(path, "0" * 64)


@pytest.mark.parametrize("change", [{"subject": "different"}, {"source": "trec6"}])
def test_wrong_identity_or_source(change):
    original = message()
    with pytest.raises(PilotError, match="identity"):
        recovery.checked_row(1, original | change, member(1, original))


def test_duplicate_and_missing_join(tmp_path):
    row = message()
    path = tmp_path / "membership.jsonl"
    record = json.dumps(member(1, row))
    path.write_text(f"{record}\n{record}", encoding="utf8")
    with pytest.raises(PilotError, match="Ambiguous"):
        recovery.index_members(path)
    src = csv_file(tmp_path / "data.csv", [row])
    with pytest.raises(PilotError, match="missing"):
        list(recovery.joined_rows(src, {2: member(2, row)}))


@pytest.mark.parametrize(
    ("value", "placeholder", "status"),
    [
        ("", False, "absent"),
        ("", True, "placeholder"),
        ("[URL]", False, "placeholder"),
        ("http://[\nrelative", False, "invalid_only"),
    ],
)
def test_missing_and_malformed_links(value, placeholder, status, psl):
    stats, _, _ = recovery.links(value, placeholder, psl)
    assert stats["status"] == status
    assert stats["accepted"] == 0


def test_link_order_counts_and_bounded_offline(psl, monkeypatch):
    def blocked(*args, **kwargs):
        pytest.fail("unexpected network call")

    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(recovery, "MAX_LINKS", 2)
    links = "https://example.org/a\nrelative\nhttps://example.org/a\nhttps://example.org/b"
    stats, fingerprints, sites = recovery.links(links, False, psl)
    assert (stats["accepted"], stats["rejected"], stats["unique"], stats["truncated"]) == (
        3,
        1,
        2,
        1,
    )
    assert [item["position"] for item in stats["occurrences"]] == [1, 3]
    assert len(fingerprints) == 2 and len(sites) == 1
    assert all(len(item["vector"]) == 16 for item in stats["occurrences"])
    assert "example.org" not in json.dumps(stats)


def test_parser_failure(psl, monkeypatch):
    def fail(*args):
        raise OverflowError

    monkeypatch.setattr(recovery, "lexical", fail)
    stats, _, _ = recovery.links("https://example.org", False, psl)
    assert stats["status"] == "parser_failure"
    assert stats["parser_failures"] == 1 and stats["rejected"] == 0


def test_missing_metadata_vs_zero(psl):
    assert recovery.attachment(message())["count"] is None
    assert recovery.attachment(message(attachment_count="0", has_attachments="0"))["count"] == 0
    assert recovery.attachment(message(attachment_count="1", has_attachments="0"))["status"] == (
        "invalid_or_inconsistent"
    )
    assert recovery.sender_status("", psl) == "missing"
    assert recovery.sender_status("http://example.org", psl) == "invalid"
    assert recovery.sender_status("EXAMPLE.ORG.", psl) == "usable"


def test_selection_reproducible_group_unique_and_balanced():
    candidates = [
        dict(
            id=str(i),
            group=i // 2,
            linked=bool(i % 2),
            label=("reported_benign" if i % 4 < 2 else "reported_phishing"),
        )
        for i in range(40)
    ]
    selected, counts = recovery.select(candidates, 12, 42)
    assert (selected, counts) == recovery.select(list(reversed(candidates)), 12, 42)
    assert len({item["group"] for item in selected}) == len(selected) == 12
    assert sorted(counts.values()) == [3] * 4


def test_blind_terminal_safe_display():
    row = message(
        subject="[SPAM] Review receipt",
        body=(
            "X-Spam-Status: Yes\n<span>Natural text</span><script>unsafe JS</script>\n"
            "\x1b[31m\x07\u202ehttps://user:password@example.org/a?token=fixture-secret\n"
            "user@example.org\nToken=private-token\nexample.org/a?key=hidden"
        ),
        urls="https://user:password@example.org/a?token=fixture-secret",
    )
    shown = session.display("opaque", row)
    assert "Natural text" in shown and "Review receipt" in shown and "example[.]org" in shown
    for term in (
        "SPAM",
        "X-Spam",
        "reported_benign",
        "trec5",
        "fixture-secret",
        "private-token",
        "password",
        "user@",
        "unsafe JS",
        "\x1b",
        "\x07",
        "\u202e",
    ):
        assert term not in shown


def test_sessions_resume_disagreement_and_provisional_barrier(tmp_path):
    before = session.summarize([{"review_id": "opaque"}], None)
    assert before["reviewed_any"] == 0 and before["agreement_fraction"] is None
    with closing(session.connect(tmp_path, "pin", create=True)) as db:
        session.register(db, "A", "fixture-a")
        session.save(db, "A", "opaque", "PHISHING", "impersonation")
        with pytest.raises(PilotError, match="already used"):
            session.register(db, "B", "fixture-a")
    with closing(session.connect(tmp_path, "pin", create=True)) as db:
        session.register(db, "A", "fixture-a")
        assert db.execute("SELECT id FROM answer WHERE slot='B'").fetchone() is None
        session.register(db, "B", "fixture-b")
        session.save(db, "B", "opaque", "UNKNOWN", "redaction")
        with pytest.raises(sqlite3.IntegrityError):
            session.save(db, "A", "opaque", "BENIGN", "legitimate_context")
        with pytest.raises(PilotError, match="Invalid decision"):
            session.save(db, "A", "opaque2", "APPROVED", "legitimate_context")
    with closing(session.connect(tmp_path, "pin")) as db:
        data = session.summarize([{"review_id": "opaque"}], db)
        assert data["conflicts"] == data["unresolved"] == 1
        assert data["approved_groups"] == {"BENIGN": 0, "PHISHING": 0}
    with pytest.raises(PilotError, match="different selection"):
        session.connect(tmp_path, "another-pin")


def test_cli_has_no_promotion(monkeypatch):
    monkeypatch.setattr("sys.argv", ["pilot", "promote"])
    with pytest.raises(SystemExit) as err:
        main()
    assert err.value.code == 2


def test_private_paths_are_git_ignored():
    import subprocess

    paths = [
        "datasets/private/phase045b/pilot-v1/features.jsonl",
        "datasets/private/phase045b/pilot-v1/selection.json",
        "datasets/private/phase045b/pilot-v1/responses.sqlite3",
        "datasets/private/phase045b/discrepancy-fixture.json",
    ]
    checked = subprocess.run(
        ["git", "check-ignore", *paths],
        cwd=recovery.PROJECT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert checked.stdout.splitlines() == paths
    tracked = subprocess.check_output(
        ["git", "ls-files", "--", "datasets/private/"], cwd=recovery.PROJECT
    )
    assert not tracked
