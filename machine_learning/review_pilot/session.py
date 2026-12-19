import json
import re
import sqlite3
import sys
import unicodedata
from collections import Counter
from contextlib import closing

from app.features import ADDRESS, _Visible, parse_url
from research.sources import digest, verify

from benchmark import FOLDER, PATTERNS, PIN

from .recovery import (
    MASK_VERSION,
    MEMBERS,
    RAW_EMAIL,
    SCHEMA,
    index_members,
    joined_rows,
    matched_hash,
    require,
)

DECISIONS = {
    "PHISHING": ("impersonation", "deceptive_solicitation"),
    "BENIGN": ("legitimate_context",),
    "SPAM_OTHER": ("unsolicited_promotion", "generic_spam"),
    "MALICIOUS_OTHER": ("other_threat",),
    "UNKNOWN": ("redaction", "insufficient_context", "language", "contradiction"),
    "EXCLUDE": ("corrupt", "duplicate", "synthetic", "direct_leak"),
}
CODES = {
    "p": "PHISHING",
    "b": "BENIGN",
    "s": "SPAM_OTHER",
    "m": "MALICIOUS_OTHER",
    "u": "UNKNOWN",
    "x": "EXCLUDE",
}
URLISH = re.compile(r"(?i)(?:[a-z][\w+.-]{1,16}://|(?<!:)//|www\.)[^\s<>\"']+")
HOSTISH = re.compile(r"(?i)\b((?:[\w-]+\.)+(?:[a-z]{2,63}|[0-9]{1,3}))\b[^\s<>\"']*")
TOKENS = re.compile(
    r"(?i)\b(?:bearer\s+\S+|(?:token|password|secret|api[_ -]?key|otp)\s*[:=]\s*\S+)"
    r"|[?#][^\s<>\"']+|\b[A-Za-z0-9_+/=-]{24,}\b|\b\d{6,}\b"
)
PREFIX = re.compile(
    r"(?i)^\s*(?:\[{1,3}|[*# !]+)?(?:spam|phishing|junk|ham|benign)"
    r"\b(?:[\]*#! ]*[:=-]+\s*|[\]*#!]+\s*|$)"
)
WARNING = re.compile(
    r"(?i)^\s*(?:\[|\*+)?\s*(?:external (?:mail|email)|suspected spam|"
    r"warning.{0,20}phishing)\b"
)


def safe_text(text, limit):
    text = unicodedata.normalize("NFKC", text)
    text = "".join(
        "\n" if c in "\r\n" else " " if c == "\t" else c
        for c in text
        if c in "\r\n\t" or not unicodedata.category(c).startswith("C")
    )
    parser = _Visible()
    parser.feed(text)
    parser.close()
    text = "".join(parser.text)
    text = "".join(c for c in text if c == "\n" or not unicodedata.category(c).startswith("C"))
    lines = []
    for line in text.splitlines():
        if WARNING.search(line) or any(
            PATTERNS[name].search(line.casefold())
            for name in ("filter", "label", "folder_or_source")
        ):
            lines.append("[verdict or source cue hidden]")
            continue
        line = PREFIX.sub("", line)
        lines.append(line)
    text = URLISH.sub("[link hidden]", "\n".join(lines))
    text = ADDRESS.sub("[address hidden]", text)
    text = HOSTISH.sub(lambda m: m[1].replace(".", "[.]"), text)
    text = TOKENS.sub("[token hidden]", text)
    return text[:limit] + ("\n[display truncated]" if len(text) > limit else "")


def display(review_id, row):
    hints = []
    for raw in row["urls"].splitlines()[:64]:
        try:
            host, _ = parse_url(raw.strip())
        except ValueError:
            continue
        hint = host.replace(".", "[.]").replace(":", "[:]")
        if hint not in hints:
            hints.append(hint)
        if len(hints) == 5:
            break
    return (
        f"\nReview {review_id}\n"
        f"Subject\n{safe_text(row['subject'], 1000) or '[empty]'}\n"
        f"Body\n{safe_text(row['body'], 12000) or '[empty]'}\n"
        f"Link host hints (up to five)\n{', '.join(hints) or '[none available]'}\n"
    )


def load_batch(run):
    require(run.is_dir() and not run.is_symlink() and not run.is_junction(), "Invalid pilot run")
    path = run / "selection.json"
    manifest = json.loads(path.read_bytes())
    require(
        manifest["schema"] == SCHEMA
        and manifest["snapshot"] == PIN
        and manifest["display"] == MASK_VERSION,
        "Pilot version mismatch",
    )
    entries = manifest["entries"]
    matched_hash(FOLDER / "manifest.json", PIN)
    base = json.loads((FOLDER / "manifest.json").read_bytes())
    require(
        manifest["membership_sha256"] == base["outputs"]["meajor/membership.jsonl"]
        and manifest["source_sha256"] == base["inputs"]["meajor.csv"],
        "Pilot source reference mismatch",
    )
    matched_hash(MEMBERS, manifest["membership_sha256"])
    members = index_members(MEMBERS)
    for field in ("id", "row", "group", "review_id"):
        require(len({entry[field] for entry in entries}) == len(entries), "Duplicate pilot entry")
    require(0 < len(entries) <= 500 and manifest["selected"] == len(entries), "Bad pilot size")
    for entry in entries:
        frozen = members.get(entry["row"])
        require(
            frozen is not None
            and frozen["split"] == "train"
            and all(entry[k] == frozen[k] for k in ("id", "group"))
            and re.fullmatch(r"[0-9a-f]{32}", entry["review_id"]),
            "Invalid pilot entry",
        )
    return entries, digest(path), {entry["row"]: members[entry["row"]] for entry in entries}


def connect(run, pin, *, create=False):
    path = run / "responses.sqlite3"
    if not create and not path.exists():
        return None
    require(not path.is_symlink(), "Invalid response store")
    db = sqlite3.connect(path if create else path.as_uri() + "?mode=ro", uri=not create)
    try:
        if create:
            with db:
                db.execute("CREATE TABLE IF NOT EXISTS pilot(pin TEXT PRIMARY KEY)")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS reviewer(slot TEXT PRIMARY KEY, "
                    "code TEXT UNIQUE NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE IF NOT EXISTS answer(slot TEXT, id TEXT, "
                    "choice TEXT NOT NULL, reason TEXT NOT NULL, "
                    "at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(slot,id))"
                )
                db.execute(
                    "INSERT INTO pilot SELECT ? WHERE NOT EXISTS (SELECT 1 FROM pilot)", (pin,)
                )
        require(
            db.execute("SELECT pin FROM pilot").fetchall() == [(pin,)],
            "Response store belongs to a different selection",
        )
    except (ValueError, sqlite3.Error):
        db.close()
        raise
    return db


def register(db, slot, code):
    require(
        slot in {"A", "B"} and re.fullmatch(r"[a-z0-9_-]{3,32}", code),
        "Expected a reviewer code, 3–32 lowercase letters, digits, underscores or hyphens",
    )
    with db:
        db.execute("INSERT OR IGNORE INTO reviewer VALUES (?,?)", (slot, code))
        require(
            db.execute("SELECT code FROM reviewer WHERE slot=?", (slot,)).fetchone() == (code,),
            "Reviewer code does not match this slot or is already used",
        )


def save(db, slot, review_id, decision, reason):
    require(reason in DECISIONS.get(decision, ()), "Invalid decision or reason")
    require(
        db.execute("SELECT 1 FROM reviewer WHERE slot=?", (slot,)).fetchone(),
        "Register the reviewer first",
    )
    with db:
        db.execute(
            "INSERT INTO answer(slot,id,choice,reason) VALUES (?,?,?,?)",
            (slot, review_id, decision, reason),
        )


def review(run, slot):
    require(
        sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty(),
        "Open an interactive local terminal without output capture",
    )
    entries, pin, members = load_batch(run)
    verify("meajor.csv", RAW_EMAIL)
    print(f"Reviewer {slot}. Review independently and keep the display private.")
    code = input("Your assigned reviewer code: ").strip().lower()
    require(
        input("Confirm you are this reviewer and haven't seen the other answers [yes]: ")
        .strip()
        .lower()
        == "yes",
        "Independent review was not confirmed",
    )
    by_row = {number: row for number, row, _, _ in joined_rows(RAW_EMAIL, members)}
    with closing(connect(run, pin, create=True)) as db:
        register(db, slot, code)
        completed = {row[0] for row in db.execute("SELECT id FROM answer WHERE slot=?", (slot,))}
        for entry in entries:
            rid = entry["review_id"]
            if rid in completed:
                continue
            print(display(rid, by_row[entry["row"]]))
            while True:
                choice = (
                    input(
                        "p phishing, b benign, s spam, m other malicious, "
                        "u unknown, x exclude, k skip, q quit: "
                    )
                    .strip()
                    .lower()
                )
                if choice == "q":
                    return
                if choice == "k":
                    break
                if choice in CODES:
                    decision = CODES[choice]
                    reasons = DECISIONS[decision]
                    for i, reason in enumerate(reasons, 1):
                        print(f"{i}  {reason}")
                    reason_code = input("Reason number or Enter to reconsider: ").strip()
                    if reason_code in {str(i) for i in range(1, len(reasons) + 1)}:
                        save(db, slot, rid, decision, reasons[int(reason_code) - 1])
                        print("Provisional answer saved.")
                        break
    print("End of pass. Reopen the same session to return to skipped items.")


def summarize(entries, db):
    valid = {item["review_id"] for item in entries}
    passes = {slot: {} for slot in ("A", "B")}
    if db is not None:
        reviewers = dict(db.execute("SELECT slot, code FROM reviewer"))
        require(
            set(reviewers) <= set(passes) and len(set(reviewers.values())) == len(reviewers),
            "Reviewer separation violated",
        )
        for slot, rid, label, reason in db.execute("SELECT slot,id,choice,reason FROM answer"):
            require(
                slot in reviewers and rid in valid and reason in DECISIONS.get(label, ()),
                "Invalid response record",
            )
            passes[slot][rid] = label
    a, b = passes.values()
    pairs = a.keys() & b.keys()
    agree = sum(a[i] == b[i] for i in pairs)
    conflicts = len(pairs) - agree
    return dict(
        batch=len(valid),
        reviewed_any=len(a.keys() | b.keys()),
        coverage={slot: len(answers) for slot, answers in passes.items()},
        labels={slot: dict(Counter(answers.values())) for slot, answers in passes.items()},
        paired=len(pairs),
        agreements=agree,
        conflicts=conflicts,
        agreement_fraction=agree / len(pairs) if pairs else None,
        unresolved=len(valid),
        approved_groups={"BENIGN": 0, "PHISHING": 0},
        status="provisional_only",
    )


def summary(run):
    entries, pin, _ = load_batch(run)
    db = connect(run, pin)
    if db is None:
        return summarize(entries, None)
    with closing(db):
        return summarize(entries, db)
