import json
import os
import random
import re
import secrets
import shutil
import tempfile
from collections import Counter
from pathlib import Path

from app.features import VERSION, Message, extract, normalize, parse_url
from research.grouping import key
from research.pipeline import EMAIL_LABELS, FAMILIES, encode, records
from research.sources import RAW, ROOT, digest, verify

from benchmark import FOLDER, PIN, PROJECT, REVIEW_SHA256
from url_lab.signals import ORDER, lexical, registered, suffixes
from url_lab.signals import SCHEMA as URL_SCHEMA

PRIVATE = ROOT / "private" / "phase045b"
RAW_EMAIL = RAW / "meajor.csv"
MEMBERS = FOLDER / "meajor" / "membership.jsonl"
SCHEMA = "paired-email-1.0"
MASK_VERSION = "pilot-display-1.0"
MAX_LINKS = 256
FIELDS = {
    "subject",
    "body",
    "source",
    "label",
    "urls",
    "sender_domain",
    "attachment_count",
    "has_attachments",
    "attachment_types",
}
EXPECTED = dict(
    train=43042,
    validation=14083,
    development=57125,
    has_link=22870,
    no_accepted_link=34255,
    complete=21820,
    accepted=106793,
)
CONTENT_RUN = "content/fixture-v1"
LOCKS = {
    f"{CONTENT_RUN}/lock.json": "93a145ee9a90c17aff46a1ec4e01b662303eaff39eddb5915c8e2146c3af4ac6",
    f"{CONTENT_RUN}/bundle.json": (
        "6bcee473a51bcc27f43f0abd100d15334aec09ee0bf451bb52d2dce8479d9fbb"
    ),
    f"{CONTENT_RUN}/test.json": "46491c55493eddfaad8f9043df07b9f4b5069220a093f24f4c0dcba456287ec1",
    "url/phi-v1/lock.json": "56f61b32baaf30dac2bb4dacb1c85dd49b273b4a85e058293fc4a7dde46c20f0",
    "url/phi-v1/bundle.json": "6d9813b210540d5babad99aefe873901cf42cd98fcf2fece975b51658812d0e8",
    "url/phi-v1/test.json": "0cfb6290d063eac7b0d31f379fbf59e5b7734ed1c54a75f59087efcec075bb2a",
}


class PilotError(ValueError):
    """An error safe to report without exposing individual records."""


def require(condition, reason):
    if not condition:
        raise PilotError(reason)


def matched_hash(path, expected):
    require(digest(path) == expected, "Pinned file digest mismatch")


def baseline():
    manifest = FOLDER / "manifest.json"
    matched_hash(manifest, PIN)
    data = json.loads(manifest.read_bytes())
    ref = json.loads((PROJECT / "docs/phase02-manifest.json").read_bytes())
    require(ref.pop("snapshot") == PIN[:16] and ref == data, "Manifest reference mismatch")
    require(data["schema"] == VERSION, "Content schema mismatch")
    pinned_code = {
        "features.py": "backend/app/features.py",
        "pipeline.py": "backend/research/pipeline.py",
        "grouping.py": "backend/research/grouping.py",
        "sources.py": "backend/research/sources.py",
    }
    for name, path in pinned_code.items():
        matched_hash(PROJECT / path, data["code"][name])
    for name, expected in data["inputs"].items():
        require(verify(name, RAW / name) == expected, "Source digest mismatch")
    for name, expected in data["outputs"].items():
        matched_hash(FOLDER / name, expected)
    models = PROJECT / "models"
    for name, expected in LOCKS.items():
        matched_hash(models / name, expected)
    guards = ("content/fixture-v1/opened", f"url/{PIN}.opened")
    for model, marker in zip(("content/fixture-v1", "url/phi-v1"), guards, strict=True):
        require(
            (models / marker).read_text().strip() == LOCKS[f"{model}/lock.json"],
            "Locked evaluation marker mismatch",
        )
    return data


def index_members(path):
    members, ids, groups = {}, set(), {}
    with path.open(encoding="utf8") as stream:
        for line in stream:
            item = json.loads(line)
            if item["split"] == "test":
                continue
            part = item["split"]
            require(
                part in ("train", "validation") and FAMILIES.get(item["source"]) == part,
                "Unexpected development membership",
            )
            num, uid, group = item["row"], item["id"], item["group"]
            require(
                type(num) is int and num > 0 and num not in members and uid not in ids,
                "Ambiguous development membership",
            )
            require(groups.setdefault(group, part) == part, "Group crosses development splits")
            members[num] = item
            ids.add(uid)
    return members


def checked_row(number, row, item):
    content = extract(Message(row["subject"].strip() or None, row["body"]))
    uid = key(f"meajor:{number}:{key(content.text)}")
    require(uid == item["id"] and row["source"] == item["source"], "Source or identity mismatch")
    return content


def joined_rows(path, members):
    missing = set(members)
    for number, row in records(path, FIELDS):
        if number in members:
            item = members[number]
            content = checked_row(number, row, item)
            missing.remove(number)
            yield number, row, item, content
            if not missing:
                break
    require(not missing, "Development source rows missing")


def links(value, placeholder, psl):
    entries = [part.strip() for part in value.splitlines() if part.strip()]
    accepted, rejected, failures, kept = 0, 0, 0, []
    fingerprints, sites = set(), set()
    for position, entry in enumerate(entries, 1):
        if entry.casefold() == "[url]":
            placeholder = True
        try:
            vector, fingerprint, site = lexical(entry, psl)
        except ValueError:
            rejected += 1
            continue
        except (OverflowError, TypeError):
            failures += 1
            continue
        accepted += 1
        fingerprints.add(fingerprint)
        sites.add(site)
        if len(kept) < MAX_LINKS:
            kept.append(dict(position=position, vector=vector, fingerprint=fingerprint, site=site))
    status = (
        "parser_failure"
        if failures
        else "accepted"
        if accepted
        else "placeholder"
        if placeholder and (not entries or all(x.casefold() == "[url]" for x in entries))
        else "invalid_only"
        if entries
        else "absent"
    )
    return (
        dict(
            status=status,
            placeholder=placeholder,
            total=len(entries),
            accepted=accepted,
            rejected=rejected,
            parser_failures=failures,
            unique=len(fingerprints),
            truncated=accepted - len(kept),
            occurrences=kept,
        ),
        fingerprints,
        sites,
    )


def sender_status(value, psl):
    if not value.strip():
        return "missing"
    try:
        candidate = value.strip().lower().rstrip(".").encode("idna").decode()
        if not any(c in candidate for c in "/?#:@%") and len(candidate) <= 253:
            host, parsed = parse_url("https://" + candidate)
            if (
                host == candidate
                and not parsed.ip_literal
                and not re.fullmatch("[0-9.]+", host)
                and registered(host, psl)
                and host.split(".")[-1] in psl.rules
            ):
                return "usable"
    except ValueError:
        pass
    return "invalid"


def attachment(row):
    count = row["attachment_count"].strip()
    flag = row["has_attachments"].strip()
    types = bool(row["attachment_types"].strip())
    if not count or not flag:
        return dict(status="missing", count=None, types_available=types)
    if re.fullmatch(r"[0-9]{1,8}(?:\.0+)?", count):
        n = int(count.split(".")[0])
        expected = {"1", "1.0", "True"} if n else {"0", "0.0", "False"}
        if flag in expected:
            return dict(status="consistent", count=n, types_available=types)
    return dict(status="invalid_or_inconsistent", count=None, types_available=types)


def usable(text):
    return any(c.isalnum() for c in normalize(text).replace("[redacted]", ""))


def select(candidates, size, seed):
    rng = random.Random(seed)
    buckets = {(linked, label): [] for linked in (True, False) for label in EMAIL_LABELS.values()}
    for item in sorted(candidates, key=lambda row: row["id"]):
        buckets[item["linked"], item["label"]].append(item)
    for bucket in buckets.values():
        rng.shuffle(bucket)
    picked, groups, strata = [], set(), Counter()
    for linked, quota in ((True, (size + 1) // 2), (False, size // 2)):
        labels = tuple(EMAIL_LABELS.values())
        cursor = 0
        while quota and any(buckets[linked, label] for label in labels):
            label = labels[cursor % len(labels)]
            cursor += 1
            bucket = buckets[linked, label]
            while bucket and bucket[-1]["group"] in groups:
                bucket.pop()
            if bucket:
                item = bucket.pop()
                groups.add(item["group"])
                picked.append(item)
                strata[f"{'with_link' if linked else 'without_link'}/{label}"] += 1
                quota -= 1
    rng.shuffle(picked)
    return picked, dict(strata)


def recover(dest, members, psl):
    counts = Counter()
    strata = {}
    status = Counter()
    keys = {s: (set(), set()) for s in ("train", "validation")}
    candidates = []
    with (dest / "features.jsonl").open("x", encoding="utf8") as output:
        for number, row, item, _ in joined_rows(RAW_EMAIL, members):
            part = item["split"]
            link, fps, sites = links(
                row["urls"], "[url]" in (row["subject"] + " " + row["body"]).casefold(), psl
            )
            sender = sender_status(row["sender_domain"], psl)
            att = attachment(row)
            has_link = bool(link["accepted"])
            complete = (
                has_link
                and sender == "usable"
                and att["status"] == "consistent"
                and usable(row["subject"])
                and usable(row["body"])
            )
            label = EMAIL_LABELS[row["label"]]
            counts.update(
                {
                    part: 1,
                    "development": 1,
                    "has_link": has_link,
                    "no_accepted_link": not has_link,
                    "complete": complete,
                    **{
                        k: link[k] for k in ("accepted", "rejected", "truncated", "parser_failures")
                    },
                }
            )
            status[link["status"]] += 1
            strata.setdefault(f"{part}/{label}", Counter()).update(
                rows=1,
                usable_url=has_link,
                usable_sender=sender == "usable",
                attachment_positive=bool(att["count"]),
                complete=complete,
                placeholder=link["placeholder"],
            )
            keys[part][0].update(fps)
            keys[part][1].update(sites)
            print(
                encode(
                    dict(
                        id=item["id"],
                        row=number,
                        split=part,
                        links=link,
                        sender_domain_proxy=sender,
                        attachment=att,
                        transport=None,
                        authentication=None,
                    )
                ),
                file=output,
            )
            if part == "train":
                candidates.append(
                    dict(
                        row=number, id=item["id"], group=item["group"], linked=has_link, label=label
                    )
                )
    overlap = [len(a & b) for a, b in zip(keys["train"], keys["validation"], strict=True)]
    return counts, dict(strata), status, overlap, candidates


def save_new(path, data):
    with path.open("x", encoding="utf8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.write("\n")


def prepare(run, size, seed):
    require(1 <= size <= 500, "Pilot size must be between 1 and 500")
    require(not run.exists(), "Run exists. Choose a new run name")
    require(not REVIEW_SHA256, "Independent approval state changed since audit")
    stage = None
    metrics = {}
    try:
        before = baseline()
        psl = suffixes()
        stage = Path(tempfile.mkdtemp(dir=run.parent, prefix=".preparing-"))
        counts, strata, statuses, overlap, candidates = recover(stage, index_members(MEMBERS), psl)
        metrics = dict(
            counts=counts,
            development_strata=strata,
            link_status=statuses,
            email_train_validation_overlap=overlap,
            approved_at_audit=0,
        )
        require(
            all(counts[k] == n for k, n in EXPECTED.items())
            and overlap == [146, 132]
            and not counts["parser_failures"],
            "Development aggregate discrepancy",
        )
        chosen, sampling = select(candidates, size, seed)
        require(chosen, "No pilot candidates")
        entries = [dict(review_id=secrets.token_hex(16), **item) for item in chosen]
        require(len({item["review_id"] for item in entries}) == len(entries), "Review ID collision")
        manifest = dict(
            schema=SCHEMA,
            snapshot=PIN,
            seed=seed,
            display=MASK_VERSION,
            selection="link-and-publisher-strata-v1",
            requested=size,
            selected=len(entries),
            url_schema=URL_SCHEMA,
            features=ORDER,
            files={"features.jsonl": digest(stage / "features.jsonl")},
            source_sha256=before["inputs"]["meajor.csv"],
            membership_sha256=before["outputs"]["meajor/membership.jsonl"],
            entries=entries,
        )
        save_new(stage / "selection.json", manifest)
        metrics.update(
            selected=len(entries),
            requested=size,
            shortfall=size - len(entries),
            sampling=sampling,
            source_files_verified=len(before["inputs"]),
            frozen_files_verified=len(before["outputs"]),
            locked_files_verified=len(LOCKS),
            consumed_markers_verified=2,
        )
        save_new(stage / "aggregate.json", metrics)
        require(baseline() == before, "Baseline changed during preparation")
        require(not run.exists(), "Run exists. Choose a new run name")
        os.rename(stage, run)
        return metrics
    except (ValueError, OSError) as error:
        reason = str(error) if isinstance(error, PilotError) else "Input integrity or I/O failure"
        save_new(
            run.parent / f"discrepancy-{secrets.token_hex(8)}.json",
            dict(reason=reason, expected=EXPECTED, observed=metrics),
        )
        raise PilotError(reason) from None
    finally:
        if stage is not None and stage.exists():
            shutil.rmtree(stage)
