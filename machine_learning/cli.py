"""PowerShell entry point. No model paths, datasets or deserializers supplied by mail."""

import argparse
import json
import re
import time
from html import escape
from pathlib import Path

from app.features import Message
from research.sources import digest
from verify_data import require

from benchmark import PROJECT, REVIEW_SHA256, preflight, reviewed
from experiment import evaluate_once, train_run, trusted
from fixtures import examples


def plot(points, title, line):
    coords = " ".join(f"{20 + x * 260:.1f},{280 - y * 260:.1f}" for x, y in points)
    diagonal = '<path d="M20 280L280 20" stroke="gray"/>' if not line else ""
    dots = "".join(f'<circle cx="{20 + x * 260}" cy="{280 - y * 260}" r="3"/>' for x, y in points)
    return (
        f'<figure><figcaption>{title}</figcaption><svg width="300" height="300">'
        '<path d="M20 20V280H280" stroke="black" fill="none"/>'
        '<text x="6" y="295">0</text><text x="280" y="295">1</text>'
        '<text x="5" y="20">1</text>'
        f'{diagonal}<polyline fill="none" stroke="teal" points="{coords}"/>'
        f"{dots if not line else ''}</svg></figure>"
    )


def render(folder, expected):
    lock, _ = trusted(folder, expected)
    reports = list(lock["candidates"])
    if (folder / "test.json").exists():
        test = json.loads((folder / "test.json").read_bytes())
        require(test["lock_sha256"] == expected, "Different evaluation")
        reports.append(test)
    html = [
        "<!doctype html><meta charset=utf-8><title>Email content research</title>",
        f"<h1>{escape(lock['release'])} · {escape(lock['dataset'])}</h1>",
        "<p>Positive class PHISHING. Support and reviews ordered BENIGN, PHISHING.</p>",
    ]
    for r in reports:
        caption = f"{r['split']} · {r.get('name', lock['selected'])} · n={sum(r['support'])}"
        html.append(f"<h2>{escape(caption)}</h2>")
        html.append(
            f"<table><caption>Actual by predicted · PHISHING positive</caption>"
            f"<tr><th></th><th>BENIGN</th><th>PHISHING</th></tr>"
            f"<tr><th>BENIGN</th><td>TN {int(r['TN'])}</td><td>FP {int(r['FP'])}</td></tr>"
            f"<tr><th>PHISHING</th><td>FN {int(r['FN'])}</td>"
            f"<td>TP {int(r['TP'])}</td></tr></table>"
        )
        html.append(plot(r.get("pr_recall_precision", []), "Recall (x), precision (y)", True))
        if "reliability" in r:
            bins = r["reliability"]
            html.append(
                plot(
                    [(x, y) for n, x, y in bins if n],
                    "Mean probability (x), observed fraction (y)",
                    False,
                )
            )
            html.append(f"<p>Decile bin counts {escape(str([b[0] for b in bins]))}</p>")
        details = {k: v for k, v in r.items() if k != "pr_recall_precision"}
        html.append("<pre>" + escape(json.dumps(details, indent=2)) + "</pre>")
    path = folder / (
        "evaluated.html" if len(reports) > len(lock["candidates"]) else "validation.html"
    )
    with path.open("x", encoding="utf8") as f:
        f.write("\n".join(html))
    print(path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "action", choices=["audit", "train", "fixture", "evaluate", "predict", "report"]
    )
    parser.add_argument("--run", default="")
    parser.add_argument("--digest", default="")
    parser.add_argument("--subject", default="")
    parser.add_argument("--body", default="")
    parser.add_argument("--eml", type=Path)
    args = parser.parse_args()
    if args.action in {"audit", "train", "evaluate"}:
        preflight()
        if args.action == "audit":
            print("PARTIAL: independent labels missing" if not REVIEW_SHA256 else "Review pin set")
            return
        require(bool(REVIEW_SHA256), "PARTIAL: independent phishing review missing")
    require(re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", args.run) is not None, "Invalid run name")
    folder = PROJECT / "models" / "content" / args.run
    if args.action == "fixture":
        parts = examples()
        sha = train_run(folder, parts["train"], lambda: parts["validation"], True)
        print("Fixture lock SHA256", sha, flush=True)
        evaluate_once(folder, sha, lambda: parts["test"], True)
    elif args.action == "train":
        sha = train_run(folder, reviewed("train"), lambda: reviewed("validation"), False)
        print("Research lock SHA256", sha)
    elif args.action == "evaluate":
        evaluate_once(folder, args.digest, lambda: reviewed("test"), False)
        print("Evaluation SHA256", digest(folder / "test.json"))
    elif args.action == "report":
        render(folder, args.digest)
    else:
        start = time.perf_counter()
        lock, model = trusted(folder, args.digest)
        load_ms = (time.perf_counter() - start) * 1000
        msg = Message(args.subject, args.body)
        if args.eml:
            require(
                not args.subject
                and not args.body
                and args.eml.suffix.lower() == ".eml"
                and not args.eml.drive.startswith("\\\\")
                and not args.eml.resolve().drive.startswith("\\\\")
                and args.eml.is_file(),
                "Expected one local EML",
            )
            with args.eml.open("rb") as f:
                msg = f.read(1_048_577)
        print(json.dumps(dict(release=lock["release"], load_ms=load_ms, **model.predict(msg))))


if __name__ == "__main__":
    try:
        main()
    except FileExistsError:
        raise SystemExit("Existing run, report or evaluation guard. Refusing overwrite.") from None
    except (OSError, ValueError, KeyError, TypeError) as exc:
        if str(exc).startswith("PARTIAL:"):
            raise SystemExit(str(exc)) from None
        raise SystemExit(
            "Input, integrity or experiment check failed. No result approved."
        ) from None
