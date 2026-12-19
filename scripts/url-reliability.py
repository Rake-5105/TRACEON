"""Generate an aggregate plot from verified results without invoking a model."""

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Unexpected report")
    return json.loads(data)


def panel(row, title, x, y):
    label = f"{title} · {sum(row['support']):,} scored"
    bins = row["reliability"]
    svg = [
        f'<g transform="translate({x} {y})">',
        f'<text x="0" y="18" font-size="17" font-weight="bold">{label}</text>',
        f'<text x="0" y="41">Brier {row["brier"]:.5f}</text>',
    ]
    for n in range(6):
        px, py = 35 + n * 54, 325 - n * 54
        svg.append(f'<path stroke="#d5e1e5" d="M35 {py}h270 M{px} 55v270"/>')
        svg.append(f'<text x="0" y="{py + 5}">{n / 5:.1f}</text>')
        svg.append(f'<text x="{px - 10}" y="346">{n / 5:.1f}</text>')
    svg.append('<path d="M35 325L305 55" stroke="#557389" stroke-dasharray="5 4"/>')
    svg.append('<text x="335" y="53">Bin</text><text x="420" y="53">Count</text>')
    for i, (count, mean, observed) in enumerate(bins):
        if count:
            svg.append(
                f'<circle fill="#00746a" cx="{35 + 270 * mean:.2f}" '
                f'cy="{325 - 270 * observed:.2f}" r="5"><title>{mean:.4f} predicted, '
                f"{observed:.4f} observed, {count} URLs</title></circle>"
            )
        svg.append(
            f'<text x="335" y="{80 + i * 26}">{i / 10:.1f}–{(i + 1) / 10:.1f}</text>'
            f'<text x="460" y="{80 + i * 26}" text-anchor="end">{count:,}</text>'
        )
    return "\n".join(svg + ["</g>"])


def main(run, lock_hash, result_hash):
    if not re.fullmatch("[a-z][a-z0-9_-]{0,39}", run):
        raise ValueError("Invalid run")
    folder = ROOT / "models/url" / run
    lock = read(folder / "lock.json", lock_hash)
    test = read(folder / "test.json", result_hash)
    if test["lock_sha256"] != lock_hash:
        raise ValueError("Different experiment")
    names = {
        "logistic": "Logistic regression",
        "forest": "Random forest",
        "xgboost": "XGBoost",
    }
    svg = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1080 905" role="img">',
        "<title>PhiUSIIL phishing URL reliability by score decile</title>",
        '<rect width="1080" height="905" fill="#fafcfc"/>',
        '<g font-family="Segoe UI, sans-serif" fill="#173249" font-size="14">',
        '<text x="30" y="40" font-size="26" font-weight="bold">Phishing URL reliability</text>',
        (
            '<text x="30" y="70">PhiUSIIL • Mean calibrated probability (x) and observed '
            "phishing share (y). Dashed lines show perfect agreement.</text>"
        ),
    ]
    for i, row in enumerate([*lock["candidates"], test]):
        title = row["split"].title() + " / " + names[row.get("name", test["model"])]
        svg.append(panel(row, title, 30 + 525 * (i % 2), 98 + 380 * (i // 2)))
    svg.append(
        '<text x="30" y="876">Equal-width bins include the lower edge. '
        "Last bin includes 1.0. Empty bins have no point. Research only.</text></g></svg>"
    )
    with (ROOT / "docs" / f"{run}-reliability.svg").open("x", encoding="utf8") as f:
        f.write("\n".join(svg))


if __name__ == "__main__":
    main(*sys.argv[1:])
