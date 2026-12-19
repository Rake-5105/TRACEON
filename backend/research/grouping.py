"""Group before allocating. Every link is transitive, even across source tags."""

import hashlib
import re
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

SEED = 20261216
RATIOS = {"train": 70, "validation": 15, "test": 15}
VOLATILE = re.compile(r"\b[a-f0-9]{12,}\b|\d+", re.I)
WORDS = re.compile(r"\w+")
PREFIX = re.compile(r"^(?:(?:re|fw|fwd)\s*:\s*)+")


def key(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class Suffixes:
    """Match IDNA names against pinned exact, wildcard and exception PSL rules."""

    def __init__(self, path: Path):
        self.rules = set()
        for rule in path.read_text(encoding="utf8").splitlines():
            if rule and not rule.startswith("//"):
                self.rules.add(rule.encode("idna").decode().lower())

    def site(self, host: str) -> str:
        parts = host.split(".")
        for i in range(len(parts)):
            suffix = ".".join(parts[i:])
            if "!" + suffix in self.rules:
                return suffix
            if suffix in self.rules or "*." + ".".join(parts[i + 1 :]) in self.rules:
                return ".".join(parts[max(0, i - 1) :])
        return ".".join(parts[-2:])


@dataclass(slots=True)
class Record:
    number: int
    label: str
    source: str
    year: int
    exact: str
    keys: tuple[str, ...]
    group: int = -1


def template(text: str) -> str:
    return " ".join(WORDS.findall(VOLATILE.sub("0", text)))


def mail_keys(subject: str, body_template: str) -> tuple[str, ...]:
    keys = ["body:" + key(body_template)]
    title = template(PREFIX.sub("", subject))
    if len(title) >= 16 and len(title.split()) >= 3:
        keys.append("thread:" + key(title))
    return tuple(keys)


def sketch(body_template: str) -> tuple[int, ...] | None:
    """One-permutation MinHash of four-word shingles, with twelve disjoint bins."""
    words = body_template.split()[:1500]
    if len(words) < 24:
        return None
    minima = [2**32] * 12
    for i in range(len(words) - 3):
        h = zlib.crc32(" ".join(words[i : i + 4]).encode())
        j = h % 12
        if h < minima[j]:
            minima[j] = h
    if minima.count(2**32) > 2:
        return None
    return tuple(minima)


class Groups:
    def __init__(self) -> None:
        self.parent: list[int] = []
        self.sizes: list[int] = []
        self.owner: dict[str, int] = {}
        self.bands: dict[tuple[int, tuple[int, ...]], list[tuple[int, ...]]] = defaultdict(list)
        self.signatures: dict[tuple[int, ...], int] = {}
        self.links: Counter[str] = Counter()

    def root(self, i: int) -> int:
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def merge(self, a: int, b: int, reason: str) -> None:
        a, b = self.root(a), self.root(b)
        if a != b:
            if self.sizes[a] < self.sizes[b]:
                a, b = b, a
            self.parent[b] = a
            self.sizes[a] += self.sizes[b]
            self.links[reason] += 1

    def add(self, row: Record, shape: tuple[int, ...] | None = None) -> None:
        i = len(self.parent)
        self.parent.append(i)
        self.sizes.append(1)
        row.group = i
        for k in row.keys:
            self.merge(i, self.owner.setdefault(k, i), k.split(":", 1)[0])
        if shape is None:
            return
        if shape in self.signatures:
            self.merge(i, self.signatures[shape], "near")
            return
        self.signatures[shape] = i
        # With at most three mismatches one of the four bands must be intact.
        for offset in range(0, 12, 3):
            bucket = self.bands[(offset, shape[offset : offset + 3])]
            for candidate in bucket:
                if sum(a == b and a != 2**32 for a, b in zip(shape, candidate, strict=True)) >= 9:
                    self.merge(i, self.signatures[candidate], "near")
            bucket.append(shape)


def allocate(rows: list[Record]) -> dict[int, str]:
    """Assign whole connected components, largest first, minimizing class count error."""
    sizes: dict[int, Counter[str]] = defaultdict(Counter)
    totals: Counter[str] = Counter()
    for row in rows:
        sizes[row.group][row.label] += 1
        totals[row.label] += 1
    if len(sizes) < len(RATIOS):
        raise ValueError("Insufficient independent groups")
    counts: dict[str, Counter[str]] = {s: Counter() for s in RATIOS}
    order = sorted(sizes, key=lambda g: (-sizes[g].total(), key(f"{SEED}:{g}")))
    split = {}
    for group in order:
        delta = sizes[group]

        def cost(s: str, delta: Counter[str] = delta) -> float:
            return sum(
                n * (2 * (counts[s][k] - totals[k] * RATIOS[s] / 100) + n) / totals[k]
                for k, n in delta.items()
            )

        part = min(counts, key=cost)
        split[group] = part
        counts[part].update(delta)
    if any(set(count) != set(totals) for count in counts.values()):
        raise ValueError("A split lacks a class")
    return split


def audit(rows: list[Record], split: dict[int, str]) -> dict[str, int]:
    owners: dict[str, str] = {}
    seen = set()
    for row in rows:
        part = split[row.group]
        if row.exact in seen:
            raise ValueError("Duplicate retained")
        seen.add(row.exact)
        for k in row.keys:
            if owners.setdefault(k, part) != part:
                raise ValueError("Cross-partition leakage")
    return {
        "identities_checked": len(seen),
        "keys_checked": len(owners),
        "duplicate_rows": 0,
        "cross_split_keys": 0,
    }
