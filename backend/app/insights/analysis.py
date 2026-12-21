"""Deterministic bounded graph admission and mailbox-local anomaly evidence."""

import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import combinations
from statistics import median

from app.connectors.contract import Secret

BATCH = 128
DAY = 86400
PAIR_WINDOW = 7 * DAY
MIN_HISTORY = 32
MIN_DAYS = 7
MODEL = "isolation-forest-mailbox-1"
GRAPH = "evidence-dbscan-1"
POSTING_CAP = 12


@dataclass
class Email:
    id: str
    when: float
    features: Secret
    intel: dict[tuple[str, str], list[int]]
    context: Secret

    @property
    def iocs(self) -> set[tuple[str, str]]:
        return {(kind, key) for kind, key, _ in self.features["indicators"]}


def similarity(a: list[str], b: list[str]) -> float:
    left, right = set(a), set(b)
    return len(left & right) / len(left | right) if left and right else 0.0


def compare(a: Email, b: Email, threshold: float) -> Secret | None:
    if abs(a.when - b.when) > PAIR_WINDOW:
        return None
    left, right = a.features, b.features
    exact = a.iocs & b.iocs
    strong = sorted(x for x in exact if x[0] in {"url", "sha256"} and x in a.intel and x in b.intel)
    body = (
        similarity(left["body"], right["body"])
        if min(len(left["body"]), len(right["body"])) >= 4
        else 0.0
    )
    subject = similarity(left["subject"], right["subject"])
    sender = bool(left["sender"] and left["sender"] == right["sender"])
    thread = bool(set(left["thread"]) & set(right["thread"]))
    if not strong and not (body >= threshold and (sender or thread) and (a.intel or b.intel)):
        return None
    reasons = []
    if strong:
        reasons.append("shared_malicious_indicator")
    if body >= threshold:
        reasons.append("similar_template")
    if sender:
        reasons.append("shared_sender_claim")
    if thread:
        reasons.append("shared_thread_claim")
    return dict(
        type="potentially_related",
        evidence_source=GRAPH,
        reasons=reasons,
        strength="strong" if strong else "corroborated",
        body_similarity=round(body, 4),
        subject_similarity=round(subject, 4),
        first_observed=min(a.when, b.when),
        last_observed=max(a.when, b.when),
        matches=[
            dict(
                kind=k,
                key=v,
                findings=sorted(set(a.intel.get((k, v), ())) & set(b.intel.get((k, v), ()))),
            )
            for k, v in sorted(exact)[:24]
        ],
        strong=[list(item) for item in strong],
    )


def candidates(emails: list[Email]) -> set[tuple[int, int]]:
    buckets: dict[tuple[str, str], list[int]] = defaultdict(list)
    for idx, email in enumerate(emails):
        fields = email.features
        keys = set(email.intel) & email.iocs
        if fields["sender"]:
            keys.add(("sender", fields["sender"]))
        keys.update(("thread", token) for token in fields["thread"])
        for key in sorted(keys):
            if key[0] in {"url", "sha256"} or len(buckets[key]) <= POSTING_CAP:
                buckets[key].append(idx)
    output: set[tuple[int, int]] = set()
    for key, indices in sorted(
        buckets.items(),
        key=lambda item: (
            item[0][0] not in {"url", "sha256"},
            item[0],
        ),
    ):
        if len(indices) > POSTING_CAP and key[0] not in {"url", "sha256"}:
            continue
        # For high-frequency confirmed indicators link adjacent samples within the cap.
        output.update(
            zip(indices[:-1], indices[1:], strict=True)
            if len(indices) > POSTING_CAP
            else combinations(indices, 2)
        )
        if len(output) >= 4096:
            break
    return set(sorted(output)[:4096])


def campaigns(emails: list[Email], threshold: float) -> list[Secret]:
    if len(emails) < 2:
        return []
    import networkx as nx  # type: ignore[import-untyped]
    import numpy as np
    from sklearn.cluster import DBSCAN  # type: ignore[import-untyped]

    matrix = np.ones((len(emails), len(emails)), dtype=np.float64)
    np.fill_diagonal(matrix, 0)
    graph = nx.Graph()
    graph.add_nodes_from(range(len(emails)))
    for i, j in sorted(candidates(emails)):
        if evidence := compare(emails[i], emails[j], threshold):
            distance = 0.05 if evidence["strong"] else 1 - evidence["body_similarity"]
            matrix[i, j] = matrix[j, i] = distance
            graph.add_edge(i, j, **evidence)
    result = []
    labels = DBSCAN(
        metric="precomputed", eps=max(0.05, 1 - threshold + 0.0001), min_samples=2, n_jobs=1
    ).fit_predict(matrix)
    for label in sorted(set(labels) - {-1}):
        indices = [i for i, group in enumerate(labels) if group == label]
        selected = graph.subgraph(indices)
        links = [
            (emails[i].id, emails[j].id, evidence) for i, j, evidence in selected.edges(data=True)
        ]
        strong = {tuple(item) for _, _, evidence in links for item in evidence["strong"]}
        result.append(
            dict(
                members=[emails[i].id for i in indices],
                links=links,
                first_at=min(emails[i].when for i in indices),
                last_at=max(emails[i].when for i in indices),
                severity=("high" if len(strong) >= 2 else "medium" if strong else "low"),
            )
        )
    return result


def behavior(emails: list[Email], rules: bool) -> tuple[Secret, list[Secret]]:
    senders: Counter[str] = Counter()
    domains: Counter[str] = Counter()
    pairs: set[tuple[str, str]] = set()
    seen_threads: set[str] = set()
    slots: Counter[str] = Counter()
    days: set[int] = set()
    vectors: list[list[float]] = []
    eligible: list[tuple[int, Email]] = []
    alerts: list[Secret] = []
    attachment_counts: list[int] = []
    attachment_types: Counter[str] = Counter()
    times: list[float] = []
    hour: deque[tuple[float, int]] = deque()
    earlier_peak: int | None = None
    for item in emails:
        f = item.features
        when = datetime.fromtimestamp(item.when, UTC)
        slot = f"{'weekend' if when.weekday() >= 5 else 'weekday'}:{when.hour // 4}"
        sender = f["sender"]
        domain = f["domain"]
        count = f["attachment_count"]
        while hour and item.when - hour[0][0] > 3600:
            _, prior_count = hour.popleft()
            earlier_peak = max(earlier_peak or 0, prior_count)
        recent = len(hour)
        sender_new = bool(sender and not senders[sender])
        types = f["attachment_types"]
        unusual_type = bool(
            count
            and types
            and attachment_counts
            and any(not attachment_types[kind] for kind in types)
        )
        known_slot = slots[slot]
        enough = len(times) >= MIN_HISTORY and len(days) >= MIN_DAYS
        if rules and sender_new and item.intel and len(times) >= 3:
            alerts.append(
                dict(
                    email=item.id,
                    category="new_sender_with_intelligence",
                    strength="corroborated",
                    observed=1,
                    expected=0,
                )
            )
        if rules and enough and sender_new and unusual_type:
            alerts.append(
                dict(
                    email=item.id,
                    category="new_sender_attachment",
                    strength="advisory",
                    observed=count,
                    expected=median(attachment_counts),
                )
            )
        if rules and enough and earlier_peak is not None and recent >= max(8, 2 * earlier_peak + 1):
            alerts.append(
                dict(
                    email=item.id,
                    category="volume_burst",
                    strength="advisory",
                    observed=recent,
                    expected=earlier_peak,
                )
            )
        if sender and f["url_count"] is not None:
            vector = [
                math.log1p(recent),
                float(sender_new),
                float(bool(domain and not domains[domain])),
                math.log1p(f["url_count"]),
                float(count is None),
                math.log1p(count or 0),
                math.log1p(f["attachment_bytes"] or 0),
                float(not f["recipients"]),
                float(
                    bool(f["recipients"] and any((sender, r) not in pairs for r in f["recipients"]))
                ),
                float(bool(f["thread"] and not (set(f["thread"]) & seen_threads))),
                float(not f["thread"]),
                1 / (1 + known_slot),
            ]
            vectors.append(vector)
            if enough:
                eligible.append((len(vectors) - 1, item))
        if sender:
            senders[sender] += 1
            pairs.update((sender, r) for r in f["recipients"])
        if domain:
            domains[domain] += 1
        if count is not None:
            attachment_counts.append(count)
            attachment_types.update(types)
        seen_threads.update(f["thread"])
        slots[slot] += 1
        times.append(item.when)
        hour.append((item.when, recent))
        days.add(int(item.when) // DAY)

    model_status = "insufficient_history"
    model_samples = 0
    # Freeze the training prefix for a bounded recent evaluation slice.
    evaluation = [(idx, row) for idx, row in eligible if idx >= MIN_HISTORY][-16:]
    if evaluation:
        from sklearn.ensemble import IsolationForest  # type: ignore[import-untyped]

        split = evaluation[0][0]
        training = vectors[:split]
        if len({tuple(row) for row in training}) >= 4:
            model = IsolationForest(
                n_estimators=64,
                max_samples=min(128, len(training)),
                contamination="auto",
                random_state=42,
                n_jobs=1,
            ).fit(training)
            model_status, model_samples = "ready", split
            scores = model.decision_function([vectors[idx] for idx, _ in evaluation])
            for (idx, item), score in zip(evaluation, scores, strict=True):
                if score < -0.05:
                    alerts.append(
                        dict(
                            email=item.id,
                            category="model_outlier",
                            strength="advisory",
                            score=round(float(score), 4),
                            observed=vectors[idx],
                            expected=[
                                round(median(column), 4) for column in zip(*training, strict=True)
                            ],
                            model=MODEL,
                        )
                    )
        else:
            model_status = "low_variation"
    profile = dict(
        samples=len(times),
        days=len(days),
        unique_senders=len(senders),
        frequent_domains=domains.most_common(8),
        periods=dict(slots),
        attachment_samples=len(attachment_counts),
        attachment_types=attachment_types.most_common(8),
        thread_keys=len(seen_threads),
        model=model_status,
        model_samples=model_samples,
        model_version=MODEL,
        observation_state=(
            "insufficient_history"
            if len(times) < MIN_HISTORY or len(days) < MIN_DAYS
            else "anomaly_evidence"
            if alerts
            else "no_anomaly_detected"
        ),
    )
    return profile, alerts
