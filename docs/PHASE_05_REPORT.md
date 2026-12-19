# Phase 05 explainable fusion and development comparison

19 December 2026 · **Experimental and production-ineligible**

The comparison uses MeAJOR publisher outcomes and one locked TREC6 development pass. TREC7 remains sealed. All three real content candidates ran and the selected LinearSVC reloaded before fusion fitting. The optional manual pilot and the verified training gate remain independent of this experiment. See [Phase 04.5C](PHASE_04_5C_REPORT.md).

## Feature and decision contract

- **Content** uses the selected sparse word TF-IDF model and B-only sigmoid. The sigmoid estimates the published binary target. The EML parser uses bounded subject and body, ordinary normalization and redaction. MeAJOR text was anonymized upstream and original messages can differ in language, formatting and preserved context.
- **Links** use the saved PhiUSIIL Random Forest in BENIGN, PHISHING order. Fusion receives the maximum and mean of scores over up to 64 conservatively deduplicated links per message, log-scaled occurrence and distinct counts, explicit availability and partial/absent indicators. The bounded cache keys by schema, bundle digest, fingerprint and vector to preserve lexical differences under normalized identity. Missing max and mean use a finite placeholder with explicit availability. The response reports missing scores as null.
- **Metadata** uses log-scaled attachment count and a known-count indicator. The archived counts come from MeAJOR, while EML counts use observed MIME dispositions or filenames. This is a proxy that can shift between sources. Sender-domain availability remains a descriptive proxy. Full transport data were unavailable for training. The eleven header and metadata observations are returned separately for EML. Authentication reports remain untrusted observations.
- **Fusion** fits three regularized logistic variants with StandardScaler fitted on C only. C receives scores from the fixed A/B content pipeline. Thresholds use D-threshold only. The URL-only comparator uses a D-tuned threshold on the maximum URL score. The historical forest threshold has no email decision authority.
- **Explanations** show the largest signed standardized feature contributions in publisher-target log-odds, intercept and the sum of the remaining contributions. These reconstruct the raw fusion decision. The content explanation shows the strongest signed contributions without token identities, the native margin, the intercept and the sigmoid parameters. Reasons attributed by deterministic rules remain separate.
- **Decision states** include RESEARCH_FLAG, BELOW_RESEARCH_THRESHOLD, REVIEW_REQUIRED and INSUFFICIENT_EVIDENCE. The last state covers unusable content. URL scoring errors, partial or invalid link evidence and disagreement between the content and combined threshold decisions route to review. An absent link can still yield a score when content is usable. Threshold comparisons describe a research decision against a publisher target.

## Locked development evaluation

The report uses precision, recall and F1 for REPORTED_POSITIVE among scored rows. Coverage divides scored by all messages in the relevant slice. Flags per 1,000 uses all publisher-benign rows in each slice, including abstentions. A false negative in a confusion matrix is a scored publisher-positive row below the threshold. The private aggregate JSON also reports detected positives over all eligible positives and Brier scores with ten reliability bins for content and fusion. The URL-only score targets the original URL label, so the report omits its email-level calibration statistics.

The cohort contains 14,083 emails with 11,099 reported benign and 2,984 reported positive. The leakage screen excluded 60 emails for possible direct cues, including 35 verdict-like prefixes, 24 filter cues and one warning cue. One further message had no recognized content. Every content-based variant scored the same 14,022 IDs (99.57% coverage and 0.43% abstention).

| Variant | Threshold | Precision | Recall | F1 | Average precision | Brier | Flags per 1,000 reported benign |
|---|---:|---:|---:|---:|---:|---:|---:|
| Content | 0.552157 | 79.89% | 81.37% | 0.8063 | 0.8774 | 0.06754 | 54.78 |
| Content + URL | 0.594910 | 77.42% | 85.92% | 0.8145 | 0.8740 | 0.07051 | 67.03 |
| Content + metadata | 0.658184 | 80.04% | 81.31% | 0.8067 | 0.8787 | 0.07059 | 54.24 |
| Combined | 0.439544 | 74.21% | 88.08% | 0.8055 | 0.8750 | 0.07037 | 81.90 |

| Scored confusion counts | TN | FP | FN | TP | Unscored |
|---|---:|---:|---:|---:|---:|
| Content | 10,445 | 608 | 553 | 2,416 | 61 |
| Content + URL | 10,309 | 744 | 418 | 2,551 | 61 |
| Content + metadata | 10,451 | 602 | 555 | 2,414 | 61 |
| Combined | 10,144 | 909 | 354 | 2,615 | 61 |

Relative to content alone, URL fusion detected 135 more reported positives and flagged 136 more reported benign messages. F1 rose by 0.0082 while average precision fell by 0.0034. The attachment variant had the highest average precision by 0.0013 over content alone and six fewer false alerts. Combined fusion caught 199 more positives and added 301 false alerts. Its F1 fell by 0.0008 and its Brier score rose by 0.00284. These differences describe this development cohort without uncertainty estimates.

The CLI's combined review policy independently scores 12,292/14,083 (87.28%). It adds abstentions for conflicts and partial evidence. It produced TN 9,803, FP 524, FN 304, TP 1,661 and 1,791 abstentions. Its 84.53% recall among scored positives corresponds to 55.66% of all publisher positives detected. The strong scored recall therefore comes with a substantial review workload.

### Matched URL comparison

The matched link-bearing slice contains 5,349 scored rows (3,385 reported benign, 1,964 reported positive). It covers 37.98% of all TREC6 rows. The URL-only threshold was fixed at 0.992028 before comparison.

| Model | TN / FP / FN / TP | Precision | Recall | F1 | Average precision | Flags per 1,000 reported benign |
|---|---|---:|---:|---:|---:|---:|
| URL maximum | 0 / 3,385 / 1 / 1,963 | 36.71% | 99.95% | 0.5369 | 0.3550 | 1,000.00 |
| Content on the same IDs | 3,039 / 346 / 365 / 1,599 | 82.21% | 81.42% | 0.8181 | 0.9023 | 102.22 |

URL-only leaves 8,734 of the full TREC6 cohort unscored. Every eligible publisher-benign email in its scored subset was flagged at the D-tuned threshold. The saved forest's PhiUSIIL accuracy of 99.8272% did not transfer to this email task or target. URL features remain a research signal without independent authority.

### Link and site slices

All counts below use the locked comparison. The stored Phase 04.5B keys reproduced 146 cross-email fingerprints, 132 cross-email sites, and 370 sites but zero fingerprints shared with URL training. The previously seen URL sites affected 1,762 TREC6 emails and 1,249 training emails. The repeated-fingerprint slice has 377 TREC6 rows.

| Slice | TREC6 rows | Scored | Content F1 | Combined F1 | Content AP | Combined AP |
|---|---:|---:|---:|---:|---:|---:|
| No accepted link | 8,684 | 8,673 | 0.7841 | 0.7939 | 0.8345 | 0.8627 |
| One accepted occurrence | 2,812 | 2,805 | 0.7935 | 0.7328 | 0.8823 | 0.8685 |
| Multiple accepted occurrences | 2,587 | 2,544 | 0.8321 | 0.8594 | 0.9157 | 0.9182 |
| Root paths only | 1,472 | 1,466 | 0.7751 | 0.8543 | 0.8982 | 0.9202 |
| Deep path present | 3,927 | 3,883 | 0.8404 | 0.7868 | 0.9105 | 0.8824 |
| All sites known | 1,929 | 1,921 | 0.6939 | 0.5412 | 0.8505 | 0.8151 |
| Mixed known and unseen sites | 506 | 505 | 0.6291 | 0.5366 | 0.8265 | 0.6500 |
| All sites unseen among recorded keys | 2,964 | 2,923 | 0.8521 | 0.8864 | 0.9407 | 0.9368 |
| Any site seen by URL training | 1,762 | 1,753 | 0.4154 | 0.2673 | 0.7528 | 0.4452 |

The clean linked slice had 2,923 scored messages, covering 20.76% of TREC6 and 54.65% of the matched linked subset. Content, content plus URL, content plus attachment metadata and combined F1 were 0.8521, 0.8893, 0.8525 and 0.8864 respectively. Combined average precision was 0.9368 versus 0.9407 for content. False alerts rose from 110.49 to 213.77 per 1,000 publisher-benign messages within this slice. The saved aggregate includes counts, precision, recall and coverage for each variant and slice.

### Probability reliability

Each cell is scored count / mean score / observed publisher-positive fraction. Intervals are left-inclusive. The last bin includes 1.0. High scores overestimated the positive fraction in the top bin for all four variants.

| Score bin | Content | Content + URL | Content + metadata | Combined |
|---|---|---|---|---|
| 0–0.1 | 7536 / 0.030 / 0.015 | 9180 / 0.019 / 0.021 | 9539 / 0.024 / 0.027 | 9164 / 0.020 / 0.021 |
| 0.1–0.2 | 1613 / 0.145 / 0.068 | 731 / 0.137 / 0.090 | 589 / 0.142 / 0.131 | 747 / 0.138 / 0.088 |
| 0.2–0.3 | 792 / 0.245 / 0.102 | 307 / 0.242 / 0.147 | 286 / 0.249 / 0.178 | 306 / 0.242 / 0.147 |
| 0.3–0.4 | 514 / 0.348 / 0.179 | 200 / 0.347 / 0.170 | 212 / 0.351 / 0.255 | 198 / 0.348 / 0.177 |
| 0.4–0.5 | 363 / 0.446 / 0.234 | 168 / 0.445 / 0.179 | 139 / 0.448 / 0.245 | 173 / 0.446 / 0.162 |
| 0.5–0.6 | 328 / 0.547 / 0.369 | 146 / 0.545 / 0.322 | 158 / 0.548 / 0.316 | 148 / 0.547 / 0.318 |
| 0.6–0.7 | 245 / 0.650 / 0.441 | 147 / 0.647 / 0.306 | 152 / 0.653 / 0.362 | 147 / 0.648 / 0.306 |
| 0.7–0.8 | 264 / 0.754 / 0.572 | 168 / 0.754 / 0.333 | 151 / 0.749 / 0.344 | 164 / 0.754 / 0.335 |
| 0.8–0.9 | 416 / 0.856 / 0.719 | 242 / 0.854 / 0.446 | 213 / 0.852 / 0.507 | 240 / 0.854 / 0.454 |
| 0.9–1 | 1951 / 0.976 / 0.926 | 2733 / 0.984 / 0.857 | 2583 / 0.980 / 0.863 | 2735 / 0.984 / 0.856 |

## Performance and verification

On the local AMD Ryzen 5 7235HS Windows 11 host, model and forest restoration after imports took 282.24 ms. The single-threaded run took 329.82 s overall with a 542.64 MiB peak working set. The development comparison took 236.93 s. Warm analysis took 3.10 ms p50 and 8.95 ms p95 over 120 development messages after 12 warm-ups, including 51 messages with accepted links. Normalized text lengths ranged from 54 to 3,979 characters. This uses a loaded engine with bounded caching and starts at prepared text and recovered features. The measurements exclude fresh EML parsing and mailbox latency.

A real local smoke call parsed a harmless EML, scored one link, returned eleven metadata observations and reconstructed fusion log-odds within (10^{-10}). It returned BELOW_RESEARCH_THRESHOLD with a content score of 0.00525 and combined score of 0.06240. A separate scoped development record through the private loader returned a structured experimental result without identifiers. For those smoke tests the label, body and URL stayed out of the output.

| Acceptance area | Status | Evidence |
|---|---|---|
| Experimental content training | PASS | Three real fits, D-selected LinearSVC, reload parity and 6,455 independently scored C messages. |
| Experimental fusion | PASS | Three locked variants, one TREC6 development comparison, matched and clean slices, local offline inference. |
| Explainability | PASS | Signed contributions and intercept reconstruct the decision in fixtures and local EML smoke. |
| Regression | PASS | 96 fixtures passed across the new experiment and existing research modules. |
| Independent phishing validation | PENDING | Optional pilot and verified-label approval remain separate. TREC7 was sealed. |
| Production release | WITHHELD | Weak targets, archival source bias, weak URL transfer and missing authentic training headers. |

## Known limitations

The archival sources differ in class prevalence, apparent links and attachment availability. Weak labels can include spam. MeAJOR does not preserve modern provider conditions, authenticated header context or fully independent campaign IDs. A cue screen detects some explicit verdict-like text, while source artifacts can persist in linguistic and formatting patterns. The Phase 04 URL model learned from a benign class consisting entirely of HTTPS www root URLs. Its benchmark metrics cannot establish URL performance on real email links. The link cap can omit evidence on messages with many links. A genuinely independent phishing evaluation with modern matched positives and benign deep links is still pending.

The [Phase 04.5A audit](PHASE_04_5_DATASET_AUDIT.md) recorded 146 repeated fingerprints and 132 shared sites across email partitions and 370 shared sites between email development and URL-model training, affecting 3,011 link-bearing messages. The comparison audits stored sidecar keys and treats truncated stored link sets as unavailable for clean-site attribution. Known, unseen and mixed compare each accepted site against the union of email training and URL-model training keys. Root-path and deep-path slices use URL path length, with length greater than one counted as deep. The clean-linked slice excludes recorded cross-pool sites, repeated email fingerprints, truncated sidecar sets and items without matched scores. Shared hosting is evidence of possible dependence. Known-site exclusion cannot certify independence from unknown campaigns.

## Local commands

Run from PowerShell 7 at the repository root using the existing locked Phase 04 environment. The completed `weak-v1` directory rejects reuse. A fresh name creates a separate private run using the same predeclared protocol. The saved report command only reads aggregate results.

```powershell
.\scripts\weak-email.ps1 -Action run -Profile meajor_weak_v1 -Run weak-reproduction
.\scripts\weak-email.ps1 -Action report -Profile meajor_weak_v1 -Run weak-v1
.\scripts\weak-email.ps1 -Action tests -Profile meajor_weak_v1
```

Use the trusted run lock digest below with a harmless local EML. An approved development email can instead be selected with its stable ID, entered at the masked prompt. The experimental loader rejects non-development IDs. The development-record command analyzes one item and does not reopen the locked comparison.

```powershell
$lock = '0def8bc85531057e8b88ddea2223d5c330261d87a7b987bcd68d399a4e1d4a32'
.\scripts\weak-email.ps1 -Action eml -Profile meajor_weak_v1 -Run weak-v1 -Digest $lock -Eml .\example.eml
.\scripts\weak-record.ps1 -Profile meajor_weak_v1 -Run weak-v1 -Digest $lock
```

Aggregate results are under the ignored `datasets/private/phase045b/experiments/weak-v1` run. Keep the bundle, vocabulary, sidecar, identifiers and per-record observations private. The scope ends at offline research. See [validation record](TEST_RESULTS.md).
