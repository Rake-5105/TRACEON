# Phase 04.5A dataset and machine learning audit

17 December 2026 · Inspection complete · **Supervised email fusion is blocked** · Owner review pending

**54,353 of 99,560 retained emails have both usable text fields, at least one offline-parseable link, a usable sender domain and consistent attachment metadata on the same source row. Zero have an independently approved email label.** The original CSV makes it possible to recover corresponding links without inventing any pairings. Reliable labels are the immediate constraint. Full transport headers would require additional data.

## Findings and decision

PASS means the specified check has supporting evidence. PARTIAL indicates a qualified result or incomplete evidence. FAIL indicates an unmet data or modeling prerequisite. The audit did not change eligibility rules.

| Area | Result | Evidence |
|---|---|---|
| Inventory and frozen integrity | PASS | Three original inputs and 18 outputs matched their hashes. All 99,560 retained email IDs and sources matched the original CSV. |
| MeAJOR field coverage | PASS | Direct inspection of all 20 columns including the separate link list. Counts and same-row intersections below. |
| Reliable email ground truth | FAIL | No approved dispositions for either class. Generic spam and phishing remain indistinguishable in the supplied annotations. |
| PhiUSIIL mapping and offline inference | PASS | Original polarity verified. The 11 shared fields matched on 199,302 accepted development rows. All 16 features are available offline. |
| Phase 03 | PARTIAL | Four candidates ran on synthetic fixtures. Zero real candidates fitted. Real email performance is unknown. |
| Phase 04 URL research | PASS | Three candidates trained on real URL data. Saved forest result and denominators verified. Transfer to links in mail remains unproven. |
| Phase 04 metadata | PARTIAL | Eleven deterministic observations implemented. No original MIME coverage or supervised estimate. |
| Supervised hybrid readiness | FAIL | Zero eligible labelled intersections. Additional cross-partition site overlap matters for future evaluation. |
| Rule-based processing | PARTIAL | Individual observations are available with missing states. No validated email decision rule or operating threshold. |
| Additional sources | PARTIAL | Public listings and terms reviewed. No new files acquired or independently screened. No single verified source satisfies every need. |

## 1. Evidence and method

The audit used the existing [dataset registry](DATASET_REGISTRY.md), [Phase 02 report](PHASE_02.md), [frozen manifest](phase02-manifest.json), [ML strategy](ML_STRATEGY.md), [content report](CONTENT_ML_REPORT.md), [Phase 04 report](PHASE_04.md) and their implementation. Original means the publisher's downloaded release, which already contains transformations. There is no local original mailbox or alternate Parquet copy behind these two CSVs.

| Private input under `datasets/raw/` | Bytes | Original rows | Frozen rows | SHA-256 |
|---|---:|---:|---:|---|
| `meajor.csv` | 191,121,228 | 108,685 | 99,560 | `5bf5371897ab4e4aa7ac6d8f499869e6c32e4456ed09636731e4069947b69f4f` |
| `phiusiil.csv` | 56,854,345 | 235,795 | 235,370 | `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6` |
| `suffixes.dat` | 352,550 | Offline suffix rules | Reference only | `be3c5efd9195a1085de3e1520363d0bce8908752a69790d561fd90a7833f78c6` |

Snapshot `datasets/processed/34cdf538d403acc7`, schema `1.0.0`, manifest SHA-256 `34cdf538d403acc7c51b563f857decc8f4f52ba8b86f07763a1087ef32a561ce`. Both releases are registered under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Retain attribution, change history and privacy controls. The release terms alone cannot establish individual consent or trustworthy labels.

### Reproducing the aggregates

1. Verify the input and output digests against the pinned manifest. Read CSV logical records with [Phase 02 records](../backend/research/pipeline.py), including quoted multiline fields. Match by one-based record number after the header in each dataset's own `membership.jsonl`. For MeAJOR verify the source and SHA-256 of `meajor:<row>:<SHA-256 of normalized text>` using the shared message extractor. Never join by approximate subject, row position across files or label.
2. Count all raw rows, then matching retained IDs, then development membership only (train and validation). The retained totals include the historical test cohort solely for inventory. No test-specific feature exploration, fitted changes, predictions or new holdout evaluations. The cross-pool comparison uses email development and URL training only.
3. Use the predicates below at message level. Count link occurrences separately. Run [lexical](../machine_learning/url_lab/signals.py) with the verified local suffix file. No DNS, page retrieval, redirects, attachment processing or message disclosure. Aggregate counts do not establish the original destination or safety of any string.
4. Verify the stored locks, bundles, result digests and consumed evaluation markers in `models/content/fixture-v1/` and `models/url/phi-v1/` against the [content](MODEL_CARD.md) and [URL](URL_MODEL_CARD.md) records. All 11 content and 18 URL run file hashes checked matched. Both class orders were BENIGN, PHISHING. Recompute support, accuracy, positive precision, recall, F1, FPR, FNR and reliability-bin totals from saved aggregates. All seven validation and two locked matrices reconciled. Average precision (AP), ROC-AUC, Brier scores and timings below come from the recorded experiments. No retraining or new latency benchmark was conducted.

## 2. MeAJOR v2.0

The complete CSV header, in order, is

```text
sender,sender_domain,receiver,receiver_domain,date,subject,content_types,body,urls,url_count,url_length_max,url_length_avg,url_subdom_max,url_subdom_avg,attachment_count,has_attachments,attachment_types,language,source,label
```

[Cardoso et al., MeAJOR v2.0](https://zenodo.org/records/18471483) describes five contributing collections. The actual CSV contains just three named sources and a single unassigned row. Neither Nazario nor Nigerian Fraud has a separately identifiable source tag. Do not attribute individual rows to them. The release defines 0.0 as reported benign and 1.0 as reported phishing.

| Observed source | Raw 0.0 | Raw 1.0 | Raw unknown | Frozen split | Retained 0.0 | Retained 1.0 | Retained total | Groups |
|---|---:|---:|---:|---|---:|---:|---:|---:|
| trec5 | 29,929 | 19,654 | 0 | Train | 26,629 | 16,413 | 43,042 | 33,145 |
| trec6 | 11,208 | 3,797 | 0 | Validation | 11,099 | 2,984 | 14,083 | 10,134 |
| trec7 | 19,513 | 24,583 | 0 | Test | 19,321 | 23,114 | 42,435 | 19,449 |
| Missing | 0 | 0 | 1 | Excluded | 0 | 0 | 0 | 0 |
| **Total** | **60,650** | **48,034** | **1** | All | **57,049** | **42,511** | **99,560** | **62,728** |

Phase 02 excluded 9,125 rows in mutually exclusive stages. These were one missing label/source, one missing body, 1,094 outside the date window, 25 normalized empty, 488 low-information, 3,344 linked to later partitions and 4,172 normalized duplicates.

**Label reliability.** [NIST's TREC spam track](https://trec.nist.gov/data/spam.html) addressed spam filtering and flags privacy concerns with later collections. Unsolicited mail can be unrelated to phishing. Both classes occur in each source, but their proportions vary and there is no independent row-level phishing disposition. The three private Phase 03 review files are absent and the approved digest map is empty. This gives **0 verified PHISHING, 0 verified BENIGN and 0 independently adjudicated groups** across all splits. The actual number of true examples in either class is unknown. Neither a URL score nor a header rule would independently validate the target.

### Field definitions and measured coverage

- **S, B, T** denote usable subject, usable body and both together. Require an alphanumeric character after [shared normalization](../backend/app/features.py) and removing the normalized redaction marker. A field rejected by normalization is unavailable. This minimal content check cannot establish meaningful natural language or recover anonymized text.
- **U** requires one or more trimmed nonempty lines in `urls` accepted by the offline Phase 04 HTTP(S) extractor. The looser HTTP(S) prefix count includes malformed entries. Literal strings are available in the release. Byte fidelity to the original email, anchor placement, redirect chains and present-day destination are unknown.
- **M** is a minimal metadata proxy. Trim and lowercase `sender_domain`, remove trailing dots, apply IDNA, reject URI delimiters, IPs and numeric-only hosts, require a host round trip through the shared parser, a registrable site and a listed suffix ending. It does not verify the sender or supply an original From header.
- **A** requires a nonnegative integer attachment count consistent with the presence flag, including a known zero. **F** requires A and a positive count. Type presence is counted separately. No attachment bytes were inspected.
- **L** requires an independently approved binary email label. A publisher class alone does not meet L. **H** means an available original transport header set suitable for the metadata rules.

| Emails meeting condition | Original 108,685 | Retained 99,560 | Development 57,125 |
|---|---:|---:|---:|
| Nonempty subject / body | 107,230 / 108,684 | 98,222 / 99,560 | 56,020 / 57,125 |
| S / B | 105,795 / 108,485 | 96,917 / 99,560 | 55,072 / 57,125 |
| Usable subject or body | 108,660 | 99,560 | 57,125 |
| T | 105,620 | 96,917 | 55,072 |
| Nonempty separate `urls` | 64,052 | 58,221 | 24,324 |
| At least one HTTP(S) prefix in that column | 63,928 | 58,108 | 24,269 |
| U | 61,733 | 56,125 | 22,870 |
| Nonempty list with every entry accepted | 55,011 | 50,724 | 20,390 |
| Accepted link from subject/body via shared LINK pattern | 0 | 0 | 0 |
| Literal `[URL]` in body / subject, case insensitive | 20,101 / 509 | 18,370 / 293 | 7,871 / 83 |
| Placeholder in either field | 20,465 | 18,520 | 7,888 |
| Both placeholder and U | 18,559 | 16,873 | 6,818 |
| Sender domain present / M | 108,191 / 107,115 | 99,093 / 98,154 | 56,678 / 56,085 |
| A | 108,685 | 99,560 | 57,125 |
| F / nonempty attachment types | 1,666 / 1,666 | 1,536 / 1,536 | 1,267 / 1,267 |
| H / L | 0 / 0 | 0 / 0 | 0 / 0 |

The separate field carries **359,545 link entries** in the raw CSV, including 359,164 with HTTP(S) prefixes and 338,854 accepted. The retained figures are 326,560, 326,198 and 309,745. Development has 116,998, 116,775 and 106,793. All 108,685 declared link counts matched the number of nonempty lines. These are occurrences, including repeats. The 56,125 retained U rows span 31,406 groups. Development U spans 17,531 groups.

### Same-message intersections

| Required fields | Original | Retained | Development | Retained reported 0.0 / 1.0 where counted |
|---|---:|---:|---:|---|
| T | 105,620 | 96,917 | 55,072 | 55,248 / 41,669 |
| U | 61,733 | 56,125 | 22,870 | 23,569 / 32,556 |
| M | 107,115 | 98,154 | 56,085 | 56,685 / 41,469 |
| T + M + A | 104,138 | 95,594 | 54,108 | 54,898 / 40,696 |
| T + U | 60,668 | 55,288 | 22,479 | 23,356 / 31,932 |
| U + M | 60,643 | 55,148 | 22,175 | — |
| T + U + M, also with A | 59,622 | 54,353 | 21,820 | 23,127 / 31,226 |
| T + U + M + F | 337 | 333 | 212 | 321 / 12 |
| T + U + M + A + L | **0** | **0** | **0** | No approved labels |
| Any combination requiring L or H | **0** | **0** | **0** | No qualifying records |

A is universal so adding it does not change any intersection. All 59,622 original T + U + M rows have a publisher label. Only 333 retained complete cases report an actual attachment. Allowing a body without a subject raises retained U + M + usable text to 55,148. Requiring a URL would omit 43,435 retained emails. Preserve a missing-link path in any future evaluation.

## 3. Phase 03 content classification

**PARTIAL.** The real eligible counts are zero for training, calibration, validation and testing. No real algorithm was fitted, no real model or threshold was selected and no real confusion matrix, probability calibration, error rates or latency are available. The independent review gate is functioning. The real email test remains unused for scoring.

The [fixture run](CONTENT_ML_REPORT.md) used 32 synthetic training messages. Base fit used 24 (12 per class across 12 groups) and sigmoid calibration used eight (four per class across four separate groups). Each evaluation split had eight fixtures, four per class. Word TF-IDF used unigrams and bigrams. The fourth candidate added character 3–5 grams. Classifier margins were mapped through a training-only sigmoid.

| Synthetic-fixtures-v1 validation, PHISHING positive, n = 8 | Threshold | AP | TN / FP / FN / TP | Brier | Warm p50 / p95 ms |
|---|---:|---:|---|---:|---|
| **Multinomial Naive Bayes** | 0.835230 | 1 | 4 / 0 / 0 / 4 | 0.02515 | 1.598 / 2.003 |
| Logistic regression | 0.700800 | 1 | 4 / 0 / 0 / 4 | 0.08071 | 1.610 / 2.058 |
| LinearSVC | 0.746876 | 1 | 4 / 0 / 0 / 4 | 0.05969 | 1.668 / 3.808 |
| Word + character logistic regression | 0.779396 | 1 | 4 / 0 / 0 / 4 | 0.03758 | 3.095 / 5.746 |

All four achieved 100% validation accuracy, precision, recall and F1 with zero FPR and FNR. AP and FPR tied, so the lowest measured warm p95 selected word NB (alpha 1). Eight repeated 11–23 character inputs, ten warm-ups and 200 timed sequential calls per model are a software exercise. Selected load times after imports were 12.69, 11.47 and 13.33 ms. The repeated phrases, tiny calibration set and timing tie-break make this unsuitable for operational selection.

**Synthetic-fixtures-v1 locked test** at 0.8352297384662747, PHISHING positive, n = 8

| Actual | Predicted BENIGN | Predicted PHISHING | Review |
|---|---:|---:|---:|
| BENIGN | 4 | 0 | 0 |
| PHISHING | 1 | 3 | 0 |

Accuracy 87.5%, precision 100%, recall 75%, F1 85.71%, FPR 0%, FNR 25%, AP 1, ROC-AUC 1, Brier 0.02658. Coverage 8/8. One miss and zero false alerts among four benign fixtures. Perfect ranking can coexist with a missed positive at the fixed threshold. These results cannot establish email detection accuracy or support weighting the fixture model in fusion.

**Risks in the real corpus.** Phase 02 found zero cross-split keys among 243,019 tracked email keys using identity, near-duplicate, template and subject-thread proxies. True campaigns and conversations are unknown. Reported train and validation years overlap. The test source is from 2007. Redactions, filter artefacts, source-specific writing and unequal class prevalence could predict collection history. The bounded vocabulary and truncation can omit relevant material. A new review should screen for label-revealing prefixes and warnings within development only.

## 4. PhiUSIIL and Phase 04

### Labels, feature parity and coverage

**Mapping PASS.** [Prasad and Chandra, UCI PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) and the [authors' release](https://data.mendeley.com/datasets/shwpxscxy2/2) describe website examples. The 56-column CSV has explicit website targets. The pipeline uses the original `URL` and `label` for prediction inputs and supervision respectively. The mapping in [Phase 02](../backend/research/pipeline.py) and [Phase 04](../machine_learning/url_lab/audit.py) has the correct polarity.

| CSV label | Raw count | Canonical record | Model class |
|---|---:|---|---|
| 0, phishing | 100,945 | phishing_url | PHISHING = 1 |
| 1, legitimate | 134,850 | legitimate_url | BENIGN = 0 |

No other raw class occurred. The release supports a phishing-versus-legitimate URL benchmark. It supplies no reliable row-level provenance for every verdict, other malware subtype, or corresponding email identity. Never transfer these labels to MeAJOR.

| PhiUSIIL split | Frozen BENIGN | Frozen PHISHING | Duplicate positives | Unscored positives | Used |
|---|---:|---:|---:|---:|---:|
| Train | 94,395 | 70,364 | 2 | 761 | 163,996 |
| Validation | 20,228 | 15,078 | 0 | 2 | 35,304 |
| Locked test | 20,227 | 15,078 | 0 | 1 | 35,304 |

Phase 02 removed 425 repeats. The prior [split audit](PHASE_04.md) recorded no shared IDs, conservative fingerprints, site/IP keys or groups across URL partitions. Training supplied 132,808 base-fit examples (75,479 benign, 57,329 phishing) and 31,188 separate calibration examples (18,916 benign, 12,272 phishing). Group separation was preserved. The positive-class sigmoid used clipped log odds. Only logistic regression needed a learned scaler.

**Live availability PASS for an input string.** The first 11 features of `url-1.0` in order are `length`, `host_length`, `dots`, `digits`, `escapes`, `path_depth`, `query_fields`, `https`, `userinfo`, `ip_literal`, `punycode`. The five additions are `path_length`, `subdomain_depth`, `delimiters`, `unusual_port`, `unicode`. All are computed from the link and local suffix rules. No page source, title, JavaScript, DNS, WHOIS, reputation service, popularity statistic, host identity or supplied engineered predictor is needed. With socket connection and name resolution disabled, 199,302 of 200,065 development rows produced 16 fields with exact shared 11-field parity. The other 763 were rejected. This check precedes removal of the two equivalent training fingerprints. An offline calculation cannot establish what a destination serves.

### Validation comparison and locked result

PhiUSIIL validation, PHISHING positive, 35,304 scored (20,228 benign, 15,076 phishing), two additional positives unscored. Metrics other than AP and Brier are percentages.

| Candidate | Accuracy | Precision | Recall | F1 | FPR | FNR | AP | Brier |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Logistic regression | 99.0823 | 99.5966 | 98.2489 | 98.9181 | 0.2966 | 1.7511 | 0.997899 | 0.007804 |
| **Random Forest** | 99.8244 | 99.9734 | 99.6153 | 99.7940 | 0.0198 | 0.3847 | **0.999515** | 0.001747 |
| XGBoost | 99.8244 | 99.9534 | 99.6352 | 99.7940 | 0.0346 | 0.3648 | 0.999440 | 0.001712 |

| Same validation cohort | Threshold | TN | FP | FN | TP | Warm p50 / p95 ms |
|---|---:|---:|---:|---:|---:|---|
| Logistic regression | 0.749102 | 20,168 | 60 | 264 | 14,812 | 0.187 / 0.352 |
| Random Forest | 0.692498 | 20,224 | 4 | 58 | 15,018 | 1.214 / 2.146 |
| XGBoost | 0.366461 | 20,221 | 7 | 55 | 15,021 | 0.958 / 1.448 |

The 100-tree forest (maximum depth 12, minimum leaf 3) led on validation AP by about 0.000075 over XGBoost. This small lead has no demonstrated statistical significance. Thresholds maximized positive F1, breaking ties toward fewer false positives then higher thresholds. No refit followed selection. Only the forest was evaluated on the locked test.

**PhiUSIIL phi-v1 locked test** at 0.6924983126951139, PHISHING positive, n = 35,305

| Actual | Predicted BENIGN | Predicted PHISHING | Review |
|---|---:|---:|---:|
| BENIGN | 20,217 | 10 | 0 |
| PHISHING | 51 | 15,026 | 1 |

- Scored 35,304/35,305 (99.9972%). Accuracy 99.8272%, precision 99.9335%, recall 99.6617%, F1 99.7974%, FPR 0.04944%, FNR 0.33826%. AP 0.999568, ROC-AUC 0.999469, Brier 0.001664. See [reliability counts](phi-v1-reliability.svg) for sparse intermediate probability bins.
- FPR uses FP / scored benign and FNR uses FN / scored positives. There were 0.4944 false alerts per 1,000 benign URLs, 51 scored misses and one unscored positive. Across all eligible positives 15,026/15,078 were detected (99.6551%). An email with multiple URLs has a different false-alert denominator.
- Both benchmarks used an AMD Ryzen 5 7235HS, Windows 11 and 24 GB RAM. URL timings include extraction, scoring and calibration on 400 sequential validation URLs of 16–247 characters after 20 warm-ups. The forest handled 846 URLs/s with a 168.62 ms fresh load after imports. Mailbox and whole-message latency remain unknown.

**Why operational use is withheld.** Every benign development URL was an HTTPS www bare root. There were no benign deep links for realistic false-alert measurement. Forest validation recall fell to **76/93 (81.72%)** on phishing examples of that same shape. Omitting HTTPS and length together reduced validation AP to 0.853671 in the historical diagnostic. Both harmless reserved-domain demonstrations were flagged. The model can learn collection format even with site-disjoint groups and perfectly deployable features. There is no independent modern mailbox evaluation, calibrated email-level operating cost or valid basis for automated blocking. The URL test opportunity is consumed.

### Metadata observations

[Eleven deterministic checks](METADATA_RULES.md) cover one From mailbox, Reply-To versus From by host and site, Return-Path versus From by host and site, Received presence/count, attachment presence, and four reported authentication tokens (SPF, DKIM, DMARC, ARC). Missing, invalid and inapplicable inputs retain separate states. Reported authentication is untrusted. These checks do not verify signatures, sender identity or route.

**Zero of 57,125 development messages have original MIME for full rule evaluation.** The processed Received count, Reply-To presence and authentication presence are unknown throughout development. CSV-derived domain and attachment proxies cannot reconstruct the original headers or MIME. Positive attachment counts occur in 1,236/37,728 reported benign and 31/19,397 reported positive development records. This imbalance may reflect source collection. With zero verified groups and no trusted original headers, supervised metadata fitting was deferred. No selected metadata classifier, calibrated probability, false-match rate or real-message timing exists.

## 5. Hybrid feasibility and implementation gaps

### Additional development-only overlap check

The [Phase 02 mail reader](../backend/research/pipeline.py) builds a message from subject and body. It intentionally omits the separate CSV link list from content features. Thus an empty extracted link set in the processed message says little about raw link availability. Original URL relationships were outside the email split's grouping evidence.

For each accepted source link compute the existing conservative identity hash (scheme and IDNA host normalized, default port folded, path and query kept) and site/IP key. Count distinct keys in each pool and messages sharing at least one key. No label transfer, cross-dataset pairing, test URL comparison or model scoring was involved.

| Pool | Rows with accepted links | Distinct URL fingerprints | Distinct sites | Emails sharing a site with URL training |
|---|---:|---:|---:|---:|
| MeAJOR train | 17,471 | 45,254 | 7,461 | 1,249 |
| MeAJOR validation | 5,399 | 7,659 | 2,263 | 1,762 |
| Email development union | 22,870 | 52,767 | 9,592 | 3,011 |
| PhiUSIIL training including calibration | 163,996 after duplicate removal | 163,996 | 126,680 | Inapplicable |

- Email train and validation share **146 conservative URL fingerprints and 132 sites**. The earlier zero-overlap finding holds for the tracked Phase 02 keys. It cannot certify link-level independence for a future hybrid.
- Email development and URL training share **0 URL fingerprints and 370 sites**. Shared sites affect 3,011/22,870 link-bearing development emails, including 1,762/5,399 in validation. A common site may host unrelated mail links. These counts indicate possible dependence without proving memorization or a shared campaign.
- Any claim about unseen sites requires a separate evaluation design. Keep existing partitions and results immutable. Before a future approved experiment, specify overlap handling, compare known versus unseen sites, and quarantine cross-boundary identities from independent estimates. If a new split is needed, version it separately. Preserve template, thread and campaign constraints and use group-disjoint out-of-fold base scores for learned fusion.

### Decision by use case

| Use case | Status | Basis and missing requirement |
|---|---|---|
| A. Content-only supervised | FAIL | 99,560 usable bodies, 96,917 with usable subjects too, zero L. Review both classes before fitting. |
| B. URL-only supervised | PASS for research | PhiUSIIL supports the published website task. A separate email-link benchmark is needed for transfer. |
| C. Metadata supervised | FAIL | 98,154 M and complete count flags, zero L or H. Authentic header coverage and groups are required for the intended task. |
| D. Content + metadata supervised | FAIL | 95,594 T + M + A, zero with L. Limited proxy research becomes possible after adjudication. |
| E. Content + URL + metadata supervised | FAIL | 54,353 T + U + M + A, zero with L. No independent URL labels are necessary for email-level supervision. |
| F. Rule-based hybrid processing | PARTIAL | Offline evidence extraction and missing-data handling are feasible. The CSV supports limited checks. Full header rules require original mail. Any combined verdict remains unevaluated. |

### Corrective actions in priority order

1. **Recover trustworthy targets first.** Arrange blinded review of a representative group-aware subset in each frozen split, including no-link mail and ambiguous spam. Record evidence for deceptive solicitation or impersonation versus legitimate correspondence, reviewer agreement, conflict resolution and explicit exclusions for spam, other threats, synthetic, uncertain and leaked records. Use the existing [private disposition and digest process](CONTENT_ML_REPORT.md). Keep test review independent. Require both classes and enough independent groups for fitting, calibration and evaluation. If original context is inadequate, leave the label unknown.
2. **Restore same-row features under separate approval.** Use the verified raw hash, logical row and stable ID to derive a private, versioned feature table. Keep raw URLs, query tokens and sender identifiers private. Record bounded parse counts, errors, missingness and source provenance. Do not substitute the publisher's engineered columns for live extraction. Preserve the original content-only contract and never use source, filename, review evidence or filter verdict as predictors. Never assign unrelated PhiUSIIL links to emails.
3. **Require authentic metadata for full evaluation.** Collect permitted original RFC 5322/MIME or equivalent preserved fields, including subject, plain/HTML alternatives, matching literal hrefs and visible text, From, Reply-To, Return-Path, ordered Received fields, Message-ID and thread references, trusted receiving-system authentication provenance, timestamps and attachment disposition/type/count/size. Keep missing, redacted and zero distinct. Never execute a file or resolve a link to measure availability.
4. **Measure transfer before operational use.** Obtain representative modern legitimate newsletters, authentication flows, receipts, tracking links and deep paths alongside verified phishing of comparable shape from the same channels. Record capture period, provider, consent, permitted uses and campaign evidence privately. Evaluate at the email level including no-link and multi-link cases. Report coverage, false alerts per 1,000 benign messages, calibration, error strata and latency. Use a fresh independent holdout for claims informed by prior locked results. Neither the synthetic content probability nor the URL benchmark threshold is an approved hybrid input weight.

## 6. Additional research data candidates

Public catalogues, documentation and terms were inspected on 17 December 2026. No payloads were downloaded. These are candidates for permission and quality review. Listing availability does not prove message-level fidelity, sufficient licensing for a particular deployment or lack of overlap.

| Candidate and provenance | Availability and terms | Contribution and outstanding checks |
|---|---|---|
| [SpaPhish v2, Mendeley Data](https://data.mendeley.com/datasets/hz2d6gz7pc/2) | Published Spanish-language research table under CC BY 4.0 | Closest paired-field candidate. The publisher reports 1,395 messages, 664 label 0 and 731 label 1, with subject, body, dates, URL and attachment information. Check binary label criteria separately from persuasion annotations. Verify literal URL preservation, anonymization and language transfer. Full original MIME availability is unconfirmed. |
| [José Nazario phishing corpus](https://monkey.org/~jose/phishing/) | Public historical mboxes, [collector notes](https://monkey.org/~jose/phishing/README.txt) and [CC BY 4.0 terms](https://monkey.org/~jose/phishing/LICENSE.txt) | Hand-classified personal-inbox phishing. Potential original headers and corresponding links. Screen for label errors, early masking, private details, age and duplicates with existing collections. Positive source only. |
| [Phishing Pot dataset card](https://github.com/rf-peixoto/phishing_pot/blob/main/DATASET_CARD.md) | Public EML collection, [CC BY-NC 4.0](https://github.com/rf-peixoto/phishing_pot/blob/main/LICENSE) for noncommercial work. Obtain separate permission for commercial use. | Candidate for recent phishing, MIME and routing headers. Verify per-record capture context, redactions, target evidence, privacy and URL integrity. Preserve licence separation. |
| [Apache SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/) | Public historical easy_ham and hard_ham archives. [Corpus terms](https://spamassassin.apache.org/old/publiccorpus/readme.html) retain sender copyright and specify offline testing. Resolve any broader training or redistribution rights first. | Potential legitimate examples with headers and some address obfuscation. Review actual legitimacy, age and overlap. Do not assume a software licence covers messages or treat its spam class as phishing. |

**Recommended acquisition decision.** Start with existing-ID adjudication. Assess SpaPhish for paired external research and authorized EML/mbox sources for parser coverage. For a credible deployment benchmark, prioritize a consented, privacy-reviewed collection containing both independently verified classes from the same providers and periods. Combining a phishing-only archive with a different ham-only archive can make source identity predict the target. No public candidate above has been verified to close all gaps alone. Review retention, access, encryption, deletion, upstream rights and handling of personal data before acquisition.

## 7. Audit boundary

Only documentation changed. No live mailbox, suspicious destination, additional corpus, model loading for prediction, model fitting, attachment execution, partition change or new holdout evaluation was needed. This inspection used direct aggregate checks and historical run evidence. The earlier software test totals remain historical. No Phase 05 implementation, automatic action or production release is authorized by this audit.
