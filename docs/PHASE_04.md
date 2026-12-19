# Phase 04 • URL and email metadata classification

**Research implementation PASS · 17 December 2026 · deployment withheld.** The selected Random Forest performed well against PhiUSIIL labels but relied on collection format. It missed 17 of the 93 validation positives with the same basic URL shape as the legitimate class. It also flagged both harmless reserved-domain examples. This experiment does not justify blocking URLs or acting on mail.

[URL model card and interface](URL_MODEL_CARD.md) · [Metadata rules and availability](METADATA_RULES.md) · [Test record](TEST_RESULTS.md) · [Frozen manifest](phase02-manifest.json)

## Scope and audit

The owner authorized Phase 04. The [Phase 03 content card](MODEL_CARD.md) records a fixture-only bundle. That environment, artifacts and results were preserved. No real content training or evaluation was attempted. No new dataset, site fetch, DNS lookup, redirect, remote suffix refresh, attachment execution, mailbox access, GPU, Docker or service change was required.

[PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) by Arvind Prasad and Shalini Chandra is a [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) website dataset. The [authors' release description](https://data.mendeley.com/datasets/shwpxscxy2/2) describes webpage and URL feature collection. The frozen CSV contains publisher labels, with no reliable per-row upstream feed, capture date or independent adjudication record. We use legitimate 1 as BENIGN 0 and phishing 0 as PHISHING 1. No malware-distribution subtype is available. Only registered publisher classes are eligible. There were no unknown or conflicting original URL labels. No synthetic inputs were mixed into the benchmark. No email labels were inherited. Input provenance and changes are recorded in the [registry](DATASET_REGISTRY.md).

The [audit](../machine_learning/url_lab/audit.py) verified snapshot `34cdf538d403acc7` and manifest SHA-256 `34cdf538d403acc7c51b563f857decc8f4f52ba8b86f07763a1087ef32a561ce`, all 18 frozen output hashes, source hashes, shared extraction code and schema 1.0.0. The URL CSV digest is `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`. The pinned offline suffix digest is `be3c5efd9195a1085de3e1520363d0bce8908752a69790d561fd90a7833f78c6`. The URL membership digest is `2b3b063f08cc687a01618d75ca933d21b803de387dbd3a8c0ed443bb07caefba`. The lock records every file hash.

### PhiUSIIL · PHISHING positive · frozen n = 235,370

| Split | BENIGN | PHISHING | Frozen rows | Frozen groups | Additional duplicates | Unscored B / P | Used |
|---|---:|---:|---:|---:|---:|---:|---:|
| Training | 94,395 | 70,364 | 164,759 | 126,329 | 2 positive | 0 / 761 | 163,996 |
| Validation | 20,228 | 15,078 | 35,306 | 35,306 | 0 | 0 / 2 | 35,304 |
| Locked test | 20,227 | 15,078 | 35,305 | 35,305 | 0 | 0 / 1 | 35,304 |

Phase 02 removed 425 repeated URL strings from 235,795 records. The unchanged split assignments include 235,370 unique IDs, 235,368 conservative fingerprints, 197,301 site keys and 196,940 connected components. Zero checked IDs, fingerprints, registered-site/IP keys or components overlapped partitions. Two equivalent positive fingerprints in training were counted once. No new conflicting fingerprints emerged. Stricter validation excluded invalid or unregistrable inputs. Counts include every retained row. The 201,774 Phase 02 grouping keys also cover cross-site path templates. Only identity and grouping checks accessed test URL strings during preflight. Test class counts came from the frozen manifest. Test feature and label joins for scoring happened only after lock.

The development loader joins raw CSV rows to immutable membership, verifies IDs, compares every shared feature and label to the frozen files and derives five additional lexical fields without modifying the snapshot. [Model card](URL_MODEL_CARD.md) documents the feature order, limits, group treatment and parity checks. No URL destination was contacted.

### PhiUSIIL · development only · n = 200,065 before Phase 04 exclusions

| Split and class | URLs | Groups with class | HTTPS | HTTP | Bare root | Non-root path | www host | IP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Train benign | 94,395 | 91,731 | 94,395 | 0 | 94,395 | 0 | 94,395 | 0 |
| Train phishing | 70,364 | 34,704 | 35,763 | 34,601 | 46,297 | 23,111 | 26,687 | 551 |
| Validation benign | 20,228 | 20,228 | 20,228 | 0 | 20,228 | 0 | 20,228 | 0 |
| Validation phishing | 15,078 | 15,078 | 6,584 | 8,494 | 12,866 | 2,073 | 7,467 | 23 |

Bare roots have no query or fragment. Non-root paths exclude empty paths and slash. Other URLs can have only a query or fragment. Groups may contain both classes. Every development URL has a scheme. Every negative is an HTTPS www root. With no comparable benign deep links, the apparent false-alert rate cannot estimate real email behavior.

### Metadata decision before training

[MeAJOR v2.0](https://zenodo.org/records/18471483) has 99,560 retained messages in 62,728 disjoint groups and 9,125 upstream exclusions. [Phase 02](PHASE_02.md) documents each exclusion and the template, near-duplicate and thread proxies. No overlap was detected in the 243,019 recorded keys. Actual campaign and conversation IDs remain unknown. The [rules reference](METADATA_RULES.md) gives exact per-class group counts, coverage and false-match limits. The 57,125 development messages lack original transport headers and independently reliable phishing labels. Supervised metadata ML is **DEFERRED**. Rules-only delivery satisfies the approved conditional scope.

## Training and selection

The [protocol](../machine_learning/url_lab/protocol.json) preceded training. Phase 02 split seed 20261216 was preserved. Phase 04 uses seed 42 and limits numerical pools and estimators to two threads. The 3,000-row training-only smoke run covered 1,740 benign and 1,260 positive URLs across 2,715 groups. All three candidates passed.

The final fitting subset contained 75,479 benign and 57,329 positive URLs in 101,057 groups. A GroupShuffleSplit reserved 20% of training groups for calibration, yielding 18,916 benign and 12,272 positive URLs across 25,265 disjoint groups. No class resampling. Only logistic regression used a learned scaler, fitted on the base training subset. Each candidate used the same rows, 16 features and sigmoid calibration protocol. The sigmoid maps clipped positive log-odds to a probability estimate. No calibration fit used validation or test data.

Logistic regression used alpha 1 and at most 1,000 iterations. Random Forest used 100 trees of depth at most 12 with minimum leaf size 3. XGBoost used CPU histogram trees, 120 rounds, maximum depth 5 and learning rate 0.1. No fit warnings were recorded. Select by descending validation average precision, then lower FPR and lower warm p95. Choose the highest positive F1 threshold, then fewer FP, then higher threshold. Equality predicts PHISHING. No refit after selection.

### PhiUSIIL validation · PHISHING positive · 35,304 scored, 2 unscored positives

| Model | Threshold | Precision | Recall | F1 | Average precision | ROC-AUC | Brier |
|---|---:|---:|---:|---:|---:|---:|---:|
| Logistic regression | 0.749102 | 0.995966 | 0.982489 | 0.989181 | 0.997899 | 0.997337 | 0.007804 |
| **Random Forest** | **0.692498** | 0.999734 | 0.996153 | 0.997940 | **0.999515** | 0.999415 | 0.001747 |
| XGBoost | 0.366461 | 0.999534 | 0.996352 | 0.997940 | 0.999440 | 0.999335 | 0.001712 |

| Validation model | TN | FP | FN | TP | FPR | FNR | FP / 1,000 benign URLs | Accuracy |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Logistic regression | 20,168 | 60 | 264 | 14,812 | 0.2966% | 1.7511% | 2.966 | 99.0823% |
| Random Forest | 20,224 | 4 | 58 | 15,018 | 0.0198% | 0.3847% | 0.198 | 99.8244% |
| XGBoost | 20,221 | 7 | 55 | 15,021 | 0.0346% | 0.3648% | 0.346 | 99.8244% |

All cover 35,304/35,306 (99.9943%). Scored denominators are 20,228 benign and 15,076 phishing. Random Forest won on average precision by about 0.000075. XGBoost missed three fewer positives at its own threshold but raised three more false alerts. There is no demonstrated statistically meaningful superiority.

### Validation sensitivity · same scored rows

| Model | 0.25 FP / FN | 0.75 FP / FN | HTTPS-only F1 | Matched-root TP / 93 | AP without HTTPS flag and total length |
|---|---:|---:|---:|---:|---:|
| Logistic regression | 221 / 139 | 60 / 265 | 0.975000 | 21 | 0.814144 |
| Random Forest | 49 / 46 | 4 / 60 | 0.995271 | 76 | 0.853671 |
| XGBoost | 12 / 52 | 1 / 69 | 0.995273 | 76 | 0.851675 |

The HTTPS subset contains 26,810 scored URLs including 6,582 positives. The stricter HTTPS www bare-root subset contains 20,321 URLs including 93 positives. Forest recall drops from 99.62% to 81.72% on that matched subset. The diagnostic refits omitted scheme and total length, since length encodes scheme length. This joint ablation cannot isolate the effect of either alone. Diagnostics did not enter selection. The lower forest threshold would reduce validation misses by 12 while creating 45 additional false alerts.

## Locked PhiUSIIL test · PHISHING positive · phi-v1

Only the selected forest was evaluated, once, at **0.6924983126951139**. The command checked the retained trusted digest, bundle and code before creating the snapshot-wide evaluation guard. No tuning followed.

| Actual class | Predicted BENIGN | Predicted PHISHING | Unscored |
|---|---:|---:|---:|
| BENIGN | TN 20,217 | FP 10 | 0 |
| PHISHING | FN 51 | TP 15,026 | 1 |

- 35,304/35,305 scored (99.9972%). Accuracy 99.8272%, macro F1 0.998234, average precision 0.999568, ROC-AUC 0.999469 and Brier score 0.001664.
- PHISHING precision 0.999335, recall 0.996617, F1 0.997974. BENIGN precision 0.997484, recall 0.999506, F1 0.998494.
- FPR 0.04944%, equal to 0.4944 false alerts per 1,000 benign URLs. FNR 0.33826% among scored positives. All 61 scored errors were under 100 characters. Detection across all eligible positives was 15,026/15,078 (99.6551%). There were 51 scored misses and one positive to review.
- The [reliability plots](phi-v1-reliability.svg) show counts in equal-width probability bins. Most scores concentrate at the extremes. Only one scored test URL lies between 0.5 and 0.6. Calibration in sparse bins is uncertain.

![URL probability reliability and counts](phi-v1-reliability.svg)

## CPU benchmark

Windows 11, AMD Ryzen 5 7235HS, eight logical CPUs, 24 GB installed. Python 3.12.10, NumPy 2.5.5, SciPy 1.18.1, scikit-learn 1.10.0 and XGBoost 3.4.1. Each measured 400 sequential validation URLs of 16–247 characters sampled without replacement after 20 warm-ups. Times include lexical extraction, model scoring and calibration.

| Model | Fit and export check (s) | Warm p50 (ms) | Warm p95 (ms) | URLs/s |
|---|---:|---:|---:|---:|
| Logistic regression | 0.677 | 0.187 | 0.352 | 4,627 |
| Random Forest | 8.351 | 1.214 | 2.146 | 846 |
| XGBoost | 1.620 | 0.958 | 1.448 | 998 |

Selected bundle 1,752,780 bytes. One fresh-process load after imports took 168.62 ms including digest checks and suffix parsing. OS file cache was uncontrolled. The training process peaked at 497,700,864 bytes (474.64 MiB). The comparison section including smoke, ablations, benchmarks and export used 42.94 CPU seconds in 26.12 wall seconds after preflight. These single-host observations measure URL inference only.

## Reproduction from the Windows repository root

Use PowerShell 7 and uv. The wrapper uses a separate project-local environment at `.tools/u04` to avoid the Windows path limit. Setup is the only dependency retrieval step. Preserve the existing local dataset cache.

```powershell
.\scripts\urls.ps1 -Action setup
.\scripts\urls.ps1 -Action audit
.\scripts\urls.ps1 -Action tests
.\scripts\content.ps1 -Action tests
Push-Location backend
try { uv run --locked --offline python -m pytest -q -m 'not integration' } finally { Pop-Location }

# The recorded training command includes preflight, smoke, calibration and validation.
# Use a new run name for later development experiments. Existing runs are protected.
.\scripts\urls.ps1 -Action train -Run phi-v1
$sha = '56f61b32baaf30dac2bb4dacb1c85dd49b273b4a85e058293fc4a7dde46c20f0'
.\scripts\urls.ps1 -Action check -Run phi-v1 -Digest $sha

# Historical command only. The real test is consumed. Do not repeat.
# .\scripts\urls.ps1 -Action evaluate -Run phi-v1 -Digest $sha

.\scripts\urls.ps1 -Action url -Run phi-v1 -Digest $sha -Url 'https://www.example.org/'
.\scripts\urls.ps1 -Action batch -Run phi-v1 -Digest $sha -Urls @('https://www.example.org/','/relative','https://example.com/demo')
.\scripts\urls.ps1 -Action eml -Run phi-v1 -Digest $sha -Eml .\storage\phase04-demo.eml

# Generate once from verified saved aggregates. The existing plot is protected.
.\backend\.venv\Scripts\python.exe scripts/url-reliability.py phi-v1 $sha 0cfb6290d063eac7b0d31f379fbf59e5b7734ed1c54a75f59087efcec075bb2a
```

The [Python interface](URL_MODEL_CARD.md) keeps the model resident. Prefer that interface for sensitive inputs because shell histories can retain command arguments. In a separate synthetic EML check, three HTTP(S) occurrences became two unique scored links. Both harmless fixtures were flagged (0.996543 and approximately 1.0). The batch returned no score for the relative URL. The metadata result identified the different Reply-To site and treated the forged SPF pass as untrusted. No network call or attachment execution was needed. These demonstrations are excluded from all research metrics.

## Acceptance and boundary

| Deliverable | Status | Evidence |
|---|---|---|
| Source, split and leakage audit | PASS | Verified immutable manifests and zero measured cross-partition overlap. Strong collection bias reported. |
| Three URL algorithms | PASS | CPU smoke, full fitting and comparative validation on real publisher labels. Phishing only. |
| Calibration, lock and test | PASS | Disjoint groups, persisted configuration and hashes, one selected-model evaluation. |
| Deterministic metadata | PASS | Versioned findings, coverage and tests. Supervised metadata DEFERRED by evidence gate. |
| Local interfaces and performance | PASS | Single, batch and EML commands verified. [Integrity record](URL_MODEL_CARD.md). |
| Regression and delivery | PASS | [75 offline tests](TEST_RESULTS.md), docs and private artifact checks. |
| Operational use | WITHHELD | Format bias, missing benign deep links, no modern independent mailbox evaluation. |

**Stop before Phase 05.** A future authorized integration must join independent results by a stable owner-scoped email ID and persist the URL occurrence mapping, evidence availability, model and rule versions separately. Local link IDs cannot join messages. Before any future learning, compare hashed registered-domain/IP keys of URL fit and calibration data with links in each email split using a controlled aggregate-only audit. Phase 02 masking prevents a reliable overlap claim here. Keep overlapping groups out of independence claims. Use out-of-fold or independently fitted predictions for a learned fusion input. Keep the final evaluation isolated and require fresh independent data for changes informed by this test. No fusion code was added.
