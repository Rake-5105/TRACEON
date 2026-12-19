# Phase 03 • Email content classification

**PARTIAL · 16 December 2026 · Windows 11 · research only**

The project owner approved Phase 02 and supplied the full Phase 03 specification in chat. Its fallback applies. The release contains historical spam-derived annotations without a reliable way to exclude unrelated spam. The real experiment stopped at preflight. No new data, resplitting, phishing model, holdout scores, service changes or Phase 04 work resulted. See the [model card](MODEL_CARD.md), [test record](TEST_RESULTS.md) and [frozen manifest](phase02-manifest.json).

## 1. Frozen data and eligibility

[MeAJOR v2.0](https://zenodo.org/records/18471483), Cardoso et al., is registered for offline research under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). See [registry](DATASET_REGISTRY.md) for attribution, upstream privacy restrictions and the [Phase 02 transformations](PHASE_02.md). The release maps 0.0 to reported benign and 1.0 to reported phishing. The [collection paper](https://doi.org/10.1016/j.dib.2026.112595) describes multiple origins. Only [TREC spam track](https://trec.nist.gov/data/spam.html) sources appear among retained rows. A [separate MeAJOR transfer study](https://www.mdpi.com/1999-5903/18/12/653) also describes the spam-derived target limitation. Neither a binary release label nor a keyword proves phishing intent. No trustworthy per-row distinction for marketing, unrelated spam, other malicious content and genuine phishing was supplied.

Snapshot `34cdf538d403acc7`, schema `1.0.0`, full manifest SHA-256 `34cdf538d403acc7c51b563f857decc8f4f52ba8b86f07763a1087ef32a561ce`. Raw CSV SHA-256 `5bf5371897ab4e4aa7ac6d8f499869e6c32e4456ed09636731e4069947b69f4f`. Membership SHA-256 `033dc90ee9a19dc677e70a7c7c993a39eac8e65550091663e8beb00215e05767`. All 18 Phase 02 outputs matched. The email preflight separately verified the nine email files, shared feature code, paired IDs, source/time constraints, training moments and totals. IDs are SHA-256 of `meajor:<one-based CSV record number>:<SHA-256 of normalized text>` in this snapshot.

### MeAJOR v2 · frozen splits · publisher positive reported_phishing · n = 99,560

| Split and source | Reported benign | Reported phishing | Total | Disjoint groups | Eligible verified pairs |
|---|---:|---:|---:|---:|---:|
| Train trec5 | 26,629 | 16,413 | 43,042 | 33,145 | 0 |
| Validation trec6 | 11,099 | 2,984 | 14,083 | 10,134 | 0 |
| Test trec7 | 19,321 | 23,114 | 42,435 | 19,449 | 0 |
| Total | 57,049 | 42,511 | 99,560 | 62,728 | 0 |

The 108,685 original rows had 9,125 mutually exclusive Phase 02 exclusions. They comprised 1 unknown source/label, 1 missing body, 1,094 dates outside bounds, 25 empty normalized messages, 488 low-information bodies, 3,344 earlier cross-source members and 4,172 duplicates. Zero contradictory eligible identities were recorded. Phase 03 kept all 99,560 rows unchanged and withheld them from fitting and evaluation for lack of verified dispositions. The actual number of unrelated spam, synthetic, ambiguous and other attack rows is unknown.

The paired-ID check found no repeated ID. The hash-verified Phase 02 audit found zero duplicate identities and zero cross-partition keys among 243,019 tracked keys. These include normalized content, templates and subject-thread proxies. The disjoint components include approximate near matches. True campaign IDs, full conversation IDs, independent timestamps and a separate external email holdout are unavailable. Train and validation dates overlap. The test year is 2007, according to supplied dates. There is no evidence here of performance on modern providers.

### MeAJOR v2 · development only · publisher positive reported_phishing · n = 57,125

| Source and publisher class | n | Subject tag | Warning | Filter marker | Source/folder | Explicit label | Promotional terms |
|---|---:|---:|---:|---:|---:|---:|---:|
| trec5 benign | 26,629 | 5 | 3 | 0 | 0 | 0 | 1 |
| trec5 positive | 16,413 | 1 | 0 | 0 | 0 | 0 | 263 |
| trec6 benign | 11,099 | 32 | 1 | 13 | 0 | 0 | 14 |
| trec6 positive | 2,984 | 3 | 0 | 11 | 0 | 0 | 13 |

These [pattern screens](../machine_learning/benchmark.py) overlap and are neither adjudications nor exhaustive. Both classes occur in both development sources, with substantial prevalence differences. Archive conventions and anonymization can still leak origin. Explicit verdict-like markers trigger exclusion in the reviewed reader. Promotional terms only prompt review. No test text was explored. Integrity verification reads the holdout to check file hashes, schemas, IDs and totals. No test predictors were fitted, compared or scored.

**Smallest data fix.** Have qualified reviewers blinded to model outputs adjudicate a representative, group-aware subset of the existing IDs in each split. Require evidence of deceptive solicitation or impersonation for PHISHING, ordinary legitimate correspondence for BENIGN, and exclude uncertain or conflicting cases. Record evidence criteria, reviewer agreement and disagreement resolution privately. Preserve source, groups and partitions. Each of the three private files `datasets/private/phase03/{train,validation,test}.json` maps stable IDs to BENIGN, PHISHING, SPAM, OTHER, SYNTHETIC, UNKNOWN, LEAK or CONFLICT. Absent IDs are UNKNOWN. Independently review and pin all three SHA-256 values in `benchmark.REVIEW_SHA256` keyed by split. Require both classes after exclusions and enough training groups for separate fitting and calibration. Keep test adjudication separate from development. No new dataset or relabeling by heuristic is needed.

## 2. Protocol fixed before comparison

- [Configuration](../machine_learning/protocol.json) uses seed 42 for modeling. Phase 02 membership remains untouched. A training-only smoke run precedes validation. One group shuffle reserves 20% of training groups for sigmoid calibration, trying up to 32 deterministic draws for both classes. Vocabulary, IDF and classifiers fit exclusively on the remaining training groups. No validation refit.
- [Content model](../machine_learning/content_model.py) accepts only normalized text and the subject boundary from [shared extraction](../backend/app/features.py). NFKC, case folding, invisible character removal, whitespace folding and address/link masking are shared. Remove the generic masked token. Keep punctuation for characters. The word analyzer uses two-or-more word characters. Cap subject at 2,048 normalized characters and joined input at 4,096. Prefix truncation can omit later evidence.
- Nonnegative sparse float32 TF-IDF uses L2 normalization per branch. Word unigrams/bigrams cap at 60,000 terms. The combined model adds character 3–5 grams capped at 40,000. Bounded first-seen vocabularies after seeded shuffling limit memory but may miss later terms. No dense document-term matrix. One numerical thread. Multinomial NB alpha 1, logistic regression and LinearSVC C 1, maximum 2,000 iterations. The locked logistic API uses alpha = 1/C. A one-dimensional logistic sigmoid maps each margin to positive-class probability. An unsupported calibration is partial and explicitly labeled as a raw margin.
- [Selection](../machine_learning/evaluation.py) ranks validation average precision for PHISHING, then lower FPR, then lower warm p95, then declaration order. Tolerance zero. Latency can change the winner under an exact statistical tie. Each threshold maximizes validation phishing F1, then minimizes FP, then favors the higher threshold. Scores equal to the threshold are positive. Alternatives are 0.25 and 0.75 for probabilities. No operational threshold is approved.
- [Experiment runner](../machine_learning/experiment.py) records code, environment, lock, fixture or dataset identifiers, membership hashes, settings, calibration parameters, threshold and artifact hash before evaluation. A separate digest must authorize the run. Exclusive file creation blocks overwrite and a snapshot-wide marker prevents reopening a real test across runs. Keep the marker after crashes. Such local guards do not resist administrative deletion. Any use of final results to develop future models requires an independent new holdout.
- Confusion counts and class metrics use scored rows. FP per 1,000 uses benign support, separately reporting scored and all eligible denominators. FN counts missed positives among scored messages. Review counts by class remain separate. Coverage equals scored divided by all eligible rows. Overall detection equals TP divided by all eligible positives. Missing class support or a zero denominator yields unavailable metrics. Brier and ten reliability bins apply to probability scores only.

## 3. Results

**Real MeAJOR experiment blocked.** Zero of four real candidate fits ran. The real selected model, threshold, validation metrics, calibrated probabilities, test matrix, false alerts per 1,000, missed phishing, coverage, benchmark and confidence intervals are all unavailable. Real evaluation remains unused.

### Synthetic-fixtures-v1 · validation · positive PHISHING · n = 8 (4 per class)

The following run tests software behavior on deliberately simple, repetitive phrases. It provides no statistical estimate for email detection. Training used 32 fixtures, with 12 per class across 12 groups for fitting and 4 per class across 4 other groups for sigmoid fitting. Each evaluation split has four separate groups. All four candidates converged without recorded warnings.

| Candidate | Average precision | Threshold | Brier | p50 / p95 ms | Messages/s | At 0.25, FP/1,000 and FN | At 0.75, FP/1,000 and FN |
|---|---:|---:|---:|---:|---:|---:|---:|
| Word NB | 1 | 0.835230 | 0.02515 | 1.598 / 2.003 | 641.6 | 0 and 0 | 0 and 0 |
| Word logistic | 1 | 0.700800 | 0.08071 | 1.610 / 2.058 | 632.2 | 1,000 and 0 | 0 and 2 |
| Word SVM | 1 | 0.746876 | 0.05969 | 1.668 / 3.808 | 512.6 | 500 and 0 | 0 and 2 |
| Word + character logistic | 1 | 0.779396 | 0.03758 | 3.095 / 5.746 | 248.2 | 250 and 0 | 0 and 0 |

At each chosen threshold TN 4, FP 0, FN 0, TP 4. Accuracy, precision, recall, F1 for both classes, macro F1, ROC-AUC, coverage and overall detection were all 1. FPR, FNR, reviews and false alerts were zero. One false alert among four benign fixtures translates arithmetically to 250 per 1,000. The extrapolation has no operational validity. Word NB had the lowest measured p95 after average precision and FPR tied. There was no measurable ranking improvement from characters in these fixtures.

### Synthetic-fixtures-v1 · locked test · positive PHISHING · n = 8 (4 per class)

Only the selected fixture NB was evaluated at 0.8352297384662747. TN 4, FP 0, FN 1, TP 3. The single false negative was under 100 characters. Accuracy 0.875, macro F1 0.8730, average precision 1, ROC-AUC 1, Brier 0.02658. BENIGN precision/recall/F1 were 0.80/1/0.8889 and PHISHING 1/0.75/0.8571. FPR 0, FNR 0.25, zero alerts per 1,000 benign fixtures and one missed positive. Review counts 0/0, coverage 100%, overall detection 3/4. Reliability counts from low to high were 0, 3, 1, 0, 0, 0, 0, 1, 3, 0. The private HTML report contains validation and locked precision–recall curves, confusion matrices, reliability plots, counts and size-binned errors. Sample size and synthetic design preclude meaningful population intervals.

**CPU observations.** Windows 11 build 26300, AMD Ryzen 5 7235HS, 8 logical CPUs, 24 GB installed, no GPU. The benchmark reused eight 11–23 character validation messages, ten warm-ups then 200 sequential calls per candidate, including shared extraction, vectorization and prediction. The fixture NB p95 fell below the provisional 100 ms budget. Real content and end-to-end mailbox latency remain unmeasured. Three fresh CLI processes took 12.69, 11.47 and 13.33 ms to verify and load the run after imports. File caching was uncontrolled. The bundle occupied 3,437 bytes. Peak process working set was 153,387,008 bytes (146.28 MiB) across the fixture experiment. The measured training and comparison section used 2.1875 CPU seconds in 2.4081 elapsed seconds, about 91% of one logical core.

**Separate fixture demonstrations.** The local CLI returned BENIGN at 0.04484834 for the lunch invitation, PHISHING at 0.96066832 for the reserved-domain account warning, and insufficient_evidence with review requested and no score or label for empty input. These are actual fixture-only sigmoid outputs. The fitted data are far too small to establish reliable probabilities.

## 4. PowerShell commands from the repository root

Use PowerShell 7, uv and Python 3.12. Dependency setup may require PyPI. Subsequent commands are offline. The audit requires the existing local research files. Fixture tests need no corpus or Docker.

```powershell
uv sync --project machine_learning --locked --no-build
.\scripts\content.ps1 -Action audit
.\scripts\content.ps1 -Action tests
# Each new fixture run needs a new name. Retain its printed SHA-256 independently.
.\scripts\content.ps1 -Action fixture -Run fixture-v2

# Reuse the separately recorded digest for the measured local run.
$sha = '93a145ee9a90c17aff46a1ec4e01b662303eaff39eddb5915c8e2146c3af4ac6'
.\scripts\content.ps1 -Action predict -Run fixture-v1 -Digest $sha -Subject 'Team lunch' -Body 'Please bring the meeting notes to lunch tomorrow.'
.\scripts\content.ps1 -Action predict -Run fixture-v1 -Digest $sha -Subject 'Urgent account warning' -Body 'Verify your password at https://example.invalid/check'
.\scripts\content.ps1 -Action predict -Run fixture-v1 -Digest $sha
# For a local harmless sample use -Eml .\sample.eml instead of -Subject and -Body.
# Generate once per stage. The fixture-v1 report already exists.
.\scripts\content.ps1 -Action report -Run fixture-v2 -Digest (Read-Host 'Trusted fixture-v2 lock digest')

# After adjudication only. Training includes smoke, calibration and validation.
.\scripts\content.ps1 -Action train -Run meajor-v1
$lock = Read-Host 'Trusted meajor-v1 lock digest from the training run'
.\scripts\content.ps1 -Action report -Run meajor-v1 -Digest $lock
# Once, after validation lock review
.\scripts\content.ps1 -Action evaluate -Run meajor-v1 -Digest $lock
.\scripts\content.ps1 -Action report -Run meajor-v1 -Digest $lock

# Existing service regression only, with Phase 01 Compose running
.\scripts\run-tests.ps1
```

## 5. Acceptance

| Requirement | Status | Evidence |
|---|---|---|
| Genuine permitted examples and intact splits | PARTIAL | Hash and grouping checks passed. Genuine phishing dispositions remain unresolved. |
| Three primary models and character comparison | PARTIAL | All four executed on fixtures. All four real fits blocked. |
| Calibration, selection, threshold lock and evaluation | PARTIAL | Protocol and once-only fixture evaluation exercised. Real evaluation untouched. |
| CPU performance and resources | PARTIAL | Recorded for fixture workloads only. |
| Reload and CLI | PASS for fixture scope | Digest verification, parity and three predictions exercised. No real-data bundle. |
| Tests, reproducibility, exclusions and documentation | PASS for implemented scope | [Validation evidence](TEST_RESULTS.md) and [model card](MODEL_CARD.md). |

Stop at Phase 03. No approved release or operational detection claim.
