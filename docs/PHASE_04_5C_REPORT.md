# Phase 04.5C experimental content classification

19 December 2026 · **PASS for the weak-label research handoff**

The owner authorized `meajor_weak_v1` as an explicit experimental profile. Target order is REPORTED_BENIGN, REPORTED_POSITIVE. The positive class contains publisher-reported positives from the historical TREC collections and may include generic spam. All performance estimates measure agreement with that target. The independent label requirements in Phase 03 remain in force. The human pilot is optional for this experiment. See [Phase 03 report](CONTENT_ML_REPORT.md) and [Phase 05 comparison](PHASE_05_REPORT.md).

## Data and grouping

The run verified the pinned snapshot `34cdf538d403acc7`, the Phase 04.5B source and sidecar digests, and the preserved model files and evaluation guards. It matched 43,042 TREC5 and 14,083 TREC6 IDs to the sidecar and verified 22,870 development messages with accepted URLs and 21,820 complete proxy intersections. The 42,435 TREC7 test records were sealed. File digests were checked before and after the run.

The pre-fit plan used seed 42. It combined existing template, duplicate and thread groups with repeated URL fingerprints recorded in the sidecar. This produced 28,393 TREC5 components and left the largest component of 1,182 records intact. The sidecar caps stored occurrences at 256 per message. Group separation covers stored fingerprints. Additional unrecorded relationships remain possible. Exact stage IDs and eligibility indicators are stored in the private run manifest. Selection and threshold choice used separate subdivisions of D.

| TREC5 stage | Publisher benign before screen | Publisher positive before screen | Eligible benign | Eligible positive | Eligible original groups |
|---|---:|---:|---:|---:|---:|
| A fit | 15,978 | 9,848 | 15,971 | 9,847 | 20,177 |
| B sigmoid fit | 2,663 | 1,641 | 2,663 | 1,641 | 3,323 |
| C fusion fit | 3,994 | 2,462 | 3,994 | 2,462 | 4,860 |
| D selection | 1,997 | 1,231 | 1,997 | 1,231 | 2,353 |
| D threshold | 1,997 | 1,231 | 1,996 | 1,231 | 2,426 |

Nine training emails screened positive for possible leakage cues. Six had verdict-like subject prefixes and three had warning cues. They remained in their frozen partitions and were ineligible for fitting or scoring. The training text uses the existing shared normalization and masks, with at most 4,096 characters and a shared sparse TF-IDF vocabulary of up to 60,000 word unigram and bigram features. Only A fitted TF-IDF. The candidates each had 12 additional unrecognized A inputs and one unrecognized B input. IDs, source names, dates, label columns, folder names, filters and reviewer data did not enter the fitted feature table.

## Selection and handoff

| Candidate | D-selection average precision | Scored of 3,228 | Warm p50 / p95 ms | Candidate fit and calibration seconds |
|---|---:|---:|---:|---:|
| Multinomial Naive Bayes | 0.993840 | 3,228 | 1.612 / 2.712 | 0.092 |
| Logistic Regression | 0.990990 | 3,228 | 1.748 / 2.744 | 0.639 |
| **LinearSVC** | **0.995695** | **3,228** | **1.286 / 2.328** | 0.573 |

The fit times follow shared TF-IDF construction. Each timing used 12 warm-ups and 120 internal selection messages. No candidate fit warnings were recorded. LinearSVC won on average precision. Its native decision margin feeds the B-only sigmoid. Threshold **0.5521574751462884** maximized publisher-positive F1 on D-threshold, with fewer false positives as the tie-breaker. Phase 05 received 6,455 independent scored emails from C. Reload parity passed at absolute tolerance (10^{-7}). The existing content bundle loader rejected the experimental file. Fixture and verified model paths are separate.

The data-only content bundle is 4,488,831 bytes. The experiment ran on the existing Windows 11, Python 3.12.10, NumPy 2.5.5 and scikit-learn 1.10.0 environment with one numerical thread. The protected run is in `datasets/private/phase045b/experiments/weak-v1`. See [run commands, explanation contract and development outcomes](PHASE_05_REPORT.md).
