# URL model card • phi-v1

**Offline research only. Operational use withheld.** This Random Forest estimates agreement with PhiUSIIL's phishing URL labels. It cannot identify malware distribution, establish a site's current status, verify sender identity or decide that a message is safe. It flagged both harmless reserved-domain fixtures. Do not use it to block navigation, quarantine mail or assign a combined email risk score.

## Population and selection

Arvind Prasad and Shalini Chandra, [PhiUSIIL, UCI 967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). See [registry](DATASET_REGISTRY.md) for source attribution and [Phase 04 report](PHASE_04.md) for preparation, operating points, coverage and limitations. The binary target is publisher-labeled phishing versus legitimate. A popularity rank, a link's containing message and external intelligence never supply labels.

The [predeclared comparison](../machine_learning/url_lab/protocol.json) chose Random Forest by validation average precision. The model uses 100 trees, maximum depth 12, square-root feature sampling, minimum leaf size 3 and seed 42. No resampling. Separate training groups supplied the calibration fit. Positive probability is the sigmoid of 1.5039000572509365 times the forest log-odds plus 1.0450116202534259. Clip the input probability to [0.000001, 0.999999] before taking log-odds. Class order is BENIGN then PHISHING. A calibrated probability at or above **0.6924983126951139** maps to PHISHING. An unscored input has null verdict and score.

The frozen test yielded 15,026 true positives, 51 false negatives, 10 false positives and 20,217 true negatives. One positive required review. This is a site-separated historical benchmark. In development, legitimate examples exclusively used HTTPS, www and a bare root. In validation, only 93 phishing URLs matched that shape. The forest missed 17 of those. Its scores cannot be interpreted as reliable mailbox probabilities. Dates, real mailbox prevalence, trustworthy subtype labels and independent modern data are unavailable.

## Feature and inference contract

Phase 05 reused the locked forest as an offline research signal. At the D-tuned email comparator threshold, max URL scoring flagged all 3,385 publisher-benign messages in the matched TREC6 linked subset. The report pairs these results with the content classifier on identical IDs. This transfer check supports the existing decision to withhold release. See [Phase 05 comparison](PHASE_05_REPORT.md#matched-url-comparison).

[URL schema url-1.0](../machine_learning/url_lab/signals.py) extends [Phase 02 v1.0.0](../backend/app/features.py) without changing its output. The raw string is bounded to 8,192 characters. Require absolute HTTP(S) with a parseable host and acceptable port. Non-HTTP, relative, empty, oversized, malformed and nonregistrable inputs return fixed reasons. Unknown multi-label suffixes follow the Phase 02 last-two-label fallback. A suffix list is a grouping aid, never proof of registration. IP literals use their canonical address as the site and have zero subdomain depth.

Ordered predictors are length, host_length, dots, digits, escapes, path_depth, query_fields, https, userinfo, ip_literal, punycode, path_length, subdomain_depth, delimiters, unusual_port and unicode. The first eleven reproduce the frozen Phase 02 URLFeatures exactly. Extra features count original path characters, labels above the pinned site and occurrences of slash, question mark, ampersand, equals, colon, hash, at, hyphen, underscore and dot. The final flags indicate an explicit port outside 80/443 and any non-ASCII text. Preserve encodings. Inputs to the fitted estimator are float32. No raw host, ID, file name, corpus-wide statistic, webpage content or feed verdict enters the vector.

From the repository root with the locked environment set up, the following starts a reusable Python session.

```powershell
$env:PYTHONPATH = "$(Resolve-Path backend);$(Resolve-Path machine_learning);$(Resolve-Path machine_learning/url_lab)"
.\.tools\u04\Scripts\python.exe
```

```python
from model import load
predictor, manifest = load("phi-v1", "56f61b32baaf30dac2bb4dacb1c85dd49b273b4a85e058293fc4a7dde46c20f0")
single = predictor.url("https://www.example.org/")
batch = predictor.batch(["https://www.example.org/", "/relative"])
message = predictor.email(b"Subject: example\r\n\r\nhttps://www.example.org/")
```

Reuse the loaded predictor. A batch is ordered and limited to 256 items. A message returns independent metadata observations, an absent metadata model and one result per attempted distinct URL with local ID and occurrence count. IDs are local to the response. A conservative fingerprint normalizes scheme, IDNA host and default port and preserves user information, path, query order, encoding and fragment. Only the first occurrence supplies lexical features. The shared MIME parser extracts visible HTTP(S) text and matching anchor destinations from the preferred body. It ignores attachments, relative anchors and unsupported protocols. Over 256 extracted occurrences, oversized links or invalid MIME cause extraction_failure with unknown counts.

In the counts object, total counts extracted occurrences. Unique, analysed, flagged, skipped and truncated count distinct fingerprints. Analysed means scored, flagged is the positive subset, skipped means attempted but unscored, and truncated means beyond the default 64 distinct-link analysis budget. Unique equals analysed plus skipped plus truncated. No_links means no supported occurrences from that adapter. Partial_analysis can still contain positive results. No_detected_url_risks is limited to complete scored links. None is a global email verdict.

## Integrity

Local private directory `models/url/phi-v1/`. The project wrapper accepts a restricted run name and an independently retained SHA-256 for its lock. It verifies the digest before parsing the manifest, checks configuration and schema, then verifies the bounded bundle before reconstruction. The forest is data-only JSON arrays. No pickle or Joblib objects are loaded. Future XGBoost runs must also restrict native UBJ loading to trusted local exports. Preserve the independent digest in a trusted record. A co-located hash alone supplies no authenticity. No signing service was added.

| File | SHA-256 |
|---|---|
| lock.json | `56f61b32baaf30dac2bb4dacb1c85dd49b273b4a85e058293fc4a7dde46c20f0` |
| bundle.json | `6d9813b210540d5babad99aefe873901cf42cd98fcf2fece975b51658812d0e8` |
| test.json | `0cfb6290d063eac7b0d31f379fbf59e5b7734ed1c54a75f59087efcec075bb2a` |
| machine_learning/url_lab/uv.lock | `930eea0138426ba8f4446b215ba2a00810d4b173fe9a1066e205fdf61213a716` |

Preserve the snapshot-wide `.opened` marker under `models/url`. A local exclusive file prevents accidental repeats, with no protection against intentional deletion. Never retune on the recorded test. A future operational assessment needs separately collected, independently reviewed data with representative benign deep links and comparable phishing formats.
