# Content model card • Phase 03

**Release withheld.** The only verified bundle for this report is `fixture-v1`, a synthetic wiring demonstration. It has no validated real-world phishing capability. No model is connected to FastAPI, the worker or the dashboard. Never use this output to judge a sender, quarantine mail, assign global risk or assure safety.

## Intended use

Exercise the offline CPU code, inspect aggregate measurements and test local inference. See the [experiment report and CLI](CONTENT_ML_REPORT.md) for the decision rule, operating points, input restrictions, dataset limitations and blocked real work. The real snapshot is `34cdf538d403acc7`. Historical TREC spam-derived labels cannot reliably exclude unrelated spam. The synthetic bundle contains no MeAJOR fit.

## Local interface

Use `experiment.trusted(folder, expected_lock_sha256)` once with the backend directory on PYTHONPATH and the locked `machine_learning` environment. Keep its returned model in memory and call `model.predict(Message(subject, body))` or `model.predict(local_eml_bytes)`. Supply an empty body string for a subject-only example. The shared parser selects plain or visible HTML text from bounded input and ignores attachments. Maximum EML size is 1 MiB and the shared text limit is 128,000 characters per field. Use only harmless local inputs. Command-line arguments may be recorded in shell history.

The model consumes only normalized text and uses subject length to reconstruct the field boundary. No sender metadata, source tags, file paths, reputation or URL classifier is supplied. PHISHING is class 1 and BENIGN class 0. A score at or above the locked threshold maps to PHISHING. The result includes status, review flag, reason, score type, score, threshold and version. Unsupported, malformed, empty or unrecognized inputs produce insufficient_evidence and request review with null label and score. A decision margin is unbounded. A sigmoid output has range 0–1 but its real-world calibration is unverified.

## Evidence and limitations

- Fixture-only Multinomial NB with word TF-IDF, sigmoid trained on separate training groups and threshold 0.8352297384662747. The split used 24 fitting, 8 calibration, 8 validation and 8 synthetic test examples. The locked test missed one positive. Tiny vocabulary, repetitive language and artificial class balance make transfer and prevalence estimates invalid.
- Truncation, templated replies, masking, first-seen vocabulary limits, unsupported languages, unobserved campaigns and missing contextual evidence may produce false alerts, misses and abstentions. There was no independent modern email holdout, multilingual evaluation, operational threshold study or deployment security review.
- The target of 100 ms applies to warm local content classification only. The fixture benchmark cannot establish production throughput or memory needs.
- Keep the original private run, predeclared rules and test marker intact. Do not promote the fixture model. Real training requires independently verified targets and review of source leakage. Future changes informed by holdout outcomes need a fresh independent holdout.

## Separate experimental profile

The separate `meajor_weak_v1` experiment fitted real TREC5 rows against publisher-reported targets and selected a LinearSVC with a training-only sigmoid. Its TREC6 development precision and recall were 79.89% and 81.37% for REPORTED_POSITIVE. The original Phase 03 loader rejects the separately versioned weak-label bundle. The TREC7 holdout remains sealed and independent label approval is pending. See [experimental content report](PHASE_04_5C_REPORT.md).

## Integrity record

Artifacts are private under `models/content/fixture-v1/`. Only load locally generated bundles. The CLI checks an independently supplied lock digest, the lock's bundle digest, class order, feature and format versions, configuration, numerical sizes and the scikit-learn version. It loads data-only JSON. A digest obtained from an untrusted artifact directory cannot establish trust. Keep a separate trusted copy of the lock digest. No signature or protected registry is implemented.

| File | SHA-256 |
|---|---|
| lock.json | `93a145ee9a90c17aff46a1ec4e01b662303eaff39eddb5915c8e2146c3af4ac6` |
| bundle.json | `6bcee473a51bcc27f43f0abd100d15334aec09ee0bf451bb52d2dce8479d9fbb` |
| test.json | `46491c55493eddfaad8f9043df07b9f4b5069220a093f24f4c0dcba456287ec1` |
| machine_learning/uv.lock | `0d6170bfa3c4459eaa9d3f7fbe6cf9a7facfd64d29c63eac7412658078069b44` |
