# Machine-learning strategy

## Research question

Does a resource-conscious, explainable fusion of content, URL, authentication/header and attachment evidence improve phishing/malicious-email detection and operational false-positive trade-offs over individual baselines on leakage-resistant, temporally and campaign-separated evaluation?

## Data and split design

Phase 04 [compared three real URL baselines](PHASE_04.md) and locked a calibrated forest using [validation-only decisions](../machine_learning/url_lab/protocol.json). Treat the resulting estimates as benchmark-specific. The forest missed 17/93 validation positives matching the legitimate format. Require independent, realistic URL coverage before operational use. Do not reuse the recorded final test for development. [Metadata signals](METADATA_RULES.md) remain unweighted observations. Any later learned integration requires domain-overlap checks and independent predictions.

Phase 03 implemented [content experiments](CONTENT_ML_REPORT.md) with [predeclared settings](../machine_learning/protocol.json). Real fits and final evaluation are blocked by spam-derived annotations. No frozen dataset was altered. Keep development and holdout reviews separate. Independent label reviewers must exclude unrelated spam, other attacks, ambiguity, conflicts, synthetic content and leaked verdicts. Require support from both classes and disjoint groups in all partitions. Any future model development informed by test findings requires a new independent final holdout.

Phase 02 implemented the [versioned offline contract and split protocol](PHASE_02.md). The archived benchmark uses email source families with a 2007 test holdout and a separate site-grouped URL split. The two tasks use different label semantics. The fitted numeric moments come only from each training partition. Before supervised research, review the email targets and measure URL scheme bias. Neither test partition may inform feature selection, hyperparameters or thresholds.

Build data provenance and dataset audit before model training. Normalize labels to a documented taxonomy (phishing, malicious, spam/other, benign, unknown) without treating all spam as phishing or popularity as proof of safety. Deduplicate exact messages and audit near-duplicate/template families. Split by campaign/template and, where timestamps allow, chronological holdout; keep related threads and domains from leaking across partitions as feasible. Proposed 70/15/15 train/validation/test is a starting hypothesis only. Fit vocabulary, scaling, selection, calibration and thresholds on train/validation only. Freeze test until model decisions are locked. Add cross-dataset evaluation; document distribution shift and label disagreement.

## Candidate progression

1. Content: word and character TF-IDF; Multinomial NB, Logistic Regression, Linear SVM. Calibrate models needing probabilities; linear SVM raw margins are not probabilities.
2. URL: length, token, character, host/path, encoding, IP literal, punycode and obfuscation indicators; Random Forest or XGBoost candidates. Avoid live-fetch-only features in offline test unless timestamped snapshots exist.
3. Metadata: implement deterministic forensic rules and typed features first. Supervised metadata learner only if sufficient representative labels and reliable evidence availability.
4. Context: DistilBERT candidate only after baselines, adequate corpus, licensing/privacy review, CPU/GPU latency and memory benchmarks. Avoid sending mail to hosted model APIs by default.
5. Correlation/anomaly: cosine/SimHash/MinHash for similarity and DBSCAN for grouping; Isolation Forest for optional mailbox behavior after baseline history. These produce leads, not maliciousness proof.
6. Feedback/drift: analyst-reviewed labels, drift monitor candidate (e.g. ADWIN on defined stream statistic), staged retraining, holdout gate, signed artifact promotion and rollback. Do not online-learn directly from unreviewed feedback.

## Hybrid decision

Experimental pipeline: stage 1 cheap checks and content baseline; stage 2 header/URL/attachment features; stage 3 optional costly contextual model and TI; stage 4 calibrated fusion, contradiction/missingness handling and explanation. Proposed initial weights (content 0.30, URL 0.25, headers 0.20, TI 0.15, attachment 0.10) are hypotheses only. Unknown source status must be represented separately from negative evidence and must not reduce score as benign. Compare a trained fusion model only when enough clean validation data exists. Calibrate probabilities and select operating threshold against explicit false-positive/false-negative costs; route low-confidence/conflicting cases to review. Preserve preliminary and final verdicts.

## Explanations

Linear token contributions and feature contributions for transparent baselines; SHAP only where method/model compatibility and runtime are acceptable. Explanations are evidence summaries, not causal proof. Keep model explanation separate from deterministic rule, provider Authentication-Results and threat-feed observation. Record artifact digest/version, feature schema and calibration version.

## Evaluation

Report per-class precision/recall/F1, macro/weighted F1, PR-AUC, ROC-AUC, confusion matrix, FPR/FNR, Brier/reliability calibration, abstention/review rate, latency distribution, peak memory, CPU/GPU utilization and throughput. Include confidence intervals where sample size supports them. Compare individual models vs fusion, ablate each source, analyze errors by provider/dataset/time/campaign and evaluate unseen campaigns and cross-dataset transfer. Benchmark CPU baseline and optional GPU context model on stated hardware/workload. No metrics until measurements are made.

## Reproducibility and release gates

Store dataset snapshot/hash and license record, split IDs, code/version, feature schema, seed, environment lock, training config, calibration, metrics, model digest and approval. Exclude personal data unless consent/legal basis and minimization are established. Model files are untrusted supply-chain artifacts; verify provenance/hash and load only trusted formats. Joblib/pickle can execute code: never load untrusted artifacts. Promote only after frozen-test evaluation, security review, latency gate and analyst review.
