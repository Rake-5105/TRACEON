# Phase 04.5B dataset enhancement and reviewer pilot

19 December 2026 · **Pilot prepared for owner review**

| Area | Status | Observed result |
|---|---|---|
| Data reconciliation | PASS | 57,125 development records joined to their original rows. All expected totals and development link overlaps matched. |
| Review tooling | PASS | Two blinded local passes, resume, skip, abstention and aggregate reporting validated with fixtures. |
| Pilot preparation | PASS | 50 training messages in 50 groups. Each link stratum has 25 messages. No shortfall. |
| Human review | PENDING | A 0/50, B 0/50, zero paired reviews and agreement unavailable. All 50 await adjudication. |
| Real email training eligibility | BLOCKED | Zero approved BENIGN or PHISHING groups. Phase 03 approval pins are empty. |
| Supervised hybrid training eligibility | BLOCKED | Zero approved same-email intersections. Site overlap and missing authentic headers constrain future evaluation. |

## Recovery and validation

Preparation used snapshot `34cdf538d403acc7` and its audited manifest. The pinned MeAJOR hash is `5bf5371897ab4e4aa7ac6d8f499869e6c32e4456ed09636731e4069947b69f4f`. Before and after preparation the workflow verified all three inputs, 18 frozen outputs, six locked model files and two consumed markers. It reused the Phase 02 logical CSV reader and normalization to recompute every development ID from the logical row number and normalized content hash. Rows also had to match the frozen source. Duplicate IDs or row numbers, a group across development splits, source or identity mismatch, missing rows and out-of-baseline totals prevent publishing the batch. A failed reconciliation can be inspected through an aggregate-only discrepancy file under the private root. Test artifacts were accessed for integrity only. See [Phase 04.5A audit](PHASE_04_5_DATASET_AUDIT.md) and [recovery implementation](../machine_learning/review_pilot/recovery.py).

| Development measure | Observed | Expected from audit |
|---|---:|---:|
| Training | 43,042 | 43,042 |
| Validation | 14,083 | 14,083 |
| Total | 57,125 | 57,125 |
| At least one accepted link | 22,870 | 22,870 |
| No accepted link | 34,255 | 34,255 |
| Usable subject, body, link, sender-domain proxy and consistent attachment count | 21,820 | 21,820 |
| Accepted link occurrences including repeats | 106,793 | 106,793 |
| Approved email decisions at audit time | 0 | 0 |

Of the 34,255 emails without accepted links, 31,821 had no link list or placeholder, 1,454 had invalid-only lists and 980 had placeholder-only evidence. There were 10,205 rejected link occurrences and zero parser failures. A message can contain both accepted and rejected occurrences. Placeholder presence is also recorded separately from its status. The sidecar stores the first 256 accepted occurrences per message in original order with source positions, 16 lexical fields and hashed fingerprint and site identifiers. The accept, reject and unique totals cover the whole bounded CSV field. Exactly 280 accepted occurrences exceeded the storage cap and remain counted. Overlap validation used all accepted keys before that cap.

The sidecar records sender-domain availability, attachment-count consistency and attachment type availability. Known zero attachments is distinct from unknown. Sender domain is a CSV proxy with unknown authenticity. Transport headers and authentication evidence remain unknown. The existing Phase 03 content extractor still takes subject and body as inputs. Each private sidecar record references its own verified source row. The sidecar stores neither the original message text nor URL strings. It contains pseudonymous row-level data and belongs in private storage.

## Sampling and bias

The default run uses seed 42 and stable ID ordering. For each link stratum it alternates publisher classes over seeded shuffled candidates while enforcing one item per training group across the entire batch. It then shuffles the resulting batch and assigns cryptographically random opaque review IDs. Regenerating with the same seed, size and snapshot reproduces membership, while opaque IDs are fresh for each run. Publisher labels serve only to diversify sampling. They place no constraint on reviewer verdicts.

| Pilot stratum | Publisher-reported benign | Publisher-reported phishing | Total |
|---|---:|---:|---:|
| At least one usable link | 13 | 12 | 25 |
| No usable link | 13 | 12 | 25 |
| Total | 26 | 24 | 50 |

| Development stratum | Messages | Usable link | Usable sender domain | Attachment present | All five feature conditions |
|---|---:|---:|---:|---:|---:|
| Train / reported benign | 26,629 | 3,833 | 26,483 | 1,058 | 3,643 |
| Train / reported phishing | 16,413 | 13,638 | 15,690 | 21 | 12,913 |
| Validation / reported benign | 11,099 | 3,423 | 10,990 | 178 | 3,340 |
| Validation / reported phishing | 2,984 | 1,976 | 2,922 | 10 | 1,924 |

Usable links occur in 14.39% of reported benign versus 83.09% of reported positive training records. In validation the rates are 30.84% and 66.22%. Attachment presence shows the opposite association in training. Both patterns could reflect corpus conventions, availability and noisy labels. Blinded reviewers will estimate review effort, disagreement and defensible label yield within this selected batch. These counts cannot estimate phishing prevalence or the yield of a representative sample.

## Leakage and future evaluation

- Recomputed 146 shared conservative link fingerprints and 132 shared site identifiers across email training and validation. A shared fingerprint identifies the same conservatively normalized URL. A shared site can reflect unrelated paths, pages or messages on common infrastructure.
- Phase 04.5A measured 370 sites shared between email development and the URL training pool, affecting 3,011 link-bearing emails, with zero shared fingerprints across those pools. This phase uses the prior cross-pool evidence. See [Phase 04.5A overlap audit](PHASE_04_5_DATASET_AUDIT.md#additional-development-only-overlap-check).
- For a future separately approved evaluation, treat a link-bearing email as unseen-site only when all accepted sites are absent from the relevant training pools. Report all-known and mixed-site emails as separate cohorts. Report linkless and unscorable cases separately and include them in email-level coverage. Keep repeated fingerprints across boundaries out of independent estimates or group them before creating a separately versioned split. Do not use repeated patterns or mixed-site rows to support an unseen-site claim. Use group-disjoint out-of-fold base scores if a later phase fits fusion.
- The Phase 04 Random Forest scored 99.8272% accuracy on the now-consumed PhiUSIIL test. All its benign development examples were HTTPS www root URLs. A separate independent evaluation needs legitimate deep links from newsletters, receipts and account notifications, plus comparable phishing from similar capture periods and channels. Preserve the distinction between email and URL labels. Phase 04 provides eleven deterministic metadata observations and lacks original headers for supervised metadata training. Deployment remains withheld. See [Phase 04 results](PHASE_04.md) and [metadata rules](METADATA_RULES.md).

## Run the local review

Use PowerShell 7 from the repository root, with the existing `machine_learning/.venv` environment. The default run is already prepared. Start with reviewer A in an interactive local terminal without transcription, redirection or screen sharing.

```powershell
.\scripts\review-pilot.ps1 -Action review -Run pilot-v1 -Reviewer A
```

Give the second authorized human a different local reviewer code of 3–32 lowercase letters, digits, underscores or hyphens. Have reviewers take separate sessions and keep each other's answers and sampling information private. The same owner account runs the supervised local terminal. Windows ACLs restrict the pilot to that owner and system principals. Slot codes and self-attestation separate the application passes, while the owner and administrators retain filesystem access. The tool does not authenticate the reviewer as a distinct human.

```powershell
.\scripts\review-pilot.ps1 -Action review -Run pilot-v1 -Reviewer B
```

Choices are committed as they are entered, with a reason code and UTC database timestamp. Reopen the same slot with the same assigned code to resume. Press `k` to skip an item until the next session, `u` to submit UNKNOWN with a reason, or `q` to exit. Responses cannot be replaced through the reviewer interface. Keep provisional responses intact. If an owner later authorizes adjudication, store any resolution as a separate record linked by the private review ID.

| Key | Decision | Guide |
|---|---|---|
| p | PHISHING | Concrete deceptive solicitation such as impersonation to obtain credentials, money or sensitive information. |
| b | BENIGN | Available context supports a legitimate purpose. Absence of visible danger is insufficient. |
| s | SPAM_OTHER | Unsolicited promotion or generic spam without sufficient evidence of phishing. |
| m | MALICIOUS_OTHER | Evidence of another threat with insufficient evidence of phishing. |
| u | UNKNOWN | Redaction, language, missing context or contradiction prevents a defensible call. |
| x | EXCLUDE | Corruption, duplicates, synthetic material or direct label leakage invalidate the item. |

Judge the available evidence. A URL, urgency, mismatch or source label alone does not establish phishing. Do not visit destinations or send material outside the local session. The presentation strips terminal control characters, extracts visible plain text, masks known corpus and spam-filter cues, suppresses addresses, URL paths, user information, queries and recognizable token patterns, and defangs up to five host hints. It omits publisher labels, dataset name, split, group, stable IDs, model scores and the other pass's decisions. The preview bounds are 1,000 subject and 12,000 body characters. Masking is heuristic. If context is insufficient or direct label leakage is visible, use UNKNOWN or EXCLUDE as appropriate.

Owner commands for summary, fixtures and creating another batch under a new name are below. Re-running preparation with an existing name stops before replacing files. Use the summary after the blinded passes so one review cannot influence the other. Agreement is the observed exact-match fraction over paired provisional decisions submitted under two distinct, self-attested reviewer codes. Only genuine independently completed human passes qualify for interpretation. A single pass is provisional. Agreement provides no automatic approval.

```powershell
.\scripts\review-pilot.ps1 -Action summary -Run pilot-v1
.\scripts\review-pilot.ps1 -Action tests
.\scripts\review-pilot.ps1 -Action prepare -Run pilot-v2 -Size 50 -Seed 42
```

The ignored private run contains `features.jsonl`, `selection.json`, `aggregate.json` and, after review begins, `responses.sqlite3`. The summary displays coverage, counts per decision and pass, conflicts, unresolved count and distinct approved groups per class. All pilot decisions remain unresolved for approval purposes. The aggregate before review showed zero decisions and zero approved groups for both classes. Use only the named interactive commands to view real records locally.

## Remaining Phase 03 eligibility

The existing reader takes a private JSON map from stable email ID to disposition for each of `train`, `validation` and `test`. All three maps require separate genuine review and exact SHA-256 pins in `benchmark.REVIEW_SHA256`. It accepts BENIGN and PHISHING for fitting and recognizes SPAM, OTHER, SYNTHETIC, CONFLICT, UNKNOWN and LEAK as exclusions. Absent IDs become UNKNOWN. Out-of-split IDs are rejected. Its original text-based leakage screen can override a disposition to LEAK. A verdict hidden for presentation still needs that independent leakage check. Any future mapping of SPAM_OTHER, MALICIOUS_OTHER or EXCLUDE must preserve the original reasons and remain outside binary training. No verdict propagates to other members of the group. See [review gate](../machine_learning/benchmark.py) and [content experiment protocol](CONTENT_ML_REPORT.md).

The implemented checks require both classes in train, validation and test, disjoint split groups, and unique eligible IDs and content. For calibration they search up to 32 seeded group splits using 20% of training groups, requiring both classes on each side. There is no fixed numeric minimum approved group count in the existing code beyond these feasibility checks. Statistical adequacy still needs owner review. The 50 training-only pilot cannot satisfy validation or test approval. Human adjudication, independent authorization and any digest registration belong to a later approved step.

## Verification record

- Ruff passed for the pilot package. The 17 fixture cases passed. They cover multiline CSV, paired linkage, identity and digest rejection, missing and malformed inputs, ordering and truncation with networking disabled, group uniqueness, split exclusion, reproducibility, masked terminal output, separate provisional decisions, resume, disagreement, the absent promotion action and Git exclusions.
- Actual preparation and the offline summary completed. The sidecar hash matched its recorded digest. The selection contains 50 distinct groups and opaque IDs. Windows ACLs on the private root, run and all three output files were checked. `git check-ignore` confirmed the feature, selection, response and aggregate paths are ignored. Git contained no tracked source datasets, snapshots, pilot material or saved model runs.
- The existing Phase 03 content bundle remains a synthetic-fixture exercise. Real fitting and holdout scoring remain blocked. The Phase 04 URL classifier remains a research model. The implementation ended at the reviewer-ready pilot.

See [test record](TEST_RESULTS.md) for the exact check outcomes.
