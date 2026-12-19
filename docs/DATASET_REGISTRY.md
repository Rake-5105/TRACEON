# Dataset registry and research protocol

## Phase 02 acquisitions

Retrieved 2026-12-16 for offline research. Both release records specify [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Credit the authors, link the license and identify modifications when sharing derivatives. Personal data and upstream rights still require review. This repository publishes aggregate statistics, hashes and code only. Keep source CSVs, message content, URL strings and row-level outputs private on access-controlled local storage. No live mailbox was accessed.

### Email text

Francisco Cardoso, João Vitorino, Paulo Mendes, Eva Maia and Isabel Praça, GECAD, **[MeAJOR v2.0](https://zenodo.org/records/18471483)**, February 2026, DOI 10.5281/zenodo.18471483. Use the Zenodo author record for contact. The released UTF-8 CSV `meajor_cleaned_preprocessed.csv` is 191,121,228 bytes. Its published MD5 `aa8f59e96787cbd696c0b650e5400dc9` matched. The SHA-256 pins and exact retrieval URLs are in [sources.py](../backend/research/sources.py).

Of 108,685 rows, 60,650 carry `0.0` (reported benign), 48,034 carry `1.0` (reported phishing), and one has no source or label. There are 1,455 empty subjects and one empty body. The published description lists five original collections. Only `trec5`, `trec6` and `trec7` appear as nonempty source tags. The [NIST spam track](https://trec.nist.gov/data/spam.html) concerns spam and notes privacy concerns for the later original corpora. We used the authors' anonymized release only. The historical tags and publisher labels cannot establish independently confirmed phishing or actual campaign membership. Treat both classes as weak labels and review before any supervised use.

Only subject and body feed content extraction. Source tag and reported date constrain the split. Discard sender/recipient fields, raw URL lists, upstream engineered values and attachment metadata from model inputs. The source has anonymization placeholders and unreliable dates. The original MIME structure, authentication evidence and actual delivery times are unavailable. Masking reduces exposure but cannot guarantee anonymity.

**Phase 03 disposition** [The audit](CONTENT_ML_REPORT.md) verified the release mapping and file integrity. The [TREC provenance discussion in the independent transfer study](https://www.mdpi.com/1999-5903/18/12/653) supports restricting these labels to corpus agreement. Unrelated spam cannot be reliably separated with the supplied annotations. All 99,560 frozen records remain excluded from supervised phishing research pending adjudication. No additional data was acquired.

### Website URL strings

Arvind Prasad and Shalini Chandra, **[PhiUSIIL Phishing URL (Website)](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)**, UCI record 967, donated March 2024, [associated paper](https://doi.org/10.1016/j.cose.2023.103545). UCI lists the contributors and variable definitions. The [official UTF-8 CSV](https://archive.ics.uci.edu/static/public/967/data.csv) is 56,854,345 bytes. Its 134,850 legitimate (`1`) and 100,945 phishing (`0`) records match UCI's class counts. Both required columns were populated. Only `URL` feeds lexical extraction. Ignore file names, page observations, corpus-derived probabilities and other supplied predictors. No per-record capture timestamp supports a time split. Query strings may contain identifiers. No sites are visited or reputation services queried. These labels apply only to URLs at collection time.

### Domain grouping resource

The [Public Suffix List](https://publicsuffix.org/list/) (Mozilla Public License 2.0) is an offline grouping aid. The 2026-12-13 release and [archived source revision](https://github.com/publicsuffix/list/blob/52389f110536e0a394bb64e93ed532183506f2da/public_suffix_list.dat) contain identical non-comment rules. The two file hashes differ because the distributed copy adds version comments. Rebuilds fetch the pinned revision. Both hashes are checked. The private suffix section is included.

See the [engineering protocol](PHASE_02.md) and [aggregate manifest](phase02-manifest.json) for modifications, observed distributions, exclusions and reproducibility checks.

## Other candidates from Phase 00

These candidates remain outside the current snapshots. Access, privacy and reuse conditions must be checked before acquisition. No dataset is universally representative of modern targeted phishing.

| Candidate | Intended value | Known caveat / action |
|---|---|---|
| [Enron Email Corpus (CMU)](https://www.cs.cmu.edu/~enron/) | Historical benign organizational email, threads and metadata | CMU reports ~0.5M messages from ~150 users; its version excludes attachments and has redacted some messages. Historical, sensitive personal/business content and integrity caveats; review terms and minimize; not modern universal benign baseline. |
| [SpamAssassin public corpora](https://spamassassin.apache.org/old/publiccorpus/) | Ham/spam baseline and MIME examples | Spam is not synonymous with phishing. Verify source dates, labels, duplicates and corpus-specific terms; software license does not automatically settle corpus data rights. |
| [Nazario phishing corpus](https://monkey.org/~jose/phishing/) | Phishing messages and examples | Availability/permission may change; verify access, redistribution, labels and privacy. Treat as sensitive because messages originate from a personal inbox. |
| [CEAS 2008 corpus](https://www.ceas.cc/2008/) / [Waterloo corpus reference](https://plg.uwaterloo.ca/~gvcormac/ceascorpus/) | Historical email/spam research corpus | Verify archive availability, license, schema and label meaning; old data is not current. Spam/ham research is not a pure phishing dataset. |
| [PhishTank](https://phishtank.org/) | URL phishing indicators | Verify current API/data access terms, attribution/update time and redistribution limits; URL labels may expire/change. |
| [URLhaus](https://urlhaus.abuse.ch/) | Malware URL indicators | Verify current terms, feed format, provenance, update cadence and use restrictions; malicious URL subset is not all phishing. |
| [Tranco](https://tranco-list.eu/) | Ranked domains for research comparisons | Ranking is not a benign label. Lists aggregate sources with distinct licensing terms; pin list ID/date and comply with attribution/reuse restrictions. Never whitelist solely by popularity. |
| Authorized custom test emails | Provider/parser/feature tests and controlled user scenarios | Obtain explicit permission; keep separate from public benchmark; synthetic examples labeled synthetic; no real private mail in Git. |

Candidate-source caveat: CMU describes its Enron collection and known redaction/integrity issues at the source above. Apache SpamAssassin publishes its corpus archive separately from software releases. CEAS and Nazario links are candidate original sources; current access and reuse terms were not established here. PhishTank, URLhaus and Tranco are candidate indicator/ranking providers, not labels with assumed reuse rights. If official access or terms are unclear, exclude until resolved rather than treating a third-party repackaging as official.

## Per-dataset audit record

Record official URL/source, retrieval date, version/hash, license/terms and redistribution status; owner/contact; collection/creation dates; schema and encoding; sample counts and class balance; label definitions and quality; missing fields; duplicates/threads/campaign groups; PII/sensitive fields; known selection bias; allowed transformations/publication. Do not assume a named corpus remains accessible or license conditions are unchanged.

## Leakage-resistant protocol

1. Preserve a read-only raw source outside Git; log digest and provenance.
2. Normalize with a versioned parser; document failed records and label mapping.
3. Remove exact duplicates and identify near-duplicate templates, campaigns, threads and shared source families before splitting.
4. Group related records into one partition; use chronological test and cross-source holdout where feasible. Stratify only within constraints; do not break campaign grouping for class balance.
5. Use proposed 70/15/15 train/validation/test only if sample size/groups support it; otherwise justify group/time split. Fit transformations on training only.
6. Keep test labels inaccessible during feature/model/threshold tuning; reserve a final external/unseen campaign evaluation if feasible.
7. Publish split manifests/IDs without releasing private message content. Audit contamination from public pretraining or feed overlap where possible.

## Known limitations

Historical corpora, corpus-specific labels, duplicate templates, changing domains, missing full headers, different provider rendering, class imbalance, language/geography skew, feed staleness and lack of targeted BEC data constrain conclusions. Report data age, feature availability and limitations alongside results. Do not synthesize performance metrics to fill gaps.
