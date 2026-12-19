# Phase 02 engineering and validation report

The project owner approved Phase 01 and authorized offline preparation. This phase delivers reproducible data and shared extraction functions. It makes no claim of independently adjudicated labels, classifier accuracy or readiness to process live mail. See [dataset sources and rights](DATASET_REGISTRY.md), [aggregate manifest](phase02-manifest.json) and [execution results](TEST_RESULTS.md).

## Reproduce on Windows

Use the Phase 01 Python 3.12 environment. The pipeline and verifier use the standard library. No additional packages, database, GPU or mailbox are required. From the repository root in PowerShell 7, choose the command appropriate to the operation.

```powershell
# Prepare Python only on a new checkout
.\scripts\setup-dev.ps1 -SkipFrontend

# First build, with permission to fetch the registered public files
.\scripts\prepare-data.ps1 -Fetch

# Rebuild offline from verified local inputs
.\scripts\prepare-data.ps1

# Check the reference snapshot without fetching or rebuilding
.\scripts\prepare-data.ps1 -VerifyOnly

# For a different local manifest ID, pass the ID printed by the build
# .\scripts\prepare-data.ps1 -VerifyOnly -Snapshot <16-hex-id>

# Synthetic Phase 02 checks with no real corpus dependency
Push-Location backend
try {
    uv run --locked python -m pytest tests/test_features.py tests/test_research.py
} finally { Pop-Location }
```

With the Phase 01 stack up, `.\scripts\run-tests.ps1` includes these fixtures and runs regression checks. The full corpus verification is separate to keep the unit suite offline.

`-Fetch` is the only network step in data preparation. It uses three fixed official URLs, limits downloads and checks SHA-256. A changed file stops processing. Preserve the original snapshot and review changes before updating the pins. All other stages read local files only. Source URLs embedded in the data are inert. Keep `datasets/raw`, `datasets/processed` and `datasets/private` restricted to the research user. These directories are Git-ignored. The outputs contain potentially sensitive text. Git exclusions and separate label files provide no encryption or access control.

## Measured data

| Unit and split | Rows | Publisher benign or legitimate | Publisher phishing |
|---|---:|---:|---:|
| Email train, trec5 | 43,042 | 26,629 | 16,413 |
| Email validation, trec6 | 14,083 | 11,099 | 2,984 |
| Email test, trec7 | 42,435 | 19,321 | 23,114 |
| **Email retained** | **99,560** | **57,049** | **42,511** |
| URL train | 164,759 | 94,395 | 70,364 |
| URL validation | 35,306 | 20,228 | 15,078 |
| URL test | 35,305 | 20,227 | 15,078 |
| **URL retained** | **235,370** | **134,850** | **100,520** |

Never combine the two tasks into one target. Email classes are `reported_benign` and `reported_phishing`. URL classes are `legitimate_url` and `phishing_url`. The numeric source polarities are opposite. Unknown labels never default to benign.

### Data quality

- Email started with 108,685 records. The mutually exclusive exclusions were 1 unknown label/source, 1 missing body, 1,094 outside the date window, 25 empty after normalization, 488 with little remaining body content, 3,344 linked to later source partitions, and 4,172 normalized duplicates. Total excluded was 9,125. Separately, the raw decoded subject/body pairs had 3,751 repeated occurrences with zero contradictory labels. These counts use different definitions and must not be added.
- Anonymization is uneven. In the raw CSV, 66,717 bodies contained the name placeholder, 20,101 the URL placeholder and 18,513 the email-address placeholder. The normalizer collapses known markers to one generic token. Placeholder density and writing style may still identify source collections. Original sender identities, link destinations and complete transport headers cannot be recovered from these text features.
- URL started with 235,795 records. All required fields were present. The parser accepted all records. Removing 425 repeated URL strings left 235,370. No eligible identity in either task had contradictory labels.
- **Scheme bias** is substantial. Every one of the 134,850 legitimate URLs used HTTPS. Of the 100,945 phishing URLs, 49,196 used HTTPS and 51,749 used HTTP. Preserve the observed feature for transparency. Before interpreting future performance, compare HTTPS-only results and an ablation excluding scheme-related signals. No URL scheme establishes legitimacy.
- Agreement checks cannot prove label correctness. The source families have different class balances and the email publisher's labels lack independent per-message adjudication here. Before training, review a permitted stratified sample from the training split, document disagreement and determine the appropriate task. Keep test labels reserved for final evaluation.

## Shared contract v1.0.0

The implementation lives in [app/features.py](../backend/app/features.py). From `backend`, research and future serving code import `app.features`.

| Interface | Contract |
|---|---|
| `parse_message(raw) -> Message` | In-memory RFC bytes. Prefer plain text over HTML, ignore attachments, extract visible text and HTTP(S) links from the chosen body. Count Received fields and record Reply-To and Authentication-Results presence. Presence makes no authentication claim. |
| `Message(subject, body)` | Dataset adapter for decoded strings. Unobserved links and header fields are `None`, distinct from a measured zero or false. |
| `extract(message) -> Content` | Normalize subject and body using NFKC, case folding, invisible-character removal, URL/address masking, marker collapse and whitespace folding. Return normalized text, word count, optional subject length, link count and header observations. |
| `parse_url(value)` | Separates canonical IDNA host for grouping from `URLFeatures`. Features cover length, host length, dots, digits, percent signs, path depth, query field count, HTTPS, userinfo, IP literal and punycode. No DNS, HTML retrieval or reputation queries. |
| `standardize(features, moments, version)` | Applies frozen numeric moments. Preserves unobserved values, rejects incompatible versions and invalid scales. Text and booleans remain unchanged. |

The RFC adapter rejects messages over 1 MiB or 20,000 line feeds. It checks decoded structure for at most 100 parts and depth 10, constrains selected text to 128,000 characters and caps extracted links at 256 of at most 8,192 characters. MIME structure checks occur after Python parses the bounded bytes. Only synthetic RFC fixtures were exercised. Future live intake still needs isolation, time budgets and evidence controls. The original research body is already processed text and bypasses MIME decoding. URL lexical features are independently tested on real URL rows.

## Partition and leakage controls

1. Strict CSV parsing rejects schema drift, duplicate field names and malformed widths. Invalid labels and unusable rows are accounted for with explicit exclusion reasons. The two-pass implementation holds compact record keys, component indexes and counters in memory while reading text from disk. Raw data is never rewritten.
2. For email, hash the normalized subject/body text. Link equivalent body templates after replacing digits and long hexadecimal tokens. Link normalized subjects of at least 16 characters and three tokens after removing reply and forwarding prefixes. Exclude bodies with fewer than ten characters left after template and marker reduction.
3. For bodies with at least 24 tokens, use the first 1,500 tokens, four-word shingles, CRC32 and twelve minimum-hash bins. Skip sketches with more than two empty bins. Index four bands of three bins. Join identical signatures or candidates with at least nine matching occupied bins. Union all links transitively. These are approximate campaign and thread proxies. Short bodies, changes outside the sampled prefix, unavailable IDs and hash collisions limit recall and precision.
4. Preserve complete source separation. Use trec5 for training and trec6 for validation, both restricted to reported years 1990–2006. Reserve trec7 from 2007 for testing. If a component spans families, keep only its latest family. Actual year ranges are 1995–2005, 1992–2006 and 2007 respectively. Validation and training overlap in time. This is a later-year, separate-source test within one release. Dates are sender-reported and cannot prove chronology. The resulting approximately 43/14/43 mix prioritizes separation over the proposed 70/15/15. No independent modern external email corpus was evaluated.
5. For URLs, deduplicate stripped strings and group by registrable domain using the pinned public and private suffix rules, or by canonical IP literal. Link decoded case-folded path templates of at least 24 characters and four tokens across sites. Allocate whole components largest first, using seed 20261216 for deterministic tie order and minimizing class-count deviations from 70/15/15. No timestamps or independently verified campaign identifiers are provided.
6. Quarantine every eligible conflicting identity before selecting representatives. Verify retained identity uniqueness and grouping-key separation. Email yielded 62,728 disjoint groups (largest 2,219), including 8,825 component unions from near matches. URL yielded 196,940 groups (largest 3,500). Audits covered 243,019 email and 201,774 URL keys with zero observed cross-split keys. This does not rule out unknown campaigns or common senders shared across partitions.
7. Fit population means and standard deviations using one streaming pass over `train.features.jsonl` only. Skip missing values and booleans. Use unit scale for constant fields. Persist the training input digest with moments. There is no vocabulary, model fit, resampling, calibration or threshold selection.

## Storage and verification

Each `datasets/processed/<snapshot>` contains a manifest and separate `meajor` and `phiusiil` folders. Each folder has paired features and labels for three splits, membership records, exclusion reasons and fitted preprocessing metadata. Join on `id`. Only the inner `features` object supplies predictors. Never feed IDs, source, group, year, row number, supplied web predictors or label files into extraction. Membership stores one-based logical CSV row numbers after the header. IDs and component numbers are snapshot-specific.

The SHA-256 of the compact manifest identifies the snapshot by its first 16 hex digits. Code, interpreter, input and dependency lock hashes or versions are recorded. A changed environment or suffix header can change the snapshot ID. The [reference manifest](phase02-manifest.json) contains only aggregate metadata and file hashes. The [verifier](../backend/verify_data.py) requires matching output hashes, checks schema and partition membership, pairs every ID, reconciles exclusions and independently reruns the training-statistics calculation. Rebuilding is the check for raw-to-feature reproducibility. Existing snapshots are checked before reuse. The reference detects drift relative to the reviewed workspace and is not a signed chain of custody.
