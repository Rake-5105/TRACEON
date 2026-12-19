# Email metadata observations

**Version email-observation-1.0** · [Implementation](../machine_learning/url_lab/metadata.py) · [Tests](../machine_learning/url_lab/checks.py)

The local `observations(raw, psl)` function first applies the [bounded Phase 02 parser](PHASE_02.md). Only successfully parsed messages proceed to MIME header inspection. It returns extracted HTTP(S) occurrences and typed findings. Each finding carries a rule ID, status, fixed reason, provenance, trust level, optional count and version. All supplied headers are untrusted. Output contains no addresses, host names, filenames, authentication text, URLs or attachment data.

A match means the named observation is present. A no_match means the comparison was possible and the condition was absent. Missing means an input was unavailable. Invalid marks a malformed, ambiguous or contradictory observation. A null reverse path or unavailable registrable domain can make a comparison not_applicable. Absent input cannot establish safety.

| ID | Observation and provenance | Limits |
|---|---|---|
| `from_single` | One parseable From mailbox with a domain | Repeated fields and multi-address senders are ambiguous. No sender identity is verified. |
| `reply_host_difference`, `reply_site_difference` | Compare From to Reply-To first by IDNA host and then by registrable domain | Related subdomains may differ at the host level only. Use the pinned Phase 02 private and public suffix rules. |
| `return_host_difference`, `return_site_difference` | Compare From to the angle-bracket Return-Path | A null path is inapplicable. Bounce services can use an unrelated domain. |
| `received_present` | Count Received fields | These can be forged. No route, sender location or relay trust is inferred. |
| `attachment_present` | Count MIME parts with attachment disposition or a filename | May include inline files. No files are opened, scanned or executed. |
| `reported_spf`, `reported_dkim`, `reported_dmarc`, `reported_arc` | Record a recognized result token from Authentication-Results | A reported pass or failure counts as an observation. Multiple inconsistent claims are invalid. This limited token screen is not a full authentication parser. |

List-Id, List-Post, Resent-From and Sender provide possible forwarding or mailing-list context. They never exempt a message. Mismatches alone cannot establish phishing. No weights, probability, final verdict, SPF lookup, signature verification or ARC chain validation is performed. Full authentication work belongs to Phase 09.

## Supervised decision

**DEFERRED before fitting.** The Phase 02 email source is MeAJOR v2.0 with the [Phase 03 limitations](MODEL_CARD.md). There are zero independently adjudicated groups. The following counts concern development data only. Labels are the publisher's reported classes. Groups can contain both labels, so per-class group counts need not sum to split totals.

| Source / reported class | Rows | Groups | Sender-domain field present | Numeric attachment count | Count above zero | Attachment type present |
|---|---:|---:|---:|---:|---:|---:|
| trec5 benign | 26,629 | 20,549 | 26,565 | 26,629 | 1,058 | 1,058 |
| trec5 phishing | 16,413 | 12,620 | 16,136 | 16,413 | 21 | 21 |
| trec6 benign | 11,099 | 8,138 | 11,024 | 11,099 | 178 | 178 |
| trec6 phishing | 2,984 | 2,002 | 2,953 | 2,984 | 10 | 10 |

No original From, Reply-To, Return-Path, Received or Authentication-Results header set was available for these 57,125 messages. The processed Received count, Reply-To presence and authentication presence fields were all unknown in 57,125/57,125. There are zero directly evaluable original MIME messages for the header rules. The publisher's attachment count is populated for every development record. The corresponding count-above-zero proxy occurs in 1,236/37,728 reported benign rows and 31/19,397 reported positives. These are presence observations only. No verified benign denominator exists for false-match estimation. Neither attachment presence nor missing headers are phishing verdicts.

Constant absence of the three header observations cannot identify a class or source in development. Attachment availability and sender-domain completeness vary across sources and classes. Using those proxies could reward collection artifacts. No metadata model result is returned. Require permitted original MIME with trustworthy field provenance across both classes and sources, independent adjudication, adequate disjoint groups for fit/calibration/validation and a credible held-out population. Compare learned and deterministic methods on identical eligible rows. Do not derive labels from these rules.
