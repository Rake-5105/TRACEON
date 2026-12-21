# Phase 13 architecture

TRACEON projects mailbox-local investigative leads from acquisitions the owner explicitly opted in. The project retains two separate controls for campaign correlation and behavioral profiling. The owner reviews every candidate. Phase 05 verdicts, prior forensic findings and provider claims retain their original provenance.

```mermaid
flowchart LR
    A[Manual or monitored acquisition] --> X[Bounded Phase 13 snapshot]
    P[Phase 12 stored sightings] -->|Explicit historical indexing| X
    X --> DB[(PostgreSQL)]
    T[Phase 12 current intelligence] --> DB
    Q[Existing leased Celery maintenance] --> DB
    DB --> G[NetworkX and DBSCAN lead builder]
    DB --> B[Mailbox rules and Isolation Forest]
    G --> DB
    B --> DB
    DB --> API[Owner-scoped FastAPI]
    API --> UI[Mailbox intelligence panel]
```

## Evidence and relationships

```mermaid
erDiagram
    MAILBOX_CONNECTION ||--o{ MAILBOX_ACQUISITION : owns
    MAILBOX_CONNECTION ||--o| INSIGHT_PREFERENCE : grants
    MAILBOX_ACQUISITION ||--o{ INSIGHT_SAMPLE : describes
    MAILBOX_CONNECTION ||--o{ INSIGHT_CAMPAIGN : scopes
    INSIGHT_CAMPAIGN ||--o{ INSIGHT_CAMPAIGN_MEMBER : includes
    MAILBOX_ACQUISITION ||--o{ INSIGHT_CAMPAIGN_MEMBER : references
    INSIGHT_CAMPAIGN ||--o{ INSIGHT_CAMPAIGN_EDGE : explains
    INSIGHT_CAMPAIGN ||--o{ INSIGHT_CAMPAIGN_INDICATOR : indexes
    MAILBOX_ACQUISITION ||--o{ INSIGHT_ANOMALY : anchors
    MAILBOX_CONNECTION ||--o{ INSIGHT_REVIEW : authorizes
```

The shared bounded MIME parser supplies visible body, subject and links. The Phase 09 header parser supplies top-level fields. The new analyzer uses syntactically valid single From and Reply-To claims, bounded To/Cc addresses where behavior is consented, and bounded Message-ID/References/In-Reply-To claims. Provider-native thread IDs and attested sender ownership are currently unavailable. Header claims are never used as verified sender evidence.

Each generation stores an encrypted feature snapshot: mailbox-keyed pseudonyms, sender domain for scoped profile displays, keyed subject tokens and body word trigrams, keyed Phase 12 URL/domain/IP/hash observations, attachment metrics where the validated Phase 11 helper has sufficient coverage, and references to prior forensic and infrastructure evidence. URLs and email addresses in text become placeholders through the shared normalizer. Subject reply prefixes, a short signature delimiter and common signature marker lines are pruned before hashing. Original subjects, bodies, raw addresses, exact headers, OCR text and full URLs are never duplicated in this module. Phase 12 historical import carries only previously retained indicator keys and their source labels. It cannot supply missing text or historical communication features.

The worker builds an undirected NetworkX email graph with evidence and strength on each admitted edge. Each edge stores the two acquisitions, observation bounds, shared indicator types and source finding IDs, source policy, and similarity measurements. The API projection adds bounded campaign, sender/domain/reply/thread claim, and URL/domain/IP/hash nodes. Displayed IPs represent observed link infrastructure or structured indicator keys. The engine performs no DNS, controlled gateway or relay attestation operation. A hash node represents a decoded attachment indicator, without exposing a filename or binary.

## Correlation policy

Per job, take at most 128 acquisitions from the same connected mailbox generation within 7–90 days. Pairs must be within seven days. Candidate postings come from current malicious indicator equality or shared keyed sender/thread. Common sender/thread postings above 12 are suppressed. Common exact malicious URL/hash postings use adjacent observations. At most 4,096 candidate pairs are compared.

An edge requires either a shared URL/hash with a fresh malicious source finding and no equivalent fresh benign claim, or sufficient body similarity plus shared sender/thread and a fresh malicious indicator on at least one message. Domain/IP equality alone cannot create an edge. Body trigram set similarity is Jaccard; at least four trigrams are required on both sides. Subject similarity is advisory. Default template threshold is 0.65, configurable from 0.55 to 0.95.

DBSCAN uses a bounded precomputed distance matrix with exact qualifying pairs at distance 0.05 and other qualifying pairs at one minus body similarity. Unknown pairs have distance 1, self distance is 0, epsilon is the larger of 0.05 and one minus the similarity threshold with a rounding margin, and min_samples is 2. Noise stays ungrouped. Connectivity can bridge related observations, and membership can change as the window or findings change. Structured evidence is versioned through content-derived lead IDs. Superseded leads remain reviewable. Severity is low for corroborated template evidence only, medium for one distinct strong IOC and high for two or more. It is a triage ordering with no probability or attribution meaning. [NetworkX](https://pypi.org/project/networkx/3.6.1/) · [DBSCAN](https://scikit-learn.org/stable/modules/generated/sklearn.cluster.DBSCAN.html)

## Behavioral policy

The baseline is per mailbox and generation. It records unique and frequently observed senders/domains, acquisition-time weekday/weekend UTC periods, approximate recent volume, thread participation, and attachment coverage and detected types. Earlier chronological observations supply sender/recipient novelty, thread novelty, attachment baselines and volume context. Acquisition time reflects when the application observed the message. Bulk collection, forwarding, time zones and seasonality can affect it. Holiday corrections, multilingual payment semantics and outbound communication history are unavailable.

Cold start reports insufficient history until 32 earlier same-mailbox observations cover at least seven days. A preliminary rule may report a new sender with a fresh intelligence match after three prior observations. The enabled rules also cover new sender plus an uncommon attachment type and unusually high observed intake. The Isolation Forest has 64 estimators, seed 42, one CPU job, automatic contamination and at most 128 training examples. Inputs are numerical, use log-scaled counts/bytes and include explicit missingness where supported. Training uses an earlier prefix of at least 32 usable vectors and four distinct feature vectors. The newest 16 eligible observations are evaluated with an advisory decision threshold below -0.05. Scores are uncalibrated deviations. The model is fitted in memory, without loading or persisting serialized model artifacts. [Isolation Forest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)

## Operations and security

The leased Phase 12 Celery maintenance task claims up to two due Phase 13 mailbox projections using database row locks. New data schedules analysis, and the periodic window picks up threat intelligence changes. Each projection and next due time commit atomically. A savepoint rolls back a failed calculation and records a retry time. The connector remains available if optional capture fails. Paused or disconnected acquisition behavior continues to follow the existing connector fences. Insights disappear from the API when consent is disabled or the generation changes. Historical encrypted records remain subject to future retention policy.

All routes require the development mailbox bearer boundary and the authenticated owner. Writes validate exact Origin and CSRF. Rebuild and analyst review writes are rate limited. Notes are bounded encrypted plain text and rendered as text. Graph growth, trial comparisons, projections, API pagination and historical index imports are bounded. Phase 13 has no network, mail response or cross-mailbox profiling path. The two direct dependency pins are NetworkX 3.6.1 and scikit-learn 1.10.0 in the existing connector lock. Its CPU transitive dependencies are lock-resolved. The research lockfiles and prior evaluation records remain separate.
