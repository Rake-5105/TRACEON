# Forensic and infrastructure intelligence strategy

## Acquisition and preservation

For provider mail, retain the exact bytes available from provider API and document whether these are RFC 822/MIME bytes, an export or normalized object; provider APIs may not return the identical bytes originally transmitted. For manual EML, preserve uploaded bytes unchanged. Hash original and each attachment with SHA-256 at acquisition, capture source mailbox/upload context, system-observed time, provider-reported timestamps separately, byte count, acquisition tool/parser version and actor. Store encrypted evidence with access controls, retention and audited retrieval/export. Do not silently normalize the preserved source.

Build a custody event for each acquisition, verification, transfer, access/export and approved deletion. Manifest contains object digest/length, time, source identifier, software/version, prior event digest, signature/key identifier as applicable. Provide an independent verifier. Tamper evidence depends on key and storage controls; a hash does not prove authenticity, original sender or chain before acquisition. Follow preservation considerations in [NIST IR 8387](https://doi.org/10.6028/NIST.IR.8387); this is a design reference, not a legal certification.

## Email authentication and headers

Preserve raw headers and parse Received hops, Return-Path, Reply-To, Message-ID, Authentication-Results and ARC chain. Establish trusted receiving system boundaries from deployment configuration; an attacker can inject lookalike Authentication-Results and Received lines. Prefer provider/known gateway evidence and verify which headers were added inside trusted boundary. Record SPF/DKIM/DMARC/ARC as the result and timestamp reported by the receiving system separately from present-day DNS checks; current DNS cannot reconstruct historical state. SPF checks connecting IP and envelope identity, DKIM signature validates signed portions/domain under key state, DMARC aligns identifiers/policy, ARC conveys an attestation chain. A pass is not a blanket benign verdict; fail can be caused by forwarding or configuration. Display raw evidence and parser caveats.

## Infrastructure and geolocation

Extract syntactically valid public IPv4/IPv6 and identify role: connecting SMTP relay, earlier untrusted Received claim, URL host, DNS answer, or reputation indicator. Exclude private, reserved, loopback and link-local addresses from public GeoIP. Enrich with GeoLite2 or another licensed source, RDAP, ASN/provider, DNS, certificate transparency and reputation with lookup time, source, confidence/accuracy radius and expiry. Respect source terms, quotas and privacy. DNS can change; preserve observed values/time. Do not treat VPN/proxy/Tor labels as identity.

Maps show approximate infrastructure locations for mail relays and phishing hosts with separate symbols/layers, not a person. Accuracy-radius display where source supports it. Country/city/ASN are estimates and may be absent or stale; location alone never drives maliciousness.

## Attachment, OCR and QR handling

Validate MIME and magic bytes, filenames and archive structure; defend against polyglots, decompression bombs, oversized PDFs/images, malformed fonts and OCR resource exhaustion. Hash before analysis. Run YARA/AV in constrained worker, never execute. ClamAV signatures/engine updates and YARA rule provenance are recorded; a clean scan is not proof of safety. OCR PDFs/images and decode QR destinations offline without navigation. Preserve extracted-text provenance/page/region/confidence; treat output as untrusted and avoid remote OCR services for private data by default. Macro/dynamic analysis is out of MVP and requires isolated sandbox design.

## Threat intelligence and retroactive analysis

Phase 12 implements exact owner-scoped matching, opt-in indexing, inbound-only feed sync and versioned intelligence revisions. See the [implemented intelligence contract](THREAT_INTELLIGENCE_SPEC.md).

Normalize indicators; retain source, feed/version, retrieved/observed time, confidence, expiry and license. Cache with TTL, rate limit and offline fallback. External URL/hash lookup can disclose investigation interest; no body/attachment upload without explicit approval. On indicator/model change, create a new analysis run referencing prior result, record changed evidence and notify authorized investigators. Preserve verdict history and enable bulk hunting under tenant controls.

## Campaign correlation

Phase 13 implements mailbox-local qualified graph edges, capped similarity candidate generation, DBSCAN lead grouping and a separate opt-in behavioral profile. The dashboard displays graph-derived relationships beside existing evidence types. See [Phase 13 correlation policy](PHASE_13_ARCHITECTURE.md).

Represent emails and observables as typed graph nodes. Edges include exact hash, normalized URL/domain, sender, relay IP, thread, time window and similarity score with algorithm/version and explanation. Common providers/CDNs/public resolvers receive low or zero correlation weight; require multiple independent signals for campaign grouping. DBSCAN/cosine/SimHash are exploratory. Analysts can confirm/reject edges; their labels are governed feedback, not automatic ground truth. Report “related investigative leads,” never attacker identity.

## Phase 09 implemented policy

The Phase 09 policy is offline and specific to the acquired representation. The parser hashes the complete acquired bytes first and hashes the contiguous top-level field bytes including the last field's line ending and excluding the empty separator. It retains exact bytes, repeats and order in memory. Formats can reflect provider transformation. The acquisition timestamp, embedded Date and hop timestamp claims, and the analysis clock are recorded separately. Unavailable prior raw bytes require a new authorized acquisition. There is no automatic backfill.

An authenticated receiver context must bind the mailbox and acquisition digest, identify covered header indices and state when it observed those fields. A relay peer additionally needs an exact matching ingress index and IP. Gmail, Graph, IMAP and local EML supply no such context with the current integration. `Authentication-Results`, `Received-SPF`, ARC results and Received fields from these sources are claims. IP order follows header order, with timestamp inconsistencies as advisory warnings. The hypothetical attested-ingress path is validated with internal fixtures.

- SPF distinguishes reported results and session identities. Independent evaluation is unavailable for the current offline profile. The visible From field never substitutes for SMTP session identity. [RFC 7208](https://datatracker.ietf.org/doc/html/rfc7208)
- DKIM inspects ordered signature metadata. The offline RSA-SHA256 fixture verifier uses exact complete CRLF MIME and test TXT data. It records scope and verification time. Enabled real DNS, Ed25519 and other signature algorithms are outside this verification profile. [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376), [RFC 8301](https://www.rfc-editor.org/rfc/rfc8301), [RFC 8463](https://www.rfc-editor.org/rfc/rfc8463), [dkimpy 1.1.8](https://pypi.org/project/dkimpy/1.1.8/)
- DMARC receiver claims retain their original result. The independently evaluated fixture profile requires a single valid From domain and an injected policy for that exact domain. Aligned verified DKIM or an independently provided SPF identity can satisfy the strict subset. Relaxed alignment, DNS Tree Walk, policy discovery and public-suffix cases are unavailable. No reports or policy actions are sent. [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989)
- ARC groups the three header kinds by instance and reports order, gaps, duplicates and CV assertions. Chain cryptography is unavailable. CV and reported authentication never establish a trusted sender or verdict. [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617)
- Identity and receiver result parsing follows a bounded RFC-aware subset. Provenance at the receiving boundary is required for trust. [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322), [RFC 2047](https://www.rfc-editor.org/rfc/rfc2047), [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601)

### Phase 10 handoff

Use the versioned `routing.indicators` records with the parent mailbox/acquisition scope, parser/policy and acquisition SHA-256. Each record has the canonical address, effective IP family, role, source field index, trust, observation time, address classification, eligibility and exclusion reason. IPv4-mapped IPv6 is normalized to IPv4. Malformed and scoped literals are rejected. Only a globally routable address from an authenticated ingress observation can be eligible. Earlier Received claims, X-Originating-IP, private and special-use values stay excluded. The indicators concern relay infrastructure. Phase 09 performs no host resolution, enrichment or geolocation. [IANA IPv4 special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml), [IANA IPv6 special-purpose registry](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml)

Phase 10 consumes this handoff with a second IP eligibility check and separates observed relay infrastructure, untrusted claimed infrastructure and link hosts. It retains source/time/role context while presenting approximate areas only when an authorized local source supplies a usable radius. See the [implemented infrastructure contract](INFRASTRUCTURE_SPEC.md).
## Phase 14 custody and preservation

Phase 14 implements bounded, encrypted original evidence preservation, sealed chain heads and verifiable local exports. Provider-reported, header-claimed, locally observed and inferred times remain distinct. [Preservation strategy and limitations](PHASE_14_ARCHITECTURE.md)
