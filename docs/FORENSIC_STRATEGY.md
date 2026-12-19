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

Normalize indicators; retain source, feed/version, retrieved/observed time, confidence, expiry and license. Cache with TTL, rate limit and offline fallback. External URL/hash lookup can disclose investigation interest; no body/attachment upload without explicit approval. On indicator/model change, create a new analysis run referencing prior result, record changed evidence and notify authorized investigators. Preserve verdict history and enable bulk hunting under tenant controls.

## Campaign correlation

Represent emails and observables as typed graph nodes. Edges include exact hash, normalized URL/domain, sender, relay IP, thread, time window and similarity score with algorithm/version and explanation. Common providers/CDNs/public resolvers receive low or zero correlation weight; require multiple independent signals for campaign grouping. DBSCAN/cosine/SimHash are exploratory. Analysts can confirm/reject edges; their labels are governed feedback, not automatic ground truth. Report “related investigative leads,” never attacker identity.
