# Incidents, review and lists

An owned acquisition can have one local incident. Open it from the response panel after reviewing the recommendation. Record severity and state changes with a reason. The workflow supports open, investigating, response pending, contained, resolved and false positive. Contained requires an active local quarantine at the time it is recorded. A restore preserves the prior incident record and history so the analyst can decide the next case state.

The acquisition links the response history to consenting evidence collections and campaign leads. The response panel can link another acquired message from the same mailbox, with the system retaining the review reason and ignoring duplicate links. Review notes attach to the journal, and the history endpoint can filter by acquisition. Cross-owner assignment is unavailable.

Feedback records a human classification separately from the original research result. It preserves the model version and never changes predictions, training data or frozen evaluation partitions.

Each list entry has an exact normalized value, kind, allow or block mode, author, reason, optional expiry and recorded enable/disable history. Value and reason are protected with the local vault. Host matching uses equality, with no wildcards or suffix expansion. IP, attachment hashes and URL hosts use current consented intelligence sightings. Sender domains use consented forensic claims. Sender addresses can be recorded for analyst review, but matching is withheld because existing forensic results deliberately retain only domains.
