# Phase 13 mailbox intelligence API

Paths below are relative to `/api/v1/mailboxes/insights/{mailbox_id}`. The existing development bearer token and owner session are required. POST uses the same exact Origin and mailbox CSRF token. Foreign mailbox, foreign acquisition and foreign campaign IDs have no read/write authority. This local deployment uses its provisioned owner role for review.

| Method and path | Inputs and result |
| --- | --- |
| GET `/profile` | Consent flags, queue state, last update, scoped baseline and model availability. |
| POST `/consent` | `test_account` must be true. Independent `campaigns`, `behavior`, and `rules`, plus `window_days` (7–90) and `similarity` (0.55–0.95). |
| POST `/rebuild` | Empty JSON object. Schedules work with a 60-second manual cooldown. |
| POST `/history/{acquisition_id}` | `test_account: true`. Indexes existing Phase 12 sightings for one owned acquisition. Behavior history remains unchanged. |
| GET `/campaigns` | Filters `status`, `severity`, `active`; paginates by `after` and `limit` (1–50). `active=false` includes superseded leads. |
| POST `/campaign-search` | Exact `kind` and `value` for shared Phase 12 indicator evidence, plus `after` and `limit`. |
| GET `/campaigns/{campaign_id}` | Bounded email timeline, graph nodes, associations, pair evidence, phase references and latest analyst review entries. |
| POST `/campaigns/{campaign_id}/review` | Status is candidate, under_review, confirmed, dismissed or closed. |
| POST `/campaigns/{campaign_id}/notes` | Up to 500 printable characters. Stored under the scoped vault and rendered as text. |
| GET `/anomalies` | Optional review status and cursor pagination. Items include an acquisition ID, detection time, category, strength, observed/baseline values and model score/version when applicable. |
| POST `/anomalies/{anomaly_id}/review` | Status is new, under_review, confirmed, false_positive or resolved. |

The detail projection is bounded to 128 timeline entries, 200 pair edges, 192 graph nodes and up to 30 recent notes/reviews. The UI renders a subset of the graph on canvas and exposes its returned pair evidence in an accessible list. Time fields in profile, anomaly and lead records use Unix seconds. Timeline acquisition timestamps retain the existing ISO timestamp. See [setup](PHASE_13_SETUP.md).
