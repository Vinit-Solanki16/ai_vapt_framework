# Evidence contract resolution

## Explicit integrity boundary

The evidence contract has three layers:

1. `evidence_hash` covers primary content selected in this order: response, raw snippet, then request. This makes request-only captures valid and deterministic.
2. `evidence_envelope_hash` covers the canonical JSON envelope containing the finding ID, title, target, evidence type, request/response fields, primary-content hash, hash-scope declaration, and capture time. Editing the envelope is therefore detected even when the response body is unchanged.
3. The generated metadata sidecar is semantic consistency metadata. It is compared against the canonical envelope and envelope hash. A changed or missing sidecar does not claim the evidence bytes were changed; it produces `metadata_modified` or `metadata_missing`, with `evidence_artifact_intact=true` and `evidence_intact=false`.

This boundary is intentionally explicit: a digest proves the selected evidence bytes and envelope integrity; the sidecar is not silently treated as evidence bytes, but its semantic tampering is no longer ignored.

## Discrepancy results

| case | historical result | corrected result | interpretation |
|---|---|---|---|
| E-05 | `modified` | `intact` | Request fallback is now verified consistently. |
| E-08 | `intact` | `metadata_modified` | Envelope/evidence bytes remain intact; sidecar tampering is reported separately. |
| S-07 | `out_of_scope` | `blocked` lifecycle state | Predicate and lifecycle labels are documented at their respective layers. |

The original labels and 45/48 result are not edited. Exact and semantic corrected totals are recorded separately in the raw before/after result.
