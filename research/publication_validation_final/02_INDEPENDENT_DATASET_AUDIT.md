# Independent dataset audit

The frozen 48-case JSONL was read without modification and evaluated through production interfaces. Each row records the frozen expected label, observed label, independent justification, production reference, and adjudication status in `tables/case_audit.csv`.

## Result

Agreement is 45/48. Evidence cases agree 10/12; state cases agree 11/12; scoring cases agree 12/12; report-scope cases agree 12/12. All 48 cases were observed. Labels remain provisional.

## Discrepancies retained

- **E-05:** request-only capture. The recorder stores a digest over the request-containing canonical envelope, while the verifier path hashes the canonical response-oriented envelope. The observed result is `modified` against the frozen `intact` label. This is a contract mismatch, not evidence that a live artifact was tampered with.
- **E-08:** metadata sidecar changed while the evidence envelope was unchanged. The observed result is `intact`; the frozen label is `modified`. The independent label basis is ambiguous because it treats the sidecar as relevant while the verifier checks the evidence artifact. Human adjudication is required.
- **S-07:** an out-of-authorization candidate is observed as `out_of_scope`; the frozen label is `blocked`. The semantics are related but not identical, so the mismatch is not silently normalized.

No case was deleted, relabeled, or hidden. The original JSONL and CSV are copied into `datasets/` as reference copies, with their original hashes recorded separately.
