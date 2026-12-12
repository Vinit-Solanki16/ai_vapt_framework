# Source and test provenance

- Branch: `research/v1.7.1-validation`.
- Prior final evidence commit: `60616cdab013123e0095e711ac449c94d7f76da9`.
- Base release: `6c677a8368ac518360980c91f5d0da7a3eb556e6`.
- Frozen V1 reproduction commit: `2c7523960aa8fc6c42428f181928e42b89104011`.
- Python: 3.12.14; uv: 0.12.19; `uv.lock` SHA-256: `0975735ff41af4b3ba9f543f24177983e53be9ebe6f7dbdaafdd4f77094b88a2`.
- Original manifest SHA-256: `892b0583f47bef22748b6235b40583564d24df80f6efff393fbf94c5dad50449`.

Research-only production changes are limited to evidence contract verification, excessive GAP-2 event rejection, and persisted GAP-2 threshold restoration. The closure test source is `tests/test_publication_closure.py`; the exact patch is in `source_changes/production_and_test_changes.diff`.

Targeted result: 87 passed, 1 warning. The final clean full regression result is 3014 passed, 4 skipped, 3 xfailed, 108 warnings in 318.37 seconds, exit code 0.
