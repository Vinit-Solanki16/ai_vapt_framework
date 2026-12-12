# Independent reproduction report

An isolated detached worktree at `/tmp/ai_vapt_v1_reproduction` was created from frozen commit `2c7523960aa8fc6c42428f181928e42b89104011`. `uv sync --locked --python 3.12.14` succeeded. The research gates produced 22 passed tests. The deterministic validation produced 48 dataset rows, 1,323 GAP-1 rows, 12 GAP-2 rows, zero mismatches, and zero provider requests.

Core artifact comparison found 45 exact files and 7 changed files. The seven changed files are timestamp/source metadata, test-output metadata, or timing-dependent records; deterministic datasets, mathematical tables, scripts, figures, and core metrics are exact. Full rows and hashes are in `raw_results/reproduction_file_comparison.json`.

The reproduction is therefore byte-exact for the core deterministic evidence, not a claim of byte identity for generated metadata. Commands are in `sanitized_logs/reproduction_commands.log`.
