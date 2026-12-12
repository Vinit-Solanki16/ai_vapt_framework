# Provider integration evidence

No live provider integration was executed in the final campaign. The decision was made because legitimate free quota/availability was not independently verified and no paid inference was authorized. The historical provider ledger is preserved in `raw_results/historical_live_ledger.csv`; it contains failed, timed-out, or not-run pilot records and one historical completed run, but it is not a new matched experiment.

The final campaign made zero provider requests, exported no keys, printed no keys, and records no model, token, cost, or remote latency result. This is an explicit block, not a clean live result. A future live experiment requires authorization, a documented free-quota check, a fixed provider/model, a reachable authorized target, a matched baseline, and a pre-registered stop budget.
