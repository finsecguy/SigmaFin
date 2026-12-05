# Known differences between SQLite and Splunk

The SQLite tests pass for every rule. `scripts/run_splunk_lab.py` also runs the SPL in a local Splunk and writes
`docs/splunk-results.md`. This file explains the differences that run found in the generated SPL. The lab script
lists them as known differences, so they do not fail a run, and the results table shows whether each one still
happens.

| Rule | Query | Sample | SQLite | Splunk | Cause |
|---|---|---|---|---|---|
| `erp_vendor_created_and_payment_approved_by_same_user` | generated | `straddles_30d_bin_boundary` | Matches | Misses | 30 day bin edge |
| `erp_vendor_created_and_payment_approved_by_same_user` | generated | `same_user_approves_inside_window_with_noise` | Matches | Misses | 30 day bin edge |
| `erp_vendor_created_and_payment_approved_by_same_user` | generated | `same_user_different_case` | Matches | Misses | `user` compared case-sensitively |
| `entra_finance_mfa_fatigue` | generated | `straddles_10m_bin_edge` | Matches | Misses | 10 minute bin edge (failures at 09:58, 09:59 and 10:01) |
| `entra_finance_mfa_fatigue` | generated | `mixed_case_upn_in_burst` | Matches | Misses | `UserPrincipalName` counted case-sensitively |

The samples are under `tests/<theme>/<rule>/positive/`. The two `entra_finance_mfa_fatigue` rows were predicted
before the rule's first lab run and confirmed by it.

For Splunk, deploy the hand-written queries for both rules:
[handwritten/erp_vendor_created_and_payment_approved_by_same_user.spl](handwritten/erp_vendor_created_and_payment_approved_by_same_user.spl)
and [handwritten/entra_finance_mfa_fatigue.spl](handwritten/entra_finance_mfa_fatigue.spl). Both pass every sample in
the lab.

**For Splunk, deploy the hand-written query**
[handwritten/erp_vendor_created_and_payment_approved_by_same_user.spl](handwritten/erp_vendor_created_and_payment_approved_by_same_user.spl),
not the generated one. It uses a sliding 30 day distance and lowercases `user`, and the lab runs it against the same
samples.

## Why the generated SPL misses

The same two causes apply to both rules. The `event_count` correlation of the fatigue rule is converted to
`bin _time span=10m` and `stats count by _time UserPrincipalName`, so it has the same bin edge and case behaviour as
the `temporal` correlation described here.


The pySigma Splunk backend converts the `temporal` correlation to a `multisearch`, then `bin _time span=30d`, then
`stats dc(event_type) by _time vendor_id user`. That groups events into fixed 30 day bins. Two events that fall on
either side of a bin edge land in different bins, so neither bin sees both event types, even when they are one day
apart.

The original prediction assumed the bins are aligned to the Unix epoch, which puts an edge at `2026-03-08T00:00:00Z`
(684 times 2592000 seconds). Both missed samples cross that edge: one has events on 7 and 8 March, the other on
2 and 30 March. The positive sample whose events both fall before the edge matches.

`stats ... by user` is case-sensitive in Splunk, so `ap.clerk1` and `AP.Clerk1` are two groups. The SQLite backend
treats them as one.

## Hand-written queries and case

The same case problem applied to the `join` in the hand-written Entra correlation: the lab showed a mixed-case user
principal name missing the join. All hand-written SPL that joins on `user` now lowercases it on both sides. The
hand-written KQL does the same with `tolower()` and `in~`. The `kql-lab` CI job runs the KQL against the Kusto
emulator.
