# Changelog

All notable changes to SigmaFin are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Version numbers follow semantic
versioning. From 0.2.0 on, each version is tagged `vX.Y.Z` and published as a GitHub release, with the rules and
the converted queries attached as a zip. The release notes are the section below for that version. 0.1.0 was not
tagged.

## [Unreleased]

### Added

- Theme 5, account takeover of finance staff (`rules/account_takeover/`), checked against SigmaHQ commit 9688134:
  - `entra_finance_mfa_fatigue`: 3 or more MFA failures (result code 500121) on one finance account within 10
    minutes, an `event_count` correlation over the support rule `entra_finance_mfa_failure_event`. SigmaHQ has no
    MFA fatigue correlation. Hand-written SPL and KQL use a sliding window.
  - `entra_finance_mfa_method_changed`: a finance account's MFA methods registered, updated, deleted or the default
    changed, by the user or an admin. Finance-scoped version of SigmaHQ 4d78a000.
  - `entra_finance_oauth_consent`: a finance user consents to an OAuth application. Finance-scoped version of
    SigmaHQ 9b2cc4c4.
- Splunk lab run with the account takeover rules: 144 of 144 cases as expected. It confirmed the two predicted misses
  of the generated fatigue SPL (a burst across a 10 minute bin edge, and mixed-case user names).
- Entra audit logs as a logsource (`azure/auditlogs`), mapped to `sigmafin:entra:auditlogs` in Splunk and the
  `AuditLogs` table in Kusto. Field assumptions and flattening in `docs/entra-fields.md`.

## [0.2.0] - 2026-12-05

Every query now runs against its engine: SPL in a Splunk 10.6.2.5 lab (111 of 111 cases as expected), KQL against
the Azure Data Explorer Kusto emulator in CI (102 of 102). Those runs found three bugs the SQLite tests could not
see. They are fixed below, each with a regression test.

### Added

- `scripts/build_release.py` and the release workflow publish a GitHub release when a `v*` tag is pushed.
- `scripts/run_splunk_lab.py` runs the generated and hand-written SPL against a local Splunk through HEC and the
  REST API, and writes `docs/splunk-results.md`. `tests/test_splunk_lab.py` checks offline that every query can be
  scoped and every sample event gets a sourcetype.
- First Splunk lab run (Splunk 10.6.2.5), results in `docs/splunk-results.md`.
- `scripts/run_kql_lab.py` and the `kql-lab` CI job run the generated and hand-written KQL against the Azure Data
  Explorer Kusto emulator. `tests/test_kql_lab.py` checks the harness offline.
- Hand-written SPL for `erp_vendor_created_and_payment_approved_by_same_user`. The generated SPL misses pairs across
  a 30 day bin edge and users that differ only in case.
- `pipelines/sap_erp.yml` maps the vendor-neutral ERP schema onto SAP ECC and S/4HANA change documents,
  payment-run tables and role assignments. Gaps are written down in `docs/sap-mapping.md`. The vendor bank
  change rule is converted in CI and matched against local fixtures.
- Hand-written Splunk SPL and Sentinel KQL for correlation rules the pySigma backends cannot convert
  (`docs/handwritten/`, index in `docs/handwritten-correlations.md`).
- Pinned MITRE ATT&CK 20.1 and D3FEND 1.6.0 under `data/mitre/`, loaded through pySigma's `set_url()` hook so
  CI does not download them. Refresh steps are in `docs/attack-data.md`.

### Changed

- Rule `author` values and the LICENSE copyright holder are Herman K. (finsecguy).
- The README rule table is split into detections and support rules. Support rules list the correlation that uses
  them.

### Fixed

- README themes, roadmap, log sources and business hours text now match the rules that exist.
- `build_kql.py` now rewrites the doubled quotes (`''Parameters.X''`) the Kusto backend emits for list-valued
  `contains`. The old rewrite produced `'['Parameters.X']'`, invalid KQL, in `m365_inbox_rule_hides_finance_mail`.
- `build_kql.py` now writes boolean comparisons as `== true` instead of the backend's `=~ true`. The Kusto emulator
  rejected every query of `erp_payment_run_modified_outside_hours`, because `=~` is a string comparison and the
  column is a bool.
- Hand-written SPL and KQL joins lowercase `user` on both sides, and the Entra KQL matches finance users with `in~`.
  The Splunk lab showed a mixed-case user principal name missing the Entra join.

## [0.1.0] - 2026-11-22

### Added

- Sigma rules for business email compromise and payment fraud, vendor and payment manipulation, and privileged ERP
  abuse, with positive and negative samples and a SQLite test harness.
- Splunk SPL generation (`scripts/build_spl.py`, output under `build/spl/`).
- Microsoft Sentinel and Defender KQL generation with pySigma and pysigma-backend-kusto 1.0.1
  (`scripts/build_kql.py`, output under `build/kql/`). Support rules, the unsupported list, and the summary file
  follow the SPL build. Generated queries stay out of git because `build/` is ignored, and CI uploads them.
- Continuous integration (`.github/workflows/ci.yml`) that runs `sigma check --fail-on-issues --fail-on-error` and
  requires conversion to both SPL and KQL to succeed. Actions are pinned to commit SHAs. The workflow permission is
  `contents: read`.
- `docs/sigmahq-submission.md`, notes for a future SigmaHQ contribution. Nothing has been submitted.

### Changed

- The three `rules/bec_payment_fraud/m365_*` files are renamed to the SigmaHQ `microsoft365_*` filename pattern.
  The rule `name` values stay `m365_*` so tests, correlations, and `scripts/policy.yml` keep their keys.
- MITRE ATT&CK website links were removed from those rules' `references`. The techniques remain in `tags`, which is
  how the SigmaHQ reference convention records ATT&CK.
