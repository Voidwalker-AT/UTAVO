# UTAVO Diagnostic Data Inventory (`schema_version = 1`)

### `basic` Fields (Strict Allowlist)
`schema_version`, `product` (`"utavo"`), `policy_version`, `level`, `event`, `product_version`, `previous_version`, `platform`, `architecture`, `provider` (`native`/`ulvo`), `detected_languages`, `functional_domains`, `discovered_modules_count`, `requirement_ids`, `verification_depth`, `passed_count`, `failed_count`, `skipped_count`, `blocked_count`, `outcome`, `duration_ms`, `error_category`, `unsupported_capabilities`, `occurred_at`.

### `extended` Additional Fields
`classification_correction_original`, `classification_correction_target`, `sanitized_diagnostic_code`, `aggregate_latency_bucket`.

### Strictly Excluded
Source code, custom test code, test node names, project names/paths, pytest output, raw evidence, SQLite DB contents, security targets, security findings/vulnerabilities, credentials, tokens, private repo URLs.
