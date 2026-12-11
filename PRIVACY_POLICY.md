# UTAVO Privacy Policy

**Policy Version:** `utavo-privacy-v1.0`
**Product:** UTAVO (Universal Test and Verification Orchestrator)

> **Status Notice:** UTAVO operates **100% locally by default** with optional diagnostic reporting set to **`off`**, independent of ULVO. No production telemetry ingestion server is currently deployed. All `[PENDING OPERATOR PUBLICATION DETAIL]` fields below are explicit publication blockers that must be resolved before activating any live telemetry endpoint.

## 1. Responsible Operator & Contact Information
- **Project Maintainer:** Voidwalker-AT (`https://github.com/Voidwalker-AT/UTAVO`)
- **Legal Entity / Data Fiduciary / Controller:** *[PENDING OPERATOR PUBLICATION DETAIL — required before live telemetry deployment]*
- **Privacy Contact Email & Postal Address:** *[PENDING OPERATOR PUBLICATION DETAIL — required before live telemetry deployment]*
- **Production Hosting Provider & Jurisdiction:** *[PENDING OPERATOR PUBLICATION DETAIL — not yet deployed]*

## 2. Local-First Operation & Independent Consent
UTAVO stores project metadata, runs, and qualification evidence in your local SQLite database and evidence directories. UTAVO's telemetry configuration is completely independent of ULVO; enabling or disabling ULVO telemetry never changes UTAVO's setting.

## 3. Optional Reporting Levels
- **`off` (Default):** Zero optional telemetry events are collected, queued, or transmitted.
- **`basic`:** Strict allowlist of generic version/platform/provider/domain/language identifiers, discovered module counts, requirement IDs, verification depth, aggregate passed/failed/skipped/blocked counts, generic outcome, duration, generic infrastructure error category, and unsupported capability IDs.
- **`extended`:** Includes `basic` fields plus generic classification correction taxonomy IDs (original -> corrected generic category) and sanitized application diagnostics.

## 4. Data Strictly Excluded from Automatic Reporting
UTAVO **never** automatically collects source code, custom test code, full test names, proprietary project names or paths, full pytest output, raw qualification evidence, user SQLite database contents, security assessment target addresses, security findings/vulnerabilities, credentials, tokens, or private repository URLs. See [`docs/privacy/DATA_INVENTORY.md`](./docs/privacy/DATA_INVENTORY.md).

## 5. Anonymity vs. Pseudonymity, Consent & Withdrawal
- Individual diagnostic events and transient network metadata (such as reverse-proxy IP logs on a hosted server) are treated as **pseudonymous** under privacy frameworks including India's DPDP Act, 2023 and the EU GDPR, rather than strictly anonymous.
- Consent is never preselected, inferred from installation, inferred from licence acceptance, or altered by agents or updates.
- Disabling telemetry (`utavo telemetry disable` or `Settings -> Privacy & Diagnostics`) immediately stops collection and clears unsent local events.
- Material policy expansion increments `policy_version` and fails closed until renewed consent is granted.

## 6. Retention & Security Safeguards
- **Local Queue:** Bounded to <= 1 MiB, <= 16 KiB per event, <= 7 days max age, stored outside project source directories.
- **Server Retention Target:** 30 days enforced purge on raw events when a production service is deployed (not currently live).
- **Transport:** HTTPS with standard TLS certificate validation; invalid certificates are rejected.
