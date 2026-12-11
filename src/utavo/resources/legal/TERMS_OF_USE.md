# UTAVO Terms of Use

**Effective Version:** 1.0 (UTAVO v1.2.0)
**Product:** UTAVO (Universal Test and Verification Orchestrator)

> **Open-Source Licence Precedence:** UTAVO is licensed under the MIT License (see [`LICENSE`](./LICENSE)). Nothing in these Terms restricts or contradicts any right granted by the MIT License. In any conflict, the MIT License controls.
>
> **Separation from Privacy & Optional Telemetry:** Accepting these Terms does **not** enable diagnostic reporting or telemetry. Optional reporting is governed separately by [`PRIVACY_POLICY.md`](./PRIVACY_POLICY.md) and [`TELEMETRY.md`](./TELEMETRY.md) and is **`off` by default**.

## 1. Scope & Independent Local-First Operation
UTAVO is an independent software understanding, testing, verification, and qualification platform. UTAVO operates locally using conventional user-managed development environments without requiring ULVO, cloud accounts, or telemetry. ULVO is an optional execution provider.

## 2. Software Understanding & Classification Limitations
Automated architecture discovery, language detection, domain classification, and module mapping are heuristic engineering aids. You are responsible for reviewing and correcting inferred classifications and module boundaries before relying on them.

## 3. Test Execution, Qualification Conclusions & Verification Depth
UTAVO qualification verdicts are strictly scoped to the declared profile, catalog version, verification depth, requirements executed, and source state captured at run time.
- **Module vs. Whole-Product Qualification:** Passing checks on a single module, fixture, or subset of requirements does **not** imply whole-product correctness, completeness, or readiness.
- **No Unconditional Professional Certification:** Passing UTAVO qualification does **not** constitute a formal security audit, safety certification, legal guarantee, or regulatory compliance attestation.

## 4. Custom Test Validation, Approval & Authorized Testing Boundaries
Custom test definitions require validation and explicit approval before execution; modifying a test definition or target invalidates prior approval. You must only execute UTAVO tests, network probes, or security assessments against systems, repositories, and endpoints you own or have explicit written authorization to test.

## 5. Native Execution, Optional ULVO Integration & User-Managed Environments
In native mode, UTAVO invokes interpreters and test runners in your local environment with your account permissions. When optional ULVO integration is enabled, runtime orchestration is delegated to ULVO subject to ULVO's own terms.

## 6. Historical Evidence, Freshness & User Confidentiality
Qualification receipts reflect point-in-time observations. You retain full ownership and confidentiality of your source code, custom tests, databases, and evidence artifacts stored locally.

## 7. Optional Diagnostic Reporting & Manual Submissions
Optional diagnostic reporting is disabled (`off`) by default. Manual diagnostic bundle export (`utavo telemetry export`) writes locally and never transmits automatically. Currently, no production telemetry ingestion server is deployed.

## 8. Software Updates & Third-Party Components
Updates preserve your local database and privacy preferences. Third-party dependencies remain subject to their upstream licences (see [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md)).

## 9. Warranty, Liability & Non-Waivable Rights
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY ARISING FROM THE SOFTWARE OR ITS USE, EXCEPT WHERE PROHIBITED BY APPLICABLE NON-WAIVABLE LAW.

## 10. Operator & Contact Information (Publication Status)
- **Repository:** `https://github.com/Voidwalker-AT/UTAVO`
- **Legal Operator / Data Controller Identity:** *[PENDING OPERATOR PUBLICATION DETAIL — must be populated before activating any hosted service]*
- **Registered Contact Address & Email:** *[PENDING OPERATOR PUBLICATION DETAIL — must be populated before activating any hosted service]*
