# UTAVO Telemetry Architecture & Threat Model
- Single authoritative policy JSON in UTAVO user config dir (independent of ULVO), shared by CLI, Desktop GUI, and MCP.
- Fail-closed consent verification (missing, malformed, unknown level, or mismatched `policy_version` -> `off`).
- Data minimization via Pydantic `extra="forbid"` strict schema + secondary secret/path/finding regex rejection.
- Opportunistic bounded HTTPS flush with TLS verification; zero background daemon; zero CLI blocking when offline.
