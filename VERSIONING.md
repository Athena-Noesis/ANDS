# Versioning

ANDS uses semantic versioning for the standard and schemas.

- **MAJOR**: breaking changes to meanings or required fields
- **MINOR**: backward-compatible additions (new optional fields, new reason codes with defaults)
- **PATCH**: clarifications, typos, examples, tooling bugfixes

The `.well-known` declaration includes `ands_version` so consumers can validate compatibility.

## Stable Version Isolation
Upon completion of major version tiers, the codebase is snapshotted into dedicated directories for long-term support and standalone reference:
- `/archive/v1.0/`: Foundation Tier (Initial Release)
- `/v2.0/`: Enterprise Tier (Governance & Compliance)
- Root (Current): Strategic Tier (Agentic Risk & Ecosystem Governance) - `3.0.0-dev`
