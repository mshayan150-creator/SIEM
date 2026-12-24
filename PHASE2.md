# Phase 2: Advanced detection engine

## Source audit

- `engine.py:prepare_records` builds metadata for two hardcoded authentication rules.
- `cache.py:INGEST_LUA` atomically checks batch idempotency, evaluates arrival-time windows and fans out logs and incidents. Preserve this boundary; Redis scripts do not roll back on runtime errors.
- `schemas.py:Incident` permits only high and critical severity. Coordinate schema, index mapping, webhook receiver and dashboard changes before extending it.
- `collectors/windows.ps1` reads Security events 4624/4625 only; System and Application are unrestricted. Expand Security event collection deliberately and test checkpoint behavior. PowerShell Operational and Sysmon are not currently collected. Missing telemetry must not be presented as detection coverage.
- `main.py` enforces collector identity, host binding, strict validation, bounded requests and backpressure. Keep these controls intact.

## Implementation sequence

1. Build a bounded, fail-closed rule compiler for a documented Sigma subset; reject unsupported conditions/modifiers and duplicate IDs. Map fields explicitly to ECS. Unit test positive and negative matches.
2. Add rule metadata and single-event matches to prepared records. Validate all rule inputs before Lua writes. Compute actual worst-case alert fan-out before accepting a batch; retain deterministic incident IDs and atomic deduplication.
3. Add bounded Redis correlation for password spraying and failure-followed-by-success, with explicit arrival-time semantics, evidence limits, expiry and duplicate suppression. Exclude historical login events.
4. Extend incident schema and Elasticsearch mappings with optional risk score and rule metadata, maintaining compatibility with old records. Document scoring as a heuristic, not a probability.
5. Expand collector coverage and add tested rules with source prerequisites and false-positive notes. Distinguish synthetic tests from live validation.
6. Add authenticated rule inventory and admin-only management with existing CSRF controls. Avoid accepting executable rule content.
7. Update dashboard, documentation and integration tests. Run existing CI and pipeline verifier, including unchanged eight-log/two-alert smoke expectations.

## Acceptance gates

- Existing authentication rules and idempotent retries still work.
- Multiple matches never exceed configured queue capacity.
- Unsupported rules fail validation rather than silently matching.
- Rule tests include nonmatching datasets, missing fields and benign events.
- Redis state is bounded and expires; incidents have deterministic IDs.
- No collector credentials or live logs are committed.

Status: initial source audit only; implementation and runtime validation pending.
