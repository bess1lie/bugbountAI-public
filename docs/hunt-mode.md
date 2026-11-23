# Hunt mode — status and prerequisites

## Overview

The source contains a human-guided hunt-loop design: select targets, run
reconnaissance, discover attack surface, generate hypotheses, execute detection
adapters, stage findings through VETO/replay verification, generate reports and
send notifications. This is **not an autonomous scanning mode**. Authorization,
scope review, human confirmation of active actions and result review remain
mandatory at every stage, and several components are disabled or unvalidated in
this snapshot. See [README.md](../README.md) for the current state and
[docs/pipeline.md](pipeline.md) for the implemented cycle.

Do not run the loop against external or third-party targets. Use a local lab
only (see [docs/SCOPE_SETUP.md](SCOPE_SETUP.md)).

## What is available now

- Offline checks: `python -m compileall -q .`, `python -m pytest -q` (the suite
  was green in this snapshot; CI is the baseline).
- `python -m framework.cli.main validate --target lab.example --action passive_recon`
  and the corresponding Python API for scope/policy validation.
- Pipeline, adapters, graph, VETO/replay, reviewer and reporter modules are
  present. Their detection reliability and end-to-end behavior have not been
  measured; treat any "finding" as a lead for human review.
- `runtime halt` publishes `SYSTEM_HALT` on the event bus via the event-driven
  `KillSwitch`; there is no file-based `SYSTEM_PAUSED` watcher (only a path
  helper exists in `framework/paths.py`).

## Disabled or not part of this candidate

- Active subprocess recon tools: `subfinder`, `dnsx`, `httpx`, `katana`, `ffuf`
  — fail-closed disabled in `framework/governance/active_tools_policy.py` with
  no environment/scope/confirmation opt-in.
- CDP/browser session imports — fail-closed via
  `assert_cdp_endpoint_allowed()`; WebSocket targets are not covered by the
  guarded HTTP transports.
- Automatic discovery of new programs and live-platform queue imports.
- Real Telegram accounts, real LLM provider calls and external OOB callback
  infrastructure (offline mocks only in tests).
- Report submission to bug bounty platforms.

## Cycle design (reference only)

```
SCOPE GATE → INTELLIGENCE → DECISION → PLAN → EXECUTE (local adapters only)
    → GRAPH UPDATE → TECH DISCOVERY → VULN TESTS → VETO/REPLAY
    → REVIEW → REPORT → CHECKPOINT → NOTIFY
```

Staged verification (VETO gate, replay/cross-validation, evidence integrity) is
implemented in code but has no measured false-positive rate. Confidence is
computed from evidence score; there is no auto-confirmation without evidence.

## Prerequisites before any local run

1. Written authorization covering the lab target and every action.
2. Synthetic scope reviewed with [docs/SCOPE_SETUP.md](SCOPE_SETUP.md);
   `validate_target()` and `Governance.check()` verified.
3. `BUGBOUNTAI_HOME` pointed at an isolated directory; no real credentials or
   session snapshots present — see [DATA_HANDLING.md](../DATA_HANDLING.md).
4. Human confirmation recorded for any active action class; approvals are plain
   text, not tamper-proof.
5. Scope expiry/status rechecked and active scanners confirmed disabled.

## Limitations

- Scope checks are partial and per-client: see
  [THREAT_MODEL.md](../THREAT_MODEL.md#1-scope-bypass).
- Subprocess network egress is not sandboxed; DNS pinning applies only to
  guarded `httpx`/`requests` transports.
- CDP/WebSocket endpoints get an address-level check only.
- OOB detection requires a callback service; do not use third-party callback
  infrastructure with private program data.
- Browser-based testing is not validated in this snapshot.
- LLM hypothesis quality depends on the provider; output is untrusted.
- Recovery/checkpoint integrity is not cryptographically protected.
- Global rate limiting and path-level scope are not implemented; path-level
  scope claims fail closed.

See [README.md](../README.md) for the full limitations list.
