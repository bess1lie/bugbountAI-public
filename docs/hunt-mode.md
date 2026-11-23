# Hunt mode — status and prerequisites

## Overview

The source contains a hunt-loop design: select targets, run reconnaissance,
discover attack surface, generate hypotheses, execute detection adapters,
confirm exploits, generate reports and send notifications. In the public
candidate this is **not an approved or supported mode of operation**: operator
authorization, scope review and monitoring remain required at every stage, and
several components are disabled or unvalidated.

Do not run the loop against external or third-party targets. Use a local lab
only (see [README.md](../README.md#quick-start-offline-safe) and
[SCOPE_SETUP.md](SCOPE_SETUP.md)).

## What is available now

- Offline checks: `python -m compileall -q .`, `python -m pytest -q`.
- Scope/policy validation through the Python API (CLI is blocked by the missing
  `framework/state_manager` directory in this snapshot).
- Adapter, graph, reviewer and reporter modules are present in source; their
  detection reliability and end-to-end behavior have not been measured.

## Temporarily disabled

- Active subprocess recon tools: `subfinder`, `dnsx`, `httpx`, `katana`, `ffuf`.
- Automatic discovery of new programs and target auto-cycling.
- Active exploit confirmation against non-local targets.
- Real CDP session imports, live Telegram notifications and real LLM calls.

## Cycle design (reference only)

```
RECON (disabled) → DISCOVERY → HYPOTHESIS → TESTING → CONFIRMATION → REPORTING
```

Staged verification (VETO gate, replay/cross-validation, evidence checks) is
implemented in code but has no measured false-positive rate. Treat any
"finding" as a lead requiring human review.

## Kill switch

`SYSTEM_PAUSED` in the project root is intended to pause the pipeline at the
next cycle; delete it to resume. This path has not been validated end-to-end in
the candidate.

## Limitations

- Scope checks are partial: see [THREAT_MODEL.md](../THREAT_MODEL.md#1-scope-bypass).
- Subprocess network egress is not sandboxed; DNS-rebinding pinning applies only to guarded `httpx` clients.
- OOB detection requires a callback service; do not use third-party callback
  infrastructure with private program data.
- No browser-based testing is validated.
- LLM hypothesis quality depends on the provider; output is untrusted.
- Recovery/checkpoint integrity is not cryptographically protected.

See [README.md](../README.md#known-limitations) for the full list.
