# State machine

Implemented enums live in `framework/state_manager/models.py` and
`framework/target_manager/models.py`; pipeline phases in
`orchestrator/queue.py`. JSON state is written by `framework/state_manager/manager.py`
under `$BUGBOUNTAI_HOME` (see [DATA_HANDLING.md](../DATA_HANDLING.md)).
This document records names from the code, not an idealized design.

## Program FSM

`ProgramFSM`: `PENDING_SETUP`, `HUNTING`, `COOLDOWN`, `SCOPE_LOST`, `REVIEW`.

```mermaid
stateDiagram-v2
    [*] --> PENDING_SETUP
    PENDING_SETUP --> HUNTING
    HUNTING --> COOLDOWN
    HUNTING --> SCOPE_LOST
    HUNTING --> REVIEW
    COOLDOWN --> HUNTING
    COOLDOWN --> PENDING_SETUP
    SCOPE_LOST --> PENDING_SETUP
    REVIEW --> HUNTING
    REVIEW --> PENDING_SETUP
```

Transitions are validated by `validate_program_fsm_transition()`. A `scope_lost`
alert is "sticky": `StateManager` blocks non-Recovery writes to
`current_state.json` until Recovery clears it.

## Asset / target lifecycle

`TargetState` (`framework/target_manager/models.py`):
`NEW`, `QUEUED`, `SCANNING`, `PAUSED`, `COMPLETED`, `FAILED`, `SKIPPED`.

```mermaid
stateDiagram-v2
    [*] --> NEW
    NEW --> QUEUED
    QUEUED --> SCANNING: TargetManager.mark_scanning()
    SCANNING --> COMPLETED: TargetManager.complete_target()
    SCANNING --> QUEUED: Recovery step 16 (restart)
    SCANNING --> FAILED
    NEW --> FAILED
    QUEUED --> PAUSED
    PAUSED --> QUEUED
```

`AssetFSM` (`framework/state_manager/models.py`) is a separate, more detailed
asset lifecycle: `NEW → RECON → ENUMERATION → VALIDATION → POC_READY` with
terminal states `ARCHIVED`, `BLOCKED_SCOPE`, `DUPLICATE_KNOWN`, `NO_REPEAT`,
`HARD_FAIL`. Do not conflate it with `TargetState`.

## Task lifecycle

`TaskStatus` (`framework/state_manager/models.py`): `PENDING`, `PLANNED`,
`SELECTED`, `IN_PROGRESS`, `RUNNING`, `AWAITING_APPROVAL`, `COMPLETED`,
`FAILED`, `EXHAUSTED`, `REJECTED`, `CANCELLED`.

```mermaid
stateDiagram-v2
    [*] --> PENDING
    PENDING --> SELECTED
    SELECTED --> PLANNED
    PLANNED --> IN_PROGRESS
    IN_PROGRESS --> AWAITING_APPROVAL
    AWAITING_APPROVAL --> IN_PROGRESS: approval
    IN_PROGRESS --> COMPLETED
    IN_PROGRESS --> FAILED
    FAILED --> PENDING: retry
```

There is a second `TaskStatus` in `orchestrator/queue.py` (`queued`, `running`,
`failed`, `exhausted`) for the older queue model. Check which model a caller
uses before interpreting a status string.

## Hypothesis lifecycle

`HypothesisStatus`: `PROPOSED`, `NEEDS_MORE_EVIDENCE`, `TESTED_POSITIVE`,
`TESTED_NEGATIVE`, `CONFIRMED`, `REJECTED`, `REPORTED`, `ORPHANED`.

```mermaid
stateDiagram-v2
    [*] --> PROPOSED
    PROPOSED --> NEEDS_MORE_EVIDENCE
    PROPOSED --> TESTED_POSITIVE
    PROPOSED --> TESTED_NEGATIVE
    NEEDS_MORE_EVIDENCE --> TESTED_POSITIVE
    NEEDS_MORE_EVIDENCE --> TESTED_NEGATIVE
    TESTED_POSITIVE --> CONFIRMED
    TESTED_POSITIVE --> REJECTED
    TESTED_NEGATIVE --> REJECTED
    CONFIRMED --> REPORTED
```

VETO finding stages (`framework/veto/gate.py`) are a separate evidence-staging
model (`DISCOVERED`, `SUSPECT`, `VERIFIED`, `CONFIRMED`, `REPORTABLE`) and are not
the same enum as `HypothesisStatus`.

## Pipeline status and phases

`PipelineStatus`: `IDLE`, `RUNNING`, `PAUSED`, `STOPPED`, `RECOVERY`, `FATAL`
(see [docs/pipeline.md](pipeline.md)). `Phase` / `PHASE_ORDER` come from
`orchestrator/queue.py`.

## State persistence

`StateManager` canonical files under `$BUGBOUNTAI_HOME/state_manager/`:

| File | Contents |
|---|---|
| `current_state.json` | Program FSM, current target/hypothesis, alerts, revision, workflow stage |
| `task_queue.json` | Task queue with priority/status/ordering |
| `targets.json` | Registered targets with domains, programs, statuses |
| `hypothesis_state.json` | Hypotheses with status and evidence references |
| `research_state.json` | Surface/asset research data |
| `runtime_events.json`, `runtime_health.json` | Event/health snapshots |
| `session_state.json`, `technique_usage.json`, `exploit_state.json` | Session, technique and exploit state |
| `veto_gate.json`, `quality_report.json` | VETO statistics and quality report |

`planner/planner_state.json` is planner-internal and intentionally outside the
StateManager SSOT. Checkpoints live under
`$BUGBOUNTAI_HOME/state_manager/.checkpoints/`; the audit log defaults to
`$BUGBOUNTAI_HOME/logs/audit_log` (a separate `session_audit.log` path helper
also exists). See [ARCHITECTURE.md](../ARCHITECTURE.md).

## Revision control and atomicity

- `StateManager.write()` increments a revision on canonical files and appends an
  `AuditEntry` (role, change type, timestamps, value references).
- Writes go to `.staging/<file>.staging.tmp` and then `os.replace()` — atomic on
  one filesystem; `shutil.move()` fallback is non-atomic. There is no `fsync()`
  and no WAL, so an OS crash can still lose buffered data.
- Schema validation is **advisory**: errors are logged but not raised, so
  Recovery can write partially repaired state.
- Cross-file invariants are checked on writes unless `skip_invariants=True`
  (Recovery uses this); there is no global invariant validation after recovery.

## FSM ownership

| FSM | Managed by |
|---|---|
| Program FSM | `StateManager` + pipeline/recovery |
| Asset / target FSM | `TargetManager` + planner |
| Task FSM | `DecisionEngine` + planner + execution engine |
| Hypothesis FSM | `HypothesisGenerator` + knowledge base |
| Finding stages | `VetoGate` + `ReplayVerifier` |

## Recovery

`framework/recovery/manager.py` runs 16 steps on boot: directory checks,
governance and scope checks, version/revision/audit validation, checkpoint
restore, planner/task/hypothesis checks, incomplete-action reset, sticky-alert
sync, consistency determination, resume brief, hand control and target recovery
(`SCANNING → QUEUED`). All state writes go through `StateManager` with
`skip_invariants=True`.

Checkpoint and state files are **unsigned JSON**; protect the data home with
filesystem permissions and do not reuse checkpoints from another machine (see
[THREAT_MODEL.md](../THREAT_MODEL.md#9-checkpoint-tampering)).
