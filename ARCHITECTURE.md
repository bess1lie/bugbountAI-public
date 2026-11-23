# Architecture specification

**Status:** This document is a design/specification snapshot of the runtime
modules. Some details below describe intended invariants and historical audit
findings; for the authoritative current-state summary see
[README.md](README.md), for the module map see
[docs/architecture.md](docs/architecture.md), and for control limits see
[THREAT_MODEL.md](THREAT_MODEL.md). State files live under `BUGBOUNTAI_HOME`
(default `~/.local/share/bugbountai`) via `framework/paths.py`; the
repo-relative paths below are logical file names, not a suggestion to write into
the repository (see [DATA_HANDLING.md](DATA_HANDLING.md)).

## 1. Subsystems and responsibilities

| Subsystem | Path | Responsibility |
|---|---|---|
| PipelineOrchestrator | `framework/pipeline.py` | Orchestrates one human-guided cycle: scope gate → intelligence → decision → plan → execute → graph update → vuln tests → VETO/replay → checkpoint → notify. Owns `attack_graph`, `pstate` lifecycle. |
| DecisionEngine | `framework/decision_engine/` | Selects the next task from `task_queue.json`; returns a decision with `task_id`, `is_idle`, `candidate`. |
| Planner | `framework/planner/` | Builds/executes a DAG of subtasks; tracks replan count and blocked tasks; skips COMPLETED/FAILED subtasks on resume. Owns planner-internal state. |
| ExecutionEngine | `framework/execution_engine.py` | Runs adapter capabilities and returns `ExecutionRecord`; applies the target-level governance gate. |
| TargetManager | `framework/target_manager/` | Manages target lifecycle (`NEW/QUEUED/SCANNING/COMPLETED/...`), single owner of `mark_scanning()`. |
| StateManager | `framework/state_manager/` | Single gateway for canonical state JSON: atomic staging+rename, audit trail, role-based writes, advisory schema validation, cross-file invariants. |
| RecoveryManager | `framework/recovery/manager.py` | 16-step boot sequence; repairs corruption, restores checkpoints, rebuilds planner state. Writes via StateManager with `skip_invariants=True`. |
| HypothesisGenerator | `framework/hypothesis.py` | Generates hypotheses from AttackGraph; persists to `hypothesis_state.json`. |
| BugHuntingIntelligence | `framework/hypothesis.py`, `framework/intelligence/` | Evidence correlation, ranking, deduplication, technology reasoning. |
| Governance | `framework/governance/` | Scope validation, action policy (default deny), approvals, request guard, connection-level egress guard, fail-closed tool policy. |
| MetricsCollector | `framework/metrics/` | Runtime metrics, thread-safe with `threading.Lock`. |
| EventBus | `framework/events/bus.py` | Pub/sub, thread-safe with `threading.Lock`. |
| NotificationManager | `framework/notifications/` | Console + optional Telegram delivery; filters, dedup, queue, providers. |
| VETO gate | `framework/veto/` | Evidence scoring, staged finding lifecycle, replay verification and quality report. |
| ExploitConfirmer | `framework/exploit/confirmer.py` | PoC/confirmation model retained; pipeline now uses VETO stages for findings. |
| PromptRegistry | `framework/prompts/` | Loads/caches prompts from `configs/prompts/`; prompts are not embedded in Python modules. |

## 2. State ownership (single source of truth)

Canonical state files have one writer role, mediated by `StateManager.write()`.
Files listed as "via StateManager" use its staging + `os.replace()` path;
audit entries are appended to `$BUGBOUNTAI_HOME/logs/audit_log`.

| State file | Canonical writer | Other registered writers |
|---|---|---|
| `targets.json` | TargetManager | Planner, Analyst, Validator, Reviewer, Recovery |
| `current_state.json` | PipelineOrchestrator | Planner, Validator, Reporter, Reviewer, Recovery |
| `task_queue.json` | DecisionEngine | Planner, Analyst, Validator, Reviewer, Recovery |
| `hypothesis_state.json` | PipelineOrchestrator | Analyst, Validator, Reporter, Reviewer, Recovery |
| `research_state.json` | *(no canonical writer — written during recovery)* | Researcher, Analyst, Validator, Reviewer, Recovery |
| `session_state.json` | PipelineOrchestrator | registered roles per matrix |
| `technique_usage.json` | TechniqueUsageTracker | registered roles per matrix |
| `exploit_state.json` | ExploitConfirmer | Reviewer, Recovery |
| `runtime_events.json`, `runtime_health.json` | Analyst | Recovery |
| `veto_gate.json`, `quality_report.json` | Pipeline (VETO stats) | Analyst, Validator, Reporter, Reviewer, Recovery |

`Role.RECOVERY` bypasses the role check. Writes are tracked; multiple registered
roles can still write the same file, so semantic SSOT is convention backed by
the write matrix, not a hard single-writer lock.

Files outside StateManager (subsystem-internal):

- `$BUGBOUNTAI_HOME/planner/planner_state.json` — written by Planner; Recovery
  may rebuild it when corrupt.
- `$BUGBOUNTAI_HOME/recovery/last_resume_brief.json` — written by RecoveryManager.
- `$BUGBOUNTAI_HOME/state_manager/.checkpoints/last_checkpoint_pointer` —
  checkpoint chain pointer.
- `$BUGBOUNTAI_HOME/logs/audit_log` — appended by StateManager.

## 3. Entity lifecycles

### Target lifecycle

```
QUEUED → SCANNING → COMPLETED
              ↓ (restart)
           QUEUED (Recovery step 16: recover_scanning_targets)
```

- `QUEUED → SCANNING` only via `TargetManager.mark_scanning()`.
- `SCANNING → COMPLETED` only via `complete_target()` (idempotent).
- `TargetManager.check_invariants()` enforces uniqueness and a single
  `SCANNING` target.
- `AssetFSM` in `state_manager/models.py` is a separate detailed asset model
  (`NEW → RECON → ENUMERATION → VALIDATION → POC_READY` plus terminal states).

### Task lifecycle

```
PENDING → SELECTED → PLANNED → IN_PROGRESS → COMPLETED
                                  ↓
                          AWAITING_APPROVAL → (approved) → IN_PROGRESS
                                  ↓
                               FAILED → PENDING (retry)
```

- Tasks live in `task_queue.json`; restart moves `IN_PROGRESS` to `BLOCKED`
  during Recovery.
- Planner supersedes `PLANNED`/`IN_PROGRESS` subtasks on replan.

### Hypothesis lifecycle

```
PROPOSED → NEEDS_MORE_EVIDENCE → TESTED_POSITIVE → CONFIRMED → REPORTED
                                      ↓
                                   REJECTED / ORPHANED
```

VETO finding stages (`DISCOVERED → SUSPECT → VERIFIED → CONFIRMED →
REPORTABLE`) are a separate evidence-staging model, not the hypothesis enum.

### AttackGraph node lifecycle

```
created (add_node) → enriched (add_edge, set_properties) → removed (remove_node)
```

- Nodes use string `node_type` values such as `domain`, `subdomain`, `ip`,
  `url`, `endpoint`, `technology`, `parameter`, `evidence`.
- Mutate through public methods (`add_node`, `add_edge`, `prune`, `clear`);
  do not edit `nodes`/`edges` dictionaries directly.
- Graph is normally in memory; `export_json()` / `import_json()` exist and the
  pipeline exports to `$BUGBOUNTAI_HOME/graphs/attack_graph.json` for reports.

## 4. Restart semantics

`RecoveryManager` 16 steps: `check_directories`, `check_governance`,
`check_scope`, `check_version`, `check_revision`, `check_audit_trail`,
`check_checkpoint`, `check_planner`, `check_task_queue`, `check_hypotheses`,
`check_incomplete_actions`, `check_sticky_alerts`, `determine_consistent_state`,
`form_resume_brief`, `hand_control`, `recover_targets`.

Post-recovery: `Planner._load_saved_state()` restores the plan;
IN_PROGRESS/AWAITING_APPROVAL subtasks become FAILED, COMPLETED stay COMPLETED.
`run_cycle()` is non-re-entrant (`_running_cycle` flag).

| Artifact | Survives restart | Mechanism |
|---|---|---|
| Targets / tasks / hypotheses | Yes | JSON under data home |
| Plan state | Yes | planner state file |
| AttackGraph | Normally no | In-memory; can be re-seeded from saved state/export |
| Execution results | No | Rerun on restart |
| Session context | Yes | `current_state.json` |
| Findings | Yes | `hypothesis_state.json` + VETO/notification history |

## 5. Invariants

`StateManager._check_invariants()` applies on writes unless skipped:

1. **Asset not terminal** — current asset's `fsm_state` must not be terminal
   (ARCHIVED, BLOCKED_SCOPE, DUPLICATE_KNOWN, NO_REPEAT, HARD_FAIL).
2. **Hypothesis valid** — current hypothesis status must be a known status.
3. **Scope-lost consistency** — if `alerts.scope_lost` is true, program FSM must
   be `SCOPE_LOST`; non-Recovery writes are blocked by `StickyAlertError`.
4. **Target uniqueness** — no duplicate domains (`TargetManager.check_invariants`).
5. **Single SCANNING target** — at most one target in `SCANNING`.

## 6. Forbidden architectural practices

| Practice | Why |
|---|---|
| Direct `write_text()` to canonical state files | Breaks SSOT, atomicity, audit and invariant checks |
| Direct mutation of `attack_graph.nodes` / `edges` | Breaks encapsulation and can leave dangling edges |
| Second writer for an SSOT file | Races and ambiguous audit trail |
| Recovery bypassing StateManager | Loses atomicity/audit; only the documented fallback should exist |
| Bypassing public APIs between subsystems | Couples components and breaks the dependency graph |
| Embedded prompts in Python modules | Use PromptRegistry instead |
| Reverse dependencies / circular imports | Keep the dependency graph top-down |
| `asyncio.Lock` for cross-thread synchronization | Use `threading.Lock` |

## 7. Dependency graph (intended)

```
CLI → PipelineOrchestrator → DecisionEngine → Planner → ExecutionEngine
    → Adapters → AttackGraph → Hypothesis / Intelligence → VETO
    → StateManager → RecoveryManager
```

No reverse dependencies. Some components (governance, paths, notifications)
are cross-cutting helpers rather than strictly layered stages.

## 8. Concurrency model

- One pipeline cycle at a time; re-entrant calls return a busy result.
- `ThreadPoolExecutor` (default 4 workers, `VULN_MAX_WORKERS`) is used for
  vulnerability adapter execution only; workers must not mutate shared state.
- `MetricCollector`, `EventBus` and `ExploitConfirmer` use `threading.Lock`.
- No locks held across async boundaries; event handlers must be non-blocking.
- `StateManager` itself has no internal lock; correctness relies on serialized
  callers.

## 9. Schema validation — advisory by design

`STATE_FILE_SCHEMAS` in `framework/state_manager/schema.py` lists required
top-level fields; `StateManager.write()` calls `validate_file_schema()` but only
logs the errors. Strict rejection would block recovery from partially repaired
state. `STATED_FILE_SCHEMAS` is a compatibility alias.

## 10. Post-recovery validation gap

Recovery writes with `skip_invariants=True` to repair arbitrary files. No global
cross-file invariant validation runs after recovery completes; this is a known
gap, not a guarantee of consistency (see
[ARCHITECTURE_AUDIT.md](ARCHITECTURE_AUDIT.md) for related historical findings).

## 11. Planner state outside SSOT

`$BUGBOUNTAI_HOME/planner/planner_state.json` is intentionally planner-internal
(single reader/writer). Recovery reads it and rebuilds it only when corrupt.

## 12. AttackGraph in-memory tradeoff

- Limits: `max_nodes=10000`, `max_edges=50000` with auto-prune/truncation;
  `prune()` available for manual use.
- Pros: no I/O per mutation, simple ownership.
- Cons: can be lost on restart unless an export/snapshot is restored; rebuild
  can be expensive. `export_json()` / `import_json()` are available but are not
  a crash-consistent checkpoint mechanism.

## 13. Atomicity guarantees

- `StateManager.write()`: write `.staging/<file>.staging.tmp` → `os.replace()`;
  atomic on the same filesystem, with a non-atomic `shutil.move()` cross-device
  fallback.
- No `fsync()` and no WAL: OS crash can lose buffered data.
- `framework/paths.py` writing helpers do fsync temp files before `os.replace()`
  and enforce `0700`/`0600`, symlink/traversal rejection; they are used by the
  data-home helpers, not by every direct file write in the codebase.

## 14. Historical audit notes

[ARCHITECTURE_AUDIT.md](ARCHITECTURE_AUDIT.md) records a past telemetry audit
(dead fields, duplicated counters, graph reset behavior and notification
builder issues). It is preserved as history; verify each item against current
source before treating it as an open defect.
