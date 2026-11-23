# Architecture

## 1. Subsystems and Responsibilities

| Subsystem | Path | Responsibility |
|---|---|---|
| PipelineOrchestrator | `framework/pipeline.py` | Orchestrates one cycle: recon → intelligence → DE → planner → execute → graph update → vuln tests → exploit confirm → checkpoint. Owns `attack_graph`, `pstate`, `hg` lifecycle. |
| DecisionEngine | `framework/decision_engine/` | Selects the next task from the task queue. Output: `Decision` with `task_id`, `is_idle`, `candidate`. |
| Planner | `framework/planner/` | Builds and executes a plan (DAG of subtasks) for the selected task. Tracks replan count, blocked tasks. Skips COMPLETED/FAILED subtasks on resume. |
| ExecutionEngine | `framework/execution_engine.py` | Runs adapter capabilities (subfinder, httpx, sqli, xss, etc.). Returns `ExecutionRecord` with success/failure and data. |
| TargetManager | `framework/target_manager/` | Manages target lifecycle: QUEUED → SCANNING → COMPLETED. Single owner of `mark_scanning()`. SSOT file: `targets.json`. |
| StateManager | `framework/state_manager/` | Single gateway for all state file reads/writes. Atomic write via staging + rename. Audit trail. Role-based permission checks. Schema validation (advisory). |
| RecoveryManager | `framework/recovery/manager.py` | 16-step boot sequence on restart. Fixes corruption, restores checkpoints, rebuilds planner state if needed. All state writes go through StateManager. |
| HypothesisGenerator | `framework/hypothesis.py` | Generates and manages hypotheses from AttackGraph. Persists to `hypothesis_state.json`. |
| AttackGraph | `framework/attack_graph.py` | In-memory graph of discovered assets (subdomains, URLs, technologies, endpoints). Mutation only through public API (`add_node`, `remove_node`, `add_edge`, `remove_edge`, `clear`). No external direct `nodes`/`edges` mutation. |
| BugHuntingIntelligence | `framework/hypothesis.py` (extended) | Evidence correlation, confidence propagation, hypothesis ranking, deduplication, technology reasoning. |
| Governance | `framework/governance/` | Scope validation, action policy (default-deny), technique usage tracking. |
| MetricsCollector | `framework/metrics/` | Collects runtime metrics. Thread-safe via `threading.Lock`. |
| EventBus | `framework/events/bus.py` | Pub/sub event system. Thread-safe via `threading.Lock`. |
| NotificationManager | `framework/notifications/` | Sends notifications (Telegram, console, etc.) for findings, phase changes, errors. |
| ExploitConfirmer | `framework/exploit/confirmer.py` | Auto-confirms findings. Thread-safe via `threading.Lock`. |
| PromptRegistry | `framework/prompts/` | Loads, caches, and serves LLM prompts. Never embedded in Python modules. |

## 2. State Ownership (Single Source of Truth)

Every state file has exactly ONE canonical writer class. All writers use `StateManager.write()`.

| State File | Canonical Writer | Other Writers | Via StateManager |
|---|---|---|---|
| `targets.json` | `TargetManager` | — | ✅ |
| `current_state.json` | `PipelineOrchestrator` | Planner, DE, Recovery | ✅ (Role.RECOVERY) |
| `task_queue.json` | `DecisionEngine` | Planner, ConfirmationManager, Recovery | ✅ |
| `hypothesis_state.json` | `PipelineOrchestrator` | Recovery | ✅ |
| `research_state.json` | *(orphan — written by Recovery during boot)* | — | ✅ |
| `session_state.json` | `PipelineOrchestrator` | — | ✅ |
| `technique_usage.json` | `TechniqueUsageTracker` | — | ✅ |
| `exploit_state.json` | `ExploitConfirmer` | — | ✅ |

Files NOT managed by StateManager (subsystem-internal):
- `planner/planner_state.json` — written directly by Planner
- `recovery/last_resume_brief.json` — written by RecoveryManager
- `.checkpoints/last_checkpoint_pointer` — written by RecoveryManager
- `logs/audit_log` — appended by StateManager

### Role-Based Write Matrix (enforced by StateManager)

| File | Allowed Roles |
|---|---|
| `current_state.json` | Planner, Validator, Reporter, Reviewer, **Recovery** |
| `research_state.json` | Researcher, Analyst, Validator, Reviewer, **Recovery** |
| `hypothesis_state.json` | Analyst, Validator, Reporter, Reviewer, **Recovery** |
| `task_queue.json` | Planner, Analyst, Validator, Reviewer, **Recovery** |
| `targets.json` | Planner, Analyst, Validator, Reviewer, **Recovery** |
| `runtime_events.json` | Analyst, **Recovery** |
| `runtime_health.json` | Analyst, **Recovery** |
| `exploit_state.json` | Reviewer, **Recovery** |

**Recovery** is allowed to write ANY file (bypasses role check) because it must be able to fix corruption in any subsystem.

## 3. Entity Lifecycles

### Target Lifecycle

```
QUEUED → SCANNING → COMPLETED
              ↓
          (restart)
              ↓
           QUEUED (via recover_scanning_targets)
```

- `QUEUED` → `SCANNING`: only via `TargetManager.mark_scanning()`
- `SCANNING` → `QUEUED`: only via `TargetManager.recover_scanning_targets()` (called by Recovery step 16)
- `SCANNING` → `COMPLETED`: only via `TargetManager.complete_target()` (idempotent)
- `get_next_target()` does NOT exist (was removed — it was a double-SCANNING source)
- At most one target may be `SCANNING` at any time (enforced by `check_invariants()`)

### Task Lifecycle

```
CANDIDATE → SELECTED → PLANNED → IN_PROGRESS → COMPLETED
                                    ↓               ↓
                                AWAITING_APPROVAL  FAILED
                                    ↓
                                (approved)
                                    ↓
                                IN_PROGRESS
```

- Tasks are stored in `task_queue.json` under `queue.structure`
- On restart: `IN_PROGRESS` tasks → `BLOCKED` (Recovery step 11)
- Planner supersedes: `PLANNED`/`IN_PROGRESS` subtasks → `SUPERSEDED`

### Hypothesis Lifecycle

```
pending → suspicion → high_probability → confirmed
    ↓                                        ↓
  rejected                                reported
```

- Hypotheses stored in `hypothesis_state.json` under `_hg_hypotheses`
- Generated from AttackGraph via `HypothesisGenerator.from_graph()`
- Enriched by BugHuntingIntelligence chain
- Deduplicated by `_deduplicate_hypotheses()`

### AttackGraph Node Lifecycle

```
created (add_node) → enriched (add_edge, set_properties) → removed (remove_node)
```

- Nodes have types: `subdomain`, `url`, `endpoint`, `technology`, `evidence`, `cycle_marker`
- No external code mutates `graph.nodes` or `graph.edges` directly
- All mutations go through: `add_node()`, `remove_node()`, `add_edge()`, `remove_edge()`, `clear()`
- Graph is in-memory only (not persisted to disk)
- On restart: graph is rebuilt via initial recon
- `prune()` is defined but not called

## 4. Restart Semantics

### Recovery Boot Sequence (16 steps)

1. **check_directories** — all required dirs and state files exist
2. **check_governance** — scope.json valid, action_policy default=deny
3. **check_scope** — validity window, SCOPE_LOST detection
4. **check_version** — schema_version exists and is valid (fixes if missing)
5. **check_revision** — revision numbers valid (fixes if invalid, halts if revision < audit trail)
6. **check_audit_trail** — warn on malformed lines (no halt)
7. **check_checkpoint** — follow checkpoint chain, restore if valid
8. **check_planner** — preserve planner state unless JSON corrupted. Rebuild only if `last_plan_id` mismatch
9. **check_task_queue** — clean stale ordering references
10. **check_hypotheses** — validate hypothesis status values
11. **check_incomplete_actions** — IN_PROGRESS → BLOCKED
12. **check_sticky_alerts** — sync SCOPE_LOST alert → program_fsm
13. **determine_consistent_state** — all state files readable
14. **form_resume_brief** — build recovery summary
15. **hand_control** — set session_id, pending_action
16. **recover_targets** — SCANNING → QUEUED via TargetManager API

### Post-Recovery Planner Behavior

- Planner `__init__` → `_load_saved_state()` restores plan from `planner_state.json`
- IN_PROGRESS/AWAITING_APPROVAL subtasks → FAILED
- COMPLETED subtasks remain COMPLETED
- `cycle()` → `recompute_needed()` checks if a different task is now selected (compares `task_id`)
- If same task → reuse existing plan → `_execute_plan()` skips COMPLETED/FAILED subtasks
- ✅ No double execution

### What Survives Restart

| Artifact | Survives | Mechanism |
|---|---|---|
| Targets | ✅ | `targets.json` persisted |
| Tasks | ✅ | `task_queue.json` persisted |
| Hypotheses | ✅ | `hypothesis_state.json` persisted |
| AttackGraph | ❌ | In-memory only → rebuilt via initial recon |
| Plan state | ✅ | `planner_state.json` persisted |
| Execution results | ❌ | Not persisted (rerun on restart) |
| Session context | ✅ | `current_state.json` persists `session_context` |
| Vulnerability findings | ✅ | `hypothesis_state.json` + notification history |

## 5. Invariants

Enforced by `StateManager._check_invariants()` on every write:

1. **Asset not terminal**: If `current_target.asset_id` is set, the asset's `fsm_state` must not be in `TERMINAL_ASSET_STATES` (ARCHIVED, BLOCKED_SCOPE, DUPLICATE_KNOWN, NO_REPEAT, HARD_FAIL)

2. **Hypothesis valid**: If `current_hypothesis.hypothesis_id` is set, the hypothesis status must be one of: `pending`, `tested`, `suspicion`, `high_probability`, `confirmed`, `rejected`

3. **Scope lost consistency**: If alert `scope_lost` is `true`, then `program_fsm` must be `SCOPE_LOST`, and no task may be `IN_PROGRESS`

4. **Target uniqueness**: No duplicate domains in `targets.json` (enforced by `TargetManager.check_invariants()`)

5. **Single SCANNING target**: At most one target has state `SCANNING` (enforced by `TargetManager.mark_scanning()`)

## 6. Forbidden Architectural Practices

| Practice | Why | Enforcement |
|---|---|---|
| Direct `write_text` to state files | Breaks SSOT, bypasses atomic write, audit, schema validation, sticky alert checks | Runtime: StateManager is the only writer. Prevention: code review must reject any `state_dir / filename` writes outside StateManager. |
| Direct mutation of `attack_graph.nodes` or `attack_graph.edges` | Breaks encapsulation, can leave dangling edges, invalidates invariants | Verified by grep: zero external sites. |
| Second writer for any SSOT file | Race conditions, inconsistent state, impossible to audit | `ROLE_WRITE_MATRIX` in `StateManager` prevents unregistered roles. But multiple registered roles can still write — semantic SSOT is convention, not enforced. |
| Recovery bypassing StateManager | Makes state tracking impossible, skips atomicity guarantees | Fixed: all `_write_state` calls go through `StateManager.write()`. Only fallback path exists for backward compat (when `sm is None`). |
| Bypassing public APIs (e.g., calling `planner._update_task_status()` from outside Planner) | Couples subsystems, breaks the dependency graph | Not enforced at language level. Enforced by convention and code review. |
| Calling `run_cycle()` while a cycle is already running | Corrupts AttackGraph, hypotheses, pstate | Enforced: `_running_cycle` flag returns `{"status": "busy"}` on re-entry. |
| Embedded prompts in Python modules | Couples LLM logic to runtime code | PromptRegistry enforces: all prompts loaded from `framework/prompts/`. |
| Circular imports between subsystems | Breaks dependency graph: CLI → Pipeline → Planner → ExecutionEngine → Adapters → AttackGraph → Hypothesis → StateManager | Verified by import check. Prevents reverse dependencies. |
| Using `asyncio.Lock` for cross-thread synchronization | Only serializes within same event loop, not across threads | Fixed: EventBus now uses `threading.Lock`. |

## 7. Dependency Graph (strict)

```
CLI
↓
PipelineOrchestrator
↓
DecisionEngine ← reads task_queue.json, current_state.json
↓
Planner ← reads target_id, builds plan DAG
↓
ExecutionEngine ← runs adapter capabilities
↓
AttackGraph ← mutated by pipeline outcomes
↓
HypothesisGenerator ← reads AttackGraph, produces hypotheses
↓
BugHuntingIntelligence ← ranks, enriches, deduplicates
↓
StateManager ← single gateway for all state persistence
↓
RecoveryManager ← uses StateManager for all state writes
```

No reverse dependencies. No circular imports. No hidden coupling.

## 8. Concurrency Model

- Pipeline cycle runs entirely on the **main async event loop** (single-threaded)
- `ThreadPoolExecutor` (max 4 workers) in `_run_vuln_tests()` for adapter execution only
- Worker threads do NOT mutate `PipelineState`, `AttackGraph`, or `HypothesisState`
- Worker threads call `MetricCollector.record_finding()` (protected by `threading.Lock`)
- Worker threads call `ExploitConfirmer.auto_confirm()` (protected by `threading.Lock`)
- EventBus uses `threading.Lock` — safe from both event loop and worker threads
- `run_cycle()` is non-re-entrant — returns `{"status": "busy"}` if called while running

## 9. Schema Validation — Advisory by Design

`STATED_FILE_SCHEMAS` in `schema.py` defines expected top-level fields per state file. `validate_file_schema()` is called by `StateManager.write()` but its return value (list of errors) is **discarded**.

**Why advisory:**
- Recovery boot writes may legitimately violate schemas (e.g., repairing corrupted state)
- Strict rejection during recovery could make the system unrecoverable
- The schema is not a complete constraint system — it only checks field existence, not types or values

**Recommendation (future):**
- Add `strict` mode (enabled by config) that raises on schema mismatch in non-recovery writes
- Add `SchemaValidationAuditor` that runs post-recovery and reports violations without blocking
- This allows dead letter monitoring without preventing recovery

## 10. Post-Recovery Validation Gap

RecoveryManager uses `skip_invariants=True` on all StateManager writes. This is necessary because:
- Recovery may need to write temporarily inconsistent state (e.g., setting `revision=0` before fixing other fields)
- Invariants check cross-file consistency (e.g., hypothesis status + current_hypothesis), which may not hold mid-repair

**Gap:** No global invariant validation runs AFTER recovery completes. The system boots with `"step_15_hand_control"` completing, but does not verify that all invariant constraints hold across all state files.

**Recommendation (future):** Add a `_step_17_validate_global_invariants` that reads all state files and runs the full invariant check (same as `_check_invariants` in StateManager, but across all files). If it fails, log a warning but do not halt — recovery has already done its best.

## 11. planner_state.json — Intentionally Outside SSOT

`planner/planner_state.json` is the only major state file NOT managed by StateManager. This is intentional:

- `planner_state.json` is **planner-internal**: it stores the current plan graph, blocked tasks, replan history — data that only Planner reads and writes
- It lives in `planner/` directory, not `state_manager/`
- It has no cross-subsystem readers: no other component reads `planner_state.json`
- StateManager's role-based write matrix and audit trail add overhead without benefit for a single-writer-single-reader file
- If Planner were to ever become distributed, `planner_state.json` would need to move into StateManager

**Invariant:** No component other than Planner may read or write `planner/planner_state.json`. Recovery step 8 reads it to check integrity but never writes it (only rebuilds via `_rebuild_planner_state()` in case of corruption).

## 12. AttackGraph — In-Memory Tradeoff

AttackGraph is **purely in-memory**. It is never persisted to disk during normal operation.

**Size limits (enforced):**
- `max_nodes`: 10 000 (default) — triggers auto-prune when exceeded; prunes to 5000
- `max_edges`: 50 000 (default) — triggers auto-truncation when exceeded; halves to 25 000
- `prune(min_confidence, max_nodes)` — removes low-confidence nodes and their edges; available for manual or periodic invocation
- Limits are configurable per `AttackGraph(max_nodes=..., max_edges=...)` instance

**Pros:**
- No I/O overhead on every mutation
- Zero serialization cost per cycle
- Simple ownership (single PipelineOrchestrator instance)

**Cons:**
- **Full rebuild on restart**: graph is reconstructed from scratch (subfinder → dnsx → httpx → katana cycles)
- **Loss of expensive data**: GraphQL schemas, JS analysis results, crawls, screenshots — all lost on restart
- **Scaling cost**: as Sprint 5 adds more data sources (JS, GraphQL, crawl, exploit artifacts), the cost of rebuilding grows

**Future options:**
- `AttackGraph.export_json()` / `import_json()` exist but are never called
- A checkpoint-driven snapshot could persist the graph at checkpoint intervals
- Decision: **deferred** — revisit when graph rebuild time exceeds 30 seconds or when restart loses data that costs >1 cycle to regenerate

## 14. Concurrency Model

### Thread Safety

| Component | Strategy | Scope |
|---|---|---|
| MetricCollector | `threading.Lock` (per `record_finding()`) | Safe from ThreadPool workers + main thread |
| EventBus | `threading.Lock` (all pub/sub ops) | Safe from any thread |
| ExploitConfirmer | `threading.Lock` (per `auto_confirm()`) | Safe from ThreadPool workers |
| PipelineOrchestrator | `_running_cycle` re-entrancy flag | Serializes `run_cycle()` calls |
| AttackGraph | Single-threaded access via PipelineOrchestrator | No internal locks (caller must ensure non-concurrent access) |
| StateManager | No internal locks (synchronous, caller is single-threaded after recovery) | Safe via serialized pipeline |
| Planner | Single-threaded access | No internal locks |

### Rules
1. **Exactly one thread runs `run_cycle()` at a time.** Concurrent calls return `{"status": "busy"}` immediately.
2. **ThreadPool workers must not write to `PipelineOrchestrator.pstate`.** Use local records only.
3. **No component may hold a lock across an async boundary.**
4. **EventBus handlers must be non-blocking** (spawn a thread for heavy work).

### Stress Test Requirements (pre-Sprint-5)
The following scenarios must pass under an automated stress test:

1. **50 threads concurrently publishing to EventBus** — 0 lost events, 0 deadlocks
2. **50 MetricCollector.record_finding() calls concurrently** — 0 data races, 0 dropped metrics
3. **100 sequential `run_cycle()` calls** — 0 hang, 0 state corruption
4. **10 concurrent restart sequences** (via RecoveryManager) — 0 double initialization, 0 crash
5. **AttackGraph with 15 000 nodes + 60 000 edges** — auto-prune kicks in, graph remains usable, no OOM

## 13. Atomicity Guarantees

- `StateManager.write()`: write to `.staging/{file}.staging.tmp` → `os.rename()` to target
- `os.rename()` is atomic on Linux within the same filesystem
- Cross-device fallback: `shutil.move()` (non-atomic — copy + delete)
- No `fsync()` — risk of data loss on OS crash (pages in kernel buffer)
- No WAL/journal — no recovery log for partial writes
- RecoveryManager's `_write_state` uses `StateManager.write()` with `skip_invariants=True`
