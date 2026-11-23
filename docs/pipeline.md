# Pipeline lifecycle

> This document describes the **implemented cycle** in `framework/pipeline.py`.
> It is a human-guided cycle, not an approved autonomous scanning mode. No
> external target was contacted while writing it; see
> [README.md](../README.md) for the current state and
> [docs/hunt-mode.md](hunt-mode.md) for what is disabled.

## State machine

`PipelineStatus` (`framework/pipeline.py`) has six values:
`IDLE`, `RUNNING`, `PAUSED`, `STOPPED`, `RECOVERY`, `FATAL`.

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> RUNNING: run_cycle / resume
    RUNNING --> PAUSED: pause()
    PAUSED --> RUNNING: resume()
    RUNNING --> RECOVERY: trigger_recovery()
    RECOVERY --> IDLE: recovery success
    RECOVERY --> FATAL: recovery failure
    RUNNING --> STOPPED: stop()
```

There is no file-based `SYSTEM_PAUSED` watcher in this snapshot; the kill switch
is event-driven (`framework/runtime/kill_switch.py`) and is reached through the
runtime control command `runtime halt`.

## Phase progression

Phases come from `orchestrator/queue.py` (`Phase`, `PHASE_ORDER`):

```mermaid
graph LR
    QUEUED --> INITIALIZING --> RECON --> TECH_DISCOVERY --> ATTACK_SURFACE
    ATTACK_SURFACE --> HYPOTHESIS_GENERATION --> ACTIVE_TESTING
    ACTIVE_TESTING --> VERIFICATION --> REPORTING --> EXHAUSTED
```

`BLOCKED` and `FAILED` also exist as phases. `pstate.current_phase` advances by
`PHASE_ORDER` each cycle; the UI/heartbeat uses `_compute_active_phase()` from
the current adapter instead (see [ARCHITECTURE_AUDIT.md](../ARCHITECTURE_AUDIT.md)
for the historical audit and known drift).

## Cycle flow (`run_cycle` / `_run_cycle_body`)

1. **Status gate** — a paused/stopped/fatal pipeline does not start a new cycle.
2. **Recovery boot** — if state is in `RECOVERY`, `RecoveryManager` runs its
   16-step check sequence and sets `IDLE` or `FATAL`.
3. **Phase advance** — move `current_phase` along `PHASE_ORDER`.
4. **Static gate** (`_static_gate`) — governance scope validation.
5. **Intelligence chain** (`_run_intelligence_chain`) — scope/terms parsing,
   technology reasoning, hypothesis ranking (LLM optional and untrusted).
6. **Decision** — task selection via `DecisionEngine`.
7. **Governance check** — action policy and approval state.
8. **Plan** — `Planner` builds a DAG of subtasks.
9. **Execute** — `ExecutionEngine` invokes adapters.
10. **Graph update** — `_update_attack_graph` populates the in-memory graph.
11. **Tech discovery** — `_run_tech_discovery`, `_discover_js_endpoints`,
    `_discover_api_surfaces` (source present; local lab only).
12. **Vulnerability tests** — `_run_vuln_tests` runs adapters in a
    `ThreadPoolExecutor` (max workers from `VULN_MAX_WORKERS`, default 4).
13. **Verification** — `VetoGate.evaluate()` and `ReplayVerifier` stage each
    result; evidence integrity and cross-validation flags are applied.
14. **Checkpoint** — `_create_checkpoint()` saves state and veto statistics.
15. **Notifications** — phase/finding/heartbeat events go to the event bus;
    Console is always available, Telegram is optional.

Active recon subprocess adapters are disabled in this snapshot, and
automatic program discovery / target auto-cycling are not supported.

## Continuous mode

`run_continuous(max_cycles=None, idle_timeout=300.0)` exists in source and loops
cycles until the idle timeout or cycle limit, using existing targets from state.
It does **not** discover new programs. It is not an approved mode for external
targets; use a local lab only (see [docs/SCOPE_SETUP.md](SCOPE_SETUP.md)).

## Key methods in `PipelineOrchestrator`

| Method | Purpose |
|---|---|
| `run_cycle()` | Single human-guided cycle (non-re-entrant via `_running_cycle`) |
| `run_continuous()` | Loop over cycles with idle timeout |
| `pause()`, `resume()`, `stop()` | Change `PipelineStatus` |
| `trigger_recovery()` | Run the recovery boot sequence |
| `_static_gate()` | Governance scope validation |
| `_run_intelligence_chain()` | AI-assisted reasoning chain |
| `_run_initial_recon()` | Seed targets/graph from local state (recon adapters disabled) |
| `_update_attack_graph()` | Populate the graph from adapter output |
| `_run_tech_discovery()`, `_discover_js_endpoints()` | Technology-aware surface discovery |
| `_run_vuln_tests()` | Parallel vulnerability detection + VETO evaluation |
| `_resolve_target_info()` | State-based target/program resolution |
| `_notify_phase()`, `_notify_heartbeat()` | Notification dispatch |
| `get_summary()` | Status, counters and VETO statistics |

See [docs/state-machine.md](state-machine.md),
[docs/architecture.md](architecture.md) and
[THREAT_MODEL.md](../THREAT_MODEL.md).
