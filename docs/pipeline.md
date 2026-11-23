# Pipeline Lifecycle

> This document describes the **intended design**, not an enabled mode of the
> public candidate. Continuous hunting, automatic program discovery and the
> CLI entry point are not currently available (see
> [README.md](../README.md#known-limitations)).

## State Machine

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> RUNNING: start/resume
    RUNNING --> PAUSED: kill switch / manual
    PAUSED --> RUNNING: resume
    RUNNING --> RECOVERY: state inconsistency
    RECOVERY --> IDLE: recovery success
    RECOVERY --> FATAL: recovery failure
    RUNNING --> STOPPED: stop command
    RUNNING --> IDLE: idle timeout (5 min)
    FATAL --> [*]
```

## Phase Progression

```mermaid
graph LR
    QUEUED --> INITIALIZING
    INITIALIZING --> RECON
    RECON --> TECH_DISCOVERY
    TECH_DISCOVERY --> ATTACK_SURFACE
    ATTACK_SURFACE --> HYPOTHESIS_GENERATION
    HYPOTHESIS_GENERATION --> ACTIVE_TESTING
    ACTIVE_TESTING --> VERIFICATION
    VERIFICATION --> REPORTING
    REPORTING --> EXHAUSTED
    EXHAUSTED --> INITIALIZING: loop back
```

## Cycle Flow

1. **Recovery boot** — validate state consistency (if recovery manager present)
2. **Phase advancement** — advance to next lifecycle phase
3. **Static gate** — governance scope validation
4. **Intelligence chain** — scope parsing, tech reasoning, hypothesis ranking
5. **Decision** — task selection from candidate pool
6. **Governance check** — action policy validation
7. **Plan** — subtask DAG construction
8. **Execute** — adapter invocation
9. **Graph update** — populate Attack Graph from results
10. **Tech discovery** — technology-specific path probing
11. **Vulnerability tests** — parallel adapter execution across targets
12. **Hypothesis generation** — LLM-assisted hypothesis creation
13. **Confidence calibration** — cross-adapter validation
14. **Exploit confirmation** — PoC generation for verified findings
15. **Checkpoint** — periodic state snapshot
16. **Notifications** — operational events to Telegram

## Continuous Mode

When run with `--continuous`, the pipeline loops indefinitely:

- Runs cycles until all targets are exhausted or idle timeout (300s)
- Automatically discovers new programs when queue is empty
- Sends heartbeat every 30 minutes
- Telegram notifications on key events only

## Key Methods

| Method | Purpose |
|--------|---------|
| `run_continuous()` | Main autonomous hunt loop |
| `run_cycle()` | Single hunt cycle |
| `_static_gate()` | Scope validation gate |
| `_run_intelligence_chain()` | AI-powered reasoning |
| `_update_attack_graph()` | Graph population from adapter output |
| `_run_tech_discovery()` | Technology-aware path probing |
| `_run_vuln_tests()` | Parallel vulnerability detection |
| `_calibrate_findings()` | Cross-adapter confidence calibration |
| `_resolve_target_info()` | State-based target/program resolution |
| `_notify_phase()` | Notification dispatch |
| `_notify_heartbeat()` | Periodic status update |
