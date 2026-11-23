# State Machine

## Program FSM

```mermaid
stateDiagram-v2
    [*] --> ACTIVE: program added
    ACTIVE --> SCANNING: decision engine select
    SCANNING --> ANALYZING: surface analysis complete
    ANALYZING --> TESTING: vulnerability testing
    TESTING --> VERIFYING: finding detected
    VERIFYING --> EXHAUSTED: all targets verified
    EXHAUSTED --> [*]

    ACTIVE --> PAUSED: manual pause
    PAUSED --> ACTIVE: resume
    ACTIVE --> OUT_OF_SCOPE: scope violation
```

## Target Lifecycle

```mermaid
stateDiagram-v2
    [*] --> NEW: target added
    NEW --> QUEUED: enqueued by decision engine
    QUEUED --> SCANNING: selected for scanning
    SCANNING --> COMPLETED: recon + vuln tests done
    COMPLETED --> EXHAUSTED: verified findings reported
    COMPLETED --> [*]: no findings

    SCANNING --> FAILED: adapter error
    NEW --> OUT_OF_SCOPE: failed scope gate
```

## Task Lifecycle

```mermaid
stateDiagram-v2
    [*] --> CANDIDATE: formed by selector
    CANDIDATE --> PLANNED: gating passed, plan created
    PLANNED --> IN_PROGRESS: subtask execution started
    IN_PROGRESS --> COMPLETED: subtask finished
    IN_PROGRESS --> FAILED: execution error
    FAILED --> CANDIDATE: retry (if retryable)

    CANDIDATE --> DEFERRED: novelty/fatigue gate failed
    DEFERRED --> CANDIDATE: cooldown expired
```

## State Persistence

State is stored as JSON files in `state_manager/`:

| File | Contents |
|------|----------|
| `current_state.json` | Program FSM, current task, alerts, revision counter |
| `task_queue.json` | Task queue with priority, status, signatures |
| `targets.json` | All registered targets with domains, programs, statuses |
| `hypothesis_state.json` | Active hypotheses with confidence scores and evidence |
| `research_state.json` | Asset research data (surfaces, coverage ratios) |
| `runtime_events.json` | Runtime health and event log |

## Revision Control

Every state write increments a monotonic revision counter. Checkpoints capture the state at a specific revision for rollback.

## FSMs Managed

| FSM | Managed By |
|-----|-----------|
| Program FSM | StateManager + Pipeline |
| Asset/Target FSM | TargetManager + Planner |
| Task FSM | Planner + ExecutionEngine |
| Hypothesis FSM | HypothesisGenerator + Knowledge Base |
| Exploit FSM | ExploitConfirmer + Reviewer |

## Recovery

On boot, the Recovery Manager:
1. Reads all state files
2. Validates schema and data consistency
3. Repairs corrupt or missing files from backups
4. Detects and removes duplicate tasks
5. Rebuilds planner state from task queue
6. Hands control to Planner or reports fatal errors
