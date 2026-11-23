# Architecture overview

This document maps the modules that exist in this source snapshot. It describes
**implemented code**, not a validated autonomous capability; see
[README.md](../README.md) for the current state,
[ARCHITECTURE.md](../ARCHITECTURE.md) for the state-ownership specification and
[THREAT_MODEL.md](../THREAT_MODEL.md) for control limits.

## High-level architecture

```mermaid
graph TD
    CLI[CLI - framework/cli/main.py] --> Pipeline[PipelineOrchestrator]
    Pipeline --> Gov[Governance / scope + policy]
    Pipeline --> DE[Decision Engine]
    DE --> Planner
    Planner --> EE[Execution Engine]
    EE --> Adapters[Adapters - active recon disabled]
    Adapters --> AG[Attack Graph]
    AG --> Hyp[Hypothesis / intelligence chain]
    Hyp --> Veto[VETO gate + replay verification]
    Veto --> Review[Reviewer]
    Review --> Report[Reporter]
    Pipeline --> SM[State Manager + checkpoints]
    SM --> Rec[Recovery]
    Pipeline --> Notif[Notifications - Console / optional Telegram]
    CLI --> Runtime[Runtime control - status/checkpoint/rollback/halt]
```

## Component overview

### CLI (`framework/cli/main.py`)
Entry point: `python -m framework.cli.main`. Introspection commands (`--help`,
`validate`, `capabilities`, `adapters`, `providers --list`, `status`, `doctor`,
`metrics`, `veto --stats`, `prompts --list`, `graph --summary`, `checkpoint --list`,
`exploit --stats`, `discover --list`) work offline. State-changing commands
need initialized data under `BUGBOUNTAI_HOME` and explicit authorization.
`runtime {status,checkpoint,rollback,halt}` delegates to the operational runtime.

### Pipeline (`framework/pipeline.py`)
`PipelineOrchestrator` owns one human-guided cycle: scope gate → intelligence
chain → decision → plan → execute → graph update → tech/path discovery →
vulnerability adapters → VETO/replay evaluation → checkpoint → notifications.
`run_cycle()` is non-re-entrant; `run_continuous()` exists in source but there
is no unattended "hunt and report" mode in this snapshot.

### Governance (`framework/governance/`)
`ScopeValidator` (host, validity, status, port/method, forbidden techniques,
fail-closed path-scope rejection), `ActionPolicyValidator` (default-deny action
classes), `ApprovalTracker` (plain Markdown pending queue),
`RequestGuard` (per-request URL checks) and `EgressGuard` (connect-time IP
vetting and DNS pinning for guarded transports). Coverage is per client, not
global. `active_tools_policy.py` disables the five subprocess scanners
fail-closed.

### Decision Engine and Planner (`framework/decision_engine/`, `framework/planner/`)
Task selection from `task_queue.json`, priority/novelty/risk scoring, and DAG
plan construction with budget awareness. Plans and blocked/subtask state are
persisted; the planner's own state file lives under `BUGBOUNTAI_HOME/planner/`.

### Execution Engine (`framework/execution_engine.py`)
Runs registered capabilities through adapters, records outcomes and applies the
target-level governance gate before dispatch.

### Adapters (`framework/adapters/`)
- **Recon wrappers** (subfinder, dnsx, httpx, katana, ffuf): source only;
  execution is fail-closed disabled in this snapshot.
- **Vulnerability adapters**: sqli, xss, ssti, ssrf, cmdi, lfi, open_redirect,
  oob — detection reliability has not been measured.
- HTTP clients that use `guarded_httpx_client()` / `GuardedHTTPAdapter` get URL
  and connection-level checks; other paths are not automatically covered.

### Attack graph (`framework/attack_graph.py`)
In-memory nodes/edges for assets, URLs, endpoints, technologies and evidence,
with size limits and pruning. `export_json()` / `import_json()` exist; the
pipeline can export to `$BUGBOUNTAI_HOME/graphs/attack_graph.json` (see
[ARCHITECTURE.md](../ARCHITECTURE.md)). The graph is not tamper-protected.

### Verification (`framework/veto/`, `framework/reviewer/`, `framework/reporter/`)
`VetoGate` assigns evidence stages (DISCOVERED → … → REPORTABLE),
`ReplayVerifier` checks baseline/exploit consistency, and reviewer/reporter
modules generate Markdown/HTML/JSON output with CVSS/CWE/OWASP metadata. These
are evidence-handling components; no false-positive rate is validated.

### State and recovery (`framework/state_manager/`, `framework/recovery/`)
`StateManager` is the single gateway for state JSON files, with revision
counter, role checks, advisory schema validation and audit trail. Checkpoints
and the 16-step recovery boot sequence are implemented; the files are local and
unsigned (see [docs/state-machine.md](state-machine.md) and
[THREAT_MODEL.md](../THREAT_MODEL.md#9-checkpoint-tampering)).

### Runtime (`framework/runtime/`)
`Orchestrator`, `KillSwitch`, `CheckpointManager`, `RuntimeCLI` and supporting
services implement `runtime status|checkpoint|rollback|halt`. The kill switch
publishes `SYSTEM_HALT` on the event bus; there is no file-watcher kill switch
in this snapshot.

### Notifications (`framework/notifications/`, `framework/events/`)
`EventBus` → subscribers → `NotificationManager` (filters, dedup, severity,
queue) → providers. Console is always registered; Telegram is added only when a
token and chat ID are configured. Other provider classes are importable but not
auto-registered. See [docs/notifications.md](notifications.md).

### Data home (`framework/paths.py`)
All mutable campaign data belongs under `BUGBOUNTAI_HOME` (default
`~/.local/share/bugbountai`) with `0700` directories, `0600` sensitive files,
symlink/traversal rejection and atomic writes where the helpers are used. Some
governance defaults still point at tracked synthetic examples; see
[DATA_HANDLING.md](../DATA_HANDLING.md).

## Data flow (implemented paths)

```
Target (local lab) → scope/action gate → Decision Engine → Planner
                  → Execution Engine → adapters (recon disabled)
                  → Attack Graph → intelligence chain / hypotheses
                  → VETO gate + replay verification → Reviewer → Reporter
                  → State Manager / checkpoints → notifications (Console / Telegram)
```

## Key design decisions

| Decision | Rationale |
|---|---|
| Human-guided cycle, no autonomous hunt | Authorization and scope review remain the operator's responsibility |
| Fail-closed disabled subprocess scanners and CDP endpoints | Child-process and WebSocket traffic cannot be covered by the in-process guards |
| URL checks plus optional connect-time IP pinning | Reduces scope/DNS-rebinding risk per guarded client, not globally |
| JSON state under `BUGBOUNTAI_HOME` | Human-debuggable, no database dependency; helpers enforce restrictive permissions |
| In-memory attack graph with optional export | Fast traversal; export available for reports/checkpoint-style snapshots |
| VETO/replay stages instead of automatic confirmation | Staged evidence handling without claiming measured detection efficacy |
| Per-provider notification filtering | Console always available; external delivery only with explicit configuration |
