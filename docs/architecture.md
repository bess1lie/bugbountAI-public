# Architecture Overview

## High-Level Architecture

```mermaid
graph TD
    CLI[CLI] --> Pipeline
    Pipeline --> DE[Decision Engine]
    Pipeline --> Gov[Governance]
    DE --> Planner
    Planner --> EE[Execution Engine]
    EE --> Adapters[Adapters]
    Adapters --> AG[Attack Graph]
    AG --> HG[Hypothesis Generator]
    HG --> KB[Knowledge Base]
    KB --> Reviewer
    Reviewer --> Reporter
    Pipeline --> SM[State Manager]
    Pipeline --> Rec[Recovery]
    Pipeline --> Notif[Notifications → Telegram]

    subgraph "Intelligence Layer"
        SP[Scope Parser]
        TP[Terms Parser]
        TR[Tech Reasoner]
        HR[Hypothesis Ranker]
        PM[Program Memory]
    end

    subgraph "Tool Adapters"
        Subfinder
        DNSx
        HTTPx
        Katana
        FFUF
        SQLi[SQLi Detection]
        XSS[XSS Detection]
        SSTI[SSTI Detection]
        SSRF[SSRF Detection]
        CMDi[Command Injection]
        LFI[LFI Detection]
        OR[Open Redirect]
        OOB[OOB Detection]
    end

    Pipeline --> IntelligenceLayer[Intelligence Layer]
```

## Component Overview

### CLI (`framework/cli/main.py`)
Entry point. Supports `scan`, `resume`, `status`, `recover`, `checkpoint`, `adapters`, and more.

### Pipeline (`framework/pipeline.py`)
The central orchestrator. Manages the hunt lifecycle: initialize → recon → discovery → hypothesis → testing → verification → reporting.

### Decision Engine (`framework/decision_engine/`)
Selects the next task from the queue based on priority, novelty, and risk scoring. Uses a multi-gate system: novelty, scope, governance, fatigue, and theta thresholds.

### Planner (`framework/planner/`)
Translates Decision Engine tasks into executable subtask DAGs. Schedules adapter executions with dependency ordering and budget awareness.

### Execution Engine (`framework/execution_engine.py`)
Executes subtasks by invoking registered adapters. Handles timeouts, retries, and result collection.

### Adapters (`framework/adapters/`)
Tool wrappers for security scanners. Each adapter has a manifest and result model. Two categories:
- **Recon**: subfinder, dnsx, httpx, katana, ffuf
- **Vulnerability**: sqli, xss, ssti, ssrf, cmdi, lfi, open_redirect, oob

### Attack Graph (`framework/attack_graph.py`)
In-memory graph of discovered assets: URLs, endpoints, technologies, headers, parameters. Edges represent relationships (parent-child, redirect chains, dependency).

### State Manager (`framework/state_manager/`)
Persistent state layer with JSON-backed file storage, audit logging, FSM tracking, and checkpoints.

### Recovery (`framework/recovery/`)
Boot sequence that validates state consistency, repairs corrupt files, and hands control back to the Planner.

### Notifications (`framework/notifications/`)
Multi-provider notification system (Telegram, Console, Webhook, Email, Matrix). Filtered to 9 operational events to avoid noise.

## Data Flow

```
Target → Recon Adapters → Attack Graph → Hypothesis Generator
                                         ↓
                                   Knowledge Base
                                         ↓
                         Decision Engine ← Reviewer
                              ↓
                          Planner
                              ↓
                      Execution Engine
                              ↓
                    Vulnerability Adapters
                              ↓
                      Exploit Confirmer
                              ↓
                          Reporter
                              ↓
                     Telegram Notification
```

## Key Design Decisions

| Decision | Rationale |
|----------|-----------|
| Async pipeline with sync adapters | Adapters run external tools; pipeline loop is async for scheduling |
| JSON state persistence | Human-debuggable, no database dependency |
| In-memory Attack Graph | Fast traversal, checkpointed to state periodically |
| Thread pool for vuln testing | 4 concurrent adapter executions for parallel testing |
| Callback server for OOB detection | Local HTTP server for blind SSRF/XSS callbacks |
| Notification event filtering | Only 9 operational events reach Telegram; internal diagnostics stay in logs |
