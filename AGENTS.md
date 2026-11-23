# Sprint 5 — Active Vulnerability Detection

IMPORTANT

Read AGENTS.md before doing anything else.

AGENTS.md is the authoritative source of truth for:

• project layout
• implementation rules
• file locations
• module dependencies
• integration requirements
• definition of done
• current project state

Do not ignore any section.

Do not overwrite AGENTS.md.

If the project structure changes during Sprint 4, update AGENTS.md accordingly before continuing.

==================================================
PROJECT LAYOUT
==================================================

Project root:

working directory of this repository (no `bugbounty/` subdirectory)

Main runtime:

framework/

framework/core/
    __init__.py
    adapter_base.py
    llm_client.py
    runner.py
    scope.py
    db.py

framework/adapters/
    __init__.py
    subfinder.py
    dnsx.py
    httpx.py
    katana.py
    ffuf.py
    manifests/

framework/gql/
    __init__.py
    adapter.py
    parser.py
    query_builder.py
    introspection.py
    variants.py
    discovery.py
    auth.py
    risk.py

framework/state_manager/
    __init__.py
    manager.py
    checkpoint.py
    fp_log.py
    schema.py
    models.py
    (no fsm.py in this snapshot)

framework/decision_engine/
    __init__.py
    engine.py
    selector.py
    strategies.py
    confidence.py
    priority.py
    models.py

framework/planner/
    __init__.py
    planner.py
    dag.py
    budget.py
    models.py

framework/governance/
    governance.py
    scope_validator.py

framework/recovery/
    manager.py

framework/metrics/
    collector.py

framework/security/
    auditor.py

framework/performance/
    budgets.py

framework/observability/
    correlation.py

framework/

    pipeline.py
    execution_engine.py
    attack_graph.py
    hypothesis.py

framework/cli/

    main.py

tests/

planner/

decision_engine/

state_manager/

configs/

workspace/

knowledge/

logs/

metrics/

templates/

scripts/

Do not move files.

Do not rename directories.

Preserve existing layout.

==================================================
FILES TO READ BEFORE EACH MODULE
==================================================

Before implementing Prompt Registry read only:

framework/core/llm_client.py

framework/hypothesis.py

framework/decision_engine/strategies.py

framework/pipeline.py

framework/state_manager/manager.py

framework/metrics/collector.py

framework/observability/correlation.py

--------------------------------------------------

Before implementing Knowledge Base read:

framework/hypothesis.py

framework/attack_graph.py

framework/pipeline.py

framework/state_manager/

knowledge/

--------------------------------------------------

Before implementing Bug Hunting Intelligence:

framework/hypothesis.py

framework/attack_graph.py

framework/pipeline.py

framework/core/llm_client.py

framework/state_manager/

framework/metrics/

Knowledge Base

Prompt Registry

--------------------------------------------------

Before implementing Attack Graph 2.0:

framework/attack_graph.py

framework/pipeline.py

framework/hypothesis.py

framework/execution_engine.py

framework/state_manager/

--------------------------------------------------

Before implementing Reviewer:

framework/hypothesis.py

framework/attack_graph.py

Prompt Registry

Knowledge Base

--------------------------------------------------

Before implementing Reporter:

framework/hypothesis.py

framework/attack_graph.py

framework/reviewer/

framework/state_manager/

--------------------------------------------------

Before implementing Parallel Execution:

framework/execution_engine.py

framework/planner/

framework/pipeline.py

framework/state_manager/

framework/recovery/

--------------------------------------------------

Never reread unrelated modules.

==================================================
WHERE NEW MODULES MUST BE CREATED
==================================================

Prompt Registry

framework/prompts/

Knowledge Base

framework/knowledge/

Reviewer

framework/reviewer/

Reporter

framework/reporter/

Adapter Health

framework/adapter_health/

Parallel Scheduler

framework/scheduler/

Performance

framework/performance/

Benchmark

framework/benchmark/

VETO Gate

framework/veto/

Do not place runtime code into configs/.

Do not place runtime code into templates/.

Do not place runtime code into workspace/.

Do not place runtime code into knowledge/ data directories.

Runtime code belongs only inside framework/.

==================================================
MANDATORY INTEGRATION CHECKLIST
==================================================

Every new runtime module must be integrated into:

Pipeline

State Manager

Decision Engine if applicable

Planner if applicable

Execution Engine if applicable

CLI

Metrics

Observability

Recovery

Logging

Configuration

Tests

**VETO Gate is integrated into: Pipeline, CLI, State Manager, Metrics (via evidence_score/finding_stage), Observability (structured logging), Tests**

A module is NOT complete until every integration point has been connected.

No standalone modules are allowed.

==================================================
DEFINITION OF DONE
==================================================

A feature is complete only if:

Implementation finished.

Integrated into runtime.

Integrated into Pipeline.

Integrated into CLI.

Integrated into Metrics.

Integrated into Observability.

Integrated into Recovery.

Unit tests pass.

Integration tests pass.

Coverage updated.

Offline checks pass: `python -m compileall -q .`, `python -m pytest -q`,
`git status --porcelain --untracked-files=no` is clean. There is no
ruff/mypy/pyright configuration or CI step in this snapshot; do not claim
those tools are enforced.

No duplicated code.

No dead code.

No placeholder implementations.

No TODO blocks.

No unused imports.

No circular imports.

No broken APIs.

No failing benchmarks.

Only after all of these conditions are satisfied may the implementation move to the next module.

==================================================
PROJECT STATUS — historical RC1 notes
==================================================

The block below is preserved as historical project state from the earlier
development repository. Current status of this public source snapshot is
pre-1.0: see [README.md](README.md), [CONTRIBUTING.md](CONTRIBUTING.md) and
[CHANGELOG.md](CHANGELOG.md). Active recon subprocess scanners and CDP endpoint
imports are fail-closed disabled in this snapshot; tests are offline only.

Sprint 5 is COMPLETE.

All development sprints finished. Current state: RC1 (Release Candidate 1).

## Architecture frozen

No new modules. No new engines. No new AI components.
Only quality improvements based on real campaign data.

## Completed modules

• CDP session import
• Session Vault
• Replay Engine
• IDOR Engine
• VETO Gate
• Quality Gate (ReplayVerification, CrossValidation, EvidenceIntegrity, FP Metrics)
• Decision Engine
• Planner
• AttackGraph
• Knowledge Base
• Adapter Health
• Pipeline
• Lifecycle
• Regression tests (67 VETO + pipeline tests)

## Current quality (historical claims — verify against current source)

• ruff clean / mypy clean on all new modules — historical; no such tools are configured here
• No confidence inflation
• No auto-confirm without evidence
• No baseline → SUSPECT
• No cross-validation → max VERIFIED
• Replay failure → SUSPECT
• 9 mandatory evidence fields enforced

## RC1 operating mode

Hardening over features. Metrics over intuition.

## Campaign order

1. Codacy — свежая программа (июль 2026), app.codacy.com + api.codacy.com, Critical, >$10k выплачено
2. CoinMate — проверить скоуп (на H1 0 ассетов)
3. Whatnot (если регистрация проходит) — marketplace, IDOR, business logic
4. Meesho (если регистрация доступна) — профиль, адреса, заказы
5. Notion Labs — GraphQL, REST, workspace логика
6. CLEAR (только без американской верификации)
7. Robinhood (после нескольких успешных кампаний)

## Preflight check перед каждой кампанией

Перед запуском полноценной кампании выполнить:

1. Импорт двух CDP сессий
2. Проверка валидности обеих сессий
3. Выполнить по одному запросу каждым профилем
4. Проверить автоматическое переключение профилей
5. Построить AttackGraph
6. Убедиться, что TargetManager создал цели
7. Выполнить dry run без payload

Только после успешного preflight запускать кампанию.

## Post-campaign corrections

Only fix:
• false positives above 10%
• process crashes
• missed obvious bugs
• slow adapters
• recovery issues

Everything else deferred.

## Next phase trigger

After several campaigns produce real findings → RC2 with:
• automatic workflow mining
• business process analysis
• deep SPA analysis

==================================================
MANDATORY STARTUP PROCEDURE
==================================================

Before writing any code:

1.

Read AGENTS.md.

2.

Read ONLY the files listed for the module currently being implemented.

Do NOT reread the entire repository.

3.

Search the current project for existing implementations.

Reuse existing code whenever possible.

Implementation priority:

Reuse

↓

Extension

↓

Refactoring

↓

New implementation

4.

Verify the target directory already exists.

If it exists, extend it.

If it does not exist and AGENTS.md specifies it should exist, create it.

5.

Verify that no duplicate runtime already exists.

==================================================
ABSOLUTE RESTRICTIONS
==================================================

Do NOT:

Redesign architecture.

Rewrite completed modules.

Rename directories.

Move files.

Duplicate algorithms.

Duplicate models.

Duplicate utilities.

Duplicate validation.

Duplicate prompts.

Create alternative implementations.

Create architectural documentation.

Restart Sprint 1, 2 or 3.

Perform another repository audit.

Perform another reuse analysis.

Break public APIs without necessity.

Introduce circular imports.

==================================================
DEPENDENCY GRAPH
==================================================

The runtime dependency graph MUST remain:

CLI

↓

Pipeline

↓

Decision Engine

↓

Planner

↓

Execution Engine

↓

Adapters

↓

Artifacts

↓

Attack Graph

↓

Bug Hunting Intelligence

↓

Reviewer

↓

Reporter

↓

State Manager

↓

Recovery

No reverse dependencies.

No circular imports.

No hidden coupling.

==================================================
IMPLEMENTATION ORDER — Sprint 5
==================================================

Sprint 5 prioritizes vulnerability discovery over architecture.

Every implementation must directly improve at least one of:
• attack surface discovery
• autonomous reasoning
• vulnerability validation
• evidence quality
• exploit confirmation
• report quality
• expected bug bounty acceptance rate

1.
Active Vulnerability Detection (SQLi, XSS, SSTI, SSRF, Open Redirect, LFI, Command Injection)

2.
Blind/Out-of-Band Detection (callback server, DNS/HTTP interaction)

3.
Vulnerability-Aware Attack Surface Discovery (targeted recon based on tech stack)

4.
Exploit Confirmation (proof-of-concept generation, request/response capture)

5.
Report Quality (reproduction steps, curl commands, CVSS scoring)

6.
Confidence Calibration (reduce false positives via multi-technique validation)

7.
Parallel Vulnerability Testing (run tests concurrently across targets)

Finish one module completely before beginning the next.

Do not add generic infrastructure unless it directly enables vulnerability discovery.

==================================================
PROMPT REGISTRY
==================================================

Create only inside:

framework/prompts/

Never embed prompts directly inside Python modules.

All LLM prompts must be loaded exclusively through Prompt Registry.

Features:

Prompt templates

Versioning

Variables

Validation

Caching

Metrics

Hashing

Audit

Registry

Export

Loading

Replace every embedded prompt found in:

framework/hypothesis.py

framework/decision_engine/strategies.py

==================================================
KNOWLEDGE BASE
==================================================

Create only inside:

framework/knowledge/

Implement:

Technology database

Finding history

Duplicate memory

False positive memory

Lessons learned

Pattern storage

Program memory

Global memory

CWE mapping

OWASP mapping

CVE mapping

Similarity search

Evidence signatures

Indexes

Versioning

Persistence

Statistics

Export

==================================================
BUG HUNTING INTELLIGENCE 2.0
==================================================

Upgrade existing:

framework/hypothesis.py

Never replace it.

Only extend it.

Implement:

Evidence correlation

Evidence graph

Cross artifact reasoning

Technology reasoning

Confidence evolution

Confidence propagation

Confidence calibration

Hypothesis merging

Deduplication

Hypothesis aging

Evidence weighting

Priority scoring

Risk scoring

Business context

Root cause estimation

Impact estimation

Reproducibility estimation

Knowledge assisted reasoning

LLM advisory reasoning

False positive reduction

==================================================
ATTACK GRAPH 2.0
==================================================

Upgrade only:

framework/attack_graph.py

Add support for:

Technology

Headers

Cookies

Authentication

Authorization

Parameters

GraphQL schemas

JavaScript

API endpoints

Requests

Responses

Evidence

Risk

Screenshots

Confidence propagation

Traversal

Shortest path

Subgraph extraction

Pruning

Versioning

Metrics

Export

==================================================
REVIEWER
==================================================

Create:

framework/reviewer/

Responsibilities:

Challenge every hypothesis.

Find contradictions.

Find missing evidence.

Estimate:

Confidence

Severity

Exploitability

Reproducibility

Business impact

Evidence completeness

Reject unsupported findings.

Approve validated findings.

==================================================
REPORTER
==================================================

Create:

framework/reporter/

Generate:

Markdown

HTML

JSON

Every report must include:

Evidence

Artifacts

Requests

Responses

Headers

Cookies

HTTP exchanges

Screenshots

GraphQL queries

Timeline

Attack Graph

Confidence

Severity

CVSS

CWE

OWASP

Reproduction

Remediation

References

==================================================
CAPABILITY EXPANSION
==================================================

Expand existing capability registry.

Implement capabilities such as:

discover_api

discover_parameters

normalize_http

normalize_headers

normalize_graphql

normalize_javascript

normalize_api

validate_cors

validate_cache_behavior

validate_reflection

validate_redirect

analyze_sessions

analyze_authorization

capture_screenshot

capture_response_chain

capture_dom

capture_javascript

export_reproducible_request

Each capability must include:

Adapter

Manifest

Planner integration

Execution Engine integration

Pipeline integration

Logging

Metrics

Tests

==================================================
PARALLEL EXECUTION
==================================================

Create:

framework/scheduler/

Implement:

Dependency aware scheduling

Worker pool

Thread safe execution

Budget awareness

Governance awareness

Failure isolation

Retries

Cancellation

Timeout propagation

Atomic checkpoints

==================================================
ADAPTER HEALTH
==================================================

Create:

framework/adapter_health/

Track:

Latency

Availability

Failure rate

Success rate

Crash history

Selection score

Benchmark score

Recovery attempts

Automatically disable failing adapters.

Automatically recover healthy adapters.

==================================================
QUALITY METRICS
==================================================

Extend existing MetricCollector.

Track:

Finding rate

Finding quality

False positive rate

Duplicate rate

Artifacts

Evidence count

Planner complexity

Graph size

Average confidence

Average severity

Average runtime

Average execution depth

Review quality

Report quality

==================================================
OBSERVABILITY
==================================================

Extend existing observability.

Add:

Execution timeline

Pipeline visualization

Planner visualization

Attack Graph visualization

Checkpoint replay

Trace replay

Correlation tree

Runtime dashboard

==================================================
SECURITY
==================================================

Audit for:

Path traversal

Command injection

Unsafe subprocess usage

Unsafe temporary files

Unsafe deserialization

Secret leakage

Prompt injection

Checkpoint integrity

Artifact integrity

LLM output validation

==================================================
PERFORMANCE BUDGETS
==================================================

Decision Engine

<100 ms

Planner

<300 ms

State Manager write

<20 ms

Recovery

<3 seconds

Attack Graph

<1 second per 10,000 nodes

Prompt Registry lookup

<10 ms

Knowledge lookup

<50 ms

Reviewer without LLM

<2 seconds

==================================================
ENGINEERING RULES
==================================================

Every module must include:

Strong typing

Dataclasses or Pydantic

Structured logging

Comprehensive exceptions

Inline documentation

Integration hooks

No global mutable state

No dead code

No duplicated code

No placeholder implementations

No TODO blocks

No unused imports

No circular imports

==================================================
TESTING
==================================================

Every public method requires:

Unit tests

Integration tests

Negative tests

Edge case tests

Stress tests when applicable

Every capability must have a complete end to end test through:

Decision Engine

↓

Planner

↓

Execution Engine

↓

Adapter

↓

Artifacts

↓

Attack Graph

↓

Bug Hunting Intelligence

↓

Reviewer

↓

Reporter

↓

State Manager

==================================================
AFTER EACH MODULE
==================================================

Immediately integrate into every required runtime component specified by AGENTS.md.

Run (historical list above; current snapshot has no ruff/mypy/pyright/pytest-cov
configuration or CI step):

python -m compileall -q .

python -m pytest -q

git status --porcelain --untracked-files=no

Fix every issue before starting the next module.

Update AGENTS.md if project structure changes.

Commit mentally to the current project state before proceeding.

==================================================
FINAL REPORT
==================================================

At the end of Sprint 4 provide:

Created files

Modified files

Deleted files

New lines of code

Reused lines of code

Reuse percentage

Implemented capabilities

Remaining capabilities

Performance measurements

Adapter benchmarks

LLM benchmarks

Pipeline benchmarks

Recovery benchmarks

Coverage

Offline checks: compileall / pytest / clean tracked tree

Stress tests

Performance tests

Security audit summary

Technical debt

Known limitations

Deferred work

Current readiness:

Architecture

Runtime

Autonomous Intelligence

Bug Hunting Intelligence

Capability Coverage

Pipeline

Recovery

Governance

OpenCode Integration

Knowledge Base

Testing

Performance

Production Readiness

==================================================
STOP CONDITION
==================================================

Do NOT start Sprint 6.

When Sprint 5 is fully complete:

Stop execution.

Wait for my next explicit instruction.

Do not perform another repository audit.

Do not redesign the architecture.

Continue only from the existing runtime and AGENTS.md.

==================================================
SESSION MEMORY
==================================================

Treat this prompt as the authoritative project state.

Do not repeat completed work.

Do not regenerate finished modules.

Do not create alternative implementations.

Continue from the last completed implementation.

If an implementation already exists, extend it instead of replacing it.

Always preserve compatibility with all existing runtime modules.

Assume every completed Sprint is production code unless explicitly instructed otherwise.

==================================================
CHECKPOINT RULE
==================================================

After every completed module:

Update CHECKPOINT.md.

The checkpoint must contain:

Completed modules

Current module

Remaining modules

Tests passed

Coverage

Known issues

Current branch state

Resume point

Never overwrite previous checkpoint information until the new checkpoint is fully written.
