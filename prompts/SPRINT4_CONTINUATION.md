Continue the implementation immediately from the current Sprint 4 checkpoint.

PROJECT ROOT

/home/bessilie/bugbounty/

The entire existing runtime inside this directory is the authoritative codebase.

==================================================
MANDATORY STARTUP PROCEDURE
==================================================

1. Open and read ONLY:

/home/bessilie/bugbounty/AGENTS.md

Treat AGENTS.md as the primary source of truth.

Every instruction inside AGENTS.md overrides any default behavior.

Do not ignore any section.

Read every section before writing code.

2. Do NOT perform another repository audit.

3. Do NOT scan the entire repository.

4. Do NOT redesign the architecture.

5. Do NOT create architectural documentation.

6. Do NOT regenerate completed components.

7. Continue from the existing runtime exactly where the previous session stopped.

==================================================
CURRENT PROJECT STATE
==================================================

Architecture: COMPLETE

Sprint 1: COMPLETE

Sprint 2: COMPLETE

Sprint 3: COMPLETE

Sprint 4: NOT STARTED

Only Sprint 4 audit has been completed.

The following modules already exist and are considered production code:

framework/state_manager/

framework/decision_engine/

framework/planner/

framework/governance/

framework/recovery/

framework/core/

framework/adapters/

framework/gql/

framework/metrics/

framework/observability/

framework/cli/

framework/pipeline.py

framework/execution_engine.py

framework/attack_graph.py

framework/hypothesis.py

They must be extended where appropriate.

They must never be rewritten.

==================================================
DO NOT REPEAT
==================================================

Do NOT:

perform another audit

perform another repository analysis

read unrelated files

create new architecture

duplicate implementations

replace completed runtime modules

restart Sprint 4

Everything already completed must remain untouched unless integration requires a minimal compatible modification.

==================================================
MANDATORY DEVELOPMENT STRATEGY
==================================================

Before writing code:

Search for an existing implementation.

Reuse existing code whenever possible.

If reusable:

extend it.

If extensible:

refactor it.

Only create new code if no existing implementation satisfies the requirement.

Never duplicate:

logic

models

validation

utilities

algorithms

serialization

logging

configuration

==================================================
DEPENDENCY RULES
==================================================

Never violate the dependency graph.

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
IMPLEMENTATION ORDER
==================================================

Implement modules ONLY in this order.

Finish one completely before starting the next.

1.

framework/prompts/

Prompt Registry

2.

framework/knowledge/

Knowledge Base

3.

Upgrade

framework/hypothesis.py

Bug Hunting Intelligence 2.0

4.

Upgrade

framework/attack_graph.py

Attack Graph 2.0

5.

framework/reviewer/

Reviewer Runtime

6.

framework/reporter/

Reporter Runtime

7.

Capability Expansion

8.

framework/scheduler/

Parallel Execution

9.

framework/adapter_health/

Adapter Health

10.

Upgrade

framework/metrics/

Quality Metrics 2.0

11.

Upgrade

framework/observability/

Observability 2.0

12.

Security Audit

13.

Performance Budgets

Never skip modules.

Never reorder modules.

==================================================
PROMPT REGISTRY REQUIREMENTS
==================================================

Create:

framework/prompts/

Support:

prompt templates

versioning

inheritance

variables

validation

rendering

registry

caching

metrics

audit

hashing

integrity checks

loading

saving

export

Remove every embedded prompt from:

framework/hypothesis.py

framework/decision_engine/strategies.py

Every LLM interaction must retrieve prompts only through Prompt Registry.

==================================================
KNOWLEDGE BASE REQUIREMENTS
==================================================

Create:

framework/knowledge/

Support:

technology database

pattern database

program memory

finding history

false positive memory

duplicate memory

evidence signatures

knowledge indexing

knowledge scoring

knowledge statistics

similarity search

CWE mapping

OWASP mapping

CVE mapping

knowledge persistence

versioning

export

==================================================
BUG HUNTING INTELLIGENCE
==================================================

Upgrade existing:

framework/hypothesis.py

Never replace.

Extend.

Implement:

cross-artifact reasoning

technology-aware reasoning

confidence evolution

confidence propagation

evidence weighting

hypothesis merging

deduplication

aging

priority scoring

risk scoring

business impact estimation

root cause estimation

reproducibility estimation

false-positive reduction

knowledge-assisted reasoning

LLM advisory reasoning

attack graph correlation

==================================================
ATTACK GRAPH 2.0
==================================================

Upgrade:

framework/attack_graph.py

Support:

technology nodes

parameter nodes

header nodes

cookie nodes

request nodes

response nodes

evidence nodes

authentication nodes

authorization nodes

risk nodes

JavaScript nodes

API nodes

GraphQL schema nodes

confidence propagation

graph traversal

graph pruning

subgraph extraction

versioning

metrics

serialization

export

==================================================
REVIEWER
==================================================

Create:

framework/reviewer/

Reviewer must challenge every hypothesis.

Estimate:

confidence

severity

business impact

reproducibility

exploitability

evidence completeness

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

Include:

timeline

evidence

artifacts

requests

responses

headers

cookies

screenshots

GraphQL queries

attack graph

confidence

severity

CVSS

CWE

OWASP

reproduction steps

remediation

references

==================================================
CAPABILITY EXPANSION
==================================================

Implement additional capabilities.

Examples:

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

Each capability requires:

adapter

manifest

planner integration

execution engine integration

pipeline integration

metrics

logging

tests

==================================================
PARALLEL EXECUTION
==================================================

Create:

framework/scheduler/

Implement:

dependency-aware scheduling

worker pool

parallel execution

budget awareness

governance awareness

thread-safe state

atomic checkpoints

retry logic

timeout propagation

cancellation

failure isolation

==================================================
ADAPTER HEALTH
==================================================

Create:

framework/adapter_health/

Track:

latency

availability

success rate

failure rate

crash history

selection score

benchmark score

recovery attempts

Automatically disable unstable adapters.

Automatically restore healthy adapters.

==================================================
QUALITY METRICS
==================================================

Extend MetricCollector.

Track:

finding rate

confirmation rate

duplicate rate

false positive rate

average confidence

average severity

planner complexity

graph size

runtime

execution depth

report quality

review quality

==================================================
OBSERVABILITY
==================================================

Extend existing observability.

Implement:

execution timeline

pipeline visualization

planner visualization

attack graph visualization

trace replay

checkpoint replay

runtime dashboard

structured events

==================================================
SECURITY AUDIT
==================================================

Audit for:

command injection

path traversal

unsafe subprocess usage

unsafe deserialization

temporary file handling

artifact integrity

checkpoint integrity

secret leakage

prompt injection

LLM output validation

==================================================
PERFORMANCE TARGETS
==================================================

Decision Engine

<100 ms

Planner

<300 ms

Prompt Registry lookup

<10 ms

Knowledge lookup

<50 ms

Reviewer

<2 s without LLM

State Manager write

<20 ms

Recovery

<3 s

Attack Graph

<1 second on 10,000 nodes

==================================================
ENGINEERING RULES
==================================================

Every module must include:

strong typing

dataclasses or Pydantic

structured logging

descriptive exceptions

code documentation

integration hooks

no mutable global state

no duplicated code

no dead code

no TODO placeholders

no placeholder implementations

no circular imports

high cohesion

low coupling

==================================================
TESTING
==================================================

Every public API requires:

unit tests

integration tests

negative tests

edge case tests

stress tests when applicable

Every capability must have an end-to-end integration test through the complete pipeline.

Coverage for every new module should target at least 90%.

==================================================
AFTER EVERY MODULE
==================================================

Immediately integrate into:

Pipeline

CLI

Metrics

Observability

Recovery

Planner when applicable

Execution Engine when applicable

Decision Engine when applicable

Capability Registry

Adapter Registry

Run:

ruff

mypy

pyright

pytest

pytest-cov

Fix every issue before moving to the next module.

==================================================
FINAL REPORT
==================================================

After Sprint 4 completes provide:

created files

modified files

deleted files

new LOC

reused LOC

reuse percentage

implemented capabilities

remaining capabilities

coverage

ruff results

mypy results

pyright results

pytest results

pytest-cov results

performance benchmarks

security audit summary

technical debt

known limitations

deferred work

project readiness percentages:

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

Do NOT start Sprint 5.

When Sprint 4 is fully complete:

stop immediately,

enter waiting mode,

wait for my next explicit instruction.
