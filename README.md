# bugbountAI

![bugbountAI wordmark](docs/images/wordmark.svg)

**Human-guided, scope-aware bug bounty assistance for local labs.** bugbountAI is a pre-1.0 public source candidate: a Python framework that keeps targets, hypotheses, evidence and reports organized for an authorized researcher. It does **not** scan on its own, prove authorization or promise that any vulnerability will be found. Every active action is gated by scope policy and human confirmation.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CI](https://github.com/bess1lie/bugbountAI-public/actions/workflows/ci.yml/badge.svg)](https://github.com/bess1lie/bugbountAI-public/actions/workflows/ci.yml)

> **Authorized use only.** Use this tool exclusively against systems you own or have explicit written permission to test. A human must configure scope, approve active action classes and review every result. See [Security and limitations](#security-and-limitations) before running anything.

**Contents:** [Project status](#project-status) · [Capabilities](#capabilities) · [Architecture](#architecture) · [How the pipeline works](#how-the-pipeline-works) · [Requirements](#requirements) · [Installation](#installation) · [First run](#first-run) · [CLI reference](#cli-reference) · [Configuration](#configuration) · [Scope setup](#scope-setup) · [Security and limitations](#security-and-limitations) · [Project structure](#project-structure) · [Testing](#testing) · [Documentation](#documentation) · [Contributing](#contributing) · [License](#license)

---

## Project status

This repository is an honest, pre-1.0 snapshot of a work in progress. Design documents in the tree describe intent; the table below describes what is actually usable today. The latest recorded release in [CHANGELOG.md](CHANGELOG.md) is `0.4.0`.

| Area | Status today |
|---|---|
| Maturity | Early pre-1.0 public source candidate. APIs and behavior may change. |
| Operating model | Human-guided. A person defines scope, reviews policy decisions, confirms active actions and validates findings. There is no unattended "hunt and report" mode. |
| Offline tests | Green. The offline suite uses local fixtures and mocks; [CI](https://github.com/bess1lie/bugbountAI-public/actions/workflows/ci.yml) is the authoritative baseline for every commit. |
| CLI | Available and importable. Introspection commands work; stateful commands depend on initialized data under `BUGBOUNTAI_HOME`. |
| Active scanners | **Fully disabled**, fail-closed, with no opt-in. Source is retained for study only. |
| Detection quality | Reporter, reviewer and VETO-gate code exists and is covered by offline tests. Detection accuracy, false-positive rate and end-to-end report quality have not been measured. |
| External services | Telegram, LLM providers, CDP browser sessions and OOB infrastructure require explicit configuration and credentials. None are included; tests use local mocks. |
| Repository content | Synthetic examples only. Real sessions, cookies, findings, logs and reports must stay outside the repository — see [DATA_HANDLING.md](DATA_HANDLING.md). |

---

## Capabilities

Only functionality that exists in the code and is exercised by the offline suite is listed here.

| Capability | Where | What it does today |
|---|---|---|
| Python API | `framework/governance/`, `framework/paths.py` | `Governance.check(target, action, technique)` combines scope validation, action policy and approval state; path helpers provide a contained, hardened data home. Importable directly from Python. |
| Scope validation | `framework/governance/scope_validator.py` | Validates hostname patterns, authorization window (`validity.starts` / `ends`), scope status (`SCOPE_LOST`), forbidden techniques, and per-connection port/method allowlists when the scope declares them. |
| Guarded HTTP clients | `framework/governance/request_guard.py`, `egress_guard.py` | `guarded_httpx_client()`, `guard_httpx_client()` and async variants attach per-request URL hooks (host, port, method, IDN/punycode handling) plus connection-level address vetting and DNS pinning for guarded `httpx` clients. `requests` callers can use the guarded adapter and response hooks. Coverage is per client, not global. |
| Runtime data isolation | `framework/paths.py` | `BUGBOUNTAI_HOME` (default `~/.local/share/bugbountai`) with `0700` directories, `0600` sensitive files, rejected traversal/symlinks and atomic writes for logs, state, reports, graphs and artifacts. |
| VETO gate and reporting | `framework/veto/`, `framework/reviewer/`, `framework/reporter/` | VETO evaluation and replay verification, reviewer checks, and Markdown/HTML/JSON report generators are implemented and unit-tested. They are evidence-handling code, not a measured detection result. |
| CLI introspection | `framework/cli/main.py` | `--help`, `--version`, `validate`, `capabilities`, `adapters`, `providers --list`, `status`, `doctor`, `metrics`, `veto --stats`, `prompts --list`, `graph --summary`, `checkpoint --list`, `exploit --stats` and `discover --list`. |

Not capabilities of this candidate: active subprocess scanning, unattended target discovery or auto-cycling, live platform queue imports, real browser session imports, live Telegram accounts, real LLM calls, external OOB infrastructure and report submission to bug bounty platforms.

---

## Architecture

```mermaid
flowchart TD
    CLI["CLI — framework/cli/main.py"] --> PIPE["Pipeline — framework/pipeline.py"]

    PIPE --> GOV["Governance gate — framework/governance/"]
    GOV --> DE["Decision Engine — framework/decision_engine/"]
    DE --> PL["Planner — framework/planner/"]
    PL --> EE["Execution Engine — framework/execution_engine.py"]
    EE --> AD["Adapters — framework/adapters/, gql, auth"]

    AD --> AG["Attack Graph — framework/attack_graph.py"]
    AG --> HY["Hypotheses — framework/hypothesis.py"]
    HY --> VETO["VETO gate — framework/veto/"]
    VETO --> REV["Reviewer — framework/reviewer/"]
    REV --> REP["Reporter — framework/reporter/"]

    subgraph GUARD["Guardrails — framework/governance/"]
        SV["ScopeValidator + action policy + approvals"]
        RG["RequestGuard + EgressGuard"]
        POL["ActiveToolsPolicy — fail-closed"]
    end

    GOV --- SV
    AD -.-> RG
    POL -.-> AD

    subgraph SERVICES["Runtime services"]
        SM["State Manager — framework/state_manager/"]
        REC["Recovery — framework/recovery/"]
        NOTIF["Notifications — framework/notifications/"]
    end

    PIPE --> SM
    PIPE --> REC
    PIPE --> NOTIF

    SM --> HOME["framework/paths.py — BUGBOUNTAI_HOME"]
    REC --> HOME
    REP --> HOME
    AD --> HOME

    SCANNERS["Active subprocess scanners — DISABLED: subfinder, dnsx, httpx, katana, ffuf"] -.-> POL
```

| Component | Path | Role |
|---|---|---|
| CLI | `framework/cli/main.py` | Command entry point and JSON-oriented introspection output. |
| Pipeline | `framework/pipeline.py` | Cycle orchestration, phase progression, gates and checkpoints. |
| Governance | `framework/governance/` | Scope validation, action policy, approvals, request/egress guards, disabled-subprocess policy. |
| Decision Engine / Planner | `framework/decision_engine/`, `framework/planner/` | Task selection, priority scoring, budget-aware subtask DAGs. |
| Execution / Adapters | `framework/execution_engine.py`, `framework/adapters/` | Target-level gate and adapter invocation; HTTP/analysis adapters only in this candidate. |
| GraphQL / Auth | `framework/gql/`, `framework/auth/` | GraphQL parsing, query building and risk scoring; local session/profile handling. |
| Analysis / Verification | `framework/attack_graph.py`, `framework/hypothesis.py`, `framework/veto/`, `framework/reviewer/`, `framework/reporter/` | Evidence graph, hypotheses, VETO evaluation, review and report generation. |
| State / Recovery / Notifications | `framework/state_manager/`, `framework/recovery/`, `framework/notifications/` | Persistent state, boot repair, optional notification providers. |
| Storage substrate | `framework/paths.py` | Single source of writable locations under `BUGBOUNTAI_HOME`; tracked config files are examples only. |

The dashed links show guards that wrap other components rather than data flowing between them. The subprocess-scanner node is intentionally dead-ended: adapters return a disabled result before building a command, and the runner-level guard rejects the binaries even for direct calls.

---

## How the pipeline works

A single cycle in `PipelineOrchestrator.run_cycle()` proceeds as follows:

1. **Preconditions** — reject a paused/stopped/fatal state, honor the `SYSTEM_PAUSED` kill switch, and run the recovery boot sequence if state is marked `RECOVERY`.
2. **Phase advance** — move the lifecycle phase forward and emit high-value phase notifications if configured.
3. **Static gate** — validate the target against the scope; an out-of-scope target ends the cycle immediately.
4. **Seeding / initial recon** — create targets from the graph if needed; if the attack graph is empty, run local initial reconnaissance before continuing.
5. **Intelligence chain** — derive hypotheses from graph evidence, then let the Decision Engine select one task. An idle decision ends the cycle.
6. **Governance gate** — check the selected target and action class. A denial fails the task; an action requiring human confirmation stops the cycle and records an approval request.
7. **Planning and execution** — the Planner builds a subtask DAG; the Execution Engine invokes registered adapters within the target-level gate and per-request guards.
8. **Graph and discovery** — fold adapter outcomes into the attack graph, then run technology-aware path and API-surface discovery.
9. **Detection and verification** — generate hypotheses, run vulnerability adapters, apply VETO/replay checks, and route results through the reviewer toward the reporter. Detection reliability is not measured.
10. **Exploit confirmation** — optional PoC handling behind an explicit approval gate; never an unattended action.
11. **Checkpoint and notify** — snapshot state at the configured interval and dispatch only the configured operational events.

A human remains in the loop at steps 3, 6 and 10. Scope configuration reduces risk; it does not replace written authorization or manual verification.

---

## Requirements

- **Python 3.11+** and `pip`.
- **POSIX environment** (Linux or macOS recommended): the hardened helpers in `framework/paths.py` use directory-file descriptors and `O_NOFOLLOW`/`O_DIRECTORY`.
- `git` for cloning the public repository.
- **No external recon binaries** are needed for the offline checks, and none may be run against external hosts for this candidate.
- Optional, disabled by default: a Telegram bot token/chat ID, an LLM provider key, a reachable CDP browser endpoint and a local OOB callback listener. Tests do not require them.

---

## Installation

```bash
git clone https://github.com/bess1lie/bugbountAI-public.git
cd bugbountAI-public

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python3 -m pip install -r requirements.txt

cp .env.example .env               # placeholders only — no real tokens, cookies or accounts
```

[CI](https://github.com/bess1lie/bugbountAI-public/actions/workflows/ci.yml) installs `requirements.lock.txt` (pinned and hash-locked) and audits both dependency files. Keep `.env` out of version control.

---

## First run

Run everything in a disposable data home with a fictional target; no external service is contacted.

```bash
export BUGBOUNTAI_HOME="$(mktemp -d)/bugbountai"

# Static syntax check — offline
python3 -m compileall -q .

# Confirm the synthetic scope through the CLI
python3 -m framework.cli.main validate --target lab.example --action passive_recon

# List what is actually registered
python3 -m framework.cli.main capabilities
```

Expected `validate` result (excerpt):

```json
{
  "target": "lab.example",
  "action": "passive_recon",
  "allowed": true,
  "scope_valid": true,
  "policy_decision": "allow",
  "errors": []
}
```

Exercise the Python API and the hardened storage helpers directly:

```bash
python3 - <<'PY'
from framework import paths
from framework.governance import Governance

print("data home:", paths.get_data_home())
paths.ensure_dir(paths.get_logs_dir())
paths.ensure_dir(paths.get_reports_dir())
paths.write_sensitive_text(paths.get_data_home() / "notes.txt", "local only")

result = Governance().check("lab.example", "passive_recon")
print("allowed:", result.allowed, "errors:", result.errors)
PY
```

Directories are created `0700`, sensitive files `0600`, symlinks and traversal are rejected, and writes are atomic. Point `BUGBOUNTAI_HOME` at a temporary directory for tests; never use a real home in CI. See [DATA_HANDLING.md](DATA_HANDLING.md).

---

## CLI reference

All commands are invoked as `python3 -m framework.cli.main <command> [options]`. Use `<command> --help` for the authoritative flag list; the examples below use only flags that exist in this snapshot.

### Safe introspection

| Command | Purpose |
|---|---|
| `python3 -m framework.cli.main --help` | List all commands and global options (`--version`, `--debug`). |
| `python3 -m framework.cli.main --version` | Print the CLI version string. |
| `python3 -m framework.cli.main validate --target lab.example --action passive_recon` | Check a target/action pair against scope and action policy. |
| `python3 -m framework.cli.main capabilities` | List registered capability names. |
| `python3 -m framework.cli.main adapters` | List registered adapters. |
| `python3 -m framework.cli.main providers --list` | List registered LLM providers. |
| `python3 -m framework.cli.main status` | Show persisted FSM stage, current task and queue size. |
| `python3 -m framework.cli.main doctor` | Report component-health booleans for the current data home. |
| `python3 -m framework.cli.main metrics` | Show collected quality metrics. |
| `python3 -m framework.cli.main veto --stats` | Show VETO gate decision statistics. |
| `python3 -m framework.cli.main prompts --list` | List registered prompt templates. |
| `python3 -m framework.cli.main graph --summary` | Summarize the persisted attack graph. |
| `python3 -m framework.cli.main checkpoint --list` | List recent checkpoints. |
| `python3 -m framework.cli.main exploit --stats` | Show exploit-confirmation statistics. |
| `python3 -m framework.cli.main discover --list` | List known technology-aware discovery paths. |
| `python3 -m framework.cli.main discover --domain lab.example --risk` | Show risk assessment for a domain. |
| `python3 -m framework.cli.main auth list` | List saved local session profiles. |

### State-changing and action commands (authorization required)

These commands read or write `BUGBOUNTAI_HOME` and may send requests to the selected target. Use them only with a lab domain you control and written authorization.

| Command | Notes |
|---|---|
| `python3 -m framework.cli.main target add --domain lab.example --source local` | Add a target from a named discovery source. |
| `python3 -m framework.cli.main scan --domain lab.example --cycles 1` | Run one scope-bound cycle. `--tech-discover`, `--exploit` and `--continuous` are optional and change what the cycle attempts. |
| `python3 -m framework.cli.main resume` | Resume continuous processing from persisted state. |
| `python3 -m framework.cli.main recover` | Run the recovery boot sequence. |
| `python3 -m framework.cli.main checkpoint --create` | Create a checkpoint. |
| `python3 -m framework.cli.main report` | Generate a human-readable report from current state. |
| `python3 -m framework.cli.main runtime status` | Runtime control (`status`, `checkpoint`, `rollback`, `halt`). |
| `python3 -m framework.cli.main record --profile-id lab --domain lab.example --duration 0` | Local CDP traffic recording; requires a reachable browser endpoint. |
| `python3 -m framework.cli.main exploit --pending` / `--approve <id>` / `--reject <id>` | Review and decide confirmation requests. |
| `python3 -m framework.cli.main auth validate` | Validate a saved session profile (no live import). |

No flag in this table enables active subprocess scanners; those remain disabled regardless of command-line options.

---

## Configuration

Configuration is split between environment variables (`.env`, never committed) and governance JSON files. All writable runtime data belongs under `BUGBOUNTAI_HOME`.

| Setting | Source | Purpose |
|---|---|---|
| `BUGBOUNTAI_HOME` | `.env` / environment | Root for state, logs, reports, graphs, sessions and artifacts. Default `~/.local/share/bugbountai`. |
| `SCOPE_ALLOW`, `SCOPE_DENY` | `.env` | Human-facing scope hints for local lab domains. |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | `.env` | Optional notifications; the Telegram provider is only registered when both are present. |
| `OPENAI_API_KEY` | `.env` | Optional LLM provider access. Never commit a real key. |
| `HACKERONE_USERNAME` | `.env` | Optional platform identity placeholder; no live queue integration in this candidate. |
| `OOB_CALLBACK_HOST` | `.env` | Local callback listener for blind-interaction experiments (default `127.0.0.1:18888`). |
| `RUNTIME_MAX_THREADS`, `RUNTIME_REQUEST_DELAY` | `.env` | Optional runtime tuning placeholders. |
| `governance/scope.json` | repository | Synthetic example scope: targets, validity, forbidden techniques, port/method expectations. |
| `governance/action_policy.json` | repository | Action classes: allowed, human-confirmation required, or denied. |
| `governance/pending_approval.md` | repository / data home | Plain-text approval requests; no signature or role separation. |
| `configs/config.example.json` | repository | Template for `$BUGBOUNTAI_HOME/config/config.json`. |

In this snapshot the governance layer still defaults to the tracked example files for scope and policy, even though writable copies are defined under `BUGBOUNTAI_HOME`. Keep the tracked files synthetic. Do not put real credentials, cookies, tokens, target domains or report data in `.env`, scope files or the repository — see [SECURITY.md](SECURITY.md) and [DATA_HANDLING.md](DATA_HANDLING.md).

---

## Scope setup

Follow [docs/SCOPE_SETUP.md](docs/SCOPE_SETUP.md) before any run. The checked-in scope and the CLI examples use the fictional domain `lab.example`:

| Entry | Example | Meaning |
|---|---|---|
| `in_scope` | `lab.example`, `*.lab.example` | Hostnames you are authorizing in the lab. |
| `out_of_scope` | `admin.lab.example` | Explicit exclusions. |
| `validity` | `starts`, `ends`, `status: ACTIVE` | Authorization window and live/stopped state; set `SCOPE_LOST` to halt a stale scope. |
| `forbidden_techniques` | `destructive`, `dos`, `path_level_scope` | Rejected regardless of approval. |

Validate the synthetic scope offline:

```bash
python3 -m framework.cli.main validate --target lab.example --action passive_recon
python3 -m framework.cli.main validate --target admin.lab.example --action active_scan
```

Scope granularity is **hostname only**. Path-level scope is not supported (`scope_granularity: hostname`, `path_level_scope.supported: false` in the example scope) and is explicitly blocked in active mode. Rate limits and port/method expectations must also be enforced by your local lab setup and verified by a human. Approvals are plain Markdown edits — they are an operator aid, not tamper-proof authorization. See [THREAT_MODEL.md#7-malicious-or-mistaken-scope](THREAT_MODEL.md#7-malicious-or-mistaken-scope).

---

## Security and limitations

Read this before pointing the tool at anything, including a lab.

- **Active subprocess scanners are FULLY DISABLED.** `subfinder`, `dnsx`, `httpx`, `katana` and `ffuf` are blocked fail-closed in `framework/governance/active_tools_policy.py`: adapters return a disabled result before any command is built, and the runner-level guard rejects the binaries even on direct calls. Environment variables, scope files, `force`/`confirmed` flags and human "yes" answers cannot enable them. The code remains in the tree for study only. See [THREAT_MODEL.md#4-subprocess-egress](THREAT_MODEL.md#4-subprocess-egress).
- **No OS-level egress control for child processes.** There is no process sandbox, firewall rule or per-process network namespace. Any subprocess performs its own DNS resolution and network I/O and bypasses `RequestGuard` and the egress guard. Re-enabling scanners requires sandboxing and external egress control first.
- **Path-level scope is not supported.** Matching is hostname-based. A path, query string or parameter restriction in a scope file is not enforced and is rejected for active mode.
- **CDP and WebSocket limitations.** `websockets.connect()` does not pass through the guarded `httpx` transports. The CDP provider applies explicit URL/host checks before opening a socket, but connect-time IP vetting, DNS pinning and redirect guards do not apply to WebSocket connections; proxy/CONNECT tunnels and rebinding remain unresolved. Browser-based recording and session import require a local, explicitly configured endpoint.
- **Active scanning requires written authorization.** Scope configuration only reduces accidental out-of-scope traffic. A human must verify the written permission before every run, confirm active action classes and review all output. See [SECURITY.md](SECURITY.md).
- **Discovery is best-effort.** There is no measured detection rate or false-positive rate. VETO, replay verification and review are implemented heuristics and staged checks, not proof that a finding is real or complete. Never treat LLM output as authoritative; prompt-injection checks are heuristics, not a security boundary. See [THREAT_MODEL.md#5-prompt-injection](THREAT_MODEL.md#5-prompt-injection).
- **RequestGuard is partial, not absolute.** It only covers clients built with the guarded helpers or wired hooks; connect-time address vetting and DNS pinning apply to guarded `httpx` clients, not to WebSockets, custom transports, proxies or subprocesses. There is no global rate limiter. Unguarded code paths remain, so verify egress in your lab. See [THREAT_MODEL.md#1-scope-bypass](THREAT_MODEL.md#1-scope-bypass), [THREAT_MODEL.md#2-redirects](THREAT_MODEL.md#2-redirects) and [THREAT_MODEL.md#3-dns-rebinding](THREAT_MODEL.md#3-dns-rebinding).
- **Local state is trusted.** Scope, approvals and checkpoints are plain unsigned files; anyone with write access can alter policy or self-approve. See [THREAT_MODEL.md#8-checkpoint-tampering](THREAT_MODEL.md#8-checkpoint-tampering).
- **Data hygiene is the operator's responsibility.** Keep real sessions, cookies, reports and logs outside the repository and rotate anything accidentally exposed. See [DATA_HANDLING.md](DATA_HANDLING.md).

Report security issues privately as described in [SECURITY.md](SECURITY.md).

---

## Project structure

```text
bugbountAI-public/
├── framework/                  # runtime package
│   ├── cli/                    # command-line entry point
│   ├── core/                   # adapters base, runner, LLM client
│   ├── governance/             # scope, policy, approvals, guards, disabled tools
│   ├── adapters/               # HTTP/analysis adapters and manifests
│   ├── gql/                    # GraphQL parsing, introspection, query building
│   ├── auth/                   # local session/profile handling
│   ├── decision_engine/        # task selection and scoring
│   ├── planner/                # subtask DAGs and budgets
│   ├── state_manager/          # persistence, FSM, checkpoints
│   ├── recovery/               # boot and repair
│   ├── notifications/          # provider-agnostic dispatch
│   ├── veto/, reviewer/, reporter/
│   ├── pipeline.py, execution_engine.py, attack_graph.py, hypothesis.py
│   └── paths.py                # BUGBOUNTAI_HOME and secure file helpers
├── configs/                    # example config, scopes and prompts
├── decision_engine/            # model/config data for scoring
├── docs/                       # architecture, pipeline, scope, images
├── governance/                 # synthetic scope, action policy, approvals
├── knowledge/                  # synthetic knowledge data
├── tests/                      # offline unit and integration tests
├── .env.example                # placeholder environment values
├── requirements.txt            # dependency manifest
├── requirements.lock.txt       # pinned, hash-locked CI resolution
└── .github/workflows/ci.yml    # offline checks, secrets scan, dependency audit
```

---

## Testing

Run the same checks locally that CI runs; none require network access or external binaries.

```bash
python3 -m compileall -q .
python3 -m pytest -q
python3 -m framework.cli.main --help
python3 -m framework.cli.main validate --target lab.example --action passive_recon
git status --porcelain          # tracked files must remain unchanged
```

Additional CI-only checks (they use dedicated tooling and network access for the advisory steps):

```bash
gitleaks detect --source . --log-opts="--all" --redact --exit-code 1
pip-audit -r requirements.txt --progress-spinner off
pip-audit -r requirements.lock.txt --disable-pip --progress-spinner off
```

The tests use local fixtures, mocks and `MockTransport`, set `BUGBOUNTAI_HOME` to a fresh temporary directory, and never contact third-party hosts. Do not hide failures with `xfail` or skips; CI is the source of truth for the current baseline. Lint/type tools are not enforced because this repository has no configuration for them. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Documentation

- [Architecture overview](docs/architecture.md), [specification](ARCHITECTURE.md) and [audit notes](ARCHITECTURE_AUDIT.md) — component intent and known gaps.
- [Pipeline lifecycle](docs/pipeline.md), [state machine](docs/state-machine.md), [hunt mode notes](docs/hunt-mode.md), [notifications](docs/notifications.md).
- [Scope setup](docs/SCOPE_SETUP.md), [threat model](THREAT_MODEL.md), [data handling](DATA_HANDLING.md), [security policy](SECURITY.md).
- [Changelog](CHANGELOG.md), [contributing guide](CONTRIBUTING.md).

Some design documents describe intended behavior that is not enabled in this public candidate; this README and [CI](https://github.com/bess1lie/bugbountAI-public/actions/workflows/ci.yml) reflect the current state.

---

## Contributing

Contributions are welcome. Keep changes offline-testable, use synthetic data only, isolate tests under a temporary `BUGBOUNTAI_HOME`, and do not stage secrets or generated state. One logical change per pull request, document the commands you ran, and update [CHANGELOG.md](CHANGELOG.md). Security fixes follow the private reporting rules in [SECURITY.md](SECURITY.md); full requirements are in [CONTRIBUTING.md](CONTRIBUTING.md).

---

## License

MIT — see [LICENSE](LICENSE). Provided without warranty and for authorized security testing only.
