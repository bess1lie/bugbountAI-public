# Changelog

All notable changes to bugbountAI.

## 1.0.0 — local candidate

- Added a bilingual offline case dashboard with a synthetic example, local scope and decisions, history, and redacted JSON and print exports.
- Python reporter HTML, Markdown and JSON exports now omit source text, addresses, HTTP material and reproduction details. The CLI report command now renders only saved hypothesis counts and confidence ratings. Existing files retain their original contents.
- Added a browser-only archive for local review.

> **Historical document.** Entries below describe development milestones of the
> original project. Version numbers, test counts, tool checks (`ruff`/`mypy`/
> `pyright`) and "complete" claims reflect those milestones, **not** the current
> public source snapshot. In this snapshot there is no lint/type configuration
> or CI step, and no patch SLA. For what is actually usable today see
> [README.md](README.md); for the current offline checks see
> [CONTRIBUTING.md](CONTRIBUTING.md).

## [Unreleased]

- Documentation aligned with the current source snapshot: security policy,
  threat model, data handling, scope setup, architecture/pipeline/state and
  notification docs. No runtime behavior changed.

## [0.4.0] — Sprint 5 Complete — 2026-07-06 (historical)

### Added
- **Active Vulnerability Detection** — 8 adapters (SQLi, XSS, SSTI, SSRF, Open Redirect, LFI, Command Injection, OOB)
- **Blind/Out-of-Band Detection** — callback server with DNS/HTTP interaction polling
- **Vulnerability-Aware Attack Surface Discovery** — tech-specific path probing, JS endpoint extraction, priority scoring
- **Exploit Confirmation** — automatic PoC generation with curl commands and request/response capture
- **Report Quality** — CVSS 3.1 scoring, CWE/OWASP mapping, reproduction step templates
- **Confidence Calibration** — multi-technique cross-validation, per-adapter and cross-adapter calibration
- **Parallel Vulnerability Testing** — ThreadPoolExecutor-based concurrent adapter execution
- **Notification System** — 9 operational events via Telegram, noise-filtered to essential alerts only
- **Notification Filtering** — removed internal diagnostics from Telegram (Phase Started/Finished, Tech Discovery, Checkpoint, Graph Updated)
- **Target Switch Detection** — automatic notification when pipeline moves to next host
- **State-based target resolution** — program name and domain auto-detected from persisted state

### Security
- Secrets loaded exclusively from environment variables (`.env` excluded from git)
- `.env.example` with placeholder values for reference

### Quality Upgrades — Sprint 5.5 — 2026-07-06
- **Scope Enforcement** — HTTP-level scope gate in Execution Engine; out-of-scope URLs blocked before leaving the machine
- **Session-Scoped Task IDs** — timestamp-prefixed task identities prevent old sessions from blocking new hunts
- **Hypothesis Lifecycle** — 4-stage verification: pending → tested → suspicion → high probability → confirmed / rejected
- **Telegram Console** — 7 commands: `/status`, `/hypotheses`, `/findings`, `/queue`, `/stats`, `/logs`, `/menu`
- **Native Telegram Commands** — registered via `setMyCommands`; menu button in chat UI
- **Long-Polling** — sub-second `/status` response via `getUpdates?timeout=5`
- **Hot Loop Fix** — `asyncio.sleep(1)` on idle; CPU from 99% to 3%
- **Auto-Recovery** — empty AttackGraph triggers full recon on all queued targets
- **Real Statistics** — coverage per adapter, speed (endpoints/min, executions/min), ETA, queue preview
- **Russian UI** — all user-facing notifications and command output in Russian
- **AIAdvisor Throttle** — 3 error repeats → suppression
- **Hash Fixes** — `BusinessObject(frozen=True)`, `HypothesisRanker` set(dict) dedup via JSON serialization

---

## [0.3.0] — Autonomous Hunt Mode — 2026-06

### Added
- Continuous hunt loop with idle timeout
- Recovery manager with state consistency checks
- Checkpoint system for resumable sessions
- Heartbeat notifications every 30 minutes
- Automatic program discovery when queue is empty

---

## [0.2.0] — Execution Engine Integration — 2026-06

### Added
- Execution Engine for adapter orchestration
- Subfinder, DNSx, HTTPx, Katana, FFUF adapters
- Attack Graph with node/edge tracking
- Decision Engine with task selection and priority scoring
- Planner with DAG-based subtask scheduling
- Governance layer with scope validation

---

## [0.1.0] — Initial Framework — 2026-05

### Added
- Core framework skeleton: pipeline, LLM client, adapter base
- State Manager with JSON persistence and FSM
- CLI with scan, resume, status, checkpoint commands
- Hypothesis generator integration
- Metrics collector foundation
