# bugbountAI

> AI-assisted bug bounty tooling: discovery, hypothesis generation, validation and reporting.
> **Public candidate, pre-release. Not an autonomous scanner.** Only use it in a local lab
> with targets you own or are explicitly authorized to test.

[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

---

> **Required authorization.** You must have written permission for every target and every
> action before running anything. The tool does not verify authorization and is not
> autonomous: a human must configure scope, approve active actions and review every result.
> Scope configuration in this repository is an aid for the operator, not complete scope
> protection: checks are partial (see [Known limitations](#known-limitations)). Verify scope
> yourself before each run.

> This candidate contains synthetic examples only. Real sessions, cookies, reports and logs must stay outside the repository — see [DATA_HANDLING.md](DATA_HANDLING.md) and [SECURITY.md](SECURITY.md).

---

![pipeline](docs/images/pipeline.svg)

## Current state (snapshot `852778e`)

This repository is a public source candidate under active repair. Statements below describe what is actually usable today; older design documents describe intent, not guarantees.

| Area | What is true today |
|---|---|
| Install / tests | `requirements.txt` exists. `python -m compileall -q .` and offline `python -m pytest -q` are the supported checks. The suite may still have failures — CI reports the current result; do not assume green. |
| CLI | `python -m framework.cli.main` imports successfully. Commands exist but are only partially end-to-end validated; use the Python APIs / tests for reliable offline checks. |
| Governance | `governance/scope.json` + `governance/action_policy.json` define targets and action classes; `ScopeValidator` checks dates/status, and `RequestGuard` checks hosts for HTTP clients that use it. This is **partial**, not universal enforcement. |
| HTTP clients | Some `httpx`/`requests` call paths use `RequestGuard` (including redirect hooks). Other paths (e.g. manual `urllib` redirects in the SSRF adapter) do not. |
| Active scanners | External subprocess scanners are **COMPLETELY DISABLED in this public version** — see [Active subprocess scanners](#active-subprocess-scanners-fully-disabled). |
| Recovery / checkpoints | Recovery modules exist, but state/checkpoint data is local and unsigned. See [THREAT_MODEL.md](THREAT_MODEL.md#8-checkpoint-tampering). |
| Findings / reports | Reporter, reviewer and VETO-gate code exists. Detection quality, false-positive rate and end-to-end report quality have **not** been measured. |
| Sessions / Telegram / LLM | Require explicit configuration and credentials. No real tokens or accounts are included; use local mocks. |
| Data storage | `framework/paths.py` defines `BUGBOUNTAI_HOME` (default `~/.local/share/bugbountai`) for sessions, logs, reports, graphs and state. Its helpers create directories `0700`, sensitive files `0600`, reject `..`/absolute parts and symlinks, and write atomically. Some governance defaults still point at tracked example files. See [DATA_HANDLING.md](DATA_HANDLING.md). |

### Active subprocess scanners: FULLY DISABLED

**All active subprocess scanners are completely disabled in the public version.** They are
not an enabled capability in the public configuration, are not supported, and must not be
executed — not even against a local lab target. This includes `subfinder`, `dnsx`, `httpx`,
`katana` and `ffuf` (`framework/core/runner.py` plus the recon adapters). The source code is
kept for study only; a pipeline code path mentioning these adapters is not an authorization
to run them.

Why: a subprocess performs its own DNS resolution and network I/O. It therefore bypasses
`RequestGuard`, the connection-level egress guard, scope checks, redirect checks and any
in-process rate limiting. There is no process sandbox and no OS-level egress firewall in
this candidate, so a scanner could send traffic to hosts outside your authorization
(including through redirects or DNS answers). See
[THREAT_MODEL.md#4-subprocess-egress](THREAT_MODEL.md#4-subprocess-egress). The code remains
in the tree for study only. Enforcement is fail-closed in
`framework/governance/active_tools_policy.py` (adapters refuse to run and the runner
guard rejects the binaries); re-enabling it requires an isolated sandbox and external
egress control first.

The following are also **not part of this candidate**:

- Active exploit confirmation and payload delivery against non-local targets.
- Automatic discovery of new programs, target auto-cycling and live-platform queue imports.
- Real CDP/browser session imports, live Telegram accounts and real LLM provider calls (offline mocks only).
- External OOB callback infrastructure and report submission to bug bounty platforms.

## Install (local lab)

```bash
git clone <URL of the public candidate repository>
cd bugbountAI-public-candidate

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt

cp .env.example .env               # placeholders only; no real tokens, cookies or accounts
```

Python 3.11+ is required. External recon binaries are **not** needed for the
offline checks above and must not be installed/run for this candidate.

## Quick start (offline, safe)

```bash
# 1. Static syntax check — no network access
python -m compileall -q .

# 2. Full offline test suite (tests use local fixtures/mocks)
python -m pytest -q

# 3. Validate the synthetic example scope through the Python API
python - <<'PY'
from framework.governance import Governance

g = Governance()
result = g.check("lab.example", "passive_recon")
print({"allowed": result.allowed, "errors": result.errors})
PY

# 4. Create an isolated data home with the hardened helpers (no repo writes)
python - <<'PY'
from framework import paths
paths.ensure_dir(paths.get_logs_dir())
paths.ensure_dir(paths.get_reports_dir())
paths.write_sensitive_text(paths.get_data_home() / "notes.txt", "local only")
print(paths.get_data_home())
PY
```

The helpers create directories `0700` and sensitive files `0600`, reject symlinks and
path traversal, and write atomically. Point `BUGBOUNTAI_HOME` at a temporary directory
for tests; never use your real home in CI. See [DATA_HANDLING.md](DATA_HANDLING.md).

The CLI commands are available. Use them **only** with your own lab target and a
scope you have reviewed:

```bash
python -m framework.cli.main validate --target lab.example --action passive_recon
python -m framework.cli.main capabilities
python -m framework.cli.main status
python -m framework.cli.main scan --domain <your-authorized-local-target> --cycles 1
```

Check the scope first with [docs/SCOPE_SETUP.md](docs/SCOPE_SETUP.md). Any
command that would send requests requires explicit authorization and human
confirmation for active action classes.

## What exists in the code (not a validated capability claim)

| Area | Modules / notes |
|---|---|
| Governance | `framework/governance/` — scope/policy validation, action policy, approvals, request guard |
| Orchestration | `framework/pipeline.py`, `framework/execution_engine.py`, `framework/planner/`, `framework/decision_engine/` |
| Attack surface | `framework/adapters/`, `framework/attack_graph.py`, `framework/gql/` — code present, E2E behavior not validated |
| Detection | XSS, SQLi, SSRF, SSTI, LFI, command injection, open redirect, OOB adapter modules — detection reliability not measured |
| Verification | `framework/veto/`, `framework/reviewer/`, `framework/reporter/` — staged checks exist; effectiveness not measured |
| Intelligence | `framework/hypothesis.py`, LLM client — requires a configured provider; output must be reviewed by a human |
| Telemetry / console | Metrics, observability and Telegram command definitions — not validated end-to-end |

## Documentation

- [Architecture](docs/architecture.md) — component overview; [specification](ARCHITECTURE.md) and [audit notes](ARCHITECTURE_AUDIT.md) describe intent and known gaps.
- [Pipeline lifecycle](docs/pipeline.md), [state machine](docs/state-machine.md), [notifications](docs/notifications.md).
- [Scope setup](docs/SCOPE_SETUP.md), [threat model](THREAT_MODEL.md), [data handling](DATA_HANDLING.md), [security policy](SECURITY.md).

![architecture](docs/images/architecture.svg)

## Known limitations

- Scope checks are partial: the request guard validates scheme/hostname for the HTTP clients that use it, but not port, method, path or resolved IP. Some code paths bypass it entirely. See [THREAT_MODEL.md](THREAT_MODEL.md#1-scope-bypass).
- Redirects are checked only where guard hooks are wired; manual redirect following (SSRF adapter) is outside the guard.
- DNS pinning is only partial: it is implemented for guarded `httpx` clients, not for other HTTP paths, WebSockets or subprocesses. DNS rebinding, proxy/CONNECT tunnels and IDN/Unicode hostname lookalikes remain unresolved.
- There is **no network egress control** for subprocesses and no process sandbox. Active subprocess scanners are disabled for this reason; see [THREAT_MODEL.md](THREAT_MODEL.md#4-subprocess-egress).
- `scope.json` and `governance/pending_approval.md` are plain files without signatures; anyone with write access can change policy or self-approve.
- Checkpoints are unsigned JSON; local state is trusted implicitly.
- Prompt-injection and LLM-output checks in `framework/security/auditor.py` are heuristics, not a security boundary. Never treat LLM output as authoritative.
- No measured false-positive rate; VETO/staged verification is a design, not a validated result.
- The suite may contain failures; CI is the source of truth for the current baseline. Do not hide failures with `xfail`/skips.
- No end-to-end validation of recovery, Telegram console, LLM hypotheses or report submission.
- `BUGBOUNTAI_HOME` adoption is in progress; governance defaults still reference tracked example files. The hardened `paths.py` helpers enforce `0700`/`0600`, symlink and traversal checks only where they are used; modules that call `mkdir()`/`write_text()` directly are not retroactively protected. See [DATA_HANDLING.md](DATA_HANDLING.md).
- No global rate limiter, no port/method allowlist and no tamper-proof approval record; these are documented configuration, not enforced controls.

## FAQ

**Is this legal?** Only with explicit written authorization. Scope configuration is partial and does not replace your own verification.

**Can I scan a real bug bounty program with this candidate?** Not recommended. Use a local lab with explicit authorization. Active subprocess scanners are fully disabled and several controls are unresolved.

**Can I publish or share real session data?** No. Keep it outside the repository, rotate exposed credentials and follow [DATA_HANDLING.md](DATA_HANDLING.md).

**Where do I report a security issue?** Privately, as described in [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for offline testing rules and PR requirements.

## Disclaimer

For authorized security testing only. Pre-release software, provided without warranty. The authors assume no liability for misuse.

## License

MIT — see [LICENSE](LICENSE).
