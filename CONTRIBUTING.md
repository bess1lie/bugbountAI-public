# Contributing to bugbountAI (public candidate)

## Development Setup

```bash
git clone <URL of the public candidate repository>
cd bugbountAI-public-candidate

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt

cp .env.example .env               # dummy/local values only; never real credentials
```

Python 3.11+. `requirements.txt` is the dependency manifest. External recon
binaries are not required for development checks and must not be run against
external hosts.

**Important:** `framework/state_manager` is present in this snapshot; earlier
notes claiming the CLI is blocked by its absence are outdated. Do not commit
generated state directories — see [SECURITY.md](SECURITY.md) and
[AGENTS.md](AGENTS.md) for the intended layout.

## Coding Standards

- Python 3.11+; type hints on public methods.
- Prefer dataclasses over raw dicts for data models.
- Async/await for I/O-bound operations.
- No global mutable state — pass dependencies via constructor.
- Structured logging: `logger = logging.getLogger(__name__)`.
- No `print()` debug statements in runtime code; use logging.
- No hardcoded secrets — environment variables only.

## Testing Requirements

- Every public method requires unit tests; cross-module interactions require
  integration tests.
- **Offline only.** Use mocks and synthetic fixtures. Never point a test at a
  third-party domain, never use real credentials or real session snapshots, and
  never run recon/adapters (`subfinder`, `httpx`, `katana`, `ffuf`, ...) against
  external hosts. Active subprocess scanners are fully disabled in the public
  version and must stay disabled in tests.
- **Isolate data.** Every test gets a fresh `BUGBOUNTAI_HOME` under `tmp_path`
  (see `tests/conftest.py`). New tests must not write to the real home, the
  repository or tracked example files. For new file-writing code, use the
  `framework/paths.py` helpers (`ensure_dir`, `ensure_parent`,
  `write_sensitive_text`) so directories are `0700`, sensitive files are `0600`,
  symlinks/traversal are rejected and writes are atomic. Add negative tests for
  symlinks and path traversal.
- Run the local checks before opening a PR:

  ```bash
  python -m compileall -q .
  python -m pytest -q
  git status --porcelain           # tracked files must be unchanged by tests
  ```

- CI (`.github/workflows/ci.yml`) runs install, compileall, the full offline
  pytest suite, a tracked-file cleanliness check, full-history gitleaks and
  pip-audit. It consumes no repository secrets.
- Do not hide known failures with `xfail`/skips just to get a green run. Record
  any failures in your PR description and compare with the current CI baseline.
- Lint/type tools (`ruff`, `mypy`, `pyright`) are **not enforced**: this
  repository has no configuration for them. If you add one as part of a PR,
  propose a corresponding CI step in the same change.

## Pull Request Rules

1. One logical change per PR — no mixed features + refactors.
2. Document the commands you ran and their results.
3. Update [CHANGELOG.md](CHANGELOG.md) under Unreleased (documentation-only
   changes may be noted in the PR instead).
4. No secrets: verify `.env`, session snapshots, `*.loro`, `workspace/`,
   `logs/` and checkpoints are not staged (see [SECURITY.md](SECURITY.md)).
5. Do not add real target names, cookies, JWTs or private program data to scope
   files, docs or tests — see [DATA_HANDLING.md](DATA_HANDLING.md).
6. Respect the existing architecture and follow [AGENTS.md](AGENTS.md).
7. If you change scope/policy behavior, update
   [docs/SCOPE_SETUP.md](docs/SCOPE_SETUP.md) and
   [THREAT_MODEL.md](THREAT_MODEL.md).
8. Security fixes: follow the private reporting rules in
   [SECURITY.md](SECURITY.md); do not disclose an unpatched issue in a public
   PR description, test fixture or changelog entry.

## Module Integration

New runtime modules must be integrated into the pipeline, state manager,
decision engine/planner where applicable, execution engine, CLI, metrics,
observability, recovery and logging. See [AGENTS.md](AGENTS.md) for the
dependency graph and integration checklist. Coordinate before creating
substitute modules for directories that are absent from this snapshot.

## Architecture Constraints

- No circular imports; dependency graph stays top-down.
- No standalone modules — every module connects to the pipeline.
- No embedded prompts — use the prompt registry.
- No unscoped requests: use `RequestGuard` for new HTTP clients and do not
  assume the existing partial checks cover your code path (see
  [THREAT_MODEL.md](THREAT_MODEL.md#1-scope-bypass)).
- No active subprocess scanners: they are fully disabled in this candidate, and
  their network I/O is neither sandboxed nor egress-controlled.

## Questions?

See [docs/architecture.md](docs/architecture.md),
[ARCHITECTURE.md](ARCHITECTURE.md) and [ARCHITECTURE_AUDIT.md](ARCHITECTURE_AUDIT.md)
for intended design and known gaps, and the [README](README.md#known-limitations)
for the current state.
