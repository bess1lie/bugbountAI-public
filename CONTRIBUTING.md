# Contributing to bugbountAI

This repository is a pre-1.0 public source snapshot. Documentation describes
the code that is actually present; see [README.md](README.md) for the current
state and [AGENTS.md](AGENTS.md) for internal development rules.

## Development setup

```bash
git clone <URL of this repository>
cd <repository directory>

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt

cp .env.example .env               # placeholders only; never real credentials
```

- Python 3.11+ (CI uses 3.11). `requirements.txt` is the dependency manifest;
  CI installs `requirements.lock.txt` with `--require-hashes`.
- External recon binaries are **not needed** for development checks and the
  active subprocess scanners are fail-closed disabled in this snapshot.
- `framework/state_manager/` is present and the CLI imports successfully; older
  notes claiming the CLI is blocked by a missing state manager are outdated.
- All mutable data belongs under `BUGBOUNTAI_HOME` (default
  `~/.local/share/bugbountai`). Never point it at the repository or your real
  campaign home during development — see [DATA_HANDLING.md](DATA_HANDLING.md).

## Coding standards

- Python 3.11+, type hints on public methods; prefer dataclasses over raw dicts.
- `logger = logging.getLogger(__name__)` for structured logging; no `print()`
  debug statements in runtime code.
- No global mutable state where dependency injection is practical.
- No hardcoded secrets — environment variables / `.env` only.
- New file-writing code must use the `framework/paths.py` helpers
  (`ensure_dir`, `ensure_parent`, `write_sensitive_text`) so directories are
  `0700`, sensitive files `0600`, symlinks/traversal are rejected and writes are
  atomic. Add negative tests for symlinks and traversal.
- There is **no** `ruff`, `mypy`, `pyright` or coverage-threshold configuration
  in this repository, and CI does not run those tools. Do not claim they pass.
  If you introduce one, add the configuration and the CI step in the same PR.

## Testing requirements

- **Offline only.** Use mocks and synthetic fixtures; never point a test at a
  third-party domain, never use real credentials, cookies or session snapshots,
  and never run recon/adapters against external hosts. Keep the active
  subprocess scanners disabled and do not add an opt-in.
- **Isolate data.** `tests/conftest.py` automatically gives every test a fresh
  `BUGBOUNTAI_HOME` under `tmp_path` and an isolated knowledge base. New tests
  must not write to the real home, the repository or tracked example files.
- Run these checks locally before opening a PR:

  ```bash
  python -m compileall -q .
  python -m pytest -q
  git status --porcelain --untracked-files=no   # tracked files must be unchanged
  ```

- The offline suite was green at the time of this snapshot; CI is the
  authoritative baseline for every commit. Do not hide failures with
  `xfail`/skips or by weakening assertions — report them in the PR instead.
- CI (`.github/workflows/ci.yml`) runs install, compileall, the full offline
  pytest suite, a tracked-tree cleanliness check, full-history gitleaks and
  `pip-audit`. It consumes no repository secrets.

## Pull request rules

1. One logical change per PR — no mixed features and refactors.
2. Document the commands you ran and their results.
3. Update [CHANGELOG.md](CHANGELOG.md) under Unreleased (documentation-only
   changes may be noted in the PR instead).
4. No secrets: verify `.env`, session snapshots, `*.loro`, `workspace/`, `logs/`,
   checkpoints and pending approvals are not staged (see
   [SECURITY.md](SECURITY.md)).
5. Do not add real target names, cookies, JWTs or private program data to scope
   files, docs or tests — see [DATA_HANDLING.md](DATA_HANDLING.md).
6. Respect the existing architecture and follow [AGENTS.md](AGENTS.md).
7. If you change scope/policy behavior, update
   [docs/SCOPE_SETUP.md](docs/SCOPE_SETUP.md) and
   [THREAT_MODEL.md](THREAT_MODEL.md).
8. Security fixes: follow the private reporting rules in
   [SECURITY.md](SECURITY.md); do not disclose an unpatched issue in a public
   PR description, test fixture or changelog entry.
9. For new HTTP clients, use the guarded helpers and do not assume partial
   checks cover your code path. Path-level scope is unsupported and fails
   closed; do not add "path scope" keys to scope files (see
   [THREAT_MODEL.md](THREAT_MODEL.md#1-scope-bypass)).

## Module integration

New runtime modules must be integrated into the pipeline, state manager,
decision engine/planner where applicable, execution engine, CLI, metrics,
observability, recovery and logging. See [AGENTS.md](AGENTS.md) for the
dependency graph and integration checklist. Coordinate before creating
substitute modules for directories that are absent from this snapshot.

## Architecture constraints

- No circular imports; dependency graph stays top-down.
- No standalone modules — every module connects to the pipeline.
- No embedded prompts — use the prompt registry (`framework/prompts/`).
- No unscoped requests: use `RequestGuard` / guarded `httpx` clients for new
  HTTP clients; coverage is per client, not global.
- No active subprocess scanners and no CDP endpoint imports: both are
  fail-closed in this public snapshot.

## Questions?

See [docs/architecture.md](docs/architecture.md), [ARCHITECTURE.md](ARCHITECTURE.md)
and [ARCHITECTURE_AUDIT.md](ARCHITECTURE_AUDIT.md) (historical audit) for design
and known gaps, and [README.md](README.md) for the current state.
