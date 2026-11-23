# Data handling — bugbountAI (public candidate)

All examples below use **synthetic** domains and fake values. Never put real
program, customer or session data into this repository.

## BUGBOUNTAI_HOME

`BUGBOUNTAI_HOME` is the root for all mutable runtime data. `framework/paths.py`
is the central helper: the default is `~/.local/share/bugbountai`, and the
environment variable overrides it (`~` is expanded, the value is normalized to
an absolute path, and the override must not be a symlink when the writing helpers are
used).

The helper exposes `get_data_home()`, `get_data_path()`, and named paths for
sessions (`get_sessions_dir()`, `get_snapshots_dir()`), logs
(`get_logs_dir()`, `get_audit_log_path()`), findings (`get_reports_dir()`,
`get_findings_report_path()`), graphs (`get_graphs_dir()`,
`get_attack_graph_path()`), journals, state/checkpoints, knowledge, metrics and
exports.

### Permissions and safe creation

Use the helpers instead of shell `mkdir`/`chmod` so that all data is created
consistently:

```bash
export BUGBOUNTAI_HOME="${BUGBOUNTAI_HOME:-$HOME/.local/share/bugbountai}"
python - <<'PY'
from framework import paths

for directory in (
    paths.get_governance_dir(),
    paths.get_state_dir(),
    paths.get_checkpoints_dir(),
    paths.get_logs_dir(),
    paths.get_reports_dir(),
    paths.get_graphs_dir(),
    paths.get_artifacts_dir(),
    paths.get_sessions_dir(),
    paths.get_snapshots_dir(),
    paths.get_journals_dir(),
):
    paths.ensure_dir(directory)          # creates/fixes directories to 0700

# Creates the parent (0700) and the file itself (0600) without truncating it:
paths.ensure_parent(paths.get_scope_path())
PY
```

Guarantees of the writing helpers:

| Helper | Guarantees |
|---|---|
| `ensure_dir(path)` | Creates missing parents, enforces `0700` on each directory, rejects symlinks at or below the data home. |
| `ensure_parent(path)` | Creates parent directories `0700` and the target file `0600` without truncating existing content. Keeps the old `ensure_parent(p).write_text(...)` call pattern working. |
| `write_sensitive_text(path, data)` / `atomic_write_text(...)` | Writes a unique temp file in the same directory, fsyncs it, then `os.replace`s it into place; final file is `0600` and is never partially written. Rejects symlinks. Safe for concurrent writers. |
| `cleanup_stale_temps(path, max_age_seconds=3600)` | Removes leftover `.bugbountai-tmp-*` files from an interrupted write without touching fresh temp files of active writers. |

Additional properties: `get_data_path()` rejects `..`, absolute parts and
embedded separators; every ensured path must resolve lexically under the data
home; directory operations keep an open directory fd as their anchor, so a
parent directory cannot be swapped for a symlink between check and use. Tests
for these properties live in `tests/test_paths.py`.

**Migration note:** these guarantees apply only where the helpers are used.
Some modules still call `mkdir()`/`write_text()` directly and therefore depend
on the process umask (`0755`/`0644` by default). Some defaults still point at
tracked/repo-relative files — notably `governance/scope.json`,
`governance/action_policy.json` and `governance/pending_approval.md` in the
governance layer. Keep those tracked files synthetic until their defaults are
moved under `BUGBOUNTAI_HOME`, and verify actual paths before storing real data.

## Where data lives

| Data | Runtime location | Should be in Git? |
|---|---|---|
| CDP/browser sessions, cookies, JWTs, `tokens.json`, `headers.json`, localStorage dumps, `*.loro` | `$BUGBOUNTAI_HOME/session_recordings/`, `$BUGBOUNTAI_HOME/session_snapshots/` (outside repo) | **No** — live credentials |
| Session audit trail | `$BUGBOUNTAI_HOME/logs/session_audit.log` | **No** |
| Runtime logs, traces, checkpoints | `$BUGBOUNTAI_HOME/logs/`, `$BUGBOUNTAI_HOME/state_manager/.checkpoints/` | **No** |
| Execution journal (adapter params/results) | `$BUGBOUNTAI_HOME/execution_engine/execution_journal/*.json` | **No** — may leak payloads and headers |
| State / recovery snapshots | `$BUGBOUNTAI_HOME/state_manager/`, `$BUGBOUNTAI_HOME/planner/planner_state.json`, `*.db`, `*.sqlite` | **No** |
| Findings, reports, evidence | `$BUGBOUNTAI_HOME/reports/` (`findings_report.json`, `campaign_report.json`), `$BUGBOUNTAI_HOME/workspace/artifacts/` | **No** — program-confidential |
| Attack graph | in-memory during a run; optional export to `$BUGBOUNTAI_HOME/graphs/attack_graph.json` | **No** by default |
| Recon output / captured JS / PoC files | `$BUGBOUNTAI_HOME/workspace/` | **No** |
| Governance policy | `governance/scope.json`, `governance/action_policy.json`, `configs/scopes/example.json` | Yes — **synthetic examples only** |
| Pending approvals | `governance/pending_approval.md` | Tracked today; keep synthetic, and move/make ignored before real use |
| Atomic-write temp files | `$BUGBOUNTAI_HOME/**/.bugbountai-tmp-*` | **No** — leftovers from interrupted writes; clean with `paths.cleanup_stale_temps()` |
| Environment / credentials | `.env` (from `.env.example`) | **No** — git-ignored; env vars preferred |

`session_snapshots/`, `session_recordings/`, `session_audit.log`, `workspace/`,
`logs/`, `reports/`, `attack_graph.json`, `findings_report.json`, `*.db` and
`*.sqlite` are covered by `.gitignore`, but ignore rules are not a security
boundary: check `git status --porcelain` before every commit.

## What must never enter the repository

- Real cookies, bearer tokens, JWTs, API keys, Telegram bot tokens, CDP profile
  directories, `tokens.json`, `headers.json`, browser storage dumps, `*.loro`.
- Real HackerOne/Bugcrowd/private-program reports, PoCs, chat logs, scope
  documents, program names, researcher or employee identifiers.
- Raw HTTP captures, screenshots and logs from authorized targets — they can
  contain session identifiers and personal data.
- Checkpoints, state databases and execution journals from a real campaign.
- Real domain names in `governance/scope.json`; use `*.lab.example` / `.invalid`
  style values instead (see [docs/SCOPE_SETUP.md](docs/SCOPE_SETUP.md)).

Use synthetic fixtures (fake headers, fake tokens such as `test-token-not-real`)
in tests. CI runs full-history gitleaks scanning, so a secret committed once
will keep failing the build until history is cleaned.

## Rotation and cleanup

1. **Rotate first, delete later.** If a token/cookie was committed, revoke it at
   the provider immediately. Removing a file in a new commit does not remove it
   from Git history.
2. Rotate imported session cookies/JWTs when finishing a program, when a profile
   is switched out, and after any accidental log/artifact exposure. Prefer
   short-lived test accounts.
3. Keep `$BUGBOUNTAI_HOME` and all directories in it at `0700` (use
   `paths.ensure_dir()`), and sensitive files at `0600` (use
   `paths.ensure_parent()` / `paths.write_sensitive_text()`). Use a separate data
   root per program; remove expired sessions and old artifacts on a fixed
   retention schedule (suggestion: 30 days after a program ends, or sooner if the
   program requires). Call `paths.cleanup_stale_temps()` during recovery to drop
   leftover `.bugbountai-tmp-*` files.
4. Before sharing a finding, redact cookies, Authorization headers, CSRF tokens,
   internal hostnames and personal data. Review generated reports and LLM
   prompts — outbound provider calls are not automatically redacted.
5. History rewrite (`git filter-repo`/BFG) and force-push require explicit owner
   permission and coordination with everyone holding a clone. Never do it
   unilaterally. Verify afterwards across all refs; see
   [SECURITY.md](SECURITY.md#if-secrets-are-found-in-history).

## Bug bounty / private-program rules

- Work only with explicit written authorization; keep the authorization and the
  exact in-scope list with the program data, not in the repository.
- Private program data is confidential: no public issues, gists, screenshots or
  LLM prompts containing it, no mirroring to third-party services without
  permission. Disable/avoid external LLM providers for private data unless the
  program and your organization allow it.
- Confirm scope version, expiry and forbidden techniques before each run; a
  stale `scope.json` is not permission to scan.
- Active subprocess scanners are **fully disabled in this public version**. Do
  not re-enable them against any target — including a private program — until
  subprocess egress is sandboxed and externally filtered
  (see [THREAT_MODEL.md](THREAT_MODEL.md#4-subprocess-egress)).
- Keep human approvals explicit and reviewable. `governance/pending_approval.md`
  is a plain text file, not a tamper-proof approval system.
- When in doubt, treat data as sensitive and keep it outside the repository.

See also [SECURITY.md](SECURITY.md), [THREAT_MODEL.md](THREAT_MODEL.md) and the
limitations in [README.md](README.md#known-limitations).
