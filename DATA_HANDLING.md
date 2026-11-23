# Data handling — bugbountAI

All examples below use **synthetic** domains and fake values. Never put real
program, customer or session data into this repository. See
[SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

## BUGBOUNTAI_HOME

`BUGBOUNTAI_HOME` is the root for all mutable runtime data. `framework/paths.py`
is the central helper: the default is `~/.local/share/bugbountai`, and the
environment variable overrides it (`~` is expanded and the value is normalized
to an absolute path). The writing helpers refuse a symlinked data home.

Useful named helpers (verified in `framework/paths.py`):

| Kind | Helpers |
|---|---|
| Layout | `get_data_home()`, `get_data_path()`, `get_config_dir()`, `get_governance_dir()`, `get_state_dir()`, `get_checkpoints_dir()` |
| Logs / state | `get_logs_dir()`, `get_audit_log_path()`, `get_state_dir()`, `get_planner_state_path()` |
| Findings / graph | `get_reports_dir()`, `get_findings_report_path()`, `get_campaign_report_path()`, `get_graphs_dir()`, `get_attack_graph_path()` |
| Work / artifacts | `get_workspace_dir()`, `get_artifacts_dir()`, `get_javascript_dir()`, `get_exports_dir()` |
| Sessions | `get_sessions_dir()`, `get_snapshots_dir()`, `get_journals_dir()` |
| Policy copies | `get_scope_path()`, `get_action_policy_path()`, `get_pending_approval_path()` |
| Other | `get_metrics_dir()`, `get_knowledge_dir()`, `get_kill_switch_path()` (helper only — no runtime watcher was found) |

### Permissions and safe creation

Use the helpers instead of shell `mkdir`/`chmod` so data is created consistently:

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

# Creates the parent (0700) and the file (0600) without truncating it:
paths.ensure_parent(paths.get_scope_path())
print("data home:", paths.get_data_home())
PY
```

| Helper | Guarantees |
|---|---|
| `ensure_dir(path)` | Creates missing parents, enforces `0700` on each directory, rejects symlinks at or below the data home. |
| `ensure_parent(path)` | Creates parent directories `0700` and the target file `0600` without truncating existing content; keeps the `ensure_parent(p).write_text(...)` pattern working. |
| `write_sensitive_text(path, data)` / `atomic_write_text(...)` | Writes a unique temp file in the same directory, fsyncs it, then `os.replace`s it into place; final file is `0600` and never partially written. Rejects symlinks; safe for concurrent writers. |
| `cleanup_stale_temps(path, max_age_seconds=3600)` | Removes leftover `.bugbountai-tmp-*` files from an interrupted write without touching fresh temp files of active writers. |

Additional properties: `get_data_path()` rejects `..`, absolute parts and
embedded separators; every ensured path must resolve under the data home;
directory operations keep an open directory fd as an anchor so a parent cannot
be swapped for a symlink between check and use. Tests live in
`tests/test_paths.py`.

**Migration note:** these guarantees apply only where the helpers are used.
Some modules still call `mkdir()`/`write_text()` directly and therefore depend
on the process umask (`0755`/`0644` by default). Some defaults still point at
tracked/repo-relative files — notably `governance/scope.json`,
`governance/action_policy.json` and `governance/pending_approval.md`. Keep those
tracked files synthetic until their defaults are moved under `BUGBOUNTAI_HOME`,
or pass explicit data-home paths to `Governance`, `ScopeValidator` and
`ApprovalTracker` (see [docs/SCOPE_SETUP.md](docs/SCOPE_SETUP.md)).

## Where data lives

| Data | Runtime location | Should be in Git? |
|---|---|---|
| CDP/browser sessions, cookies, JWTs, `tokens.json`, `headers.json`, localStorage dumps, `*.loro` | `$BUGBOUNTAI_HOME/session_recordings/`, `$BUGBOUNTAI_HOME/session_snapshots/` | **No** — live credentials |
| Session audit trail | `$BUGBOUNTAI_HOME/logs/session_audit.log` (named helper); `StateManager` also appends to `$BUGBOUNTAI_HOME/logs/audit_log` | **No** |
| Runtime logs, traces, checkpoints | `$BUGBOUNTAI_HOME/logs/`, `$BUGBOUNTAI_HOME/state_manager/.checkpoints/` | **No** |
| Execution journal (adapter params/results) | `$BUGBOUNTAI_HOME/execution_engine/execution_journal/*.json` | **No** — may leak payloads and headers |
| State / recovery snapshots | `$BUGBOUNTAI_HOME/state_manager/*.json`, `$BUGBOUNTAI_HOME/planner/planner_state.json`, `*.db`, `*.sqlite` | **No** |
| Findings, reports, evidence | `$BUGBOUNTAI_HOME/reports/` (`findings_report.json`, `campaign_report.json`), `$BUGBOUNTAI_HOME/workspace/artifacts/` | **No** — program-confidential |
| Attack graph | in-memory during a run; optional export to `$BUGBOUNTAI_HOME/graphs/attack_graph.json` | **No** by default |
| Recon output / captured JS / PoC files | `$BUGBOUNTAI_HOME/workspace/` | **No** |
| Governance policy | `governance/scope.json`, `governance/action_policy.json`, `configs/scopes/example.json` | Yes — **synthetic examples only** |
| Pending approvals | `governance/pending_approval.md` | Tracked today; keep synthetic, and move/make ignored before real use |
| Atomic-write temp files | `$BUGBOUNTAI_HOME/**/.bugbountai-tmp-*` | **No** — leftovers from interrupted writes; clean with `paths.cleanup_stale_temps()` |
| Environment / credentials | `.env` (from `.env.example`) | **No** — git-ignored; env vars preferred |

`session_snapshots/`, `session_recordings/`, `session_audit.log`, `workspace/`,
`logs/`, `reports/`, `attack_graph.json`, `findings_report.json`, `*.db`,
`*.sqlite` and other runtime paths are covered by `.gitignore`, but ignore rules
are not a security boundary: check `git status --porcelain` before every commit.

## How to inspect local data

```bash
export BUGBOUNTAI_HOME="${BUGBOUNTAI_HOME:-$HOME/.local/share/bugbountai}"
python -c "from framework import paths; print(paths.get_data_home())"

# List files with their permission bits (first column)
find "$BUGBOUNTAI_HOME" -maxdepth 3 -printf '%m %y %p\n' | head -80

# Explicitly check the most sensitive directories
stat -c '%a %n' "$BUGBOUNTAI_HOME" \
  "$BUGBOUNTAI_HOME/session_recordings" \
  "$BUGBOUNTAI_HOME/session_snapshots" \
  "$BUGBOUNTAI_HOME/logs" 2>/dev/null
```

Directories you created through the helpers should be `0700` and sensitive files
`0600`. Other modes mean the code path did not use the helpers (see the
migration note above).

## How to delete local data

**Destructive.** Verify the path before deleting, and use a separate data root
per program so you can remove one campaign without touching another.

```bash
export BUGBOUNTAI_HOME="${BUGBOUNTAI_HOME:-$HOME/.local/share/bugbountai}"

# Refuse empty/root values and confirm what will be removed
case "$BUGBOUNTAI_HOME" in ""|"/"|"/home"|"/root") echo "refusing unsafe path"; return 1 2>/dev/null || exit 1 ;; esac
du -sh -- "$BUGBOUNTAI_HOME"
find "$BUGBOUNTAI_HOME" -maxdepth 2 -type f -printf '%p\n' | head -40

# Only after verifying the path above:
rm -rf -- "$BUGBOUNTAI_HOME"
```

Rotating credentials is a separate step: deleting local files does not revoke a
token or session. Tracked files (`governance/`, `configs/`, `knowledge/`) are
**not** inside `BUGBOUNTAI_HOME` and are not removed by this command.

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
- Active subprocess scanners and CDP endpoint imports are **fail-closed disabled**
  in this snapshot. Do not re-enable them against any target — including a
  private program — until subprocess/WebSocket egress is isolated and externally
  filtered (see [THREAT_MODEL.md](THREAT_MODEL.md#4-subprocess-egress) and
  [THREAT_MODEL.md](THREAT_MODEL.md#5-cdp-websocket-endpoints)).
- Keep human approvals explicit and reviewable. `governance/pending_approval.md`
  is a plain text file, not a tamper-proof approval system.
- When in doubt, treat data as sensitive and keep it outside the repository.

See also [SECURITY.md](SECURITY.md), [THREAT_MODEL.md](THREAT_MODEL.md) and
[README.md](README.md).
