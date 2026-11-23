# Security Policy

This repository is a **pre-1.0 public source snapshot** of a human-guided bug
bounty assistant. It is not an autonomous scanner and not a supported release.
See [README.md](README.md) for the current state and
[THREAT_MODEL.md](THREAT_MODEL.md) for the limits of the controls described here.

## Supported versions

| Version | Status |
|---|---|
| Source snapshot in this repository | Pre-1.0, no release or patch SLA |
| Earlier RC/checkpoint milestones (0.x, Sprint 5, etc.) | Historical only; see [CHANGELOG.md](CHANGELOG.md) and [CHECKPOINT.md](CHECKPOINT.md) |

There is no maintained release branch and no backport policy. Security fixes
apply to the current source snapshot only.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability
reporting (Security Advisory) or a private maintainer contact. **Do not open a
public issue** — especially not one containing tokens, cookies, session data,
private program names or reproduction output from a real target.

Include:

- description and impact;
- steps to reproduce against **synthetic/local fixtures**;
- affected commit or file paths;
- a suggested fix, if you have one.

Reports are reviewed as capacity allows. No response-time or patch-time SLA is
guaranteed. Verified reports can be acknowledged in the release notes if the
reporter wants.

### Test isolation and target restrictions

- Tests run fully offline with local fixtures/mocks and a fresh temporary
  `BUGBOUNTAI_HOME` (see [CONTRIBUTING.md](CONTRIBUTING.md)). Never use the real
  data home or tracked files as a data store.
- Never point a test, smoke script or manual check at a third-party host. The
  offline suite uses `MockTransport`/mocks; no external target is contacted.
- The five active subprocess scanners (`subfinder`, `dnsx`, `httpx`, `katana`,
  `ffuf`) are **fail-closed disabled** in this snapshot. There is no opt-in via
  environment variables, scope files or confirmation flags; the adapters return
  a disabled result and `install_runner_guard()` rejects the binaries at the
  process launcher. The code is kept for study only and must not be executed
  (see [THREAT_MODEL.md](THREAT_MODEL.md#4-subprocess-egress)).
- CDP/browser endpoint imports are disabled in the public profile as well:
  `assert_cdp_endpoint_allowed()` rejects the usual `127.0.0.1` IP literal and
  `websockets.connect()` is not covered by the guarded HTTP transports.
- Keep real sessions, cookies, scopes and reports outside the repository; use
  `*.example` / `*.invalid` synthetic domains in all fixtures.

## Secrets handling

- Secrets come from environment variables / `.env`. `.env` is git-ignored and
  `.env.example` contains placeholders only.
- `framework/runtime/secrets.py` provides `SecretsManager` with
  `get()` / `get_required()` / `validate()` for environment configuration. It
  is a small configuration wrapper, **not** a cryptographic vault.
- Telegram (`TELEGRAM_BOT_TOKEN`), LLM (`OPENAI_API_KEY`) and platform
  (`HACKERONE_USERNAME`) values must be throwaway/local for this snapshot. No
  real tokens or accounts are included.
- Browser sessions, cookies, JWTs, `tokens.json`, `headers.json`, `*.loro`
  files, logs, findings and attack graphs belong under `BUGBOUNTAI_HOME`
  (default `~/.local/share/bugbountai`, see [DATA_HANDLING.md](DATA_HANDLING.md)),
  outside the repository. The `framework/paths.py` helpers create directories
  `0700` and sensitive files `0600`, reject traversal/symlinks and write
  atomically **where they are used**.
- Governance defaults still use tracked example files
  (`governance/scope.json`, `governance/action_policy.json`,
  `governance/pending_approval.md`). Keep them synthetic; for real local use pass
  `Governance(...)`, `ScopeValidator(...)` and `ApprovalTracker(...)` paths under
  `BUGBOUNTAI_HOME` (see [docs/SCOPE_SETUP.md](docs/SCOPE_SETUP.md)).
- Never commit real program data or session material. See
  [DATA_HANDLING.md](DATA_HANDLING.md) for inspection and deletion commands.

### Pre-commit checklist

```bash
# .env must not be staged
git diff --cached --name-only | grep -E '(^|/)\.env($|\.)' && echo "STOP: .env is staged!"

# Runtime artifacts must not be staged
git diff --cached --name-only | grep -E 'session_snapshots|session_recordings|h1-reports|workspace/|logs/|findings_report|attack_graph|state_manager/|pending_approval' \
  && echo "STOP: sensitive runtime artifact is staged!"

# Quick accidental-secret check (not a substitute for gitleaks)
git diff --cached -U0 | grep -E 'ghp_|github_pat_|Bearer [A-Za-z0-9]|eyJ[A-Za-z0-9_-]{10,}'

# Confirm no tracked file was modified by tests
git status --porcelain --untracked-files=no
```

CI (`.github/workflows/ci.yml`) checks out full history without persisting
credentials, runs the offline suite, verifies the tracked tree is clean, runs
full-history `gitleaks detect --redact` and `pip-audit`, and uses pinned action
SHAs and a read-only `contents` token. No repository secrets are consumed.

### Never commit session snapshots, cookies or `loro` files

Browser session snapshots, cookie jars, headers with Authorization values,
localStorage/sessionStorage dumps, CDP profiles and `*.loro` files are live
credentials. Store them outside the repository with restricted permissions
(`0700` directories, `0600` files), reference them only via local configuration
and check `git status --porcelain` before every commit.

## If secrets are found in history

1. **Rotate/revoke first** at the provider. Deleting a file from history does not
   invalidate a credential.
2. Do not publish, share, fork or mirror the repository until history is
   cleaned; assume every existing clone already contains the secret.
3. **Do not rewrite history on your own.** Any rewrite/force-push requires
   explicit permission from the repository owner and coordination with everyone
   holding a clone.
4. After approval: back up, remove blobs from all refs and tags, force-push only
   with consent, notify collaborators to re-clone, and invalidate forks/caches
   you control.
5. Verify across all refs (full-history gitleaks, `git grep` over
   `git rev-list --all`). A new commit that deletes a file is not sufficient.
6. Document what was rotated and when — never the secret values themselves.

## Security controls and their real limits

| Control | Where | What it actually does | Limit |
|---|---|---|---|
| Governance policy | `framework/governance/` | `scope.json` host patterns, validity window/status, port/method allowlists, forbidden techniques; `action_policy.json` default-deny action classes; approval requests appended to `pending_approval.md` | Plain files, no signatures or role separation; `rate_limits` is not enforced; path-level scope fails closed (unsupported); a human must verify authorization |
| Per-request guard | `framework/governance/request_guard.py` | `check_url()` validates scheme, host (IDN/punycode, IP literals rejected), port and method; redirect hooks run for guarded `httpx` clients and wired `requests` callers | Only clients that use the guard; unguarded sockets/third-party libraries are outside it |
| Connection-level egress guard | `framework/governance/egress_guard.py` | Resolves A/AAAA at connect time, denies private/link-local/reserved/transition ranges and pins the vetted IP while keeping original Host/SNI | Guarded `httpx`/`requests` transports only; one connect-time check; no OS-level egress control |
| Fail-closed tool policy | `framework/governance/active_tools_policy.py` | Disables the five active recon binaries at adapter level and at the launcher; no opt-in | Other subprocesses are not sandboxed; do not re-enable without isolation and external egress filtering |
| Data-home helpers | `framework/paths.py` | `0700` directories, `0600` sensitive files, symlink/traversal rejection, atomic writes | Guarantees apply only where the helpers are used; no encryption at rest |
| Static security checks | `framework/security/auditor.py` | Heuristics for path traversal, command injection, secrets, prompt injection and LLM output | Not a runtime boundary; no validated detection rate |
| CI scanning | `.github/workflows/ci.yml` | Full-history secret scan, dependency audit, offline tests | Not a substitute for local review; does not inspect runtime artifacts that were never committed |

The runtime assumes a **trusted local machine and an authorized operator**. It
is not a sandbox, not multi-tenant, and it cannot verify that you have
permission to test a target. Scope is *reduced*, never eliminated. See
[THREAT_MODEL.md](THREAT_MODEL.md) for residual risks and
[README.md](README.md) for the current limitations list.
