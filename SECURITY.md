# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| Public candidate (`852778e`) | Pre-release; see [README.md](README.md#current-state-snapshot-852778e) |
| 0.3.x and earlier | Not supported |

## Reporting a Vulnerability

If you discover a security vulnerability in bugbountAI, report it privately
through the repository's private vulnerability-reporting channel (GitHub
Security Advisory / private maintainer contact). Do not open a public issue.

**Do NOT open a public GitHub issue** — especially not one containing tokens,
cookies, session data or reproduction output from a real program. Do not include
real target names, private program data or live credentials in a report.

Include:

- Description and impact
- Steps to reproduce with synthetic/local data
- Affected version or commit
- Suggested fix, if available

We review reports as capacity allows. No response-time or patch-time SLA is
guaranteed.

### Test isolation and target restrictions

- Tests must run fully offline against local fixtures/mocks and a temporary
  `BUGBOUNTAI_HOME`; never use the real data home or tracked files as a store.
- Never point a test, smoke script or manual check at a third-party host, and
  never run recon/adapters (`subfinder`, `dnsx`, `httpx`, `katana`, `ffuf`, ...)
  against external targets. Active subprocess scanners are fully disabled in
  this public version because their network I/O is not sandboxed or egress-
  controlled (see [THREAT_MODEL.md](THREAT_MODEL.md#4-subprocess-egress)).
- Keep real sessions, cookies, scopes and reports outside the repository; use
  `*.example` / `*.invalid` synthetic domains for all fixtures.

## Secrets Handling

- Secrets come from environment variables / `.env`; `.env` is git-ignored and
  `.env.example` contains placeholders only.
- `framework/runtime/secrets.py` is the typed wrapper for environment secrets.
- Telegram (`TELEGRAM_BOT_TOKEN`), LLM (`OPENAI_API_KEY`) and bug bounty platform
  (`HACKERONE_USERNAME`) values must be throwaway/local for this candidate.
- Browser sessions, cookies, JWTs, `tokens.json`, `headers.json`, `*.loro` files,
  logs, findings and attack graphs belong under `BUGBOUNTAI_HOME` (default
  `~/.local/share/bugbountai`, see `framework/paths.py`), outside the
  repository. The `paths.py` writing helpers enforce `0700` directories,
  `0600` sensitive files, symlink/traversal checks and atomic writes where they
  are used. Governance defaults still use tracked example files in this
  snapshot — see [DATA_HANDLING.md](DATA_HANDLING.md).
- Never commit real program data or session material; use synthetic fixtures in
  tests. `governance/pending_approval.md` is tracked — keep it synthetic too.

### Pre-commit checklist

```bash
# .env must not be staged
git diff --cached --name-only | grep -E '(^|/)\.env($|\.)' && echo "STOP: .env is staged!"

# Runtime artifacts must not be staged
git diff --cached --name-only | grep -E 'session_snapshots|session_audit|session_recordings|h1-reports|workspace/|logs/|findings_report|attack_graph' \
  && echo "STOP: sensitive runtime artifact is staged!"

# Quick accidental-secret check (not a substitute for gitleaks)
git diff --cached -U0 | grep -E 'ghp_|github_pat_|Bearer [A-Za-z0-9]|eyJ[A-Za-z0-9_-]{10,}'
```

CI runs `gitleaks detect` over the **full history** with output redacted. Real
credentials are never passed to the workflow; the checkout does not persist
credentials and the job token is read-only `contents`.

### Never commit session snapshots, cookies or `loro` files

Browser session snapshots, cookie jars, headers with Authorization values,
localStorage/sessionStorage dumps, CDP profiles and `*.loro` files are live
credentials. Store them outside the repository with restricted permissions
(`chmod 700`), reference them only via local configuration, and check
`git status --porcelain` before every commit.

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

## Security architecture (current, qualified)

- Governance scope and action policy exist in `governance/`; the target gate is
  in `framework/execution_engine.py`, and a per-request host guard exists in
  `framework/governance/request_guard.py` for the HTTP clients that use it.
- This is **not** guaranteed enforcement: some code paths (manual `urllib`
  redirects, subprocess tools) are outside the guard; port/method/IP are not
  checked. See [THREAT_MODEL.md](THREAT_MODEL.md).
- Checkpoints and scope/approval files are plain local files without
  cryptographic integrity. Treat the local machine as trusted and keep these
  files away from untrusted input.
- Active subprocess scanners are **fully disabled in this public version**;
  subprocess network egress is not sandboxed and there is no OS-level egress
  control. DNS pinning is partial (guarded `httpx` only); proxy/CONNECT tunnels
  and IDN hostnames are not handled.

See [README.md](README.md#known-limitations) for the full limitation list and
[CONTRIBUTING.md](CONTRIBUTING.md) for offline testing rules.

## Acknowledgments

We appreciate responsible disclosure. Contributors who report verified
vulnerabilities will be acknowledged in the release notes if they wish.
