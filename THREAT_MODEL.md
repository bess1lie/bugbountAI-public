# Threat model — bugbountAI

Status: review of the source snapshot in this repository. This is a
**design-level threat model, not a claim of validated security properties**. No
external target was scanned while writing it. Current usability status is in
[README.md](README.md); control details are in
[SECURITY.md](SECURITY.md).

## Assets and trust boundaries

| Asset | Where it lives | Boundary |
|---|---|---|
| Authorization / scope policy | `governance/scope.json`, `governance/action_policy.json` (tracked synthetic examples) | Operator → runtime |
| Human approvals | `governance/pending_approval.md` (tracked, mutable) | Operator → runtime |
| Browser sessions, cookies, JWTs | `$BUGBOUNTAI_HOME/session_recordings/`, `session_snapshots/` via `framework/paths.py` (see [DATA_HANDLING.md](DATA_HANDLING.md)) | Browser / CDP → runtime |
| Findings, HTTP evidence, attack graph | `$BUGBOUNTAI_HOME/reports/`, `workspace/artifacts/`, `graphs/`; graph normally in memory | Target response → runtime |
| State, journals, checkpoints | `$BUGBOUNTAI_HOME/state_manager/`, `execution_engine/execution_journal/` | Runtime internally |
| LLM / Telegram credentials | environment / `.env` | Runtime → third-party providers |
| Git history | repository | CI / anyone with a clone |

The runtime assumes it runs on a **trusted local machine** with explicit
operator authorization. It is neither a sandbox nor a multi-tenant service, and
it cannot determine whether you are permitted to test a target.

## Threats the code attempts to address (partially)

### 1. Scope bypass

Controls present in code:

- `framework/execution_engine.py` validates the task target before invoking an
  adapter (target-level gate).
- `framework/governance/scope_validator.py` validates host patterns, the
  authorization window (`validity.starts` / `ends`), `status` (`SCOPE_LOST`
  invalidates everything), forbidden techniques, and optional port/method
  allowlists via `validate_connection(host, port, method)`. `out_of_scope`
  **always wins** over `in_scope`; a bare pattern also matches subdomains.
  Scope files claiming path-level restrictions fail closed
  (`path_scope_claimed`) because path-level scope is not supported.
- `framework/governance/request_guard.py` checks scheme, host, port and method
  for every request of a guarded client. Host handling covers IDN/punycode
  spellings and rejects IP literals (including legacy IPv4 forms), `@` and `%`
  tricks. `RequestGuard.check_redirect()` validates each `Location` hop before
  it is sent; `guarded_httpx_client()` sets `trust_env=False`, refuses mounted
  proxies/custom transports/UDS and installs a connection-level guard.
- `framework/governance/egress_guard.py` resolves the host at connect time,
  validates **every** returned A/AAAA address against private, loopback,
  link-local, reserved and IPv6-transition ranges, then connects to the vetted
  IP while keeping the original Host/SNI.
- `framework/governance/governance.py` combines scope + action policy
  (`governance/action_policy.json`, default `deny`,
  `never_even_with_approval` classes) and approval state.

**Residual risk:** these are **per-client** controls, not global enforcement.
Any code path that opens a socket directly, uses an unguarded HTTP library or
wider transport, or runs a child process is outside them. The DNS check happens
once at connect time; long-lived connections and re-resolution elsewhere are
not covered. OS-level proxies, network namespaces and firewall rules are not
managed by this project. Hostname checks handle IDN/punycode encodings, but not
semantic homoglyph/lookalike detection. `scope.json` and
`pending_approval.md` are plain writable files: anyone with write access to the
working tree can widen scope or self-approve. `rate_limits` is configuration,
not an enforced limiter. Scope is therefore *reduced*, never eliminated.

### 2. Redirects

`RequestGuard.check_redirect()` resolves `Location` with `urljoin()` and the
httpx request hook also runs for redirect hops; wired `requests` response hooks
validate both the response URL and the next hop. `SSRFAdapter._follow_redirects()`
uses `guarded_httpx_client(follow_redirects=False)` and calls `guard.check_url()`
before every hop; it returns a refused hop as evidence without connecting to it.

**Residual risk:** clients that do not use the guard, custom transports and
non-HTTP redirect mechanisms are outside this control. A hostname-only scope
entry cannot express "this host but not that path or port" unless port/method
allowlists are declared and the client uses `validate_connection()`.

### 3. DNS rebinding

The SSRF adapter includes rebinding **detection payloads**; separately, the
egress guard mitigates rebinding **for guarded `httpx`/`requests` transports**
by pinning the vetted address at connect time (CNAME final A/AAAA records are
checked too).

**Residual risk:** DNS pinning is **partial**. Unguarded clients, WebSockets,
proxy/CONNECT paths, long-lived connections and subprocess tools are not
covered. IDN/punycode encodings are canonicalized, but lookalike domain names
are not semantically judged. Local-lab testing against loopback/private
addresses needs explicit handling; do not assume the tooling cannot be pointed
at internal services.

### 4. Subprocess egress

`framework/core/runner.py` uses an argument list (no `shell=True`), a timeout
and a binary presence check; the security auditor flags unsafe subprocess
patterns in source.

**Residual risk:** there is **no network egress control for subprocesses** — no
process sandbox, no per-process network namespace and no OS-level firewall rule.
A child process resolves DNS and opens sockets on its own. For that reason all
five active recon binaries (`subfinder`, `dnsx`, `httpx`, `katana`, `ffuf`) are
**fail-closed disabled** in this snapshot: the adapters return a disabled result
before building a command, and `install_runner_guard()` rejects the binaries at
the launch choke point. There is no environment/scope/confirmation opt-in.
Other subprocesses are not blocked by that policy. Re-enabling these tools
requires sandboxing plus external egress control first.

### 5. CDP / WebSocket endpoints

`framework/auth/providers/cdp.py::assert_cdp_endpoint_allowed()` checks the URL
scheme and host (via `assert_safe_host()` and `RequestGuard.check_url()`) before
a socket is opened.

**Residual risk:** this is an **address/host-level check only**. `websockets.connect()`
does not pass through the guarded HTTP transports, so there is no connection-level
DNS pinning or validated port/path policy for WebSocket targets; the usual
`127.0.0.1:9222` debug endpoint is an IP literal and is rejected in the public
profile. CDP/browser session imports are therefore disabled here, and the source
is retained for study. Treat any future WebSocket path as unguarded until it has
its own transport-level controls.

### 6. Prompt injection

`framework/security/auditor.py` provides heuristic `PromptInjectionChecker`
patterns, `sanitize_prompt_variable()` and `LLMOutputValidator` checks (JSON
validity, simple injection/XSS patterns). Prompts are loaded through
`framework/prompts/` rather than embedded in Python modules.

**Residual risk:** these are static-analysis heuristics, not a runtime boundary.
Untrusted target content (HTTP bodies, JS, GraphQL responses, findings) can
still reach prompts; there is no strict tool-call schema or output allowlist.
Treat LLM output as untrusted and require human review.

### 7. Secret leakage

Secrets are read from the environment (`.env` is git-ignored);
`framework/runtime/secrets.py::SecretsManager` is a configuration wrapper.
CI runs gitleaks over the **full history** with `--redact` and pinned
tool/action versions; runtime artifact patterns are ignored by Git.

**Residual risk:** runtime artifacts can contain live cookies/JWTs; the tracked
`governance/pending_approval.md` is mutable and can accumulate real target
data. There is no outbound DLP: evidence sent to an LLM provider or Telegram may
contain secrets from a target response. CI does not receive real credentials,
but any secret committed to history must be rotated, not merely deleted.

### 8. Malicious or mistaken scope

`SCOPE_LOST`, expiry/not-yet-valid handling, deny-wins `out_of_scope`,
forbidden techniques, the `active_scan` block (`allowed: false` by default,
explicit scope + human confirmation required) and the
`never_even_with_approval` action list limit what a misconfigured scope allows.
Path-level scope claims fail closed instead of being silently ignored.

**Residual risk:** scope and approval files are plain local files with no
signature, separate approval authority or tamper-proof audit record. Anyone with
write access can widen scope or self-approve. A stale `scope.json` is not
permission to scan; review it manually before every run.

### 9. Checkpoint tampering

Checkpoints are JSON snapshots under `$BUGBOUNTAI_HOME/state_manager/.checkpoints/`
and are consumed by `framework/recovery/` and `framework/runtime/checkpoint.py`.

**Not solved:** no HMAC, signature or integrity manifest was found. A local
attacker (or disk corruption) can alter a checkpoint to change resumed targets,
phase or evidence state. Only use checkpoints created on the same trusted
machine, and treat them as sensitive local state.

### 10. Local data-home filesystem

`framework/paths.py` centralizes mutable data under `BUGBOUNTAI_HOME` (default
`~/.local/share/bugbountai`). Its helpers create directories `0700`, sensitive
files `0600`, reject `..`/absolute components and symlinks below the data home,
keep a directory fd as an anchor, and write via temp file + `os.replace`
(see [DATA_HANDLING.md](DATA_HANDLING.md)).

**Residual risk:** guarantees apply only to call sites that actually use the
helpers. Modules using `mkdir()`/`write_text()` directly get umask-dependent
modes (`0755`/`0644` typically) and no symlink protection. There is no
encryption at rest, no per-program OS isolation and no protection against a
local attacker who owns the account. Stale `.bugbountai-tmp-*` files may remain
until `cleanup_stale_temps()` is called. Never place the data home in a shared
or world-writable directory.

## Explicitly out of scope / unresolved

- Universal network-level egress filtering: egress checks exist only in guarded
  HTTP transports; port/method checks require scope declarations and guarded
  clients; global rate limiting, proxy/CONNECT handling, process sandboxing and
  OS-level egress control are not implemented.
- Guaranteed per-request scope enforcement across all HTTP clients, child
  processes, WebSockets and OOB callback infrastructure. Active scanners and CDP
  endpoints are disabled rather than contained.
- Cryptographic integrity for scope, approvals, checkpoints or artifacts.
- Robust prompt-injection isolation and validated end-to-end LLM output contracts.
- Multi-tenancy, role separation and tamper-proof audit logging.
- Browser profile/CDP session theft and credential-at-rest encryption.
- DoS/rate-limit enforcement — `rate_limits` in scope files is configuration,
  not an enforced global limiter.
- Supply-chain security of separately installed recon binaries and of third-party
  services (LLM provider, Telegram, HackerOne) and their data retention.
- Legal authorization verification, and measured false-positive/detection
  efficacy for adapters and the VETO gate.

## Where to look in code

- `framework/execution_engine.py` — target-level gate and journal.
- `framework/governance/` — scope, action policy, approvals, request guard,
  connection-level egress guard, fail-closed tool policy.
- `framework/paths.py` — data-home locations, `0700`/`0600` helpers, symlink and
  traversal checks, atomic writes.
- `framework/adapters/` — HTTP/vulnerability adapter code (active recon disabled).
- `framework/auth/providers/cdp.py` — disabled CDP/WebSocket endpoint path.
- `framework/security/auditor.py` — static security heuristics.
- `.github/workflows/ci.yml` — CI secret scanning and dependency audit.

See also [DATA_HANDLING.md](DATA_HANDLING.md) and
[SECURITY.md](SECURITY.md).
