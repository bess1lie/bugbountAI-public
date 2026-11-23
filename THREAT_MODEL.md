# Threat model — bugbountAI (public candidate)

Status: review of the source snapshot `852778e`. This is a **design-level** threat
model, not a claim of validated security properties. No external target was
scanned while writing it.

## Assets and trust boundaries

| Asset | Where it lives | Boundary |
|---|---|---|
| Authorization / scope policy | `governance/scope.json`, `governance/action_policy.json` | Operator → runtime |
| Human approvals | `governance/pending_approval.md` | Operator → runtime |
| Browser sessions, cookies, JWTs | `$BUGBOUNTAI_HOME` via `framework/paths.py` (see [DATA_HANDLING.md](DATA_HANDLING.md)) | Browser / CDP → runtime |
| Findings, HTTP evidence, attack graph | local runtime directories (`workspace/`, `attack_graph.json`, `findings_report.json`) | Target response → runtime |
| LLM / Telegram credentials | environment / `.env` | Runtime → third-party providers |
| Git history | repository | CI / anyone with a clone |

The runtime is treated as running on a trusted local machine with an explicit
authorization from the operator. It is **not** a sandbox and is **not** a
multi-tenant service.

## Threats the code attempts to address (partially)

### 1. Scope bypass

- `framework/execution_engine.py` checks the task target before invoking an
  adapter (target-level gate).
- `framework/governance/scope_validator.py` validates in/out patterns, scope
  status (`SCOPE_LOST`), `validity.starts/ends` and forbidden techniques.
- `framework/governance/request_guard.py` adds a per-request check for HTTP
  clients built with `guarded_httpx_client()` and for `requests` callers that
  use its response hooks. `ExecutionEngine` also requires an action policy
  decision via `framework/governance/governance.py`; destructive classes are
  in `never_even_with_approval`.

**Residual risk:** the URL check covers **scheme and hostname only** — not port,
method or path. `framework/governance/egress_guard.py` additionally validates
the resolved IP at connect time for guarded `httpx` clients (private,
link-local, loopback and other non-public ranges are denied and the address is
pinned against rebinding), but this does not extend to bypassing clients.
Wildcards and the `in_scope`-overrides-`out_of_scope` rule in `ScopeValidator`
can be surprising. Not every outbound path uses the guards (e.g.
`framework/adapters/ssrf.py` follows redirects through `urllib` directly,
subprocess tools have their own network I/O). Hostname matching is performed on
the supplied host string: IDN/Unicode lookalikes (punycode, homoglyphs),
userinfo tricks and alternative representations are not normalized or rejected.
If an HTTP proxy is configured in the environment, guarded clients may connect
to the proxy rather than the vetted IP, so the connect-time IP check no longer
describes the actual egress path. Scope is therefore *reduced*, not eliminated,
and remains the operator's responsibility.

### 2. Redirects

`RequestGuard.check_redirect()` resolves `Location` with `urljoin()` and
`check_httpx_request()` runs for every httpx request including redirect hops;
`check_requests_response()` covers `requests` hooks where wired. An out-of-scope
hop raises `OutOfScopeError`.

**Residual risk:** unguarded clients and manual redirect loops (notably
`ssrf.py::_follow_redirects`) are outside this control. A redirect to an IP or
port that still has an in-scope hostname is not blocked by hostname matching.

### 3. DNS rebinding

The SSRF adapter contains DNS-rebinding **detection payloads** and reports
suspicious responses as findings. Separately,
`framework/governance/egress_guard.py` mitigates rebinding **for guarded `httpx`
clients**: it resolves the host at connect time, checks every returned A/AAAA
address against forbidden ranges and connects to the vetted IP while keeping
the original Host/SNI.

**Residual risk:** DNS pinning is **partial** — it applies only to guarded `httpx`
clients. Unguarded `urllib` redirect following, custom transports, WebSockets,
proxy/CONNECT tunnels and subprocess tools are outside it. The resolver result is
vetted once at connect time; a long-lived connection or a re-resolution elsewhere
can still change the destination. IDN/punycode hosts and Unicode normalization
are not handled specially. Local-lab testing against loopback/private addresses
needs explicit handling. Do not assume the scanner cannot be pointed at internal
services.

### 4. Subprocess egress

`framework/core/runner.py` runs external tools with an argument list (no
`shell=True`), a timeout and a binary presence check; the security auditor flags
unsafe subprocess patterns in source.

**Residual risk:** there is **no network egress control for subprocesses**. Recon
binaries (`subfinder`, `dnsx`, `httpx`, `katana`, `ffuf`) and Node.js/LLM helper
subprocesses perform their own DNS resolution and network I/O and are **not**
intercepted by `RequestGuard` or the egress guard. There is no process sandbox,
no firewall rule and no per-process network namespace in this candidate; a
redirect or a hostile DNS answer can send traffic to a host outside your
authorization. **All active subprocess scanners are fully disabled in the public
version** (see
[README.md](README.md#active-subprocess-scanners-fully-disabled)). Enforcement is
fail-closed in `framework/governance/active_tools_policy.py`: adapters return a
disabled result before building a command, and `install_runner_guard()` rejects
the binaries at the process-launch choke point, with no environment/scope/
confirmation opt-in. The code path remains in the tree for study only and needs
sandboxing plus external egress control before it can be re-enabled.

### 5. Prompt injection

`framework/security/auditor.py` contains heuristic `PromptInjectionChecker`
patterns, `sanitize_prompt_variable()` and LLM-output checks (JSON validity,
simple XSS patterns).

**Residual risk:** these are static-analysis heuristics, not a runtime boundary.
Untrusted target content (HTTP bodies, JS, GraphQL responses, findings) can
still reach prompts; no strict tool-call schema or output allowlisting was
found. Treat LLM output as untrusted and require human review.

### 6. Secret leakage

Secrets are read from the environment (`.env` is git-ignored);
`framework/runtime/secrets.py` provides a typed wrapper. CI runs gitleaks over
the **full history** with `--redact` and pinned action/tool versions. Runtime
artifact patterns (sessions, recordings, audit log) are ignored by Git.

**Residual risk:** runtime artifacts can contain live cookies/JWTs; the tracked
`governance/pending_approval.md` is a mutable file that can accumulate real
target data. There is no outbound DLP: evidence sent to an LLM provider or
Telegram may contain secrets from a target response. CI does not receive real
credentials, but any secret committed to history must be rotated, not merely
deleted.

### 7. Malicious or mistaken scope

`SCOPE_LOST`, expiry/not-yet-valid, forbidden techniques and the
`never_even_with_approval` action list limit what a misconfigured scope allows.
Actions outside the allowlists default to requiring human confirmation
(`governance/action_policy.json`).

**Residual risk:** `scope.json` and `pending_approval.md` are plain files. Anyone
with write access to the working tree can widen scope or self-approve; there is
no signature, no separate approval authority and no audit-proof record. Scope
files must be reviewed manually before every run.

### 8. Checkpoint tampering

Checkpoints are JSON snapshots under local runtime directories and are consumed
by recovery code (`framework/recovery/`, `framework/runtime/checkpoint.py`).

**Not solved:** no HMAC, signature or integrity manifest was found. A local
attacker (or a corrupted disk) can alter a checkpoint to change the resumed
targets, phase or evidence state. Only use checkpoints created on the same
trusted machine, and treat them as sensitive local state.

### 9. Local data-home filesystem

`framework/paths.py` centralizes mutable data under `BUGBOUNTAI_HOME` (default
`~/.local/share/bugbountai`). Its helpers create directories `0700`, sensitive
files `0600`, reject `..`/absolute path components and symlinks at or below the
data home, keep a directory fd as the anchor for each operation, and write via a
temp file plus `os.replace` (see [DATA_HANDLING.md](DATA_HANDLING.md)).

**Residual risk:** these guarantees apply only to call sites that actually use
the helpers. Modules that call `mkdir()` or `write_text()` directly still get
umask-dependent modes (`0755`/`0644` on a typical setup), and symlink protection
does not cover them. Filesystem-level protections depend on the OS; there is no
encryption at rest, no per-program OS isolation and no protection against a
local attacker who already owns the account. Atomic writes avoid truncated final
files after a crash, but stale `.bugbountai-tmp-*` files may remain until
`cleanup_stale_temps()` is called. Never place the data home in a shared or
world-writable directory.

## Explicitly out of scope / unresolved

- Universal network-level egress filtering: private-range blocking and partial
  DNS pinning exist for guarded `httpx` clients only; port/method allowlists,
  proxy/CONNECT handling, IDN normalization, process sandboxing and OS-level
  egress control are not implemented.
- Guaranteed per-request scope enforcement across all HTTP clients, subprocess
  tools, WebSockets and OOB callback infrastructure. Subprocess scanners are
  disabled rather than contained.
- Cryptographic integrity for scope, approvals, checkpoints or artifacts.
- Robust prompt-injection isolation; validated end-to-end LLM output contracts.
- Multi-tenancy, role separation, tamper-proof audit logging.
- Browser profile/CDP session theft and credential-at-rest encryption.
- DoS/rate-limit enforcement — `rate_limits` in scope files is configuration,
  not an enforced global limiter.
- Supply-chain security of separately installed recon binaries and of third-party
  services (LLM provider, Telegram, HackerOne) and their data retention.
- Legal authorization verification: the tool cannot know whether you have
  permission to test a target.
- Measured false-positive rates or validated detection efficacy for adapters and
  the VETO gate.

## Where to look in code

- `framework/execution_engine.py` — target-level gate and journal.
- `framework/governance/` — scope, action policy, approvals, request guard,
  connection-level egress guard.
- `framework/paths.py` — data-home locations (`BUGBOUNTAI_HOME`), `0700`/`0600`
  helpers, symlink/traversal checks and atomic writes.
- `framework/adapters/` — HTTP clients and active test code.
- `framework/security/auditor.py` — static security checks.
- `.github/workflows/ci.yml` — CI secret scanning and dependency audit.

See also [DATA_HANDLING.md](DATA_HANDLING.md) and the limitations in
[README.md](README.md#known-limitations).
