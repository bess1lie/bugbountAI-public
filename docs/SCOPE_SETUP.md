# Scope setup (local lab)

This guide sets up a scope for a **fictional target**. Never use a real program
domain, real report data or real credentials in this repository. The checked-in
`governance/scope.json` and `configs/scopes/example.json` are synthetic examples.

Writable runtime data belongs under `BUGBOUNTAI_HOME` (`framework/paths.py`),
but the governance layer still defaults to the tracked example files in this
snapshot. Keep them synthetic until that migration is complete. Use the path
helpers (`ensure_dir`, `ensure_parent`, `write_sensitive_text`) so scope copies
and approval files are created with `0700` directories and `0600` files — see
[DATA_HANDLING.md](../DATA_HANDLING.md).

## 1. Choose a fictional domain

Use a reserved/synthetic name, for example:

- `lab.example` — apex domain
- `*.lab.example` — subdomains
- `admin.lab.example` — explicitly excluded

Avoid real company domains and avoid `.com` names that could resolve to
somebody else's server. `.example` / `.invalid` style names are preferred, and
your local lab should resolve them only to hosts you control (or not at all).
Never put a real program name, real scope document or real target domain here —
the repository is public.

## 2. Edit `governance/scope.json`

Copy `configs/scopes/example.json` as a starting point. Example (synthetic):

```json
{
  "program": {
    "name": "Fictional Lab — Authorized",
    "id": "fictional_lab",
    "platform": "local",
    "contact": "security@example.invalid",
    "safe_harbor": false
  },
  "validity": {
    "starts": "2026-01-01T00:00:00Z",
    "ends": "2026-12-31T23:59:59Z",
    "version": "1",
    "status": "ACTIVE"
  },
  "in_scope": ["lab.example", "*.lab.example"],
  "out_of_scope": ["admin.lab.example"],
  "forbidden_techniques": ["destructive", "dos", "brute_force_credentials"],
  "allowed_poc_types": ["passive"],
  "rate_limits": {
    "default_rps": 2,
    "per_host": {"api.lab.example": 1}
  },
  "allowed_ports": [80, 443, 8080],
  "allowed_methods": ["GET", "HEAD", "POST"],
  "auth_policy": {
    "account_required": false,
    "login_flow_allowed": false,
    "lockout_threshold": null
  },
  "live_data_policy": {
    "writes_allowed": false,
    "destructive_allowed": false
  },
  "human_confirmation_required_for": ["active_scan", "active_poc_injection"]
}
```

Field behavior in the current code:

| Field | Enforced today? | Notes |
|---|---|---|
| `in_scope`, `out_of_scope` | Yes, hostname patterns | Exact match or `*.` suffix. An explicit `in_scope` entry wins over `out_of_scope` in `ScopeValidator` — avoid contradictory entries. |
| `validity.starts` / `ends` | Yes | ISO-8601 UTC (`Z` suffix recommended). Expired/not-yet-valid scopes are rejected. |
| `validity.status` | Yes | `SCOPE_LOST` makes all targets invalid. Use it to stop a stale scope. |
| `forbidden_techniques` | Yes, when technique is passed to governance | Also see `never_even_with_approval` in `governance/action_policy.json`. |
| `rate_limits`, `allowed_ports`, `allowed_methods` | **No** | Documented intent only. `RequestGuard` checks scheme + hostname (plus vetted resolved IP for guarded `httpx` clients), not port, method or request volume. Enforce these externally (local proxy/firewall/rate limiter) and manually until implemented. |
| `auth_policy`, `live_data_policy`, `human_confirmation_required_for` | Partly | Action classes come from `governance/action_policy.json`; unlisted classes require human confirmation. |

### Scope limits (what this file does NOT do)

- It is **not** complete scope protection and it does not prove authorization.
  A human must verify the scope against the written permission before every run.
- `rate_limits` is documentation, not an enforced global limiter. Enforce request
  volume in your local lab (proxy/firewall/rate limiter).
- `allowed_ports` and `allowed_methods` are not enforced by `RequestGuard`;
  hostname/scheme checks are partial and some HTTP paths bypass them entirely.
- `validity.ends` is a date check only — it cannot detect that authorization was
  withdrawn early. Set `status: SCOPE_LOST` immediately in that case.
- Approvals are plain Markdown edits with no signature, role separation or
  tamper-proof audit record.
- **Active subprocess scanners are fully disabled in the public version.** A
  scope entry never enables `subfinder`, `dnsx`, `httpx`, `katana` or `ffuf`;
  their network I/O bypasses the guards and is not sandboxed (see
  [THREAT_MODEL.md](../THREAT_MODEL.md#4-subprocess-egress)).

## 3. Validate the scope (offline)

`python -m framework.cli.main` is currently blocked by a missing
`framework/state_manager` directory, so use the Python API in this snapshot:

```bash
python - <<'PY'
from framework.governance import Governance, ScopeValidator

v = ScopeValidator()
for target in ("lab.example", "api.lab.example", "admin.lab.example", "example.org"):
    r = v.validate_target(target)
    print(target, "in_scope=", r.in_scope, "valid=", r.is_valid, r.errors)

g = Governance()
res = g.check("lab.example", "passive_recon")
print("passive_recon allowed:", res.allowed, res.errors)
PY
```

Expected: `lab.example` / `api.lab.example` valid; `admin.lab.example` and
`example.org` invalid. After `framework/state_manager` is restored, the CLI
equivalent is:

```bash
python -m framework.cli.main validate --target lab.example --action passive_recon
```

## 4. Expiry, limits and confirmation

- Set `validity.ends` to the end of your authorization window. On a new
  engagement, create a new scope file/version (`version`, `starts`, `ends`) and
  review it; do not silently extend an old one. A scope that is expired or not
  yet valid is rejected by `ScopeValidator`.
- Keep `rate_limits` deliberately low for a lab (the example uses 2 rps and 1 rps
  for `api.lab.example`) and enforce the same limits outside the tool; the
  numbers in the file are not applied automatically.
- Set `status` to `SCOPE_LOST` immediately if authorization is withdrawn or a
  target leaves scope.
- Actions in `requires_human_confirmation` (active PoCs, authenticated writes,
  report submission) do not run on a bare scope match. Governance records a
  request in `governance/pending_approval.md` and returns
  `requires_human=true`.
- To approve, a human edits the matching pending line from `status: pending` to
  `status: approved` with approver and timestamp. This is a plain Markdown file
  with no signature or role separation — do not put real program data in it,
  and keep it out of shared branches when it contains real approvals.
- Re-check expiry and approvals before every run. Never rely on a previous
  run's approval for a new target or action class.

## 5. Pre-run checklist

1. Written authorization covers every domain and action.
2. `scope.json` uses only fictional/local domains for development.
3. `validate_target()` returns valid for each intended target and invalid for
   out-of-scope ones.
4. `validity` is current; `status` is `ACTIVE`.
5. Port, method and rate-limit expectations are enforced by your local lab
   setup (the tool does not enforce them yet).
6. Active subprocess scanners remain fully disabled; no real credentials are present.

See [THREAT_MODEL.md](../THREAT_MODEL.md#7-malicious-or-mistaken-scope),
[DATA_HANDLING.md](../DATA_HANDLING.md) and
[README.md](../README.md#known-limitations).
