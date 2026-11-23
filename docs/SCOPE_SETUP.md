# Scope setup (local lab)

This guide configures a scope for a **fictional target**. Never use a real
program domain, real report data or real credentials in this repository. The
checked-in `governance/scope.json` and `configs/scopes/example.json` are
synthetic examples.

Writable runtime data belongs under `BUGBOUNTAI_HOME` (`framework/paths.py`),
but the governance layer still defaults to the tracked example files. Keep them
synthetic, or pass explicit data-home paths to `Governance`, `ScopeValidator`
and `ApprovalTracker` (step 5). Use the path helpers (`ensure_dir`,
`ensure_parent`, `write_sensitive_text`) so local copies are created with `0700`
directories and `0600` files — see [DATA_HANDLING.md](../DATA_HANDLING.md).

## 1. Choose a fictional domain

Use a reserved/synthetic name:

- `lab.example` — apex domain
- `api.lab.example` — subdomain
- `admin.lab.example` — explicitly excluded

Avoid real company domains and `.com` names that could resolve to somebody
else's server. `.example` / `.invalid` names are preferred; your local lab
should resolve them only to hosts you control (or not at all). Never put a real
program name or real scope document here — the repository is public.

## 2. Create the scope file

Copy `configs/scopes/example.json` as a starting point, then review every
field. Example (synthetic, matches the current schema):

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
    "ends": "2027-12-31T23:59:59Z",
    "version": "2",
    "status": "ACTIVE"
  },
  "scope_granularity": "hostname",
  "path_level_scope": { "supported": false, "policy": "blocked_in_active_mode" },
  "in_scope": ["lab.example", "*.lab.example"],
  "out_of_scope": ["admin.lab.example", "internal.lab.example"],
  "allowed_ports": [443],
  "allowed_methods": ["GET", "HEAD", "POST"],
  "forbidden_techniques": ["destructive", "dos", "active_scan_without_explicit_scope", "path_level_scope"],
  "allowed_poc_types": ["passive"],
  "rate_limits": {
    "default_rps": 1,
    "max_concurrency": 1,
    "per_host": { "lab.example": {"rps": 1, "concurrency": 1} }
  },
  "auth_policy": {
    "account_required": false,
    "login_flow_allowed": false,
    "lockout_threshold": null
  },
  "third_party_exclusions": [],
  "live_data_policy": { "writes_allowed": false, "destructive_allowed": false },
  "active_scan": {
    "allowed": false,
    "requires_explicit_scope": true,
    "requires_human_confirmation": true,
    "path_level_scope_supported": false
  },
  "human_confirmation_required_for": ["active_scan"]
}
```

Field behavior in the current code (`framework/governance/scope_validator.py`):

| Field | Enforced today? | Notes |
|---|---|---|
| `in_scope`, `out_of_scope` | Yes — hostname patterns | A bare pattern matches the host **and its subdomains**; `*.x` matches subdomains only. `out_of_scope` **always wins** over `in_scope`. Do not create contradictory entries. |
| `validity.starts` / `ends` | Yes | ISO-8601; `null`/absent `starts` means no start check. Expired/not-yet-valid scopes are rejected. |
| `validity.status` | Yes | `SCOPE_LOST` invalidates all targets; use it immediately if authorization is withdrawn. |
| `validity.version` | Recorded, not compared | Create a new version for a new engagement and review it manually. |
| `forbidden_techniques` | Yes, when a technique is passed to governance | Also see `never_even_with_approval` in `governance/action_policy.json`. |
| `allowed_ports`, `allowed_methods` | Yes, for guarded clients using `validate_connection()` | `RequestGuard.check_url()` passes host/port/method into the validator. Clients that bypass the guard are not covered. If omitted, no port/method restriction is applied. |
| `active_scan` | Yes — fail closed | `allowed: false` cannot be overridden by flags; a true value still requires an explicit scope and human confirmation. |
| Path-level keys/patterns with `/` | Yes — fail closed | Path-level scope is **not supported**. Any `paths`, `allowed_paths`, `scope_granularity != hostname` or `/` in a scope pattern marks `path_scope_claimed` and makes the scope invalid. Do not try to express path restrictions here. |
| `rate_limits` | **No** | Documentation and lab intent only. There is no global limiter; enforce volume in your lab (proxy/firewall/local server). |
| `auth_policy`, `live_data_policy`, `allowed_poc_types`, `third_party_exclusions` | No automatic enforcement | Operator guidance only; action classes come from `governance/action_policy.json`. |
| `human_confirmation_required_for`, approvals | Partly | Unlisted action classes default to requiring human confirmation. Approvals are plain Markdown text with no signature, role separation or tamper-proof record. |

### What this file does NOT do

- It does **not** prove authorization. A human must verify the written
  permission, hostname list and action classes before every run.
- It is not global enforcement: only clients that use `RequestGuard` /
  `validate_connection()` get URL-level checks, and only guarded transports get
  connection-level IP vetting and DNS pinning (see
  [THREAT_MODEL.md](../THREAT_MODEL.md#1-scope-bypass)).
- `rate_limits` is not applied automatically. Keep it deliberately low in the
  lab and enforce the same limits outside the tool.
- `validity.ends` is a date check only; it cannot detect early withdrawal of
  permission. Set `status: SCOPE_LOST` in that case.
- **Active subprocess scanners and CDP endpoint imports are fail-closed
  disabled.** A scope entry never enables `subfinder`, `dnsx`, `httpx`, `katana`
  or `ffuf`; their network I/O is not sandboxed (see
  [THREAT_MODEL.md](../THREAT_MODEL.md#4-subprocess-egress) and
  [THREAT_MODEL.md](../THREAT_MODEL.md#5-cdp-websocket-endpoints)).

## 3. Validate the scope (offline)

The CLI is available in this snapshot; no network request is needed for
`validate`:

```bash
python -m framework.cli.main validate --target lab.example --action passive_recon
```

The Python API gives more detail:

```bash
python - <<'PY'
from framework.governance import Governance, ScopeValidator

v = ScopeValidator()
for target in ("lab.example", "api.lab.example", "admin.lab.example", "example.org"):
    r = v.validate_target(target)
    print(target, "in_scope=", r.in_scope, "valid=", r.is_valid, r.errors)

print("port/method:", v.validate_connection("lab.example", 443, "GET").is_valid)
print("bad port:", v.validate_connection("lab.example", 8080, "GET").errors)

g = Governance()
res = g.check("lab.example", "passive_recon")
print("passive_recon:", res.allowed, res.requires_human, res.errors)
PY
```

Expected: `lab.example` / `api.lab.example` valid; `admin.lab.example` invalid
(deny wins) and `example.org` invalid (not found in scope). Port `8080` is
rejected because `allowed_ports` declares only `443`.

## 4. Expiry, limits and confirmation

- Set `validity.ends` to the end of your authorization window. On a new
  engagement, create a new scope file/version (`version`, `starts`, `ends`) and
  review it; do not silently extend an old one.
- Keep `rate_limits` low for a lab (the example uses 1 rps, max concurrency 1)
  and enforce the same limits in your lab setup; the file itself is not applied.
- Set `status` to `SCOPE_LOST` immediately if authorization is withdrawn or a
  target leaves scope.
- Actions in `requires_human_confirmation` (active PoCs, authenticated writes,
  report submission) do not run on a bare scope match. `Governance.check()`
  returns `requires_human=True` and `ApprovalTracker` appends a line to
  `governance/pending_approval.md`:

  ```text
  - **active_poc_injection** | target: lab.example | requested: 2026-11-23T10:00:00+00:00 | reason: ... | status: pending
  ```

- To approve, a human edits the matching line to `status: approved`. The parser
  only reads `status`; record approver identity and timestamp in your own
  out-of-repository audit. Never set a request to `approved` automatically, and
  never put real program data in this tracked file.
- Re-check expiry and approvals before every run. Never rely on a previous
  run's approval for a new target or action class.

## 5. Using a private (non-tracked) scope copy

For real local work, do not edit the tracked example with real-looking values.
Copy it into the data home and pass the paths explicitly:

```bash
python - <<'PY'
from framework import paths
from framework.governance import Governance, ScopeValidator
from framework.governance.approval_tracker import ApprovalTracker

paths.ensure_dir(paths.get_governance_dir())
# Copy configs/scopes/example.json to paths.get_scope_path() with your own editor,
# then restrict permissions with paths.ensure_parent(paths.get_scope_path()).

scope = paths.get_scope_path()
policy = paths.get_action_policy_path()   # copy governance/action_policy.json here
pending = paths.get_pending_approval_path()

v = ScopeValidator(scope)
g = Governance(scope_path=scope, policy_path=policy, pending_path=pending)
print(v.validate_target("lab.example").is_valid)
print(g.check("lab.example", "passive_recon").allowed)
PY
```

This keeps policy and approval data under `BUGBOUNTAI_HOME` with `0600` files
where the helpers are used; the tracked files remain synthetic examples.

## 6. Pre-run checklist

1. Written authorization covers every domain and action.
2. `scope.json` uses only fictional/local domains for development.
3. `validate_target()` returns valid for each intended target and invalid for
   out-of-scope ones.
4. `validity` is current; `status` is `ACTIVE`; no path-level claims.
5. Port/method expectations are enforced by the guarded client and your local
   lab; request volume is enforced externally.
6. Active subprocess scanners and CDP endpoints remain disabled; no real
   credentials are present.
7. Required human approvals are explicit and reviewed for this target/action.

See [THREAT_MODEL.md](../THREAT_MODEL.md#8-malicious-or-mistaken-scope),
[DATA_HANDLING.md](../DATA_HANDLING.md) and [README.md](../README.md).
