# Scope examples (public candidate)

`example.json` (mirrored in `governance/scope.json`) is a strict, fictional
authorization template:

- hosts: `lab.example`, `*.lab.example` (RFC 2606 reserved names only);
- port `443`, methods `GET`/`HEAD`/`POST`;
- authorization ends `2027-12-31T23:59:59Z`;
- `default_rps = 1`, `max_concurrency = 1`;
- `active_scan.allowed = false`, explicit hostname scope and human
  confirmation required if an operator ever enables it;
- **path-level scope is not supported** — a scope file containing path
  patterns or path-scope keys is rejected (fail closed), and active mode
  refuses any `path_scope` argument.

## Active subprocess tools

The binaries `subfinder`, `dnsx`, `httpx`, `katana`, `ffuf` are disabled by
default: the in-process request guard cannot see sockets opened by child
processes. `build_cmd()`, `parse_output()` and artifact parsing remain usable
offline; launching the binary does not happen.

Enabling them is a deliberate operator procedure, not a flag:

1. Set `BB_AI_ACTIVE_TOOLS_OPT_IN=1`.
2. Configure host-level egress control outside this repository (firewall /
   network namespace / proxy that denies loopback, RFC1918, link-local and
   cloud metadata for child processes).
3. Create an attestation JSON **outside the repository** and point
   `BB_AI_EGRESS_CONTROL_CONFIG` at its absolute path. The file must contain:

```json
{
  "egress_control_enabled": true,
  "control_type": "host_firewall",
  "verified_by": "<operator>",
  "verified_at": "<ISO-8601 timestamp>",
  "enforced_deny": [
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"
  ],
  "explicit_scope_ref": "governance/scope.json",
  "explicit_scope_declared": true,
  "active_scan_confirmed": true
}
```

4. Edit the referenced scope file to set `active_scan.allowed = true` for a
   specific, authorized hostname scope. Path-level scope remains impossible.

A flag passed to an adapter, a missing attestation, an attestation inside the
repository, or a scope file with active scanning disabled all keep subprocess
execution off. The Python runtime cannot verify an OS firewall rule; the
attestation is a documented operator assertion, not a technical emulation of
egress filtering. If real egress control is absent, leave the tools disabled.
