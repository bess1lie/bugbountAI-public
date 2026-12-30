# bugbountAI

[Русский](README.md) · **English**

bugbountAI is an early Python research prototype for organizing scope decisions, evidence and reports in authorized local security labs. The public snapshot demonstrates how a human reviewer can retain control over each decision.

**Status:** pre-1.0 source snapshot · Python 3.11+ · [MIT](LICENSE)

## What the public snapshot shows

- Governance records that connect scope, policy and human approval.
- Local storage for runtime records and report artifacts.
- A review layer and reporters that render evidence as Markdown, HTML and JSON.

The [architecture overview](ARCHITECTURE.md) describes the components. The repository's [architecture illustration](docs/images/architecture.svg) shows how they relate. The CI workflow describes how the repository exercises components with local data.

## Boundaries

Active scanners are disabled in this public snapshot. The documented tests exercise local fixtures and mocks. Detection accuracy, false-positive rates and end-to-end report quality remain unmeasured.

Use synthetic fixtures in a trusted lab or systems you own or have explicit authorization from the owner to assess. Keep real sessions, credentials, logs and reports outside the repository.

[Data handling](DATA_HANDLING.md) · [Threat model](THREAT_MODEL.md) · [Security policy](SECURITY.md)

[Changelog](CHANGELOG.md) · [CI workflow](.github/workflows/ci.yml)
