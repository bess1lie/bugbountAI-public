# bugbountAI

[Русский](README.md) · **English**

bugbountAI is an early Python research prototype for organizing scope decisions, evidence and reports in authorized local security labs. The public snapshot demonstrates how a human reviewer can retain control over each decision.

**Status:** local 1.0.0 candidate · Python 3.11 in baseline CI · [MIT](LICENSE)

## Offline demo

Open the [dashboard](framework/dashboard/offline.html) from disk in Chromium. Select an item in the synthetic case, record its scope and a decision, then open History or Report. The dashboard supports Russian and English and light and dark themes. A browser is sufficient to view it.

Import accepts local JSON up to 1 MiB. The dashboard shows permitted categories and ratings and opens a legacy single-finding reporter JSON as a hypothesis. History and confidence come from the file. Decisions and notes live in the tab until it closes. Export redacted JSON to save decisions. For PDF, use printing with browser headers and footers disabled.

The Python reporter exports redacted HTML, Markdown and JSON summaries. They retain structured ratings and omit source text, addresses, identifiers, HTTP material and reproduction details. The CLI `report` command shows only the count of saved hypotheses and their confidence ratings. For a custom state location, set `BUGBOUNTAI_HOME` in the shell environment before running it. Treat raw objects, older exports and logs as potentially sensitive.

The local dashboard distribution is an archive with HTML, the license and instructions. Extract it and open `offline.html`. Version 1.0.0 identifies the local candidate.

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
