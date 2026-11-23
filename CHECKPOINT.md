# Sprint 5 — Active Vulnerability Detection (historical checkpoint)

> **Historical document.** This checkpoint records the state of earlier
> development sprints. Test counts (e.g. 73/73, 161/161, 1265 passed with 29
> failures), tool claims (`ruff`/`mypy` clean), campaign names and branch state
> are **outdated** for the current public source snapshot. Some sections
> describe a later status than the heading suggests; they are preserved as
> written. Current status: [README.md](README.md). Current offline test rules:
> [CONTRIBUTING.md](CONTRIBUTING.md). No resume point is implied by this file
> for the current snapshot.

## Sprint 5.1: Active Vulnerability Detection — COMPLETE

### Bug Fixed
**Adapter name mismatch** in `_run_vuln_tests()`: `TechAwareVulnRouter.get_prioritized_adapters()` returned short names (`sqli`, `xss`, `ssti`, etc.) but adapters registered under `sqli_detection`, `xss_detection`, `ssti_detection`, etc. Added `VULN_NAME_TO_CAPABILITY` mapping dict.

### Validation
- All 8 adapters (XSS, SSTI, SSRF, CMDi, LFI, SQLi, OpenRedirect, OOB) resolve correctly
- Verified executing payloads against `api.robinhood.com` in pipeline context
- 73/73 tests pass

---

## Sprint 5.2: Blind/Out-of-Band Detection — COMPLETE

### Changes
1. **OOB Adapter** (`framework/adapters/oob.py`):
   - Accepts `callback_host` and `callback_server` from kwargs (dynamic, not hardcoded)
   - `OOB_CALLBACK_HOST` env var support with fallback to `callback.example.com`

2. **CallbackServer** (`framework/callback/server.py`):
   - Added `has_interaction_matching(pattern, field)` for checking specific callback patterns

3. **Pipeline** (`framework/pipeline.py`):
   - Stores `callback_server` reference
   - Passes `callback_host` and `callback_server` to OOB adapter via kwargs
   - Post-OOB polling: after OOB adapters run, polls `CallbackServer.wait_for_interaction()` for callbacks
   - Any confirmed callbacks recorded as High severity findings

4. **CLI** (`framework/cli/main.py`):
   - Wires `pipe.callback_server = cb_server` after CallbackServer starts

### Validation
- OOB adapter uses live callback URL (127.0.0.1:18888) instead of placeholder
- All 73 tests pass
- ruff clean (no new issues)

---

## Sprint 5.3: Vulnerability-Aware Attack Surface Discovery — COMPLETE

### Changes
1. **Tech-specific discovery paths** (`framework/adapters/tech_router.py`):
   - Added API endpoint patterns for spring, python, django, flask, express, next.js, nuxt.js, java, tomcat, nginx, apache, cloudflare, mongodb, redis
   - Added `API_ENDPOINT_PATTERNS` regex list for extracting endpoints from JS files

2. **JS endpoint extraction** — `TechAwareDiscoverer.discover_from_js_files()`:
   - Parses `workspace/javascript/*.js` files for API endpoints (fetch, axios, $.ajax, XMLHttpRequest)
   - Extracts URLs matching API/auth/admin patterns
   - Returns top 50 most-referenced endpoints

3. **Vulnerability-probability scoring** — `TechAwareDiscoverer.score_targets()`:
   - Scores each discovery target by composite = priority × vuln_probability_score
   - Vuln probability score from TechAwareVulnRouter.get_vulnerability_scores()

4. **Pipeline integration** (`framework/pipeline.py`):
   - `_run_tech_discovery` now uses scored targets (probes highest-value first)
   - Added `_discover_js_endpoints()` to extract and probe JS-discovered endpoints
   - Falls back to JS discovery even when no technologies detected

### Validation
- 68/68 tests pass
- ruff clean (no new issues)

---

## Sprint 5.4: Exploit Confirmation — COMPLETE

### Changes
1. **ExploitConfirmer** (`framework/exploit/confirmer.py`):
   - Added `auto_confirm(vuln_result)` method — automatically confirms findings with PoC artifacts
   - PoC includes curl_command, raw_request, raw_response, poc_url from VulnTestResult
   - State transitions directly to `CONFIRMED` for detected vulnerabilities

2. **Pipeline integration** (`framework/pipeline.py`):
   - `_run_vuln_tests` calls `self.exploit_confirmer.auto_confirm(data)` for each finding
   - PoC artifacts persisted to exploit state

### Validation
- 96/96 tests pass
- ruff clean (no new issues)

---

## Sprint 5.5: Report Quality — COMPLETE

### Changes
1. **CVSS scoring** (`framework/pipeline.py` — `_run_vuln_tests`):
   - Each finding now gets CVSS 3.1 score + vector calculated automatically
   - Uses `calculate_cvss_score()` from `framework.reporter.cvss` with vulnerability-type-specific metrics
   - Score adjusts for confidence level

2. **Data enrichment**: All findings now include `cvss_score` and `cvss_vector` fields for downstream use in reports

### Validation
- 96/96 tests pass
- ruff clean (no new issues)

---

## Sprint 5.6: Confidence Calibration — COMPLETE

### Changes
1. **Adapter-level calibration** (`framework/adapters/vuln_base.py`):
   - `_calibrate_confidences()` now actually called from `run()` (was defined but never invoked)
   - Within a single adapter, boosts confidence when multiple techniques detect the same issue, or multiple payloads hit the same parameter

2. **Pipeline-level cross-adapter calibration** (`framework/pipeline.py`):
   - All findings are grouped by `target_url`
   - Confidences boosted by +0.1 when 2+ different vulnerability types detected on same URL
   - Confidences penalized by -0.05 when single finding on a URL (isolated = lower confidence)

### Validation
- 161/161 tests pass
- ruff clean (no new issues)

---

## Sprint 5.7: Parallel Vulnerability Testing — COMPLETE

### Changes
1. **ThreadPoolExecutor** (`framework/pipeline.py` — `_run_vuln_tests`):
   - Sequential nested loops replaced with `ThreadPoolExecutor(max_workers=4)`
   - Each (adapter, target_url) pair submitted as independent task
   - Results collected via `as_completed()` as tasks finish

2. **Task building decoupled from execution**:
   - Pre-builds all task definitions (adapter, target_url, timeout, kwargs)
   - `_run_single()` closure handles execution, CVSS scoring, exploit confirmation
   - All findings appended to shared results list

### Performance
- Up to 4x speedup for vuln tests across targets (bounded by worker count)
- No change to OOB polling (still sequential after all parallel tests complete)

### Validation
- 161/161 tests pass
- ruff clean (no new issues)

---

## Architecture Stabilization v0.5 — COMPLETE

### Scope
Closing all systemic gaps identified during Sprint 4 architectural audit before Sprint 5 functional development.

### Changes
1. **AttackGraph size limits** — `max_nodes=10000`, `max_edges=50000` with auto-prune on `add_node()`, auto-truncate on `add_edge()`, limit checks in `validate()`.
2. **Schema validation enforced in tests** — `test_validate_file_schema_catches_missing_fields` + `test_schema_validation_runs_on_state_write` ensure `validate_file_schema()` is called and effective.
3. **planner_state.json isolation** — grep-based test (`test_planner_state_writes_only_in_planner`) prevents writes outside `planner/planner.py` (except recovery rebuild).
4. **ARCHITECTURE.md as spec** — `test_all_architecture_invariants_have_tests` maps every documented invariant to a test; catches doc–test drift.
5. **Concurrency model documented** — new §14 in ARCHITECTURE.md with thread safety table + 5 stress scenarios.
6. **Stress tests** — `tests/test_stress.py` covers EventBus concurrency (publish + subscribe/unsubscribe), MetricsCollector concurrent `record_finding()`, AttackGraph large-graph auto-prune, and planner state isolation.
7. **Deprecation fixed** — `asyncio.iscoroutinefunction` → `inspect.iscoroutinefunction` in `events/bus.py:80`.

### Quality
- 21 new tests (13 architecture + 8 stress)
- 31 total in architecture + stress suite, all pass
- 0 deprecation warnings
- ruff, mypy clean

### Previous state preserved
All checkpoint data from Sprint 5.1–5.7 is retained below for reference. No completed modules were modified.

---

## Sprint 5.8: VETO Gate (Quality Gate) — COMPLETE

### Changes
1. **New module** — `framework/veto/gate.py`:
   - `VetoGate` class implements `DISCOVERED → SUSPECT → VERIFIED → CONFIRMED → REPORTABLE` lifecycle
   - `EvidenceScore` dataclass with 7 sub-scores (signature 25, replay 20, baseline 20, diff 15, timing 10, historical 5, manual 5)
   - `normalize_response()` — strips CSRF/JWT/nonce/timestamp/uuid/trace-id/session-id from responses before comparison
   - `compute_median_mad()` — statistical timing analysis (threshold = median + 3×MAD)
   - `compute_dedup_key()` — SHA-256 dedup by `endpoint::vuln_type`
   - SSRF HTML pattern detection — downgrades SSRF findings that only match `<!DOCTYPE html>` / `<html>` patterns

2. **Confidence inflation removed**:
   - `_calibrate_findings()` method deleted entirely from pipeline.py
   - `+0.1` boost for multiple vuln types removed
   - `-0.05` penalty for isolated findings removed
   - Confidence now computed deterministically from evidence score: `confidence = min(0.95, score / 100)`
   - No adapter-level, pipeline-level, or cross-cycle confidence inflation

3. **Pipeline integration** (`framework/pipeline.py`):
   - `auto_confirm()` call replaced with `veto_gate.evaluate(data)` in `_run_single()`
   - `_calibrate_findings()` removed
   - `_create_checkpoint()` saves veto stats to `veto_gate.json`
   - `get_summary()` includes `veto_gate` stats
   - `except: pass` → `logger.exception()` with adapter/endpoint context
   - VetoGate sets `evidence_score`, `finding_stage`, `evidence_breakdown`, `confidence` on each result dict

4. **State Manager** (`framework/state_manager/manager.py`):
   - `veto_gate.json` added to `ROLE_WRITE_MATRIX` (Analyst, Validator, Reporter, Reviewer, Recovery)

5. **CLI** (`framework/cli/main.py`):
   - New `veto` subcommand with `--stats` and `--reset` flags

6. **Quality gates enforced**:
   - No raw_request or raw_response → max SUSPECT
   - No baseline → max SUSPECT
   - Deduplication by endpoint + vuln_type
   - SSRF with HTML-only evidence → downgraded to SUSPECT
   - Evidence score < 10 → DISCARD
   - Total score capped at 100

### Validation
- 42 new tests (36 unit + 6 integration)
- 180 tests pass (2 pre-existing planner naming failures)
- ruff clean on all new files
- mypy clean on all new files
- 1265 tests pass in full suite (29 pre-existing failures)

### Files Created
- `framework/veto/__init__.py`
- `framework/veto/gate.py`
- `tests/test_veto_gate.py`
- `tests/test_veto_pipeline_integration.py`

### Files Modified
- `framework/pipeline.py` — import, init, replace auto_confirm, remove _calibrate_findings
- `framework/cli/main.py` — veto subcommand + cmd_veto handler
- `framework/state_manager/manager.py` — veto_gate.json in ROLE_WRITE_MATRIX
- `AGENTS.md` — project layout, integration checklist
- `CHECKPOINT.md` — this entry

---

## Quality & Production Readiness (Sprint 5.9) — COMPLETE

### Stage 1: Replay Verification
- **`framework/veto/replay.py`** — `ReplayVerifier` sends 3x baseline + 3x exploit requests
- Uses `requests.Session`, computes median + MAD for timing
- `_check_consistency()` — verifies all 3 exploit responses match
- `response_differs` — compares normalized baseline vs exploit responses
- Pipeline: after `_run_vuln_tests`, runs `ReplayVerifier.verify()` on each non-discard finding, then `VetoGate.apply_replay()` updates stage
- Replay failure → max SUSPECT regardless of evidence score

### Stage 2: Cross Validation
- `_count_detection_methods()` counts distinct `type` values in `evidence` list
- If `evidence` is a string, counts as 1 method minimum
- `match_markers` counts as 1 additional method
- `cross_validated` flag set on finding
- method_count < 2 → max VERIFIED (no CONFIRMED or REPORTABLE)

### Stage 3: Evidence Integrity
- `MANDATORY_FIELDS`: raw_request, raw_response, baseline_raw_request, baseline_raw_response, evidence, timing, headers, cookies_used, auth_profile
- `_missing_evidence_fields()` checks all 9 fields
- Any field None/empty/missing → auto SUSPECT
- Tracked in `evidence_integrity_failed` stat counter

### Stage 4: REPORTABLE
- REPORTABLE now requires: total >= 90, all evidence integrity fields, method_count >= 2, replay verified

### Stage 5: False Positive Metrics
- `generate_quality_report()` produces `quality_report.json` with: total_findings, discarded, suspect, verified, confirmed, reportable, duplicates, average_evidence_score, average_confidence, average_replay_success, top_false_positive_adapter, top_verified_adapter, cross_validated_count, evidence_integrity_failed
- Pipeline saves via StateManager after each cycle

### Stage 6: Regression Tests (25 new tests in `test_veto_quality.py`)
- SQLi false positive (2), SSRF HTML only (2), Random timing spikes (2), JWT expiration (2), Replay mismatch (2), Duplicate findings (2), Edge responses (5), Evidence integrity (4), Cross validation (2), Quality report (2)

### Files Created
- `framework/veto/replay.py`
- `tests/test_veto_quality.py`

### Files Modified
- `framework/veto/gate.py` — cross-validation, evidence integrity, REPORTABLE, quality metrics, apply_replay
- `framework/veto/__init__.py` — export ReplayVerifier
- `framework/pipeline.py` — replay verification loop, quality report save
- `framework/state_manager/manager.py` — quality_report.json in ROLE_WRITE_MATRIX

### Validation
- ruff clean, mypy clean
- 67 tests pass (36 unit + 25 quality + 6 integration)
- No regressions
