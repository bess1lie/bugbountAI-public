#!/usr/bin/env bash
set -euo pipefail
#
# Robinhood HackerOne — Autonomous Bug Bounty Agent
#
# Strategy: narrow, high-value — NOT mass scanning.
# Priority: Broken Access Control > Business Logic > Auth > GraphQL
#
# Usage:
#   ./scripts/launch_robinhood.sh [--duration 8h] [--dry-run] [--soak]
#
# Pre-flight:
#   1. Verify HackerOne Robinhood program scope is current
#   2. Ensure governance/scope.json is set for Robinhood
#   3. Verify no active VPN/Proxy (direct connection required)
#
# Rate limits enforced: 3 req/sec per host (burst max 5)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_ROOT"

# ── Environment ──────────────────────────────────────────────────────────

export VULN_MAX_WORKERS=4
export VULN_MAX_TARGETS=3

export REQUEST_TIMEOUT=30
export RECON_TIMEOUT=60
export OOB_TIMEOUT=10
export PROFILE_INTERVAL=10

export RATE_LIMIT_RPS=3
export RATE_LIMIT_BURST=5

export ROBINHOOD_MODE=1

#── Arguments ─────────────────────────────────────────────────────────────

DURATION=""
DRY_RUN=false
SOAK=false
TARGET_DOMAIN="robinhood.com"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --duration)
            DURATION="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --soak)
            SOAK=true
            shift
            ;;
        --target)
            TARGET_DOMAIN="$2"
            shift 2
            ;;
        *)
            echo "Unknown: $1"
            exit 1
            ;;
    esac
done

# ── Pre-flight Checks ────────────────────────────────────────────────────

echo "[Robinhood Agent] Pre-flight checks..."

# Verify scope file is Robinhood
if ! grep -q "Robinhood" governance/scope.json; then
    echo "ERROR: governance/scope.json is not configured for Robinhood"
    exit 1
fi

# Verify Python
python --version

# Verify required adapters
echo "  Adapters:"
for adapter in sqli xss ssti ssrf lfi cmdi open_redirect oob; do
    if [ -f "framework/adapters/${adapter}.py" ]; then
        echo "    ${adapter} ✓"
    else
        echo "    ${adapter} ✗ MISSING"
    fi
done

# Verify Governance rules
echo "  Governance:"
python -c "
from framework.governance.governance import Governance
g = Governance()
print('    scope_validator loaded ✓')
print(f'    in-scope domains: {len(g.scope_validator.in_scope)}')
" 2>&1 || echo "    Governance init failed"

# ── Run ──────────────────────────────────────────────────────────────────

if $DRY_RUN; then
    echo ""
    echo "[Robinhood Agent] DRY RUN — validating configuration only"

    python -c "
from framework.state_manager.manager import StateManager
from framework.target_manager.manager import TargetManager
from framework.target_manager.models import Target, TargetMetadata
from framework.governance.governance import Governance
from framework.decision_engine.engine import DecisionEngine
from framework.decision_engine.robinhood_priority import RobinhoodPriorityModel, get_vuln_type_weight, is_excluded_from_reporting
from framework.decision_engine.priority import PriorityModel
import tempfile, os
from pathlib import Path

with tempfile.TemporaryDirectory() as td:
    path = Path(td)
    sm = StateManager(state_dir=str(path / 'state_manager'))
    tm = TargetManager(sm)

    for domain in ['api.robinhood.com', 'cashier.robinhood.com', 'nummus.robinhood.com']:
        tm.add_target(Target(
            target_id=f'h1:{domain}',
            domain=domain,
            base_url=f'https://{domain}',
            program='Robinhood',
            scope='All',
            metadata=TargetMetadata(discovery_source='hackerone'),
        ))

    governance = Governance()
    rh_priority = RobinhoodPriorityModel()

    de = DecisionEngine(sm, tm, strategy='deterministic')

    print('  Configuration validated:')
    print(f'    Targets: {len(tm.get_all_targets())}')
    print(f'    Priority model: RobinhoodPriorityModel')
    print(f'    Scope: Robinhood HackerOne')
    print(f'    Strategy: deterministic (narrow, single-task focus)')

    print()
    print('  Vulnerability type weights (top 10):')
    from framework.decision_engine.robinhood_priority import VULN_TYPE_WEIGHT
    top = sorted(VULN_TYPE_WEIGHT.items(), key=lambda x: x[1], reverse=True)[:10]
    for vt, w in top:
        print(f'    {w:.2f}  {vt}')

    print()
    print('  Excluded findings (auto-filtered):')
    from framework.decision_engine.robinhood_priority import EXCLUDED_FROM_REPORTING
    for ft in sorted(EXCLUDED_FROM_REPORTING):
        print(f'    ✗ {ft}')

print()
print('[Robinhood Agent] DRY RUN PASSED — configuration valid')
"
    exit 0
fi

if [ -n "$DURATION" ]; then
    echo ""
    echo "[Robinhood Agent] Starting soak test: duration=$DURATION target=$TARGET_DOMAIN"
    exec python scripts/soak_test.py --target "$TARGET_DOMAIN" --duration "$DURATION" --output robinhood_soak.json
elif $SOAK; then
    echo ""
    echo "[Robinhood Agent] Starting soak test: default 8h"
    exec python scripts/soak_test.py --target "$TARGET_DOMAIN" --duration 8h --output robinhood_soak.json
else
    echo ""
    echo "[Robinhood Agent] Starting continuous pipeline for Robinhood"
    echo "  Target: $TARGET_DOMAIN"
    echo "  Workers: $VULN_MAX_WORKERS"
    echo "  Targets per cycle: $VULN_MAX_TARGETS"
    echo "  Rate limit: ${RATE_LIMIT_RPS} req/sec"
    echo ""

    exec python -c "
import asyncio, sys, os, signal, time, logging
from datetime import datetime, timezone
from pathlib import Path

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s', datefmt='%Y-%m-%dT%H:%M:%S')
logger = logging.getLogger('robinhood')

from framework.state_manager.manager import StateManager
from framework.target_manager.manager import TargetManager
from framework.target_manager.models import Target, TargetMetadata
from framework.decision_engine.engine import DecisionEngine
from framework.decision_engine.robinhood_priority import RobinhoodPriorityModel
from framework.decision_engine.priority import PriorityModel, PriorityWeights
from framework.planner.planner import Planner
from framework.execution_engine import ExecutionEngine
from framework.pipeline import PipelineOrchestrator
from framework.governance.governance import Governance
from framework.recovery.manager import RecoveryManager
from framework.notifications.manager import NotificationManager
from framework.paths import get_data_path

RH_DOMAINS = [
    'api.robinhood.com',
    'cashier.robinhood.com',
    'nummus.robinhood.com',
    'identi.robinhood.com',
]

state_dir = get_data_path('robinhood_state')
state_dir.mkdir(parents=True, exist_ok=True)

sm = StateManager(state_dir=str(state_dir / 'state_manager'))
tm = TargetManager(sm)

for domain in RH_DOMAINS:
    tm.add_target(Target(
        target_id=f'h1:{domain}',
        domain=domain,
        base_url=f'https://{domain}',
        program='Robinhood',
        scope='All',
        metadata=TargetMetadata(discovery_source='hackerone'),
    ))

rh_priority = RobinhoodPriorityModel(weights=PriorityWeights(
    expected_value=0.35,
    confidence=0.15,
    novelty=0.20,
    cost_discount=0.15,
    risk_discount=0.15,
))

mission_json = json.loads(Path('configs/prompts/robinhood.agent_mission.json').read_text())
mission_prompt = mission_json['system_prompt']
logger.info('Mission prompt loaded (%d chars)', len(mission_prompt))

de = DecisionEngine(sm, tm, strategy='llm_advisory', system_prompt=mission_prompt)
de.selector.priority = rh_priority

planner = Planner(sm, tm)
ee = ExecutionEngine()
governance = Governance(sm)

recovery = RecoveryManager(
    base_dir=str(state_dir),
    state_dir='state_manager',
    state_manager=sm,
)

notif = NotificationManager(sm)

pipe = PipelineOrchestrator(
    state_manager=sm,
    target_manager=tm,
    decision_engine=de,
    planner=planner,
    execution_engine=ee,
    governance=governance,
    recovery_manager=recovery,
    notification_manager=notif,
    domain='${TARGET_DOMAIN}',
    checkpoint_interval=5,
    mission_context=mission_prompt,
)

logger.info('Robinhood Agent: initialized with %d targets', len(tm.get_all_targets()))
logger.info('Priority model: RobinhoodPriorityModel (vuln-type-aware)')
logger.info('Scope: %d in-scope, %d out-of-scope',
    len(governance.scope_validator.in_scope),
    len(governance.scope_validator.out_of_scope))

async def main():
    await pipe.run_continuous(max_cycles=None, idle_timeout=600)

asyncio.run(main())
"
fi
