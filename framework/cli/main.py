from __future__ import annotations

import argparse
import importlib.util
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv() -> None:  # type: ignore[misc]
        pass

from framework.state_manager.manager import StateManager
from framework.target_manager.manager import TargetManager
from framework.decision_engine.engine import DecisionEngine
from framework.planner.planner import Planner
from framework.execution_engine import ExecutionEngine
from framework.pipeline import PipelineOrchestrator
from framework.governance.governance import Governance
from framework.recovery.manager import RecoveryManager
from framework.core.llm_client import LLMClient
from framework.attack_graph import AttackGraph
from framework.hypothesis import HypothesisGenerator
from framework.notifications.config import NotificationConfig
from framework.notifications.service import NotificationManager
from framework.approval.confirmation_manager import ConfirmationManager
from framework.paths import (
    get_checkpoints_dir,
    get_data_home,
    get_logs_dir,
    get_workspace_dir,
)


from framework.runtime.orchestrator import Orchestrator
from framework.runtime.cli import RuntimeCLI


logger = logging.getLogger(__name__)

# Keep in sync with the latest release entry in CHANGELOG.md.
APP_VERSION = "0.4.0"


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bountyai",
        description=(
            "Human-guided bug bounty assistance runtime — local, scope-bound, "
            "approval-gated security testing (not an autonomous scanner)"
        ),
    )
    parser.add_argument("--version", action="version", version=f"bugbountAI {APP_VERSION}")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")

    sub = parser.add_subparsers(dest="command", help="Available commands")

    # scan
    scan_p = sub.add_parser("scan", help="Run one scope-bound cycle (requires authorization)")
    scan_p.add_argument("--domain", "-d", default="", help="Target domain")
    scan_p.add_argument("--cycles", "-c", type=int, default=1, help="Number of cycles to run")
    scan_p.add_argument("--continuous", action="store_true", help="Run continuously until idle timeout")
    scan_p.add_argument("--tech-discover", action="store_true", help="Run technology-aware attack surface discovery")
    scan_p.add_argument("--exploit", action="store_true", help="Enable exploit confirmation with approval gate")

    # resume
    sub.add_parser("resume", help="Resume a paused session")

    # recover
    sub.add_parser("recover", help="Trigger system recovery and boot sequence")

    # status
    sub.add_parser("status", help="Show pipeline and system status")

    # checkpoint
    cp_p = sub.add_parser("checkpoint", help="Manage checkpoints")
    cp_p.add_argument("--create", action="store_true", help="Create a new checkpoint")
    cp_p.add_argument("--list", action="store_true", help="List recent checkpoints")

    # metrics
    sub.add_parser("metrics", help="Show collected quality metrics")

    # graph
    graph_p = sub.add_parser("graph", help="Show attack graph")
    graph_p.add_argument("--summary", action="store_true", help="Show summary only")
    graph_p.add_argument("--json", action="store_true", help="Output as JSON")

    # hypothesis
    hyp_p = sub.add_parser("hypothesis", help="List or manage hypotheses")
    hyp_p.add_argument("--list", action="store_true", help="List active hypotheses")
    hyp_p.add_argument("--id", help="Show details for a specific hypothesis")

    # report
    sub.add_parser("report", help="Generate a human-readable report")

    # validate
    val_p = sub.add_parser("validate", help="Validate scope and action policy")
    val_p.add_argument("--target", "-t", help="Target domain to validate")
    val_p.add_argument("--action", "-a", default="passive_recon", help="Action type to validate")

    # doctor
    sub.add_parser("doctor", help="Run system health diagnostics")

    # health
    sub.add_parser("health", help="Check LLM provider health")

    # benchmark
    sub.add_parser("benchmark", help="Run performance benchmarks")

    # providers
    prov_p = sub.add_parser("providers", help="List LLM providers")
    prov_p.add_argument("--list", action="store_true", help="List registered providers")
    prov_p.add_argument("--health", action="store_true", help="Check provider health")

    # capabilities
    sub.add_parser("capabilities", help="List registered capabilities")

    # adapters
    sub.add_parser("adapters", help="List registered adapters")

    # runtime
    runtime_p = sub.add_parser("runtime", help="Operational runtime control")
    runtime_p.add_argument("command", help="Runtime command (status, checkpoint, rollback, halt)")
    runtime_p.add_argument("args", nargs="*", help="Command arguments")

    # auth
    auth_p = sub.add_parser("auth", help="Manage authentication sessions")
    auth_sub = auth_p.add_subparsers(dest="auth_command", help="Auth commands")
    auth_import_p = auth_sub.add_parser("import", help="Import session from browser")
    auth_import_p.add_argument("--provider", default="cdp", choices=["chromium", "cdp"], help="Browser provider")
    auth_import_p.add_argument("--domain", default="", help="Target domain (auto-detected if omitted with CDP)")
    auth_import_p.add_argument("--profile-id", default="default", help="Profile identifier")
    auth_sub.add_parser("list", help="List saved session profiles")
    auth_switch_p = auth_sub.add_parser("switch", help="Switch active session profile")
    auth_switch_p.add_argument("--profile-id", required=True, help="Profile ID to activate")
    auth_validate_p = auth_sub.add_parser("validate", help="Validate a saved session profile")
    auth_validate_p.add_argument("--profile-id", default="", help="Profile ID to validate (default: active)")
    auth_validate_p.add_argument("--url", default="", help="Optional check URL (e.g., /api/me)")
    auth_refresh_p = auth_sub.add_parser("refresh", help="Re-extract session from browser")
    auth_refresh_p.add_argument("--profile-id", default="", help="Profile ID to refresh (default: active)")
    auth_refresh_p.add_argument("--host", default="127.0.0.1", help="CDP host")
    auth_refresh_p.add_argument("--port", type=int, default=9222, help="CDP port")

    # record
    record_p = sub.add_parser("record", help="Record HTTP traffic from Chromium")
    record_p.add_argument("--profile-id", default="default", help="Profile identifier for recording")
    record_p.add_argument("--domain", default="www.agoda.com", help="Domain to filter recording")
    record_p.add_argument("--duration", type=int, default=0, help="Recording duration in seconds (0 = manual stop via Ctrl+C)")
    record_p.add_argument("--host", default="127.0.0.1", help="CDP host")
    record_p.add_argument("--port", type=int, default=9222, help="CDP port")

    # target
    target_p = sub.add_parser("target", help="Manage targets")
    target_sub = target_p.add_subparsers(dest="target_command", help="Target commands")
    
    # target add
    add_p = target_sub.add_parser("add", help="Add a new target")
    add_p.add_argument("--domain", required=True, help="Target domain")
    add_p.add_argument("--source", default="manual", help="Discovery source (e.g. hackerone, bugcrowd)")

    # discover
    discover_p = sub.add_parser("discover", help="Run technology-aware attack surface discovery")
    discover_p.add_argument("--domain", "-d", default="", help="Target domain")
    discover_p.add_argument("--technologies", "-t", nargs="+", help="Specific technologies to probe")
    discover_p.add_argument("--list", action="store_true", help="List all known discovery paths")
    discover_p.add_argument("--risk", action="store_true", help="Show risk assessment only")

    # exploit
    exploit_p = sub.add_parser("exploit", help="Manage exploit confirmations")
    exploit_p.add_argument("--list", action="store_true", help="List all exploit confirmation results")
    exploit_p.add_argument("--pending", action="store_true", help="List pending approvals")
    exploit_p.add_argument("--stats", action="store_true", help="Show exploit confirmation statistics")
    exploit_p.add_argument("--approve", type=str, help="Approve an exploit confirmation by hypothesis ID")
    exploit_p.add_argument("--reject", type=str, help="Reject an exploit confirmation by hypothesis ID")

    # veto
    veto_p = sub.add_parser("veto", help="Show VETO gate statistics")
    veto_p.add_argument("--stats", action="store_true", help="Show VETO gate decision statistics")
    veto_p.add_argument("--reset", action="store_true", help="Reset VETO gate state")

    # prompts
    prompt_p = sub.add_parser("prompts", help="Manage prompt templates")

    prompt_p.add_argument("--list", action="store_true", help="List all registered prompts")
    prompt_p.add_argument("--show", type=str, help="Show details for a specific prompt ID")
    prompt_p.add_argument("--export", type=str, help="Export a prompt to file")
    prompt_p.add_argument("--export-all", type=str, help="Export all prompts to a directory")
    prompt_p.add_argument("--reload", action="store_true", help="Reload prompts from directory")
    prompt_p.add_argument("--metrics", action="store_true", help="Show prompt metrics")

    return parser


def _setup_logging(debug: bool = False) -> None:
    level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )


def _load_components() -> dict[str, Any]:
    sm = StateManager()
    _init_default_state(sm)
    from framework.events.bus import EventBus
    EventBus.initialize(sm)
    ee = ExecutionEngine()
    tm = TargetManager(sm)
    planner = Planner(state_manager=sm, execution_engine=ee, target_manager=tm)
    de = DecisionEngine(state_manager=sm, target_manager=tm)
    _configure_priority_model(de)
    gov = Governance()
    rec = RecoveryManager(state_manager=sm)
    # LLM and AI configuration
    llm = LLMClient()
    from framework.prompts import PromptRegistry
    PromptRegistry.get_instance().initialize()
    
    from framework.ai.manager import AIManager
    from framework.ai.models import AIConfig
    ai_manager = AIManager(AIConfig(primary_provider="opencode"))
    # Add the providers from LLMClient to AIManager
    if llm._registry:
        for name, provider in llm._registry._providers.items():
            ai_manager.add_provider(provider)
    elif llm._single_provider:
        ai_manager.add_provider(llm._single_provider)
    
    hg = HypothesisGenerator(llm_client=llm)
    
    notification_config = NotificationConfig.from_env()
    notification_manager = NotificationManager(notification_config, sm)
    logger.info("[Notification] _load_components: created manager id=%s", id(notification_manager))
    confirmation_manager = ConfirmationManager(sm, notification_manager)
    
    return {
        "sm": sm,
        "tm": tm,
        "ee": ee,
        "planner": planner,
        "de": de,
        "gov": gov,
        "rec": rec,
        "llm": llm,
        "ai_manager": ai_manager,
        "hg": hg,
        "notification_manager": notification_manager,
        "confirmation_manager": confirmation_manager,
    }


def _configure_priority_model(de: Any) -> None:
    """Inject RobinhoodPriorityModel when ROBINHOOD_MODE is enabled."""
    if os.environ.get("ROBINHOOD_MODE") == "1":
        from framework.decision_engine.robinhood_priority import RobinhoodPriorityModel
        from framework.decision_engine.priority import PriorityWeights
        rhp = RobinhoodPriorityModel(weights=PriorityWeights(
            expected_value=0.35, confidence=0.15, novelty=0.20,
            cost_discount=0.15, risk_discount=0.15,
        ))
        de.selector.priority = rhp
        logger.info("RobinhoodPriorityModel activated for DecisionEngine")


def _init_default_state(sm: Any) -> None:
    """Initialize required state files if they don't exist."""
    from framework.state_manager.models import Role as SM_Role
    base = {"schema_version": "2-0-0", "revision": 1, "description": "init"}
    defaults = {
        "current_state.json": {**base, "current_program": {}, "current_target": {}, "workflow_stage": {},
            "active_surface": {}, "current_task": {}, "current_hypothesis": {}, "planner_status": {},
            "selected_action": {}, "pending_action": {}, "fatigue": {}, "session_context": {}, "alerts": {}},
        "research_state.json": {**base, "assets": {}, "surface_inventory": {}, "attack_graph": {},
            "technologies": {}, "workflow_progress": {}, "checklist": {}, "coverage": {}, "session_history_refs": []},
        "hypothesis_state.json": {"schema_version": "2-0-0", "revision": 1, "description": "init",
            "_hg_hypotheses": {}, "_hg_stats": {"total_generated": 0, "total_unique": 0, "total_verified": 0, "total_rejected": 0}},
        "task_queue.json": {"schema_version": "2-0-0", "revision": 1, "description": "init",
            "queue": {}, "status_enum": [], "ordering": {}, "limits": {}},
    }
    for fname, data in defaults.items():
        try:
            sm.read(fname)
        except Exception:
            try:
                sm.write(fname, data, SM_Role.RECOVERY, reason="init", skip_invariants=True)
            except Exception:
                pass


async def _cmd_target_add(args: argparse.Namespace, components: dict[str, Any]) -> int:
    domain = args.domain
    source = args.source
    
    tm = components["tm"]
    
    # Create a unique target ID
    import uuid
    target_id = f"target_{uuid.uuid4().hex[:8]}"
    
    from framework.target_manager.models import Target, TargetMetadata
    
    target = Target(
        target_id=target_id,
        domain=domain,
        base_url=f"https://{domain}",
        program="Manual Import",
        scope="All",
        metadata=TargetMetadata(discovery_source=source)
    )
    
    try:
        tm.add_target(target, reason=f"Manually added via CLI (source: {source})")
        print(json.dumps({"status": "success", "target_id": target_id, "domain": domain, "source": source}, indent=2))
        return 0
    except Exception as e:
        print(json.dumps({"status": "error", "message": str(e)}, indent=2))
        return 1

def cmd_target_add(args: argparse.Namespace, components: dict[str, Any]) -> int:
    import asyncio
    return asyncio.run(_cmd_target_add(args, components))

def cmd_target_dispatch(args: argparse.Namespace, components: dict[str, Any]) -> int:
    if args.target_command == "add":
        return cmd_target_add(args, components)
    print(json.dumps({"error": f"Unknown target command: {args.target_command}"}, indent=2))
    return 1

def cmd_scan(args: argparse.Namespace, components: dict[str, Any]) -> int:
    if not args.domain or not args.domain.strip():
        print(json.dumps({
            "error": "A target domain is required: use --domain <domain> from your scope.",
            "hint": "Run 'bountyai validate --target <domain>' before scanning.",
        }, indent=2))
        return 2
    if args.cycles < 1:
        print(json.dumps({
            "error": "--cycles must be a positive integer (at least 1).",
        }, indent=2))
        return 2

    from framework.callback.server import CallbackServer

    # Start notification manager
    components['notification_manager'].start()
    
    pipe = PipelineOrchestrator(
        state_manager=components['sm'],
        target_manager=components['tm'],
        decision_engine=components['de'],
        planner=components['planner'],
        execution_engine=components['ee'],
        governance=components['gov'],
        recovery_manager=components['rec'],
        llm_client=components['llm'],
        ai_manager=components['ai_manager'],
        domain=args.domain,
        notification_manager=components['notification_manager'],
        confirmation_manager=components['confirmation_manager'],
    )
    
    cb_server = CallbackServer(
        confirmation_manager=components['confirmation_manager']
    )
    cb_server.start()
    pipe.callback_server = cb_server
    
    async def run():
        try:
            if args.continuous:
                return await pipe.run_continuous(max_cycles=None)
            else:
                cycles = []
                for _ in range(args.cycles):
                    cr = await pipe.run_cycle()
                    cycles.append(cr)
                    if cr.get('decision', {}).get('is_idle'):
                        break
                return cycles
        finally:
            cb_server.stop()
    
    import asyncio
    cycles = asyncio.run(run())
    summary = pipe.get_summary()
    phase = summary.get('phase', 'unknown')
    print(json.dumps({'status': phase, 'cycles': len(cycles), 'summary': summary}, indent=2))
    return 0
def cmd_resume(args: argparse.Namespace, components: dict[str, Any]) -> int:
    # Start notification manager
    components['notification_manager'].start()
    
    from framework.callback.server import CallbackServer
    cb_server = CallbackServer(
        confirmation_manager=components['confirmation_manager']
    )
    cb_server.start()
    
    pipe = PipelineOrchestrator(
        state_manager=components['sm'],
        target_manager=components['tm'],
        decision_engine=components['de'],
        planner=components['planner'],
        execution_engine=components['ee'],
        governance=components['gov'],
        recovery_manager=components['rec'],
        llm_client=components['llm'],
        notification_manager=components['notification_manager'],
        confirmation_manager=components['confirmation_manager'],
    )
    pipe.callback_server = cb_server
    
    async def run_resume():
        try:
            return await pipe.run_continuous(max_cycles=None)
        finally:
            cb_server.stop()
    
    import asyncio
    cycles = asyncio.run(run_resume())
    print(json.dumps({'status': 'completed', 'cycles': len(cycles), 'summary': pipe.get_summary()}, indent=2))
    return 0
def cmd_recover(args: argparse.Namespace, components: dict[str, Any]) -> int:
    result = components["rec"].boot()
    output = {
        "status": result.status.value,
        "manual_attention_required": result.manual_attention_required,
        "failure_class": result.failure_class.value if result.failure_class else None,
        "errors": result.errors,
        "steps_completed": len(result.steps_completed),
    }
    print(json.dumps(output, indent=2))
    return 0 if result.status.value == "success" else 1


def cmd_status(args: argparse.Namespace, components: dict[str, Any]) -> int:
    try:
        current = components["sm"].read("current_state.json")
        tq = components["sm"].read("task_queue.json")
        queue = tq.get("queue", {})
        if isinstance(queue, dict):
            tasks = queue.get("structure", [])
        else:
            tasks = queue if isinstance(queue, list) else []

        output = {
            "program_fsm": current.get("workflow_stage", {}).get("program_fsm", "unknown"),
            "alerts": current.get("alerts", {}),
            "current_task": current.get("current_task", {}),
            "revision": current.get("revision", 0),
            "task_queue_size": len(tasks),
        }
        print(json.dumps(output, indent=2))
    except Exception as e:
        print(json.dumps({"error": str(e)}, indent=2))
        return 1
    return 0


def cmd_checkpoint(args: argparse.Namespace, components: dict[str, Any]) -> int:
    if args.create:
        cp = components["sm"].create_checkpoint(trigger="cli")
        print(json.dumps({"checkpoint_id": cp.get("checkpoint_id"), "trigger": cp.get("trigger")}, indent=2))
    elif args.list:
        journal_dir = get_checkpoints_dir()
        if journal_dir.exists():
            cps = sorted(journal_dir.glob("*.json"), reverse=True)[:5]
            for cp_file in cps:
                print(cp_file.name)
        else:
            print("No checkpoints found")
    return 0


def cmd_metrics(args: argparse.Namespace, components: dict[str, Any]) -> int:
    planner_metrics = components["planner"].get_metrics()
    print(json.dumps({"planner": planner_metrics}, indent=2))
    return 0


def cmd_graph(args: argparse.Namespace, components: dict[str, Any]) -> int:
    graph = AttackGraph()
    summary = graph.summary()
    if args.summary:
        print(json.dumps(summary, indent=2))
    elif args.json:
        output = {
            "summary": summary,
            "nodes": {nid: {"label": n.label, "type": n.node_type} for nid, n in graph.nodes.items()},
            "edges": [{"from": e.source_id, "to": e.target_id, "type": e.edge_type} for e in graph.edges],
        }
        print(json.dumps(output, indent=2))
    else:
        print(f"Nodes: {summary['nodes']}, Edges: {summary['edges']}")
        for ntype, count in summary.get("by_type", {}).items():
            print(f"  {ntype}: {count}")
    return 0


def cmd_hypothesis(args: argparse.Namespace, components: dict[str, Any]) -> int:
    try:
        hs = components["sm"].read("hypothesis_state.json")
        hypotheses = hs.get("_hg_hypotheses", {})
        if args.id:
            h = hypotheses.get(args.id)
            if h:
                print(json.dumps(h, indent=2))
            else:
                print(json.dumps({"error": f"Hypothesis {args.id} not found"}, indent=2))
                return 1
        else:
            active = [(hid, h) for hid, h in hypotheses.items()
                      if h.get("status", "pending") in ("pending", "suspicion", "tested")]
            print(json.dumps({"total": len(hypotheses), "active": len(active),
                               "hypotheses": {hid: {"type": h.get("vulnerability_type"),
                                                      "target": h.get("target", ""),
                                                      "status": h.get("status", "pending"),
                                                      "confidence": h.get("confidence", 0.0)}
                                              for hid, h in hypotheses.items()}}, indent=2))
    except Exception as e:
        print(json.dumps({"error": str(e)}, indent=2))
        return 1
    return 0


def cmd_report(args: argparse.Namespace, components: dict[str, Any]) -> int:
    try:
        hs = components["sm"].read("hypothesis_state.json")
        hg = components["hg"]
        hypotheses = []
        for hid, hdata in hs.get("_hg_hypotheses", {}).items():
            from framework.hypothesis import Hypothesis
            hypotheses.append(Hypothesis(
                vulnerability_type=hdata.get("vulnerability_type", "Unknown"),
                target=hdata.get("target", ""),
                confidence=hdata.get("confidence", 0.5),
                pattern_name=hid,
            ))
            hypotheses.append(Hypothesis(
                vulnerability_type=hdata.get("vulnerability_type", "Unknown"),
                target=hdata.get("target", "unknown"),
                confidence=0.5,
                evidence=hdata.get("evidence", []),
                remediation=hdata.get("remediation", ""),
                pattern_name=hdata.get("pattern_name", ""),
            ))
        report = hg.to_report(hypotheses, "all")
        print(report)
    except Exception as e:
        print(json.dumps({"error": str(e)}, indent=2))
        return 1
    return 0


def cmd_validate(args: argparse.Namespace, components: dict[str, Any]) -> int:
    if not args.target or not args.target.strip():
        print(json.dumps({
            "error": "A target is required: pass --target <domain> you are authorized to test.",
        }, indent=2))
        return 2

    gov = components["gov"]
    result = gov.check(target=args.target, action_type=args.action)
    if any("Scope file not found" in err for err in result.errors):
        result.errors.append(
            "Create $BUGBOUNTAI_HOME/governance/scope.json from "
            "configs/scopes/example.json, then retry."
        )
    output = {
        "target": args.target,
        "action": args.action,
        "allowed": result.allowed,
        "requires_human": result.requires_human,
        "scope_valid": result.scope.is_valid if result.scope else False,
        "policy_decision": result.policy.decision.value if result.policy else "unknown",
        "errors": result.errors,
    }
    print(json.dumps(output, indent=2))
    return 0 if result.allowed else 1


def _module_available(module_name: str) -> bool:
    """True when a runtime module can be found (no import/execution needed)."""
    try:
        return importlib.util.find_spec(module_name) is not None
    except (ImportError, ValueError):
        return False


def _data_dir_ready(path: Path) -> bool:
    """True when a data-home directory exists and is writable by this user."""
    try:
        return path.is_dir() and not path.is_symlink() and os.access(path, os.W_OK)
    except OSError:
        return False


def cmd_doctor(args: argparse.Namespace, components: dict[str, Any]) -> int:
    """Report actual module availability and data-home health.

    The old check tested for source-named folders such as ``state_manager`` in
    the current working directory.  Runtime state lives under BUGBOUNTAI_HOME,
    so that check reported false failures on a clean installation.  No network
    access and no new directories are needed for diagnostics.
    """
    gov = components.get("gov")
    scope_validator = getattr(gov, "scope_validator", None)
    scope_path = getattr(scope_validator, "scope_path", None)

    results: dict[str, Any] = {
        "cli": True,
        "state_manager": _module_available("framework.state_manager.manager"),
        "planner": _module_available("framework.planner.planner"),
        "recovery": _module_available("framework.recovery.manager"),
        "governance": _module_available("framework.governance.governance"),
        "execution_engine": _module_available("framework.execution_engine"),
        "data_home": _data_dir_ready(get_data_home()),
        "logs": _data_dir_ready(get_logs_dir()),
        "workspace": _data_dir_ready(get_workspace_dir()),
        "scope_file_present": bool(scope_path and Path(scope_path).is_file()),
    }

    try:
        components["sm"].read("current_state.json")
        results["state_manager_readable"] = True
    except Exception:
        results["state_manager_readable"] = False
    results["state_manager"] = (
        results["state_manager"] and results["state_manager_readable"]
    )

    try:
        results["governance_operational"] = bool(
            gov is not None and callable(getattr(gov, "check", None))
            and scope_validator is not None
        )
    except Exception:
        results["governance_operational"] = False

    hints: list[str] = []
    if not results["data_home"]:
        hints.append("Set BUGBOUNTAI_HOME to a writable directory and retry.")
    if not results["scope_file_present"]:
        hints.append(
            "Copy configs/scopes/example.json to "
            "$BUGBOUNTAI_HOME/governance/scope.json and adapt it."
        )
    if hints:
        results["hints"] = hints

    print(json.dumps(results, indent=2))
    failed = sum(1 for v in results.values() if v is False)
    return 0 if failed == 0 else 1


async def cmd_health(args: argparse.Namespace, components: dict[str, Any]) -> int:
    llm = components["llm"]
    health = await llm.health()
    print(json.dumps(health, indent=2))
    return 0

def cmd_health_wrapper(args: argparse.Namespace, components: dict[str, Any]) -> int:
    import asyncio
    return asyncio.run(cmd_health(args, components))


async def cmd_benchmark(args: argparse.Namespace, components: dict[str, Any]) -> int:
    import time
    results: dict[str, Any] = {}
    llm = components["llm"]
    
    start = time.monotonic()
    for i in range(3):
        await llm.generate(f"benchmark prompt {i}")
    results["llm_generate_3"] = round(time.monotonic() - start, 3)
    
    sm = components["sm"]
    start = time.monotonic()
    for _ in range(10):
        try:
            sm.read("current_state.json")
        except Exception:
            pass
    results["state_read_10"] = round(time.monotonic() - start, 3)
    
    print(json.dumps(results, indent=2))
    return 0


async def cmd_providers(args: argparse.Namespace, components: dict[str, Any]) -> int:
    if args.list:
        registry = getattr(components["llm"], "_registry", None)
        if registry:
            providers = registry.list_providers()
            print(json.dumps({"providers": providers}, indent=2))
        else:
            print(json.dumps({"providers": ["default"]}, indent=2))
    elif args.health:
        health = await components["llm"].health()
        print(json.dumps(health, indent=2))
    return 0

def cmd_providers_wrapper(args: argparse.Namespace, components: dict[str, Any]) -> int:
    import asyncio
    return asyncio.run(cmd_providers(args, components))


def cmd_capabilities(args: argparse.Namespace, components: dict[str, Any]) -> int:
    caps = components["ee"].capabilities()
    print(json.dumps({"capabilities": caps, "count": len(caps)}, indent=2))
    return 0


def cmd_adapters(args: argparse.Namespace, components: dict[str, Any]) -> int:
    caps = components["ee"].capabilities()
    adapters = {cap: {"capability_id": cap} for cap in caps}
    print(json.dumps({"adapters": adapters}, indent=2))
    return 0



def cmd_runtime(args: argparse.Namespace, components: dict[str, Any]) -> int:
    logger.debug("cmd_runtime called")
    from framework.notifications.config import NotificationConfig
    
    # Bootstrap the operational runtime
    orch = Orchestrator(
        state_manager=components["sm"],
        notification_config=NotificationConfig(),
        target_manager=components["tm"]
    )
    
    async def run():
        context = await orch.start()
        cli = RuntimeCLI(context)
        result = await cli.execute(args.command, args.args)
        print(result)
        await orch.stop()
    
    import asyncio
    asyncio.run(run())
    return 0


def cmd_prompts(args: argparse.Namespace, components: dict[str, Any]) -> int:
    from framework.prompts import PromptRegistry, PromptNotFoundError
    registry = PromptRegistry.get_instance()

    if args.list:
        prompts = registry.list_prompts()
        print(json.dumps({"total": len(prompts), "prompts": prompts}, indent=2))
    elif args.show:
        try:
            template = registry.get(args.show)
            print(json.dumps(template.to_dict(), indent=2))
        except PromptNotFoundError as e:
            print(json.dumps({"error": str(e)}, indent=2))
            return 1
    elif args.export:
        try:
            exported = registry.export_prompt(args.export)
            print(exported)
        except PromptNotFoundError as e:
            print(json.dumps({"error": str(e)}, indent=2))
            return 1
    elif args.export_all:
        count = registry.export_all(args.export_all)
        print(json.dumps({"exported": count, "directory": args.export_all}, indent=2))
    elif args.reload:
        count = registry.load_from_directory()
        print(json.dumps({"reloaded": count}, indent=2))
    elif args.metrics:
        metrics = registry.get_metrics()
        print(json.dumps(metrics, indent=2))
    else:
        print(json.dumps({"error": "No action specified. Use --list, --show, --export, --export-all, --reload, or --metrics"}, indent=2))
        return 1
    return 0


def cmd_discover(args: argparse.Namespace, components: dict[str, Any]) -> int:
    from framework.adapters.tech_router import TechAwareDiscoverer
    discoverer = TechAwareDiscoverer()

    if args.list:
        paths = discoverer.get_all_discovery_paths()
        print(json.dumps({"total_paths": len(paths), "paths": paths}, indent=2))
        return 0

    if args.risk:
        risk = discoverer.classify_technology_risk(args.technologies or [])
        print(json.dumps(risk, indent=2))
        return 0

    if args.technologies:
        tech_paths = discoverer.get_discovery_paths(args.technologies)
        prioritized = discoverer.prioritize_targets(
            f"https://{args.domain}" if args.domain else "https://target.com",
            args.technologies,
        )
        vectors = discoverer.get_attack_vector_summary(args.technologies)
        risk = discoverer.classify_technology_risk(args.technologies)
        print(json.dumps({
            "technologies_analyzed": args.technologies,
            "discovery_paths": tech_paths,
            "prioritized_targets": prioritized,
            "attack_vectors": vectors,
            "risk_assessment": risk,
        }, indent=2))
        return 0

    # Default: show discovery paths for all known technologies
    all_paths = discoverer.get_all_discovery_paths()
    print(json.dumps({"paths_count": len(all_paths), "paths": all_paths}, indent=2))
    return 0


def cmd_exploit(args: argparse.Namespace, components: dict[str, Any]) -> int:
    from framework.exploit import ExploitConfirmer
    confirmer = ExploitConfirmer(state_manager=components["sm"])

    if args.stats:
        stats = confirmer.get_statistics()
        print(json.dumps(stats, indent=2))
        return 0

    if args.pending:
        pending = confirmer.get_pending()
        print(json.dumps({"pending": len(pending), "results": [r.to_dict() for r in pending]}, indent=2))
        return 0

    if args.approve:
        result = confirmer.handle_approval_result(args.approve, approved=True)
        if result:
            print(json.dumps({"status": "approved", "result": result.to_dict()}, indent=2))
        else:
            print(json.dumps({"error": f"Hypothesis {args.approve} not found or not pending"}, indent=2))
            return 1
        return 0

    if args.reject:
        result = confirmer.handle_approval_result(args.reject, approved=False)
        if result:
            print(json.dumps({"status": "rejected", "result": result.to_dict()}, indent=2))
        else:
            print(json.dumps({"error": f"Hypothesis {args.reject} not found or not pending"}, indent=2))
            return 1
        return 0

    results = confirmer.get_all_results()
    print(json.dumps({"total": len(results), "results": [r.to_dict() for r in results]}, indent=2))
    return 0


def cmd_veto(args: argparse.Namespace, components: dict[str, Any]) -> int:
    from framework.veto.gate import VetoGate
    gate = VetoGate()
    if args.stats:
        stats = gate.get_stats()
        print(json.dumps(stats, indent=2))
        return 0
    if args.reset:
        gate.reset()
        print(json.dumps({"status": "reset"}))
        return 0
    stats = gate.get_stats()
    print(json.dumps(stats, indent=2))
    return 0


def cmd_benchmark_wrapper(args: argparse.Namespace, components: dict[str, Any]) -> int:
    import asyncio
    return asyncio.run(cmd_benchmark(args, components))

def cmd_auth(args: argparse.Namespace, components: dict[str, Any]) -> int:
    sm = components["sm"]
    from framework.auth.vault import SessionVault
    vault = SessionVault(state_manager=sm)
    vault.load_persisted()

    if args.auth_command == "import":
        if args.provider == "cdp":
            import asyncio
            from framework.auth.providers.cdp import CDPSessionProvider, save_snapshot
            provider = CDPSessionProvider()
            async def do_import():
                profile = await provider.extract(domain=args.domain or None, profile_id=args.profile_id)
                vault.add(profile)
                await save_snapshot(profile)
                print(f"Imported CDP profile '{args.profile_id}': {len(profile.cookies)} cookies, "
                      f"{len(profile.local_storage)} ls keys, valid={profile.is_valid}")
            asyncio.run(do_import())
        else:
            from framework.auth.providers.chromium import ChromiumSessionProvider
            provider = ChromiumSessionProvider()
            try:
                profile = provider.extract(args.domain, profile_id=args.profile_id)
                vault.add(profile)
                print(f"Imported profile '{args.profile_id}' for {args.domain}: {len(profile.cookies)} cookies, valid={profile.is_valid}")
            except FileNotFoundError as e:
                print(f"Error: {e}")
                return 1

    elif args.auth_command == "list":
        profiles = vault.list_profiles()
        if not profiles:
            print("No saved profiles.")
            return 0
        active_id = vault._active_profile_id
        for p in profiles:
            marker = "→" if p.profile_id == active_id else " "
            valid_tag = "VALID" if p.is_valid else "EXPIRED"
            print(f" {marker} {p.profile_id:20s} {p.domain:30s} role={p.role:8s} "
                  f"cookies={len(p.cookies):3d} {valid_tag}")

    elif args.auth_command == "switch":
        if vault.set_active_profile(args.profile_id):
            print(f"Active profile set to '{args.profile_id}'")
        else:
            print(f"Profile '{args.profile_id}' not found")
            return 1

    elif args.auth_command == "validate":
        pid = args.profile_id or vault._active_profile_id
        profile = vault.get(pid)
        if not profile:
            print(f"Profile '{pid}' not found")
            return 1
        import asyncio
        from framework.auth.providers.cdp import CDPSessionProvider
        check_url = args.url or f"https://{profile.domain}/"
        valid = asyncio.run(CDPSessionProvider.validate_session(profile, check_url))
        profile.is_valid = valid
        profile.last_validated = datetime.now(timezone.utc).isoformat()
        vault.add(profile)
        print(f"Profile '{pid}' validated: {'VALID' if valid else 'INVALID'} (checked: {check_url})")

    elif args.auth_command == "refresh":
        pid = args.profile_id or vault._active_profile_id
        profile = vault.get(pid)
        if not profile:
            print(f"Profile '{pid}' not found")
            return 1
        import asyncio
        from framework.auth.providers.cdp import CDPSessionProvider, save_snapshot
        provider = CDPSessionProvider(host=args.host, port=args.port)
        async def do_refresh():
            fresh = await provider.extract(domain=profile.domain, profile_id=pid)
            vault.add(fresh)
            await save_snapshot(fresh)
            print(f"Refreshed profile '{pid}': {len(fresh.cookies)} cookies, valid={fresh.is_valid}")
        asyncio.run(do_refresh())

    return 0


def cmd_record(args: argparse.Namespace, components: dict[str, Any]) -> int:
    import asyncio

    from framework.session_recorder import SessionRecorder

    recorder = SessionRecorder(host=args.host, port=args.port)

    async def run():
        await recorder.start(profile_id=args.profile_id, domain=args.domain)
        print(f"Recording started for '{args.profile_id}' on {args.domain}...")

        duration = args.duration if args.duration > 0 else None

        async def listen_loop():
            captured = await recorder.listen(timeout=duration)
            return captured

        if duration:
            print(f"Recording for {duration}s...")
            captured = await listen_loop()
            print(f"Recording finished: {captured} events captured")
        else:
            print("Recording... Press Ctrl+C to stop")
            try:
                captured = await listen_loop()
                print(f"Recording finished: {captured} events captured")
            except asyncio.CancelledError:
                pass

        recorder.stop()
        save_path = await recorder.save()
        print(f"Recording saved: {save_path}")
        print(f"  Exchanges: {len(recorder.recordings)}")
        print(f"  GraphQL: {len(recorder._get_graphql_queries())} unique")
        print(f"  Object IDs: {len(recorder._get_all_object_ids())} unique")

        # Also update session vault with fresh cookies
        from framework.auth.vault import SessionVault
        vault = SessionVault(state_manager=components["sm"])
        vault.load_persisted()
        from framework.auth.providers.cdp import CDPSessionProvider, save_snapshot
        provider = CDPSessionProvider()
        profile = await provider.extract(domain=args.domain, profile_id=args.profile_id)
        vault.add(profile)
        await save_snapshot(profile)
        print(f"Session re-imported: {len(profile.cookies)} cookies, valid={profile.is_valid}")

        return 0

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        print("\nRecording stopped by user")
        return 0
    return 0


COMMAND_MAP = {
    "scan": cmd_scan,
    "resume": cmd_resume,
    "recover": cmd_recover,
    "status": cmd_status,
    "checkpoint": cmd_checkpoint,
    "metrics": cmd_metrics,
    "graph": cmd_graph,
    "hypothesis": cmd_hypothesis,
    "report": cmd_report,
    "validate": cmd_validate,
    "doctor": cmd_doctor,
    "health": cmd_health_wrapper,
    "benchmark": cmd_benchmark_wrapper,
    "providers": cmd_providers_wrapper,
    "capabilities": cmd_capabilities,
    "adapters": cmd_adapters,
    "runtime": cmd_runtime,
    "prompts": cmd_prompts,
    "target": cmd_target_dispatch,
    "discover": cmd_discover,
    "exploit": cmd_exploit,
    "veto": cmd_veto,
    "auth": cmd_auth,
    "record": cmd_record,
}




def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    parser = create_parser()
    args = parser.parse_args(argv)
    _setup_logging(args.debug if hasattr(args, "debug") else False)


    if args.command is None:
        parser.print_help()
        return 0

    components = _load_components()
    
    # Inject EventBus into TargetManager for notifications
    from framework.events.bus import EventBus
    components["tm"].event_bus = EventBus.get_instance()
    
    handler = COMMAND_MAP.get(args.command)
    if handler:
        return handler(args, components)
    available = ", ".join(sorted(COMMAND_MAP))
    print(
        f"Unknown command '{args.command}'. Run --help to see available commands: {available}",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
