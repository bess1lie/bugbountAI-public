from __future__ import annotations

import logging
from typing import Dict, Optional

from framework.state_manager.manager import StateManager, Role
from framework.state_manager.models import utcnow
from framework.target_manager.models import Target, TargetState
from framework.events.bus import EventBus
from framework.events.models import RuntimeEvent, EventType

logger = logging.getLogger(__name__)


class TargetManagerError(Exception):
    pass


class TargetManager:
    STATE_FILE = "targets.json"

    def __init__(self, state_manager: StateManager, event_bus: Optional[EventBus] = None):
        self.state = state_manager
        self.event_bus = event_bus

    # ── Single Source of Truth: targets.json ──

    def get_all_targets(self) -> Dict[str, Target]:
        try:
            data = self.state.read(self.STATE_FILE)
            if not data:
                return {}
            targets_dict = data.get("targets", {})
            return {tid: Target.from_dict(tdata) for tid, tdata in targets_dict.items()}
        except Exception:
            return {}

    def _save_all_targets(self, targets: Dict[str, Target], reason: str = "", role: Role = Role.PLANNER) -> None:
        targets_dict = {tid: target.to_dict() for tid, target in targets.items()}
        self.state.write(self.STATE_FILE, {"targets": targets_dict}, role, reason=reason)

    def get_target(self, target_id: str) -> Optional[Target]:
        targets = self.get_all_targets()
        return targets.get(target_id)

    @property
    def current_target(self) -> Optional[Target]:
        """Return the currently scanning target, or None."""
        targets = self.get_all_targets()
        for t in targets.values():
            if t.status == TargetState.SCANNING:
                return t
        return None

    # ── Mutations ──

    def add_target(self, target: Target, reason: str = "") -> None:
        targets = self.get_all_targets()
        if target.target_id in targets:
            raise TargetManagerError(f"Target {target.target_id} already exists")
        targets[target.target_id] = target
        self._save_all_targets(targets, reason=f"Added: {reason}")
        logger.info("[TargetManager] Target added: %s", target.target_id)

        if self.event_bus:
            event = RuntimeEvent(
                event_type=EventType.TARGET_DISCOVERED,
                payload={
                    "domain": target.domain,
                    "source": target.metadata.discovery_source,
                    "timestamp": target.created_at,
                },
                target_id=target.target_id
            )
            import asyncio
            asyncio.create_task(self.event_bus.publish(event))

    def enqueue_target(self, target: Target, reason: str = "") -> None:
        targets = self.get_all_targets()
        target.status = TargetState.QUEUED
        target.updated_at = utcnow()
        targets[target.target_id] = target
        self._save_all_targets(targets, reason=f"Enqueued: {reason}")
        logger.info("[TargetManager] Enqueued target %s: %s", target.target_id, target.domain)

    def enqueue_by_id(self, target_id: str, reason: str = "") -> None:
        target = self.get_target(target_id)
        if not target:
            raise TargetManagerError(f"Target {target_id} not found")
        self.enqueue_target(target, reason)

    def mark_scanning(self, target_id: str, reason: str = "") -> None:
        """Single owner of NEW/QUEUED → SCANNING transition."""
        targets = self.get_all_targets()
        if target_id in targets:
            target = targets[target_id]
            target.status = TargetState.SCANNING
            target.updated_at = utcnow()
            self._save_all_targets(targets, reason=f"Scanning: {reason}")
            logger.info("[TargetManager] Target %s marked as SCANNING", target_id)
        else:
            raise TargetManagerError(f"Target {target_id} not found")

    def pause_target(self, target_id: str, reason: str = "") -> None:
        targets = self.get_all_targets()
        if target_id in targets:
            targets[target_id].status = TargetState.PAUSED
            targets[target_id].updated_at = utcnow()
            self._save_all_targets(targets, reason=f"Paused: {reason}")
        else:
            raise TargetManagerError(f"Target {target_id} not found")

    def resume_target(self, target_id: str, reason: str = "") -> None:
        targets = self.get_all_targets()
        if target_id in targets:
            targets[target_id].status = TargetState.QUEUED
            targets[target_id].updated_at = utcnow()
            self._save_all_targets(targets, reason=f"Resumed: {reason}")
        else:
            raise TargetManagerError(f"Target {target_id} not found")

    def cancel_target(self, target_id: str, reason: str = "") -> None:
        targets = self.get_all_targets()
        if target_id in targets:
            targets[target_id].status = TargetState.SKIPPED
            targets[target_id].updated_at = utcnow()
            self._save_all_targets(targets, reason=f"Cancelled: {reason}")
        else:
            raise TargetManagerError(f"Target {target_id} not found")

    def retry_target(self, target_id: str, reason: str = "") -> None:
        targets = self.get_all_targets()
        if target_id in targets:
            target = targets[target_id]
            target.retry_counter += 1
            target.status = TargetState.QUEUED
            target.updated_at = utcnow()
            self._save_all_targets(targets, reason=f"Retried: {reason}")
        else:
            raise TargetManagerError(f"Target {target_id} not found")

    def complete_target(self, target_id: str, reason: str = "") -> None:
        targets = self.get_all_targets()
        if target_id in targets:
            target = targets[target_id]
            if target.status == TargetState.COMPLETED:
                return  # Idempotent
            target.status = TargetState.COMPLETED
            target.updated_at = utcnow()
            self._save_all_targets(targets, reason=f"Completed: {reason}")
        else:
            raise TargetManagerError(f"Target {target_id} not found")

    def update_target(self, target: Target, reason: str = "") -> None:
        targets = self.get_all_targets()
        targets[target.target_id] = target
        self._save_all_targets(targets, reason=reason)

    def handle_failure(self, target: Target, error: str, reason: str = "Adapter failure") -> None:
        targets = self.get_all_targets()
        target.failure_history.append({
            "timestamp": utcnow(),
            "error": error,
            "reason": reason
        })
        target.retry_counter += 1
        target.updated_at = utcnow()

        if target.retry_counter < 3:
            target.status = TargetState.QUEUED
        else:
            target.status = TargetState.FAILED

        targets[target.target_id] = target
        self._save_all_targets(targets, reason=f"Failure handled: {reason}")

    def update_target_score(self, target_id: str, score_delta: float, reason: str = "") -> None:
        targets = self.get_all_targets()
        if target_id in targets:
            target = targets[target_id]
            target.risk_score += score_delta
            target.updated_at = utcnow()
            targets[target_id] = target
            self._save_all_targets(targets, reason=f"Score update: {reason}")
        else:
            raise TargetManagerError(f"Target {target_id} not found")

    # ── Recovery ──

    def recover_scanning_targets(self) -> int:
        """After restart, transition all SCANNING targets back to QUEUED.
        Returns the number of targets recovered."""
        targets = self.get_all_targets()
        recovered = 0
        for t in targets.values():
            if t.status == TargetState.SCANNING:
                t.status = TargetState.QUEUED
                t.updated_at = utcnow()
                recovered += 1
        if recovered:
            self._save_all_targets(targets, reason=f"Recovery: {recovered} SCANNING → QUEUED")
            logger.info("[TargetManager] Recovery: moved %d SCANNING targets to QUEUED", recovered)
        return recovered

    # ── Invariants ──

    def check_invariants(self) -> list[str]:
        violations: list[str] = []
        targets = self.get_all_targets()

        scanning_count = sum(1 for t in targets.values() if t.status == TargetState.SCANNING)
        if scanning_count > 1:
            violations.append(f"Invariant: {scanning_count} SCANNING targets (max 1)")

        seen_domains: dict[str, str] = {}
        for tid, t in targets.items():
            lower = t.domain.lower()
            if lower in seen_domains:
                violations.append(f"Invariant: duplicate domain '{t.domain}' across targets {seen_domains[lower]} and {tid}")
            seen_domains[lower] = tid

            if t.status == TargetState.COMPLETED and t.retry_counter > 0:
                violations.append(f"Invariant: COMPLETED target {tid} has retry_counter={t.retry_counter}")

        return violations
