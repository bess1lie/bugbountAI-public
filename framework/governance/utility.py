from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List

from framework.state_manager.manager import StateManager, Role

logger = logging.getLogger(__name__)


@dataclass
class TechniqueUsageStats:
    """Track usage statistics for techniques."""
    total_calls: int = 0
    limited_calls: int = 0
    rate_limited_calls: int = 0
    today_calls: int = 0
    last_call_at: str | None = None


class TechniqueUsageTracker:
    """
    Tracks usage of techniques with rate limiting and quotas.
    
    Usage:
        tracker = TechniqueUsageTracker(state_manager, "tech_usage", ["shared"], "Tracker for subdomain discovery")
        tracker.record("subfinder", "www.example.com", 0.5, "domain", {"target": "example.com"})
        can_use = tracker.can_use("subfinder", "www.example.com")
    """

    def __init__(
        self,
        state_manager: StateManager,
        filename: str,
        roles: List[str] | None = None,
        description: str = "",
    ):
        self._state_manager = state_manager
        self._filename = filename
        self._roles = roles or []
        self._description = description
        self._cache: Dict[str, TechniqueUsageStats] = {}
        self._load_stats()

    def _load_stats(self) -> None:
        """Load technique usage statistics from state manager."""
        try:
            data = self._state_manager.read(self._filename)
            stats_data = data.get("stats", {})
            for tech, stats_dict in stats_data.items():
                self._cache[tech] = TechniqueUsageStats(
                    total_calls=stats_dict.get("total_calls", 0),
                    limited_calls=stats_dict.get("limited_calls", 0),
                    rate_limited_calls=stats_dict.get("rate_limited_calls", 0),
                    today_calls=stats_dict.get("today_calls", 0),
                    last_call_at=stats_dict.get("last_call_at"),
                )
        except Exception as e:
            logger.debug(f"Failed to load technique usage stats: {e}")
            self._cache.clear()

    def _save_stats(self) -> None:
        """Save technique usage statistics to state manager."""
        try:
            stats_data = {}
            for tech, stats in self._cache.items():
                stats_data[tech] = {
                    "total_calls": stats.total_calls,
                    "limited_calls": stats.limited_calls,
                    "rate_limited_calls": stats.rate_limited_calls,
                    "today_calls": stats.today_calls,
                    "last_call_at": stats.last_call_at,
                }
            self._state_manager.write(
                self._filename,
                {"stats": stats_data},
                Role.PLANNER,
                reason=f"Technique usage tracker: {len(self._cache)} techniques",
            )
        except Exception as e:
            logger.error(f"Failed to save technique usage stats: {e}")

    def record(
        self,
        technique: str,
        target: str,
        confidence: float,
        technique_class: str,
        metadata: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        """
        Record technique usage and return usage info.

        Args:
            technique: The technique name
            target: The target being scanned
            confidence: Confidence of the technique result
            technique_class: Class of the technique
            metadata: Additional metadata

        Returns:
            Dict with usage information including can_use
        """
        now = datetime.now(timezone.utc).isoformat()
        
        if technique not in self._cache:
            self._cache[technique] = TechniqueUsageStats()
        
        stats = self._cache[technique]
        
        # Daily reset at midnight
        today = now.split("T")[0]
        if stats.last_call_at:
            last_date = stats.last_call_at.split("T")[0]
            if last_date != today:
                stats.today_calls = 0
        
        stats.total_calls += 1
        stats.last_call_at = now
        
        result = {
            "can_use": self.can_use(
                technique, target, confidence, technique_class, metadata, stats
            ),
            "total_calls": stats.total_calls,
            "limited_calls": stats.limited_calls,
            "rate_limited_calls": stats.rate_limited_calls,
            "today_calls": stats.today_calls,
            "last_call_at": stats.last_call_at,
        }
        
        self._save_stats()
        return result

    def can_use(
        self,
        technique: str,
        target: str,
        confidence: float,
        technique_class: str,
        metadata: Dict[str, Any] | None = None,
        stats: TechniqueUsageStats | None = None,
    ) -> Dict[str, Any]:
        """
        Check if technique can be used based on rules.

        Args:
            technique: The technique name
            target: The target being scanned
            confidence: Confidence of the technique result
            technique_class: Class of the technique
            metadata: Additional metadata
            stats: Pre-loaded stats for efficiency (optional)

        Returns:
            Dict with usage decision and reasons
        """
        if stats is None:
            stats = self._cache.get(technique)
            if stats is None:
                stats = TechniqueUsageStats()
        
        decision: dict[str, Any] = {
            "allowed": True,
            "reasons": [],
            "limited": False,
            "rate_limited": False,
        }

        # Load technique configuration
        try:
            data = self._state_manager.read("techniques_config.json")
            tech_config = data.get("techniques", {}).get(technique, {})
        except Exception:
            tech_config = {}

        # Check if technique is configured
        if not tech_config:
            decision["allowed"] = False
            decision["reasons"].append(f"Technique '{technique}' not configured")
            return decision

        # Check technique class restrictions (normalized field name)
        class_restrictions = tech_config.get("class_restrictions", tech_config.get("class_restriction", {}))
        if class_restrictions:
            min_conf = class_restrictions.get("min_confidence", 0.0)
            if confidence < min_conf:
                decision["allowed"] = False
                decision["reasons"].append(
                    f"Confidence {confidence} below minimum {min_conf}"
                )

        # Check hard limits
        hard_limits = tech_config.get("hard_limits", {})
        daily_limit = hard_limits.get("daily_calls", 999)
        if stats.today_calls >= daily_limit:
            decision["limited"] = True
            decision["reasons"].append(
                f"Daily limit reached: {stats.today_calls}/{daily_limit}"
            )
            if hard_limits.get("allow_after_exhaustion", False):
                decision["allowed"] = True
                decision["reasons"].append("Allowed after daily limit exhausted")
            else:
                decision["allowed"] = False

        # Check rate limits
        rate_limit = hard_limits.get("rate_limit_per_second", 1.0)
        if rate_limit > 0:
            # Simple rate limiting - just track if we've been called too frequently
            # In a real system, you'd want more sophisticated rate limiting
            if getattr(stats, "last_call_at", None):
                    if stats.last_call_at:
                        last_dt = datetime.fromisoformat(stats.last_call_at)
                        elapsed = (datetime.now(timezone.utc) - last_dt).total_seconds()
                        if elapsed < (1.0 / rate_limit):
                            decision["rate_limited"] = True
                            decision["reasons"].append(
                                f"Rate limit: {rate_limit} calls/sec (last call {elapsed:.1f}s ago)"
                            )
                            if not hard_limits.get("allow_if_rate_limited", False):
                                decision["allowed"] = False

        # Technique-specific restrictions
        restrictions = tech_config.get("restrictions", {})
        if restrictions:
            # Example: certain targets cannot be scanned
            forbidden_targets = restrictions.get("forbidden_targets", [])
            if target in forbidden_targets:
                decision["allowed"] = False
                decision["reasons"].append(f"Target '{target}' is forbidden")

        # If limited but allowed after exhaustion, update limited count
        if decision["limited"] and hard_limits.get("allow_after_exductory", False):
            stats.limited_calls += 1

        # Record rate limited attempts
        if decision["rate_limited"]:
            stats.rate_limited_calls += 1

        return decision

    def get_stats(self, technique: str | None = None) -> Dict[str, Any]:
        """Get usage statistics for a technique or all techniques."""
        if technique:
            stats = self._cache.get(technique)
            if stats:
                return {
                    "technique": technique,
                    "total_calls": stats.total_calls,
                    "limited_calls": stats.limited_calls,
                    "rate_limited_calls": stats.rate_limited_calls,
                    "today_calls": stats.today_calls,
                    "last_call_at": stats.last_call_at,
                }
            return {"error": f"Technique '{technique}' not found"}
        else:
            return {
                "techniques": {
                    name: {
                        "total_calls": stats.total_calls,
                        "limited_calls": stats.limited_calls,
                        "rate_limited_calls": stats.rate_limited_calls,
                        "today_calls": stats.today_calls,
                        "last_call_at": stats.last_call_at,
                    }
                    for name, stats in self._cache.items()
                }
            }

    def reset_technique_stats(self, technique: str) -> bool:
        """
        Reset statistics for a specific technique.

        Args:
            technique: The technique to reset

        Returns:
            True if reset was successful, False otherwise
        """
        if technique in self._cache:
            self._cache[technique] = TechniqueUsageStats()
            self._save_stats()
            return True
        return False
