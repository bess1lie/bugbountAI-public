from __future__ import annotations

import logging
import time
from typing import Any, Callable

from framework.capabilities.models import (
    CapabilityCategory,
    CapabilityManifest,
    CapabilityResult,
    CapabilityStatus,
)

logger = logging.getLogger(__name__)


class Capability:
    def __init__(self, manifest: CapabilityManifest, handler: Callable[[dict[str, Any]], dict[str, Any]]):
        self.manifest = manifest
        self._handler = handler
        self._status = CapabilityStatus.AVAILABLE
        self._execution_count = 0
        self._error_count = 0
        self._total_execution_time = 0.0

    def execute(self, input_data: dict[str, Any]) -> CapabilityResult:
        if self._status != CapabilityStatus.AVAILABLE:
            return CapabilityResult(
                capability_id=self.manifest.capability_id,
                success=False,
                error=f"Capability is {self._status.value}",
            )

        start_time = time.monotonic()
        try:
            output = self._handler(input_data)
            execution_time = (time.monotonic() - start_time) * 1000

            self._execution_count += 1
            self._total_execution_time += execution_time

            return CapabilityResult(
                capability_id=self.manifest.capability_id,
                success=True,
                output=output,
                execution_time_ms=execution_time,
            )
        except Exception as e:
            execution_time = (time.monotonic() - start_time) * 1000
            self._execution_count += 1
            self._error_count += 1
            self._total_execution_time += execution_time

            logger.error("Capability %s failed: %s", self.manifest.capability_id, e)

            return CapabilityResult(
                capability_id=self.manifest.capability_id,
                success=False,
                error=str(e),
                execution_time_ms=execution_time,
            )

    @property
    def status(self) -> CapabilityStatus:
        return self._status

    def disable(self) -> None:
        self._status = CapabilityStatus.DISABLED

    def enable(self) -> None:
        self._status = CapabilityStatus.AVAILABLE

    def get_statistics(self) -> dict[str, Any]:
        avg_time = (
            self._total_execution_time / self._execution_count
            if self._execution_count > 0
            else 0.0
        )
        return {
            "capability_id": self.manifest.capability_id,
            "status": self._status.value,
            "execution_count": self._execution_count,
            "error_count": self._error_count,
            "avg_execution_time_ms": round(avg_time, 2),
        }


class CapabilityRegistry:
    _instance: CapabilityRegistry | None = None

    def __init__(self):
        self._capabilities: dict[str, Capability] = {}
        if CapabilityRegistry._instance is None:
            CapabilityRegistry._instance = self

    @classmethod
    def get_instance(cls) -> CapabilityRegistry:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        cls._instance = None

    def register(self, manifest: CapabilityManifest, handler: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        capability = Capability(manifest, handler)
        self._capabilities[manifest.capability_id] = capability
        logger.info("Registered capability: %s", manifest.capability_id)

    def unregister(self, capability_id: str) -> None:
        if capability_id in self._capabilities:
            del self._capabilities[capability_id]
            logger.info("Unregistered capability: %s", capability_id)

    def get(self, capability_id: str) -> Capability | None:
        return self._capabilities.get(capability_id)

    def execute(self, capability_id: str, input_data: dict[str, Any]) -> CapabilityResult:
        capability = self.get(capability_id)
        if not capability:
            return CapabilityResult(
                capability_id=capability_id,
                success=False,
                error=f"Capability not found: {capability_id}",
            )
        return capability.execute(input_data)

    def list_capabilities(self, category: CapabilityCategory | None = None) -> list[CapabilityManifest]:
        manifests = [cap.manifest for cap in self._capabilities.values()]
        if category:
            manifests = [m for m in manifests if m.category == category]
        return manifests

    def get_statistics(self) -> dict[str, Any]:
        return {
            "total_capabilities": len(self._capabilities),
            "available": sum(1 for cap in self._capabilities.values() if cap.status == CapabilityStatus.AVAILABLE),
            "disabled": sum(1 for cap in self._capabilities.values() if cap.status == CapabilityStatus.DISABLED),
            "by_category": self._count_by_category(),
            "capability_stats": [cap.get_statistics() for cap in self._capabilities.values()],
        }

    def _count_by_category(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for cap in self._capabilities.values():
            category = cap.manifest.category.value
            counts[category] = counts.get(category, 0) + 1
        return counts
