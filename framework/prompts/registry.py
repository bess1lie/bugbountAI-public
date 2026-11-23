from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

from framework.prompts.audit import PromptAudit
from framework.prompts.cache import PromptCache
from framework.prompts.loader import PromptLoader
from framework.prompts.metrics import PromptMetrics
from framework.prompts.models import (
    PromptCategory,
    PromptRenderResult,
    PromptStatus,
    PromptTemplate,
)
from framework.prompts.validator import PromptValidator, PromptValidationError
from framework.paths import get_config_dir

logger = logging.getLogger(__name__)


class PromptNotFoundError(Exception):
    pass


class PromptRegistryError(Exception):
    pass


class PromptRegistry:
    _instance: PromptRegistry | None = None

    def __init__(
        self,
        prompts_dir: str | Path | None = None,
        cache_size: int = 1000,
        cache_ttl: float = 3600.0,
    ):
        self._templates: dict[str, PromptTemplate] = {}
        self._versions: dict[str, list[str]] = {}
        self._active_versions: dict[str, str] = {}

        self._loader = PromptLoader(prompts_dir)
        PromptCache(max_size=cache_size, ttl_seconds=cache_ttl)
        self._cache = PromptCache.get_instance()
        self._validator = PromptValidator()
        self._metrics = PromptMetrics.get_instance()
        self._audit = PromptAudit.get_instance()

        if PromptRegistry._instance is None:
            PromptRegistry._instance = self

    @classmethod
    def get_instance(cls) -> PromptRegistry:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        cls._instance = None

    def register(self, template: PromptTemplate, overwrite: bool = False) -> None:
        self._validator.validate_or_raise(template)

        prompt_id = template.prompt_id
        name = template.name

        if prompt_id in self._templates and not overwrite:
            raise PromptRegistryError(
                f"Prompt '{prompt_id}' already registered. "
                "Use overwrite=True to replace it."
            )

        if name in self._active_versions and not overwrite:
            existing_version = self._active_versions[name]
            if existing_version != template.version:
                raise PromptRegistryError(
                    f"Prompt '{name}' already has active version '{existing_version}'. "
                    "Use overwrite=True or register with a new version."
                )

        self._templates[prompt_id] = template

        if name not in self._versions:
            self._versions[name] = []
        if template.version not in self._versions[name]:
            self._versions[name].append(template.version)

        if name not in self._active_versions or overwrite:
            self._active_versions[name] = template.version

        self._audit.log_register(
            prompt_id,
            actor="registry",
            version=template.version,
            category=template.category.value,
            overwrite=overwrite,
        )

        logger.info("Registered prompt %s (category=%s)", prompt_id, template.category.value)

    def deregister(self, prompt_id: str) -> None:
        if prompt_id not in self._templates:
            raise PromptNotFoundError(f"Prompt not found: {prompt_id}")

        template = self._templates[prompt_id]
        name = template.name

        del self._templates[prompt_id]

        if name in self._versions:
            self._versions[name] = [
                v for v in self._versions[name] if v != template.version
            ]
            if not self._versions[name]:
                del self._versions[name]
                self._active_versions.pop(name, None)
            elif self._active_versions.get(name) == template.version:
                self._active_versions[name] = self._versions[name][-1]

        self._cache.invalidate(prompt_id)
        self._audit.log_deregister(prompt_id, actor="registry")
        logger.info("Deregistered prompt %s", prompt_id)

    def deprecate(self, prompt_id: str) -> None:
        if prompt_id not in self._templates:
            raise PromptNotFoundError(f"Prompt not found: {prompt_id}")

        template = self._templates[prompt_id]
        template.status = PromptStatus.DEPRECATED
        self._audit.log_deprecate(prompt_id, actor="registry")
        logger.info("Deprecated prompt %s", prompt_id)

    def get(self, prompt_id: str) -> PromptTemplate:
        if prompt_id in self._templates:
            return self._templates[prompt_id]

        name, version = self._parse_prompt_id(prompt_id)
        if name in self._active_versions:
            active_version = self._active_versions[name]
            active_id = f"{name}:{active_version}"
            if active_id in self._templates:
                return self._templates[active_id]

        raise PromptNotFoundError(f"Prompt not found: {prompt_id}")

    def get_active(self, name: str) -> PromptTemplate:
        if name not in self._active_versions:
            raise PromptNotFoundError(f"No active version for prompt: {name}")
        version = self._active_versions[name]
        return self.get(f"{name}:{version}")

    def list_prompts(self, category: PromptCategory | None = None) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for prompt_id, template in self._templates.items():
            if category is not None and template.category != category:
                continue
            results.append({
                "prompt_id": prompt_id,
                "name": template.name,
                "version": template.version,
                "category": template.category.value,
                "status": template.status.value,
                "description": template.description,
                "is_active": self._active_versions.get(template.name) == template.version,
                "hash": template.content_hash,
            })
        return results

    def list_versions(self, name: str) -> list[str]:
        return list(self._versions.get(name, []))

    def render(
        self,
        prompt_id: str,
        variables: dict[str, Any] | None = None,
        use_cache: bool = True,
    ) -> PromptRenderResult:
        start_time = time.monotonic()
        variables = variables or {}

        try:
            template = self.get(prompt_id)
        except PromptNotFoundError:
            elapsed = (time.monotonic() - start_time) * 1000
            self._metrics.record_render(prompt_id, elapsed, success=False)
            raise

        if template.status == PromptStatus.DISABLED:
            elapsed = (time.monotonic() - start_time) * 1000
            self._metrics.record_render(prompt_id, elapsed, success=False)
            raise PromptRegistryError(f"Prompt is disabled: {prompt_id}")

        if use_cache:
            cached = self._cache.get(prompt_id, variables)
            if cached is not None:
                elapsed = (time.monotonic() - start_time) * 1000
                self._metrics.record_render(
                    prompt_id, elapsed, success=True, cached=True,
                    variables_count=len(variables),
                    output_length=len(cached.rendered_prompt),
                )
                self._audit.log_render(prompt_id, actor="registry", cached=True)
                return cached

        self._validator.validate_render_or_raise(template, variables)

        resolved = template.resolve_extends(self._templates)
        rendered_prompt, rendered_system = resolved.render(**variables)

        elapsed = (time.monotonic() - start_time) * 1000

        result = PromptRenderResult(
            prompt_id=template.prompt_id,
            rendered_prompt=rendered_prompt,
            rendered_system=rendered_system,
            variables_used=variables,
            content_hash=template.content_hash,
            cached=False,
            render_time_ms=round(elapsed, 4),
        )

        if use_cache:
            self._cache.put(prompt_id, variables, result)

        self._metrics.record_render(
            prompt_id, elapsed, success=True, cached=False,
            variables_count=len(variables),
            output_length=len(rendered_prompt),
        )
        self._audit.log_render(prompt_id, actor="registry", cached=False)

        return result

    def load_from_directory(self, directory: str | Path | None = None) -> int:
        templates = self._loader.load_from_directory(directory)
        loaded = 0
        for template in templates:
            try:
                self.register(template, overwrite=True)
                loaded += 1
            except (PromptRegistryError, PromptValidationError) as e:
                logger.warning("Failed to register prompt from directory: %s", e)
        logger.info("Loaded %d prompts from directory", loaded)
        return loaded

    def export_prompt(self, prompt_id: str, file_path: str | Path | None = None) -> str:
        template = self.get(prompt_id)
        if file_path:
            self._loader.save_to_file(template, file_path)
            self._audit.log_export(prompt_id, actor="registry", path=str(file_path))
        return json.dumps(template.to_dict(), indent=2, ensure_ascii=False)

    def export_all(self, directory: str | Path | None = None) -> int:
        target_dir = Path(directory) if directory else get_config_dir() / "prompts"
        target_dir.mkdir(parents=True, exist_ok=True)
        count = 0
        for prompt_id, template in self._templates.items():
            try:
                self._loader.save_to_file(template, target_dir / f"{template.name}.json")
                count += 1
            except OSError as e:
                logger.warning("Failed to export prompt %s: %s", prompt_id, e)
        self._audit.log_export("ALL", actor="registry", count=count, directory=str(target_dir))
        return count

    def clear_cache(self, prompt_id: str | None = None) -> None:
        if prompt_id:
            self._cache.invalidate(prompt_id)
            self._audit.log_cache_clear(prompt_id, actor="registry")
        else:
            self._cache.clear()
            self._audit.log_cache_clear("ALL", actor="registry")

    def get_metrics(self) -> dict[str, Any]:
        return {
            "registry": {
                "total_prompts": len(self._templates),
                "unique_names": len(self._versions),
            },
            "cache": self._cache.stats(),
            "metrics": self._metrics.summary(),
            "audit": self._audit.summary(),
        }

    def health(self) -> dict[str, Any]:
        return {
            "healthy": True,
            "total_prompts": len(self._templates),
            "active_prompts": len(self._active_versions),
            "cache_stats": self._cache.stats(),
        }

    def _log_observability(self, action: str, **details: Any) -> None:
        try:
            from framework.observability.correlation import get_logger
            olog = get_logger("prompts")
            olog.info("PromptRegistry " + action, prompt_data=details)
        except Exception:
            pass

    def initialize(self, prompts_dir: str | Path | None = None) -> int:
        count = self.load_from_directory(prompts_dir)
        logger.info("PromptRegistry initialized with %d prompts", count)
        self._audit.log("INIT", "ALL", actor="system", count=count, prompts_dir=str(prompts_dir or ""))
        self._log_observability("initialize", count=count, prompts_dir=str(prompts_dir or ""))
        return count

    def recover(self) -> int:
        self._cache.clear()
        self._metrics.clear()
        count = self.load_from_directory()
        logger.info("PromptRegistry recovered: reloaded %d prompts", count)
        self._audit.log("RECOVER", "ALL", actor="recovery", count=count)
        self._log_observability("recover", count=count)
        return count

    def to_state_snapshot(self) -> dict[str, Any]:
        return {
            "prompts_count": len(self._templates),
            "names": list(self._versions.keys()),
            "active_versions": dict(self._active_versions),
            "cache_stats": self._cache.stats(),
        }

    def load_from_state(self, snapshot: dict[str, Any]) -> None:
        if snapshot.get("active_versions"):
            self._active_versions.update(snapshot["active_versions"])
        logger.info("PromptRegistry state restored with %d names", len(snapshot.get("names", [])))

    def persist_to_state_manager(self, state_manager: Any) -> None:
        try:
            from framework.state_manager.models import Role
            snapshot = self.to_state_snapshot()
            data = state_manager.read("current_state.json")
            data.setdefault("prompt_registry", {}).update(snapshot)
            state_manager.write("current_state.json", data, Role.RECOVERY,
                                reason="PromptRegistry version snapshot")
        except Exception as e:
            logger.warning("Failed to persist prompt registry state: %s", e)

    @staticmethod
    def _parse_prompt_id(prompt_id: str) -> tuple[str, str]:
        if ":" in prompt_id:
            parts = prompt_id.split(":", 1)
            return parts[0], parts[1]
        return prompt_id, ""
