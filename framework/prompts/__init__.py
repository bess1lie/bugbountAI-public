from framework.prompts.models import (
    PromptAuditEntry,
    PromptCategory,
    PromptRenderResult,
    PromptStatus,
    PromptTemplate,
    PromptVariable,
)
from framework.prompts.registry import (
    PromptNotFoundError,
    PromptRegistry,
    PromptRegistryError,
)
from framework.prompts.cache import PromptCache
from framework.prompts.validator import PromptValidator, PromptValidationError
from framework.prompts.metrics import PromptMetrics
from framework.prompts.audit import PromptAudit
from framework.prompts.loader import PromptLoader, PromptLoadError


def get_prompt_registry() -> PromptRegistry:
    return PromptRegistry.get_instance()


def render_prompt(
    prompt_id: str,
    variables: dict | None = None,
    use_cache: bool = True,
) -> PromptRenderResult:
    registry = PromptRegistry.get_instance()
    return registry.render(prompt_id, variables, use_cache)


def register_prompt(template: PromptTemplate, overwrite: bool = False) -> None:
    registry = PromptRegistry.get_instance()
    registry.register(template, overwrite)


__all__ = [
    "PromptAudit",
    "PromptAuditEntry",
    "PromptCache",
    "PromptCategory",
    "PromptLoadError",
    "PromptLoader",
    "PromptMetrics",
    "PromptNotFoundError",
    "PromptRenderResult",
    "PromptRegistry",
    "PromptRegistryError",
    "PromptStatus",
    "PromptTemplate",
    "PromptValidator",
    "PromptValidationError",
    "PromptVariable",
    "get_prompt_registry",
    "register_prompt",
    "render_prompt",
]
