from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)


class PromptStatus(str, Enum):
    ACTIVE = "active"
    DEPRECATED = "deprecated"
    DISABLED = "disabled"


class PromptCategory(str, Enum):
    ANALYSIS = "analysis"
    DECISION = "decision"
    REVIEW = "review"
    REPORT = "report"
    RECONNAISSANCE = "reconnaissance"
    VULNERABILITY = "vulnerability"
    GENERAL = "general"


@dataclass
class PromptVariable:
    name: str
    type: str
    required: bool = True
    default: Any = None
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.type,
            "required": self.required,
            "default": self.default,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PromptVariable:
        return cls(
            name=data["name"],
            type=data["type"],
            required=data.get("required", True),
            default=data.get("default"),
            description=data.get("description", ""),
        )


@dataclass
class PromptTemplate:
    name: str
    version: str
    template: str
    system_prompt: str = ""
    category: PromptCategory = PromptCategory.GENERAL
    variables: list[PromptVariable] = field(default_factory=list)
    description: str = ""
    status: PromptStatus = PromptStatus.ACTIVE
    created_at: str = ""
    updated_at: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    extends: str | None = None

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(timezone.utc).isoformat()
        if not self.updated_at:
            self.updated_at = self.created_at

    @property
    def prompt_id(self) -> str:
        return f"{self.name}:{self.version}"

    @property
    def content_hash(self) -> str:
        content = f"{self.template}|{self.system_prompt}"
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    def render(self, **kwargs: Any) -> tuple[str, str]:
        rendered_template = self.template
        rendered_system = self.system_prompt

        for var in self.variables:
            value = kwargs.get(var.name, var.default)
            if var.required and value is None:
                raise ValueError(f"Required variable '{var.name}' not provided for prompt '{self.name}'")
            if value is not None:
                placeholder = f"{{{{{var.name}}}}}"
                str_value = str(value)
                rendered_template = rendered_template.replace(placeholder, str_value)
                rendered_system = rendered_system.replace(placeholder, str_value)

        return rendered_template, rendered_system

    def resolve_extends(self, templates: dict[str, PromptTemplate]) -> PromptTemplate:
        if not self.extends:
            return self
        base_name, base_version = (self.extends.split(":", 1) if ":" in self.extends
                                   else (self.extends, ""))
        for pid, t in templates.items():
            if t.name == base_name and (not base_version or t.version == base_version):
                merged_vars = list(t.variables)
                existing_names = {v.name for v in merged_vars}
                for v in self.variables:
                    if v.name not in existing_names:
                        merged_vars.append(v)
                return PromptTemplate(
                    name=self.name,
                    version=self.version,
                    template=t.template.replace("{{block_content}}", self.template),
                    system_prompt=f"{t.system_prompt}\n{self.system_prompt}" if t.system_prompt else self.system_prompt,
                    category=self.category,
                    variables=merged_vars,
                    description=self.description,
                    status=self.status,
                    metadata=self.metadata,
                )
        return self

    def validate_variables(self, **kwargs: Any) -> list[str]:
        errors: list[str] = []
        for var in self.variables:
            if var.required and var.name not in kwargs and var.default is None:
                errors.append(f"Missing required variable: {var.name}")
        return errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "template": self.template,
            "system_prompt": self.system_prompt,
            "category": self.category.value,
            "variables": [v.to_dict() for v in self.variables],
            "description": self.description,
            "status": self.status.value,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "metadata": self.metadata,
            "extends": self.extends,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PromptTemplate:
        variables = [PromptVariable.from_dict(v) for v in data.get("variables", [])]
        return cls(
            name=data["name"],
            version=data["version"],
            template=data["template"],
            system_prompt=data.get("system_prompt", ""),
            category=PromptCategory(data.get("category", "general")),
            variables=variables,
            description=data.get("description", ""),
            status=PromptStatus(data.get("status", "active")),
            created_at=data.get("created_at", ""),
            updated_at=data.get("updated_at", ""),
            metadata=data.get("metadata", {}),
            extends=data.get("extends"),
        )


@dataclass
class PromptRenderResult:
    prompt_id: str
    rendered_prompt: str
    rendered_system: str
    variables_used: dict[str, Any]
    content_hash: str
    cached: bool = False
    render_time_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "prompt_id": self.prompt_id,
            "rendered_prompt": self.rendered_prompt,
            "rendered_system": self.rendered_system,
            "variables_used": self.variables_used,
            "content_hash": self.content_hash,
            "cached": self.cached,
            "render_time_ms": self.render_time_ms,
        }


@dataclass
class PromptAuditEntry:
    timestamp: str
    action: str
    prompt_id: str
    actor: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_log_line(self) -> str:
        return json.dumps({
            "timestamp": self.timestamp,
            "action": self.action,
            "prompt_id": self.prompt_id,
            "actor": self.actor,
            "details": self.details,
        }, ensure_ascii=False)

    @classmethod
    def from_log_line(cls, line: str) -> PromptAuditEntry:
        data = json.loads(line)
        return cls(
            timestamp=data["timestamp"],
            action=data["action"],
            prompt_id=data["prompt_id"],
            actor=data["actor"],
            details=data.get("details", {}),
        )
