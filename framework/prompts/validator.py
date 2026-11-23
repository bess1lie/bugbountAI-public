from __future__ import annotations

import logging
import re
from typing import Any

from framework.prompts.models import PromptTemplate, PromptVariable

logger = logging.getLogger(__name__)


class PromptValidationError(Exception):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__(f"Prompt validation failed: {'; '.join(errors)}")


class PromptValidator:
    MAX_TEMPLATE_LENGTH = 100000
    MAX_SYSTEM_PROMPT_LENGTH = 10000
    MAX_VARIABLES = 50
    MAX_VARIABLE_NAME_LENGTH = 64
    VARIABLE_NAME_PATTERN = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
    PLACEHOLDER_PATTERN = re.compile(r"\{\{([a-zA-Z_][a-zA-Z0-9_]*)\}\}")
    ALLOWED_TYPES = {"str", "int", "float", "bool", "list", "dict", "any"}

    def validate_template(self, template: PromptTemplate) -> list[str]:
        errors: list[str] = []

        if not template.name:
            errors.append("Prompt name is required")
        elif not re.match(r"^[a-zA-Z_][a-zA-Z0-9_.-]*$", template.name):
            errors.append(f"Invalid prompt name format: {template.name}")

        if not template.version:
            errors.append("Prompt version is required")
        elif not re.match(r"^\d+\.\d+\.\d+$", template.version):
            errors.append(f"Invalid version format: {template.version} (expected semver)")

        if not template.template:
            errors.append("Prompt template content is required")

        if len(template.template) > self.MAX_TEMPLATE_LENGTH:
            errors.append(
                f"Template exceeds max length ({len(template.template)} > {self.MAX_TEMPLATE_LENGTH})"
            )

        if len(template.system_prompt) > self.MAX_SYSTEM_PROMPT_LENGTH:
            errors.append(
                f"System prompt exceeds max length ({len(template.system_prompt)} > {self.MAX_SYSTEM_PROMPT_LENGTH})"
            )

        if len(template.variables) > self.MAX_VARIABLES:
            errors.append(
                f"Too many variables ({len(template.variables)} > {self.MAX_VARIABLES})"
            )

        errors.extend(self._validate_variables(template))
        errors.extend(self._validate_placeholders(template))

        return errors

    def _validate_variables(self, template: PromptTemplate) -> list[str]:
        errors: list[str] = []
        seen_names: set[str] = set()

        for var in template.variables:
            if not var.name:
                errors.append("Variable name is required")
                continue

            if len(var.name) > self.MAX_VARIABLE_NAME_LENGTH:
                errors.append(
                    f"Variable name too long: {var.name} ({len(var.name)} > {self.MAX_VARIABLE_NAME_LENGTH})"
                )

            if not self.VARIABLE_NAME_PATTERN.match(var.name):
                errors.append(f"Invalid variable name format: {var.name}")

            if var.name in seen_names:
                errors.append(f"Duplicate variable name: {var.name}")
            seen_names.add(var.name)

            if var.type not in self.ALLOWED_TYPES:
                errors.append(
                    f"Invalid variable type '{var.type}' for '{var.name}' (allowed: {self.ALLOWED_TYPES})"
                )

        return errors

    def _validate_placeholders(self, template: PromptTemplate) -> list[str]:
        errors: list[str] = []

        defined_vars = {v.name for v in template.variables}
        template_placeholders = set(self.PLACEHOLDER_PATTERN.findall(template.template))
        system_placeholders = set(self.PLACEHOLDER_PATTERN.findall(template.system_prompt))
        all_placeholders = template_placeholders | system_placeholders

        undefined = all_placeholders - defined_vars
        for name in undefined:
            errors.append(f"Placeholder '{{{{{name}}}}}' used but variable not defined")

        unused = defined_vars - all_placeholders
        for name in unused:
            logger.debug("Variable '%s' defined but not used as placeholder", name)

        return errors

    def validate_render_input(self, template: PromptTemplate, variables: dict[str, Any]) -> list[str]:
        errors: list[str] = []

        for var in template.variables:
            if var.name in variables:
                value = variables[var.name]
                type_error = self._check_type(var, value)
                if type_error:
                    errors.append(type_error)
            elif var.required and var.default is None:
                errors.append(f"Required variable '{var.name}' not provided")

        extra = set(variables.keys()) - {v.name for v in template.variables}
        for name in extra:
            logger.debug("Extra variable '%s' provided but not defined in template", name)

        return errors

    def _check_type(self, var: PromptVariable, value: Any) -> str | None:
        if value is None:
            return None

        expected = var.type
        if expected == "str" and not isinstance(value, str):
            return f"Variable '{var.name}' expected str, got {type(value).__name__}"
        if expected == "int" and not isinstance(value, int):
            return f"Variable '{var.name}' expected int, got {type(value).__name__}"
        if expected == "float" and not isinstance(value, (int, float)):
            return f"Variable '{var.name}' expected float, got {type(value).__name__}"
        if expected == "bool" and not isinstance(value, bool):
            return f"Variable '{var.name}' expected bool, got {type(value).__name__}"
        if expected == "list" and not isinstance(value, list):
            return f"Variable '{var.name}' expected list, got {type(value).__name__}"
        if expected == "dict" and not isinstance(value, dict):
            return f"Variable '{var.name}' expected dict, got {type(value).__name__}"
        return None

    def validate_or_raise(self, template: PromptTemplate) -> None:
        errors = self.validate_template(template)
        if errors:
            raise PromptValidationError(errors)

    def validate_render_or_raise(self, template: PromptTemplate, variables: dict[str, Any]) -> None:
        errors = self.validate_render_input(template, variables)
        if errors:
            raise PromptValidationError(errors)
