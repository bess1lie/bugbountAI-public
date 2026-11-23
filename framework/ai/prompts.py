from __future__ import annotations

import logging
from typing import Dict, Optional
from dataclasses import dataclass

logger = logging.getLogger(__name__)

@dataclass
class PromptTemplate:
    template: str
    description: str
    version: str = "1.0"

class PromptManager:
    def __init__(self):
        self._registry: Dict[str, PromptTemplate] = {}

    def register(self, name: str, template: str, description: str, version: str = "1.0") -> None:
        self._registry[name] = PromptTemplate(template, description, version)

    def render(self, template_name: str, **kwargs) -> str:
        if template_name not in self._registry:
            raise ValueError(f"Prompt template '{template_name}' not found")
        
        template = self._registry[template_name].template
        try:
            return template.format(**kwargs)
        except KeyError as e:
            logger.error("Missing variable for prompt %s: %s", template_name, e)
            raise

    def get_prompt(self, name: str) -> Optional[PromptTemplate]:
        return self._registry.get(name)
