from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
from datetime import datetime

class AIModelType(str, Enum):
    TEXT = "text"
    MULTIMODAL = "multimodal"
    TOOL_USE = "tool_use"

@dataclass
class AIModel:
    model_id: str
    provider_id: str
    model_type: AIModelType
    max_context: int
    cost_per_token: float = 0.0
    supports_tools: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)

@dataclass
class ConversationTurn:
    role: str  # 'user', 'assistant', 'system', 'tool'
    content: str
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

@dataclass
class AIRequest:
    prompt: str
    model_id: Optional[str] = None
    temperature: float = 0.7
    max_tokens: int = 1024
    stop_sequences: List[str] = field(default_factory=list)
    history: List[ConversationTurn] = field(default_factory=list)
    tools: List[Any] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

@dataclass
class AIResponse:
    content: str
    model_id: str
    provider_id: str
    tokens_used: int = 0
    duration_seconds: float = 0.0
    finish_reason: str = "stop"
    raw_response: Any = None
    metadata: Dict[str, Any] = field(default_factory=dict)

@dataclass
class AIConfig:
    primary_provider: str
    fallback_providers: List[str] = field(default_factory=list)
    default_model: str = "gemma-4"
    retry_attempts: int = 3
    timeout_seconds: int = 60
    cache_enabled: bool = True
    compression_threshold: int = 4096
