from __future__ import annotations

import logging
from framework.notifications.providers.base_provider import NotificationProviderBase, ProviderConfig, ProviderHealthStatus
from framework.notifications.models import NotificationMessage

logger = logging.getLogger(__name__)

class ConsoleProvider(NotificationProviderBase):
    """
    Simple notification provider that logs messages to the system console.
    Useful for local development and debugging.
    """
    def __init__(self, config: ProviderConfig):
        super().__init__(config)

    def get_name(self) -> str:
        return "console"

    async def send(self, message: NotificationMessage) -> bool:
        if not self.config.enabled:
            return False
        
        # Format the message for console output
        # Use the severity to determine the log level
        sev = message.severity
        sev_val = sev.value if hasattr(sev, "value") else sev
        
        log_msg = f"[{sev_val.upper()}] {message.title}: {message.message}"
        if message.metadata:
            log_msg += f" | Metadata: {message.metadata}"
        
        if sev_val == "CRITICAL":
            logger.critical(log_msg)
        elif sev_val == "HIGH":
            logger.error(log_msg)
        elif sev_val == "MEDIUM":
            logger.warning(log_msg)
        else:
            logger.info(log_msg)
        
        self._message_count += 1
        self._last_success_time = 0.0 # Mocked for console
        return True

    async def health_check(self) -> ProviderHealthStatus:
        return ProviderHealthStatus(
            status="healthy",
            latency_ms=0.0,
            details={"info": "Console provider is always healthy"}
        )
