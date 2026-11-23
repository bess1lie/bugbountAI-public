from __future__ import annotations

import logging
import smtplib
import time
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from framework.notifications.models import NotificationMessage
from framework.notifications.providers.base_provider import (
    NotificationProviderBase,
    ProviderConfig,
    ProviderHealthStatus,
)

logger = logging.getLogger(__name__)


class EmailProvider(NotificationProviderBase):
    def __init__(
        self,
        smtp_host: str,
        smtp_port: int,
        username: str,
        password: str,
        from_address: str,
        to_addresses: list[str],
        use_tls: bool = True,
        config: ProviderConfig | None = None,
    ):
        super().__init__(config or ProviderConfig())
        self._smtp_host = smtp_host
        self._smtp_port = smtp_port
        self._username = username
        self._password = password
        self._from_address = from_address
        self._to_addresses = to_addresses
        self._use_tls = use_tls

    def get_name(self) -> str:
        return "email"

    async def send(self, message: NotificationMessage) -> bool:
        if not self._to_addresses:
            logger.warning("Email recipients not configured")
            return False
        return await self._send_with_retry(message)

    async def health_check(self) -> ProviderHealthStatus:
        if not self._smtp_host:
            return ProviderHealthStatus(status="unhealthy", error="SMTP host not configured")
        return ProviderHealthStatus(status="healthy", latency_ms=0.0)

    def _build_email(self, message: NotificationMessage) -> MIMEMultipart:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[{message.severity.value.upper()}] {message.title}"
        msg["From"] = self._from_address
        msg["To"] = ", ".join(self._to_addresses)

        text_content = f"{message.title}\n\n{message.message}"
        if message.metadata:
            text_content += "\n\nMetadata:"
            for key, value in message.metadata.items():
                text_content += f"\n  {key}: {value}"

        html_content = f"<h2>{message.title}</h2><pre>{message.message}</pre>"
        if message.metadata:
            html_content += "<table>"
            for key, value in message.metadata.items():
                html_content += f"<tr><td><b>{key}</b></td><td>{value}</td></tr>"
            html_content += "</table>"

        msg.attach(MIMEText(text_content, "plain"))
        msg.attach(MIMEText(html_content, "html"))
        return msg

    async def _send_with_retry(self, message: NotificationMessage) -> bool:
        msg = self._build_email(message)
        for attempt in range(self.config.retry_count):
            try:
                with smtplib.SMTP(self._smtp_host, self._smtp_port, timeout=self.config.timeout_seconds) as server:
                    if self._use_tls:
                        server.starttls()
                    if self._username:
                        server.login(self._username, self._password)
                    server.sendmail(self._from_address, self._to_addresses, msg.as_string())
                self._last_success_time = time.time()
                self._last_error = None
                return True
            except Exception as e:
                self._last_error = str(e)
                logger.warning("Email send attempt %d/%d failed: %s", attempt + 1, self.config.retry_count, e)
                if attempt < self.config.retry_count - 1:
                    time.sleep(self.config.retry_delay_seconds * (2 ** attempt))
        return False
