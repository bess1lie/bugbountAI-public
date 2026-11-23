from __future__ import annotations

import logging
import threading
import time
from typing import Any
import httpx
from framework.notifications.providers.base_provider import NotificationProviderBase, ProviderConfig, ProviderHealthStatus
from framework.notifications.models import NotificationMessage, Severity
from framework.notifications.config import NotificationConfig
from framework.notifications.builder import format_operational_notification

logger = logging.getLogger(__name__)

SEVERITY_EMOJI: dict[Severity, str] = {
    Severity.INFO: "\U0001f7e2",
    Severity.LOW: "\U0001f7e1",
    Severity.HIGH: "\U0001f7e0",
    Severity.CRITICAL: "\U0001f534",
}
ERROR_EMOJI = "\u26ab"

class TelegramProvider(NotificationProviderBase):
    MARKDOWN_V2_ESCAPE_CHARS = r"_*[]()~`>#+-=|{}.!"

    def __init__(self, config: NotificationConfig):
        super().__init__(ProviderConfig(
            enabled=config.enabled,
            timeout_seconds=config.timeout_seconds,
            retry_count=config.retry_count,
            retry_delay_seconds=config.retry_delay_seconds,
            rate_limit_per_minute=config.rate_limit_per_minute
        ))
        self.notification_config = config
        self._last_update_id: int = 0
        self._chat_id: str = config.telegram_chat_id
        self._status_callback: Any = None
        self._hypotheses_callback: Any = None
        self._findings_callback: Any = None
        self._queue_callback: Any = None
        self._stats_callback: Any = None
        self._logs_callback: Any = None
        self._polling_thread: threading.Thread | None = None
        self._stop_polling = threading.Event()

    def get_name(self) -> str:
        return "telegram"

    async def send(self, message: NotificationMessage) -> bool:
        if not self.notification_config.is_valid():
            logger.warning("Telegram credentials not configured")
            return False
        # Telegram's API host is not in the campaign scope by default: fail
        # closed instead of turning notifications into an egress bypass.
        if not self.egress_allowed("https://api.telegram.org/"):
            return False

        if not self._check_rate_limit():
            logger.warning("Rate limit exceeded, waiting...")
            await self._wait_for_rate_limit()

        text = self._format_message(message)
        messages = self._split_message(text, self.notification_config.max_message_length)

        async with self.guarded_async_client() as client:
            for i, msg_part in enumerate(messages):
                kb = message.inline_keyboard if i == 0 else None
                success = await self._send_with_retry(client, msg_part, kb)
                if not success:
                    return False

        return True

    async def _send_with_retry(self, client: httpx.AsyncClient, text: str, inline_keyboard: list[list[dict[str, str]]] | None = None) -> bool:
        for attempt in range(self.config.retry_count):
            try:
                logger.info("[Notification] Sending message (attempt %d/%d)", attempt + 1, self.config.retry_count)
                success = await self._send_telegram_message(client, text, inline_keyboard)
                if success:
                    self._last_error = None
                    self._last_success_time = time.time()
                    logger.info("[Notification] Success")
                    return True
            except Exception as e:
                # Keep the internal error for health checks, but never log it:
                # httpx exception text may contain the token-bearing URL.
                self._last_error = type(e).__name__
                logger.warning(
                    "[Notification] Telegram send failed (attempt %d/%d): %s",
                    attempt + 1, self.config.retry_count, type(e).__name__,
                )
                if attempt < self.config.retry_count - 1:
                    import asyncio
                    delay = self.config.retry_delay_seconds * (2 ** attempt)
                    await asyncio.sleep(delay)
        
        logger.error("[Notification] Failed after %d attempts", self.config.retry_count)
        return False

    async def _send_telegram_message(self, client: httpx.AsyncClient, text: str, inline_keyboard: list[list[dict[str, str]]] | None = None, chat_id: str | None = None) -> bool:
        url = f"https://api.telegram.org/bot{self.notification_config.telegram_bot_token}/sendMessage"
        payload = {
            "chat_id": chat_id or self._chat_id,
            "text": text,
            "parse_mode": "MarkdownV2",
            "disable_web_page_preview": True,
        }
        if inline_keyboard:
            payload["reply_markup"] = {"inline_keyboard": inline_keyboard}

        # Never log credentials or identifiers: even a partially masked token
        # narrows a brute-force search, and chat IDs are account identifiers.
        logger.info("[Notification] TELEGRAM SEND")
        logger.info("[Notification] Endpoint: api.telegram.org/sendMessage")
        logger.info("[Notification] Chat ID: %s", "configured" if payload["chat_id"] else "missing")
        logger.info(
            "[Notification] Token: %s",
            "configured" if self.notification_config.telegram_bot_token else "missing",
        )

        start_time = time.monotonic()
        try:
            response = await client.post(url, json=payload)
            latency = (time.monotonic() - start_time) * 1000
            self._latency_ms = latency
            
            logger.info("[Notification] HTTP Status: %s", response.status_code)
            
            try:
                result = response.json()
            except Exception:
                # Raw bodies may echo request data or contain account details.
                logger.info("[Notification] Response Body: non-JSON (not logged)")
                result = {}

            if response.status_code == 200 and result.get("ok"):
                self._message_count += 1
                return True
            else:
                logger.error("[Notification] Telegram API error: %s", result.get("description", "Unknown error"))
                return False
        except Exception as e:
            # Exception text can include the full request URL, which embeds the
            # bot token; log only the failure type.
            logger.error(
                "[Notification] Unexpected error sending Telegram message: %s",
                type(e).__name__,
            )
            raise

    async def health_check(self) -> ProviderHealthStatus:
        if not self.notification_config.is_valid():
            return ProviderHealthStatus(status="unhealthy", error="Missing credentials")
        if not self.egress_allowed("https://api.telegram.org/", "GET"):
            return ProviderHealthStatus(status="unhealthy", error=self._last_error or "egress denied")

        try:
            start_time = time.monotonic()
            async with self.guarded_async_client() as client:
                url = f"https://api.telegram.org/bot{self.notification_config.telegram_bot_token}/getMe"
                response = await client.get(url)
                data = response.json()
            
            latency = (time.monotonic() - start_time) * 1000
            self._latency_ms = latency

            if data.get("ok"):
                return ProviderHealthStatus(
                    status="healthy",
                    latency_ms=round(latency, 2),
                    details={"bot_username": data["result"].get("username")}
                )
            else:
                return ProviderHealthStatus(
                    status="unhealthy",
                    error=data.get("description", "Unknown error"),
                    latency_ms=round(latency, 2)
                )
        except Exception as e:
            return ProviderHealthStatus(status="unhealthy", error=str(e))

    def _check_rate_limit(self) -> bool:
        current_time = time.time()
        window_duration = 60.0
        if current_time - self._window_start >= window_duration:
            self._message_count = 0
            self._window_start = current_time
        return self._message_count < self.config.rate_limit_per_minute

    async def _wait_for_rate_limit(self) -> None:
        import asyncio
        wait_time = 60.0 - (time.time() - self._window_start)
        if wait_time > 0:
            await asyncio.sleep(wait_time)
        self._message_count = 0
        self._window_start = time.time()

    def _format_message(self, msg: NotificationMessage) -> str:
        title, body, severity = format_operational_notification(
            msg.event, msg.title, msg.message, msg.metadata,
        )
        emoji = SEVERITY_EMOJI.get(severity, "")
        escaped_title = self._escape_md(title)
        parts = [f"{emoji} *{escaped_title}*"]
        if body:
            parts.append(f"\n{self._escape_md(body)}")
        ts = msg.timestamp.strftime("%H:%M UTC")
        parts.append(f"\n\n{self._escape_md(ts)}")
        final_text = "".join(parts)
        if msg.inline_keyboard:
            final_text += "\n\n" + self._escape_md("[Action required — use interactive commands]")
        return final_text

    def _severity_emoji(self, sev: Severity) -> str:
        return SEVERITY_EMOJI.get(sev, "\U0001f7e2")

    def _title_line(self, emoji: str, text: str) -> str:
        return f"{emoji} *{self._escape_md(text)}*"

    def _field(self, label: str, value: str) -> str:
        if not value:
            return ""
        return f"\n{self._escape_md(label)}: {self._escape_md(value)}"

    def _bullet(self, text: str) -> str:
        return f"\n\u2022 {self._escape_md(text)}"

    def _ts_line(self, msg: NotificationMessage) -> str:
        ts = msg.timestamp.strftime("%H:%M UTC")
        return f"\n\n{self._escape_md(ts)}"

    def _escape_md(self, text: str) -> str:
        result = []
        for char in text:
            if char in self.MARKDOWN_V2_ESCAPE_CHARS:
                result.append(f"\\{char}")
            else:
                result.append(char)
        return "".join(result)

    def _split_message(self, text: str, max_length: int) -> list[str]:
        if len(text) <= max_length:
            return [text]
        parts: list[str] = []
        lines = text.split("\n")
        current_part: list[str] = []
        current_length = 0
        for line in lines:
            line_length = len(line) + 1
            if current_length + line_length > max_length:
                if current_part:
                    parts.append("\n".join(current_part))
                current_part = [line]
                current_length = line_length
            else:
                current_part.append(line)
                current_length += line_length
        if current_part:
            parts.append("\n".join(current_part))
        return parts

    def start_command_polling(self, status_callback: Any) -> None:
        self._status_callback = status_callback
        if self._polling_thread and self._polling_thread.is_alive():
            return
        self._register_commands()
        self._stop_polling.clear()
        self._polling_thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._polling_thread.start()
        logger.info("Telegram command polling started")

    def _register_commands(self) -> None:
        token = self.notification_config.telegram_bot_token
        commands = [
            {"command": "menu",       "description": "Список всех команд"},
            {"command": "status",     "description": "Текущее состояние агента"},
            {"command": "hypotheses", "description": "Гипотезы и стадии проверки"},
            {"command": "findings",   "description": "Подтверждённые находки"},
            {"command": "queue",      "description": "Очередь целей"},
            {"command": "stats",      "description": "Статистика текущей сессии"},
            {"command": "logs",       "description": "Последние события"},
        ]
        if not self.egress_allowed("https://api.telegram.org/"):
            return
        try:
            response = self.guarded_request(
                "POST",
                f"https://api.telegram.org/bot{token}/setMyCommands",
                json={"commands": commands},
                headers={"Content-Type": "application/json"},
            )
            result = response.json()
            if result.get("ok"):
                logger.info("Telegram commands registered via setMyCommands")
            else:
                logger.warning("setMyCommands failed: %s", result.get("description", "unknown"))
        except Exception as e:
            logger.warning("setMyCommands request failed: %s", e)

    def stop_command_polling(self) -> None:
        self._stop_polling.set()
        if self._polling_thread:
            self._polling_thread.join(timeout=3)
        logger.info("Telegram command polling stopped")

    def _poll_loop(self) -> None:
        token = self.notification_config.telegram_bot_token
        api_base = f"https://api.telegram.org/bot{token}"
        if not self.egress_allowed("https://api.telegram.org/", "GET"):
            return
        while not self._stop_polling.is_set():
            try:
                url = f"{api_base}/getUpdates?timeout=5"
                if self._last_update_id > 0:
                    url += f"&offset={self._last_update_id + 1}"
                response = self.guarded_request("GET", url)
                data = response.json()
                if data.get("ok") and data.get("result"):
                    for update in data["result"]:
                        self._last_update_id = update["update_id"]
                        msg = update.get("message", {})
                        text = (msg.get("text") or "").strip()
                        chat_id = str(msg.get("chat", {}).get("id", ""))
                        logger.debug("[POLL] update_id=%s text=%s chat=%s", update["update_id"], text[:50], chat_id)
                        cmd = text.split()[0].lower() if text else ""
                        if cmd in ("/status",):
                            logger.info("[COMMAND] %s from chat_id=%s", cmd, chat_id)
                            self._dispatch_status(chat_id)
                        elif cmd in ("/hypotheses",):
                            logger.info("[COMMAND] %s from chat_id=%s", cmd, chat_id)
                            self._dispatch_hypotheses(chat_id)
                        elif cmd in ("/findings",):
                            logger.info("[COMMAND] %s from chat_id=%s", cmd, chat_id)
                            self._dispatch_findings(chat_id)
                        elif cmd in ("/queue",):
                            logger.info("[COMMAND] %s from chat_id=%s", cmd, chat_id)
                            self._dispatch_queue(chat_id)
                        elif cmd in ("/stats",):
                            logger.info("[COMMAND] %s from chat_id=%s", cmd, chat_id)
                            self._dispatch_stats(chat_id)
                        elif cmd in ("/logs",):
                            logger.info("[COMMAND] %s from chat_id=%s", cmd, chat_id)
                            self._dispatch_logs(chat_id)
                        elif cmd in ("/menu", "/help", "/commands", "/start"):
                            logger.info("[COMMAND] %s from chat_id=%s", cmd, chat_id)
                            self._send_raw(self._build_menu(), chat_id)
                        elif cmd.startswith("/"):
                            logger.info("[COMMAND] unknown '%s' from chat_id=%s", cmd, chat_id)
                            self._send_raw("Неизвестная команда.\n\nВведите /menu для просмотра всех доступных команд.", chat_id)
            except Exception as e:
                logger.debug("[POLL] getUpdates error: %s", e)
            self._stop_polling.wait(0.3)

    def _send_raw(self, text: str, chat_id: str) -> None:
        token = self.notification_config.telegram_bot_token
        if not self.egress_allowed("https://api.telegram.org/"):
            return
        try:
            url = f"https://api.telegram.org/bot{token}/sendMessage"
            response = self.guarded_request(
                "POST", url,
                json={
                    "chat_id": chat_id,
                    "text": text,
                    "disable_web_page_preview": True,
                },
                headers={"Content-Type": "application/json"},
            )
            result = response.json()
            if result.get("ok"):
                logger.info("[SEND] HTTP 200 — message sent to chat_id=%s", chat_id)
            else:
                logger.warning("[SEND] Telegram API error: %s", result.get("description", "unknown"))
        except Exception as e:
            logger.error("[SEND] sendMessage failed: %s", e)

    def _dispatch_status(self, chat_id: str) -> None:
        if self._status_callback:
            try:
                self._send_raw(self._status_callback("status"), chat_id)
            except Exception as e:
                logger.error("[DISPATCH] status: %s", e)

    def _dispatch_hypotheses(self, chat_id: str) -> None:
        if self._hypotheses_callback:
            try:
                self._send_raw(self._hypotheses_callback(), chat_id)
            except Exception as e:
                logger.error("[DISPATCH] hypotheses: %s", e)

    def _dispatch_findings(self, chat_id: str) -> None:
        if self._findings_callback:
            try:
                self._send_raw(self._findings_callback(), chat_id)
            except Exception as e:
                logger.error("[DISPATCH] findings: %s", e)

    def _dispatch_queue(self, chat_id: str) -> None:
        if self._queue_callback:
            try:
                self._send_raw(self._queue_callback(), chat_id)
            except Exception as e:
                logger.error("[DISPATCH] queue: %s", e)

    def _dispatch_stats(self, chat_id: str) -> None:
        if self._stats_callback:
            try:
                self._send_raw(self._stats_callback(), chat_id)
            except Exception as e:
                logger.error("[DISPATCH] stats: %s", e)

    def _dispatch_logs(self, chat_id: str) -> None:
        if self._logs_callback:
            try:
                self._send_raw(self._logs_callback(), chat_id)
            except Exception as e:
                logger.error("[DISPATCH] logs: %s", e)

    @staticmethod
    def _build_menu() -> str:
        return (
            "📋 Команды bugbountAI\n"
            "\n"
            "📊 Мониторинг\n"
            "/status — текущее состояние агента\n"
            "\n"
            "📌 Гипотезы\n"
            "/hypotheses — все гипотезы и стадии проверки\n"
            "\n"
            "🚨 Находки\n"
            "/findings — подтверждённые уязвимости\n"
            "\n"
            "🎯 Очередь\n"
            "/queue — текущая очередь целей\n"
            "\n"
            "📈 Статистика\n"
            "/stats — общая статистика сессии\n"
            "\n"
            "📝 Логи\n"
            "/logs — последние события пайплайна\n"
            "\n"
            "ℹ️ Справка\n"
            "/menu — показать это меню\n"
            "/help, /commands — то же самое"
        )
