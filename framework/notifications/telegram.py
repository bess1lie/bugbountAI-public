from __future__ import annotations

import logging
import time
import threading
from typing import Any, Dict, Optional

from framework.governance.egress_guard import EgressBlocked
from framework.governance.request_guard import (
    OutOfScopeError,
    get_request_guard,
    guarded_httpx_client,
)
from framework.notifications.config import NotificationConfig


logger = logging.getLogger(__name__)


class TelegramError(Exception):
    """Base exception for Telegram notification errors."""
    pass


class TelegramNotifier:
    def __init__(self, config: NotificationConfig):
        self.config = config
        self.bot_token = config.telegram_bot_token
        self.chat_id = config.telegram_chat_id
        self._heartbeat_thread: Optional[threading.Thread] = None
        self._stop_heartbeat = threading.Event()
        self._last_heartbeat_time = 0.0
        self._heartbeat_interval = 600  # 10 minutes

    def send_telegram(self, message: str) -> bool:
        """
        Sends a message via Telegram with retries, timeout, and logging.
        """
        if not self.config.enabled or not self.bot_token or not self.chat_id:
            logger.warning("Telegram notifications are disabled or missing configuration.")
            return False

        # Fail closed: notification hosts are outside the campaign scope in the
        # public profile.  Check a token-free URL so errors never echo secrets.
        try:
            get_request_guard().check_url("https://api.telegram.org/", "POST")
        except (OutOfScopeError, EgressBlocked):
            logger.warning("Telegram notifications disabled: destination outside scope")
            return False

        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        payload = {
            "chat_id": self.chat_id,
            "text": message,
            "parse_mode": "Markdown"
        }

        last_exception = None
        for attempt in range(1, self.config.retry_count + 1):
            try:
                logger.debug("Telegram attempt %d/%d: Sending message", attempt, self.config.retry_count)
                with guarded_httpx_client(timeout=self.config.timeout_seconds) as client:
                    response = client.post(url, json=payload)

                logger.debug("Telegram response status: %s", response.status_code)
                if response.status_code == 200:
                    return True
                logger.error("Telegram API error: HTTP %s", response.status_code)
                last_exception = TelegramError(f"Telegram API error: HTTP {response.status_code}")

            except (OutOfScopeError, EgressBlocked):
                logger.warning("Telegram request refused by egress guard")
                return False
            except Exception as e:
                logger.error("Telegram request failed on attempt %d: %s", attempt, type(e).__name__)
                last_exception = TelegramError("Telegram request failed")

            if attempt < self.config.retry_count:
                time.sleep(self.config.retry_delay_seconds)

        if last_exception:
            logger.error(f"Telegram failed after {self.config.retry_count} attempts. Last error: {str(last_exception)}")
        return False

    def verify_connection(self) -> bool:
        """Sends a test message to verify integration."""
        logger.info("Verifying Telegram integration...")
        if self.send_telegram("Telegram integration OK"):
            logger.info("Telegram integration verified successfully.")
            return True
        else:
            raise TelegramError("Telegram verification failed. Check BOT_TOKEN and CHAT_ID.")

    def start_heartbeat(self, state_manager: Any) -> None:
        """Starts the heartbeat thread."""
        self._stop_heartbeat.clear()
        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            args=(state_manager,),
            daemon=True,
            name="TelegramHeartbeat"
        )
        self._heartbeat_thread.start()
        logger.info("Telegram heartbeat started.")

    def _heartbeat_loop(self, state_manager: Any) -> None:
        """Internal loop for the heartbeat."""
        while not self._stop_heartbeat.is_set():
            # Wait for the interval
            time.sleep(self._heartbeat_interval)
            
            try:
                self._send_heartbeat(state_manager)
            except Exception as e:
                logger.error(f"Error in Telegram heartbeat loop: {str(e)}")

    def _send_heartbeat(self, state_manager: Any) -> None:
        """Constructs and sends the heartbeat message."""
        # In a real implementation, we'd pull these from StateManager.
        # Since we don't have the full SM implementation here, we'll use placeholders 
        # or try to read from common keys if they exist.
        
        current_state = state_manager.read("current_state.json") if hasattr(state_manager, 'read') else {}
        
        # Attempt to extract info from state manager if possible
        stage = current_state.get("workflow_stage", "Unknown")
        target = current_state.get("current_target", "Unknown")
        module = current_state.get("current_module", "Unknown")
        elapsed = current_state.get("elapsed_time", "Unknown")
        findings_count = len(current_state.get("findings", []))

        message = (
            "💓 *Heartbeat*\n\n"
            f"Current stage: {stage}\n"
            f"Current target: {target}\n"
            f"Current module: {module}\n"
            f"Elapsed time: {elapsed}\n"
            f"Current findings: {findings_count}"
        )
        self.send_telegram(message)

    def notify_recon_started(self) -> None:
        self.send_telegram("🚀 *Recon started.*")

    def notify_sprint_completed(self, sprint_id: str, duration: str, files_generated: int, findings: str, next_sprint: str) -> None:
        message = (
            f"✅ *Sprint {sprint_id} completed.*\n\n"
            f"Duration: {duration}\n"
            f"Files generated: {files_generated}\n"
            f"Findings: {findings}\n"
            f"Next sprint: {next_sprint}"
        )
        self.send_telegram(message)

    def notify_sprint_failed(self, stage: str, exception: str, stack_trace: str, last_url: str, last_action: str) -> None:
        message = (
            f"❌ *Sprint failed.*\n\n"
            f"Stage: {stage}\n"
            f"Exception: {exception}\n"
            f"Last URL: {last_url}\n"
            f"Last Action: {last_action}\n\n"
            f"```\n{stack_trace[:1000]}\n```"  # Truncate stack trace
        )
        self.send_telegram(message)

    def notify_final_summary(self, summary: Dict[str, Any]) -> None:
        message = (
            "🏁 *Full Recon Finished*\n\n"
            f"Target: {summary.get('target', 'N/A')}\n"
            f"Runtime: {summary.get('runtime', 'N/A')}\n"
            f"Total requests: {summary.get('total_requests', 'N/A')}\n"
            f"Interesting endpoints: {summary.get('interesting_endpoints', 'N/A')}\n"
            f"Potential vulnerabilities: {summary.get('potential_vulnerabilities', 'N/A')}\n"
            f"Reports created: {summary.get('reports_created', 'N/A')}\n"
            f"Next recommendations: {summary.get('next_recommendations', 'N/A')}"
        )
        self.send_telegram(message)

    def stop(self) -> None:
        """Stops the heartbeat thread."""
        self._stop_heartbeat.set()
        if self._heartbeat_thread:
            self._heartbeat_thread.join(timeout=5)
        logger.info("Telegram heartbeat stopped.")

    def notify_exit(self, reason: str) -> None:
        """Sends a final exit message."""
        self.send_telegram(f"🚪 *Process exited.*\nReason: {reason}")
