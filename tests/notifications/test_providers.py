import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from framework.notifications.providers.console_provider import ConsoleProvider

from framework.notifications.providers.telegram_provider import TelegramProvider
from framework.notifications.providers.base_provider import ProviderConfig
from framework.notifications.models import NotificationMessage, Severity, NotificationEvent
from datetime import datetime

@pytest.mark.asyncio
async def test_console_provider_send(caplog):
    config = ProviderConfig(enabled=True)
    provider = ConsoleProvider(config)
    
    msg = NotificationMessage(
        event=NotificationEvent.BUG_FOUND,
        title="Test Title",
        message="Test Message",
        severity=Severity.HIGH,
        timestamp=datetime.utcnow()
    )
    
    with caplog.at_level("INFO"):
        success = await provider.send(msg)
    
    assert success is True
    assert "Test Title: Test Message" in caplog.text
    assert "[HIGH]" in caplog.text

@pytest.mark.asyncio
async def test_telegram_provider_send_success():
    from framework.notifications.config import NotificationConfig
    config = NotificationConfig(
        enabled=True,
        telegram_bot_token="bot123",
        telegram_chat_id="12345",
        timeout_seconds=10,
        retry_count=1,
        retry_delay_seconds=0,
        rate_limit_per_minute=100,
        max_message_length=4096
    )
    provider = TelegramProvider(config)
    
    msg = NotificationMessage(
        event=NotificationEvent.BUG_FOUND,
        title="Test Title",
        message="Test Message",
        severity=Severity.HIGH,
        timestamp=datetime.utcnow()
    )
    
    # Mock httpx.AsyncClient.post
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"ok": True, "result": {}}
        mock_post.return_value = mock_response
        success = await provider.send(msg)

    
    # Telegram's host is outside the campaign scope: fail closed, no request.
    assert success is False
    mock_post.assert_not_called()


@pytest.mark.asyncio
async def test_telegram_provider_send_failure():
    from framework.notifications.config import NotificationConfig
    config = NotificationConfig(
        enabled=True,
        telegram_bot_token="bot123",
        telegram_chat_id="12345",
        timeout_seconds=10,
        retry_count=1,
        retry_delay_seconds=0,
        rate_limit_per_minute=100,
        max_message_length=4096
    )
    provider = TelegramProvider(config)
    
    msg = NotificationMessage(
        event=NotificationEvent.BUG_FOUND,
        title="Test Title",
        message="Test Message",
        severity=Severity.HIGH,
        timestamp=datetime.utcnow()
    )
    
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_response = MagicMock()
        mock_response.status_code = 403
        mock_response.json.return_value = {"ok": False, "description": "Forbidden"}
        mock_post.return_value = mock_response
        success = await provider.send(msg)

    
    assert success is False
    mock_post.assert_not_called()
