import asyncio
import logging
import pytest
from unittest.mock import AsyncMock, patch

from datetime import datetime
import httpx

from framework.notifications.providers.console_provider import ConsoleProvider
from framework.notifications.providers.telegram_provider import TelegramProvider
from framework.notifications.providers.base_provider import ProviderConfig
from framework.notifications.models import NotificationMessage, Severity, NotificationEvent
from framework.notifications.config import NotificationConfig

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("test_providers")

@pytest.mark.asyncio
async def test_console_provider_send():

    print("Testing ConsoleProvider...")
    config = ProviderConfig(enabled=True)
    provider = ConsoleProvider(config)
    
    msg = NotificationMessage(
        event=NotificationEvent.BUG_FOUND,
        title="Test Title",
        message="Test Message",
        severity=Severity.HIGH,
        timestamp=datetime.utcnow()
    )
    
    success = await provider.send(msg)
    assert success is True
    print("✅ ConsoleProvider send test passed")

@pytest.mark.asyncio
async def test_telegram_provider_send_success():

    print("Testing TelegramProvider success...")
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
    
    # Use a real httpx.Response object to avoid mock coroutine issues
    mock_response = httpx.Response(200, json={"ok": True, "result": {}})
    
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = mock_response
        success = await provider.send(msg)
    
    # Out-of-scope notification destination: fail closed, never send.
    assert success is False
    mock_post.assert_not_called()
    print("✅ TelegramProvider egress fail-closed test passed")

@pytest.mark.asyncio
async def test_telegram_provider_send_failure():

    print("Testing TelegramProvider failure...")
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
    
    mock_response = httpx.Response(200, json={"ok": False, "description": "Forbidden"})
    
    with patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = mock_response
        success = await provider.send(msg)
    
    assert success is False
    mock_post.assert_not_called()
    print("✅ TelegramProvider send failure test passed")

async def main():
    try:
        await test_console_provider_send()
        await test_telegram_provider_send_success()
        await test_telegram_provider_send_failure()
        print("\nALL PROVIDER TESTS PASSED! 🚀")
    except Exception as e:
        print(f"\n❌ Test failed: {e}")
        import traceback
        traceback.print_exc()
        exit(1)

if __name__ == "__main__":
    asyncio.run(main())
