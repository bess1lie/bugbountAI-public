from __future__ import annotations

import logging
from framework.events.models import RuntimeEvent, EventType
from framework.notifications.models import (
    NotificationMessage, 
    Severity, 
    NotificationEvent
)

logger = logging.getLogger(__name__)

class BaseNotificationSubscriber:
    def __init__(self, manager):
        self.manager = manager

    def handle(self, event: RuntimeEvent) -> None:
        raise NotImplementedError

class TargetLifecycleSubscriber(BaseNotificationSubscriber):
    def handle(self, event: RuntimeEvent) -> None:
        if event.event_type == EventType.TARGET_DISCOVERED:
            payload = event.payload
            source = payload.get("source", "Unknown")
            msg = NotificationMessage(
                event=NotificationEvent.TARGET_QUEUED,
                title="🎯 Цель обнаружена",
                message=f"Цель {event.target_id} из источника {source}.",
                severity=Severity.INFO,
                metadata={"target_id": event.target_id}
            )
            self.manager.notify(msg, event=event)
        elif event.event_type == EventType.TARGET_QUEUED:
            msg = NotificationMessage(
                event=NotificationEvent.TARGET_QUEUED,
                title="🎯 Цель в очереди",
                message=f"Цель {event.target_id} добавлена в очередь сканирования.",
                severity=Severity.INFO,
                metadata={"target_id": event.target_id}
            )
            self.manager.notify(msg, event=event)

        
        elif event.event_type == EventType.TARGET_STARTED:
            msg = NotificationMessage(
                event=NotificationEvent.SCAN_STARTED,
                title="🚀 Сканирование началось",
                message=f"Начато сканирование цели {event.target_id}.",
                severity=Severity.INFO,
                metadata={"target_id": event.target_id}
            )
            self.manager.notify(msg, event=event)

        elif event.event_type == EventType.TARGET_FINISHED:
            msg = NotificationMessage(
                event=NotificationEvent.SCAN_FINISHED,
                title="🏁 Сканирование завершено",
                message=f"Сканирование цели {event.target_id} завершено.",
                severity=Severity.INFO,
                metadata={"target_id": event.target_id}
            )
            self.manager.notify(msg, event=event)

class FindingLifecycleSubscriber(BaseNotificationSubscriber):
    def handle(self, event: RuntimeEvent) -> None:
        if event.event_type == EventType.FINDING_CREATED:
            payload = event.payload
            msg = NotificationMessage(
                event=NotificationEvent.BUG_FOUND,
                title="Новая находка",
                message=f"Возможная уязвимость: {payload.get('finding_type')}\nЦель: {event.target_id}",
                severity=Severity.MEDIUM,
                metadata={"target": event.target_id or "", "finding_type": payload.get("finding_type", "Unknown")}
            )
            self.manager.notify(msg, event=event)
            
        elif event.event_type == EventType.FINDING_VALIDATED:
            payload = event.payload
            msg = NotificationMessage(
                event=NotificationEvent.BUG_FOUND,
                title="Находка подтверждена",
                message=f"Уязвимость подтверждена: {payload.get('finding_type')}\nЦель: {event.target_id}",
                severity=Severity.HIGH,
                metadata={"target": event.target_id or "", "finding_type": payload.get("finding_type", "Unknown")}
            )
            self.manager.notify(msg, event=event)

class SystemEventSubscriber(BaseNotificationSubscriber):
    def handle(self, event: RuntimeEvent) -> None:
        if event.event_type == EventType.ERROR_OCCURRED:
            msg = NotificationMessage(
                event=NotificationEvent.CRITICAL_ERROR,
                title="❌ Ошибка системы",
                message=f"Ошибка в {event.payload.get('component')}: {event.payload.get('message')}",
                severity=Severity.CRITICAL,
                metadata=event.payload
            )
            self.manager.notify(msg, event=event)
            
        elif event.event_type == EventType.RECOVERY_STARTED:
            msg = NotificationMessage(
                event=NotificationEvent.RECOVERY_COMPLETE,
                title="🔄 Восстановление",
                message=f"Запущено восстановление {event.payload.get('component')}.",
                severity=Severity.INFO,
                metadata=event.payload
            )
            self.manager.notify(msg, event=event)

        elif event.event_type == EventType.PIPELINE_STARTED:
            msg = NotificationMessage(
                event=NotificationEvent.PIPELINE_STARTED,
                title="▶️ Пайплайн запущен",
                message=f"Пайплайн запущен для {event.target_id}.",
                severity=Severity.INFO,
                metadata={"target_id": event.target_id}
            )
            self.manager.notify(msg, event=event)

        elif event.event_type == EventType.PIPELINE_PAUSED:
            msg = NotificationMessage(
                event=NotificationEvent.PIPELINE_PAUSED,
                title="⏸️ Пайплайн приостановлен",
                message=f"Пайплайн приостановлен для {event.target_id}.",
                severity=Severity.INFO,
                metadata={"target_id": event.target_id}
            )
            self.manager.notify(msg, event=event)

        elif event.event_type == EventType.PIPELINE_RESUMED:
            msg = NotificationMessage(
                event=NotificationEvent.PIPELINE_RESUMED,
                title="▶️ Пайплайн возобновлён",
                message=f"Пайплайн возобновлён для {event.target_id}.",
                severity=Severity.INFO,
                metadata={"target_id": event.target_id}
            )
            self.manager.notify(msg, event=event)

        elif event.event_type == EventType.CHECKPOINT_CREATED:
            msg = NotificationMessage(
                event=NotificationEvent.CHECKPOINT_CREATED,
                title="💾 Чекпоинт создан",
                message=f"Чекпоинт создан для {event.target_id}.",
                severity=Severity.INFO,
                metadata={"target_id": event.target_id}
            )
            self.manager.notify(msg, event=event)
