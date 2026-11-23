from __future__ import annotations

from typing import Any

from framework.notifications.models import (
    BugFoundData,
    ProgressData,
    NotificationEvent,
    Severity,
)


def build_session_started(data: ProgressData) -> tuple[str, str, Severity]:
    lines = [
        f"Программа: {data.program}",
        f"Текущая цель: {data.target}",
    ]
    queue = data.target_queue
    if queue:
        lines.extend(["", "Очередь целей:"])
        for i, t in enumerate(queue[:5]):
            lines.append(f"{i+1}. {t}")
    lines.extend(["", "💡 /menu — список команд"])
    return "Охота началась", "\n".join(lines), Severity.INFO


def build_phase_started(data: ProgressData) -> tuple[str, str, Severity]:
    phase_labels = {
        "initializing": "Инициализация",
        "recon": "Разведка",
        "tech_discovery": "Обнаружение технологий",
        "attack_surface": "Поверхность атаки",
        "hypothesis_generation": "Генерация гипотез",
        "active_testing": "Активное тестирование",
        "verification": "Верификация",
        "reporting": "Отчёт",
    }
    phase_icons = {
        "initializing": "🚀",
        "recon": "🔎",
        "tech_discovery": "🔬",
        "attack_surface": "🗺️",
        "hypothesis_generation": "🧠",
        "active_testing": "⚔️",
        "verification": "✅",
        "reporting": "📝",
    }
    icon = phase_icons.get(data.current_phase, "▶️")
    phase_label = phase_labels.get(data.current_phase, data.current_phase.replace("_", " ").title())

    lines = [
        f"{icon} {phase_label}",
        "",
        f"Программа: {data.program}",
        f"Цель: {data.target}",
        "",
    ]

    if data.current_phase == "recon":
        lines.extend([
            "Задачи:",
            "• DNS-перечисление",
            "• HTTP-зондирование",
            "• Определение технологий",
            "• Сбор URL",
            "• Сбор JavaScript",
        ])
    elif data.current_phase == "tech_discovery":
        lines.append("Анализ технологического стека...")
    elif data.current_phase == "active_testing":
        lines.append(f"Текущая проверка: {data.current_action or 'Ожидание...'}")
        if data.requests_sent:
            lines.append(f"Отправлено запросов: {data.requests_sent}")

    if data.next_action:
        lines.extend(["", f"Далее: {data.next_action}"])

    return f"{icon} {phase_label}", "\n".join(lines), Severity.INFO


def build_phase_finished(data: ProgressData) -> tuple[str, str, Severity]:
    phase_labels = {
        "initializing": "Инициализация",
        "recon": "Разведка",
        "tech_discovery": "Обнаружение технологий",
        "attack_surface": "Поверхность атаки",
        "hypothesis_generation": "Генерация гипотез",
        "active_testing": "Активное тестирование",
        "verification": "Верификация",
        "reporting": "Отчёт",
    }
    phase_icons = {
        "initializing": "🚀",
        "recon": "✅",
        "tech_discovery": "✅",
        "attack_surface": "✅",
        "hypothesis_generation": "✅",
        "active_testing": "✅",
        "verification": "✅",
        "reporting": "✅",
    }
    icon = phase_icons.get(data.current_phase, "✅")
    phase_label = phase_labels.get(data.current_phase, data.current_phase.replace("_", " ").title())

    lines = [
        f"{icon} {phase_label} завершён",
        "",
        "Обнаружено:",
    ]

    added = False
    if data.subdomains:
        lines.append(f"Поддоменов: {data.subdomains}")
        added = True
    if data.alive_hosts:
        lines.append(f"Живых хостов: {data.alive_hosts}")
        added = True
    if data.urls_crawled:
        lines.append(f"URL: {data.urls_crawled}")
        added = True
    if data.js_files:
        lines.append(f"JS-файлов: {data.js_files}")
        added = True
    if data.technologies:
        lines.extend(["", "Технологии:", *[f"• {t}" for t in data.technologies[:10]]])
        added = True
    if data.endpoints_discovered:
        lines.append(f"Эндпоинтов: {data.endpoints_discovered}")
        added = True
    if data.requests_sent:
        lines.append(f"Запросов: {data.requests_sent}")
        added = True

    if not added:
        lines.append("(данные ещё не собраны)")

    if data.next_action:
        lines.extend(["", f"Следующий этап: {data.next_action}"])

    return f"{icon} {phase_label} завершён", "\n".join(lines), Severity.INFO


def build_active_testing(data: ProgressData) -> tuple[str, str, Severity]:
    lines = [
        f"Цель: {data.target}",
        f"Программа: {data.program}",
        f"Этап: {data.current_phase}",
        "",
        f"Время работы: {data.execution_time or '0s'}",
        f"Запросов: {data.requests_sent} ({data.requests_per_sec:.1f}/s)",
        f"URL обнаружено: {data.endpoints_discovered}",
    ]
    if data.targets_blocked_by_scope:
        lines.append(f"Заблокировано вне scope: {data.targets_blocked_by_scope}")
    lines.extend([
        "",
        f"Эндпоинтов протестировано: {data.endpoints_tested}",
        f"Выполнено проверок: {data.payloads_executed}",
        f"Активных гипотез: {data.hypotheses_remaining}",
    ])
    if data.potential_findings:
        lines.append(f"Возможные находки: {data.potential_findings}")
    if data.verified_findings:
        lines.append(f"Подтверждено: {data.verified_findings}")
    if data.vuln_coverage:
        lines.append("")
        lines.append("Покрытие:")
        for vuln, cov in sorted(data.vuln_coverage.items()):
            pct = min(100, int(cov["tested"] / max(cov["total"], 1) * 100))
            lines.append(f"  {vuln}: {pct}% ({cov['tested']}/{cov['total']})")
    if data.next_action:
        lines.extend(["", f"Далее: {data.next_action}"])
    return data.target or "Активное тестирование", "\n".join(lines), Severity.INFO


def build_potential_finding(bug: BugFoundData) -> tuple[str, str, Severity]:
    severity_icon = "🔴" if bug.severity == Severity.CRITICAL else "🟡"
    lines = [
        f"{severity_icon} Возможная уязвимость",
        "",
        f"Тип: {bug.finding_type}",
        f"Уверенность: {bug.confidence:.0%}",
        f"Цель: {bug.target}",
        f"Эндпоинт: {bug.endpoint}",
    ]
    if bug.evidence_summary:
        lines.extend(["", "Доказательства:", bug.evidence_summary])
    if bug.impact:
        lines.extend(["", "Влияние:", bug.impact])
    return f"{severity_icon} Возможная уязвимость", "\n".join(lines), bug.severity


def build_verified_finding(bug: BugFoundData) -> tuple[str, str, Severity]:
    lines = [
        "🔴 Уязвимость подтверждена",
        "",
        f"Программа: {bug.program}",
        f"Тип: {bug.finding_type}",
        f"Критичность: {bug.severity.value.upper()}",
    ]
    if bug.cvss:
        lines.append(f"CVSS: {bug.cvss}")
    if bug.cwe:
        lines.append(f"CWE: {bug.cwe}")
    if bug.owasp:
        lines.append(f"OWASP: {bug.owasp}")
    if bug.evidence_summary:
        lines.extend(["", "Доказательства:", bug.evidence_summary])
    if bug.impact:
        lines.extend(["", "Влияние:", bug.impact])
    if bug.artifacts:
        lines.extend(["", "Артефакты:", *[f"• {a}" for a in bug.artifacts]])
    lines.extend(["", "Генерация отчёта: начата"])
    return "🔴 Уязвимость подтверждена", "\n".join(lines), bug.severity


def build_target_exhausted(data: ProgressData) -> tuple[str, str, Severity]:
    lines = [
        f"Цель полностью проверена: {data.target}",
        f"Программа: {data.program}",
        "",
        f"Время работы: {data.execution_time or 'неизвестно'}",
        f"Запросов: {data.requests_sent}",
        f"URL обнаружено: {data.endpoints_discovered}",
    ]
    if data.out_of_scope_urls:
        lines.append(f"Пропущено вне scope: {data.out_of_scope_urls}")
    if data.targets_blocked_by_scope:
        lines.append(f"Заблокировано по scope: {data.targets_blocked_by_scope}")
    lines.extend([
        "",
        f"Эндпоинтов протестировано: {data.endpoints_tested}",
        f"Выполнено проверок: {data.payloads_executed}",
        f"Сгенерировано гипотез: {data.hypotheses_remaining}",
    ])
    if data.potential_findings:
        lines.append(f"Возможные находки: {data.potential_findings}")
    if data.verified_findings:
        lines.append(f"Подтверждено: {data.verified_findings}")
    if data.technologies:
        lines.append(f"Технологии: {', '.join(data.technologies[:10])}")
    if data.next_action:
        lines.extend(["", f"Далее: {data.next_action}"])
    return f"{data.target or 'Цель'} проверена", "\n".join(lines), Severity.INFO


def build_program_exhausted(data: ProgressData) -> tuple[str, str, Severity]:
    lines = [
        f"Проверка программы завершена: {data.program}",
        "",
        f"Общее время: {data.execution_time or 'неизвестно'}",
        f"Запросов: {data.requests_sent} ({data.requests_per_sec:.1f}/s)",
    ]
    if data.targets_total:
        lines.append(f"Целей просканировано: {data.targets_completed}/{data.targets_total}")
    lines.extend([
        "",
        f"URL обнаружено: {data.endpoints_discovered}",
    ])
    if data.out_of_scope_urls:
        lines.append(f"Отфильтровано вне scope: {data.out_of_scope_urls}")
    lines.extend([
        f"Эндпоинтов протестировано: {data.endpoints_tested}",
        f"Выполнено проверок: {data.payloads_executed}",
        "",
        f"Сгенерировано гипотез: {data.hypotheses_remaining}",
        f"Возможные находки: {data.potential_findings}",
        f"Подтверждено: {data.verified_findings}",
    ])
    if data.technologies:
        lines.append(f"Обнаружено технологий: {', '.join(data.technologies[:10])}")
    if data.next_action:
        lines.extend(["", f"Далее: {data.next_action}"])
    return f"{data.program or 'Программа'} проверена", "\n".join(lines), Severity.INFO


def build_checkpoint_notification(
    ckpt_id: str,
    cycle: int,
    target: str,
    nodes: int,
    edges: int,
    hypotheses: int,
    elapsed: str,
) -> tuple[str, str, Severity]:
    lines = [
        "💾 Чекпоинт сохранён",
        "",
        f"ID: {ckpt_id}",
        f"Цикл: {cycle}",
        f"Цель: {target}",
        f"Граф атаки: {nodes} узлов, {edges} рёбер",
        f"Гипотез: {hypotheses}",
        f"Прошло: {elapsed}",
    ]
    return "💾 Чекпоинт сохранён", "\n".join(lines), Severity.INFO


EVENT_BUILDERS: dict[NotificationEvent, Any] = {}


def format_operational_notification(
    event: NotificationEvent,
    title: str,
    message: str,
    metadata: dict[str, Any],
) -> tuple[str, str, Severity]:
    if event == NotificationEvent.SESSION_STARTED and metadata:
        return build_session_started(ProgressData(**metadata))
    if event == NotificationEvent.PHASE_STARTED and metadata:
        return build_phase_started(ProgressData(**metadata))
    if event == NotificationEvent.PHASE_FINISHED and metadata:
        return build_phase_finished(ProgressData(**metadata))
    if event == NotificationEvent.ACTIVE_TESTING_UPDATE and metadata:
        return build_active_testing(ProgressData(**metadata))
    if event == NotificationEvent.TARGET_EXHAUSTED and metadata:
        return build_target_exhausted(ProgressData(**metadata))
    if event == NotificationEvent.PROGRAM_EXHAUSTED and metadata:
        return build_program_exhausted(ProgressData(**metadata))
    if event == NotificationEvent.BUG_FOUND and metadata:
        return build_potential_finding(BugFoundData(**metadata))
    if event == NotificationEvent.HIGH_CONFIDENCE_FINDING and metadata:
        return build_verified_finding(BugFoundData(**metadata))
    if event in (NotificationEvent.CHECKPOINT_CREATED, NotificationEvent.CHECKPOINT_RESTORED):
        return build_checkpoint_notification(
            metadata.get("checkpoint_id", ""),
            metadata.get("cycle", 0),
            metadata.get("target", ""),
            metadata.get("nodes", 0),
            metadata.get("edges", 0),
            metadata.get("hypotheses", 0),
            metadata.get("elapsed", ""),
        )
    return title, message, Severity.INFO
