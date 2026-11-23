# Architecture audit — Telemetry stabilization (historical document)

> **Historical record.** This audit was written against an earlier RC-era
> snapshot. It documents findings and proposed refactors at that time; line
> numbers, state field names, test counts, tool versions and some defects may
> be outdated. Verify each claim against the current source before acting on it.
> Current module map: [docs/architecture.md](docs/architecture.md). Current
> state-ownership specification: [ARCHITECTURE.md](ARCHITECTURE.md). Current
> status: [README.md](README.md).

## Scope of the original audit

The audit focused on telemetry and source-of-truth consistency across
`PipelineState`, `HypothesisGenerator`, `AttackGraph`, `TargetManager` and the
Telegram notification builder. Its purpose was to identify duplicated or dead
counters and inconsistent stage reporting, not to validate detection efficacy.

## Источники истины (как зафиксировано в аудите)

| Факт | Источник (на момент аудита) | Комментарий |
|---|---|---|
| domain / status / base_url / program | `TargetManager._targets` → `targets.json` | Считалось корректным |
| nodes графа | `self.attack_graph.nodes` | Отмечалась проблема очистки между программами |
| hypotheses | `_hypothesis_state` в `HypothesisGenerator` | Полный источник по версии аудита |
| coverage | `vuln_coverage` в `PipelineState` | Отмечалось дублирование счётчиков |
| stage / phase | `pstate.current_phase` vs `_compute_active_phase()` | Отмечалось расхождение |

## Зафиксированные проблемы (проверить актуальность)

1. **Мёртвые и дублирующие поля `PipelineState`.** Аудит предлагал удалить
   `last_cycle_time`, `idle_since`, `errors`, `_total_hyps_ever`,
   `params_tested`, `params_total`, а также дубликаты `endpoints_tested`,
   `active_hypotheses`, `potential_findings`, `verified_findings`. Часть полей
   всё ещё присутствует в текущем `framework/pipeline.py` — проверять перед
   изменением.
2. **`_stats` в `HypothesisGenerator`.** Предлагалось вычислять статистику из
   `_hypothesis_state`, а не хранить отдельно.
3. **Очистка AttackGraph при смене программы.** Аудит описывал баг, при
   котором узлы предыдущей программы оставались в графе. Текущий код содержит
   `_reset_for_new_program()` — проверить, покрывает ли он сценарий.
4. **Формула coverage.** Предлагалось считать `total` по применимым эндпоинтам,
   `tested` — по факту, с дедупликацией, и ограничивать процент 100%.
5. **Жизненный цикл гипотезы.** Предлагался переход `pending → tested → …`;
   сейчас в коде используется `HypothesisStatus` (`PROPOSED`,
   `NEEDS_MORE_EVIDENCE`, `TESTED_POSITIVE`, …) и отдельные VETO-стадии.
6. **Telegram-билдер.** Аудит описывал `verified_findings = 0` в push-сообщениях
   из-за чтения дублирующего поля `pstate`. Проверить текущие
   `framework/notifications/builder.py` и `pipeline._build_progress_data()`.

## Инварианты, предложенные аудитом (справочно)

- `total = pending + suspicion + high_probability + confirmed + rejected`.
- `vuln_coverage[cap]["tested"] <= vuln_coverage[cap]["total"]`, `coverage_pct <= 100%`.
- `tested_endpoints <= in_scope_endpoints <= discovered_endpoints`.
- Один активный target в момент времени.
- Граф содержит узлы только текущей программы.
- `stage == _compute_active_phase()` для отображения.
- `potential_findings == high_probability + confirmed`, `verified_findings == confirmed`.

Описанные выше названия и переходы относятся к старой модели; текущие
перечисления описаны в [docs/state-machine.md](docs/state-machine.md).

## Что делать с этим документом

- Использовать как исторический контекст, не как чек-лист для автозамены.
- Перед любым изменением сверяться с текущими модулями и тестами.
- Новые находки оформлять отдельно, с указанием текущего коммита и тестов.
