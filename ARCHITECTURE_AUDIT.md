# ARCHITECTURE AUDIT — Telemetry Stabilization

## Раздел 1. Источники истины

### 1.1 Target
| Факт | Единственный источник | Комментарий |
|------|----------------------|-------------|
| domain | `TargetManager._targets` → `targets.json` | OK |
| status | `TargetManager._targets` → `targets.json` | OK |
| base_url | `TargetManager._targets` → `targets.json` | OK |
| program | `TargetManager._targets` → `targets.json` | OK |

### 1.2 AttackGraph
| Факт | Источник | Проблема |
|------|----------|---------|
| nodes | `self.attack_graph.nodes` (dict) | **НЕ ОЧИЩАЕТСЯ** между программами. meesho.com узлы остаются при переходе на Robinhood |

### 1.3 Endpoints
| Факт | Источник | Тип |
|------|----------|-----|
| `urls_discovered` | `len(self.attack_graph.nodes)` | перезаписывается каждый цикл |
| `endpoints_tested` (pstate) | `+= len(targets)` | НАКАПЛИВАЕТСЯ без сброса |
| `vuln_coverage[cap]["tested"]` | `+= len(targets)` | ДУБЛИРУЕТ endpoints_tested |
| `vuln_coverage[cap]["total"]` | `_count_testable_endpoints()` | вычисляется из graph |
| `in_scope_nodes` | вычисляется из graph + governance | ОК |

### 1.4 Hypothesis
| Факт | Источник | Статус |
|------|----------|--------|
| `_hypothesis_state` (dict) | `HypothesisGenerator` | **ЕДИНСТВЕННЫЙ ПОЛНЫЙ ИСТОЧНИК ИСТИНЫ** |
| `_stats` (total_generated, unique, etc.) | `HypothesisGenerator` | ДУБЛИКАТ — вычисляется из `_hypothesis_state` |
| `pstate.active_hypotheses` | PipelineState | ДУБЛИКАТ — только последний цикл `from_graph()`, не учитывает изменения от `feed_vuln_results` |
| `pstate.potential_findings` | PipelineState | НЕЗАВИСИМЫЙ СЧЁТЧИК — `+= vuln_count`, никак не связан с гипотезами |
| `pstate.verified_findings` | PipelineState | ВСЕГДА 0 — никогда не записывается |
| `pstate._total_hyps_ever` | PipelineState | НИКТО НЕ ЧИТАЕТ |

### 1.5 Coverage
| Факт | Источник | Проблема |
|------|----------|---------|
| `vuln_coverage[cap]["tested"]` | `+= len(targets)` каждый цикл | НАКАПЛИВАЕТСЯ, не привязан к target, не сбрасывается |
| `vuln_coverage[cap]["total"]` | `_count_testable_endpoints()` | НЕ учитывает, протестированные уже этим же адаптером |
| `pstate.payloads_executed` | `+= 1` каждый цикл | OK, сессионный счётчик |
| `pstate.requests_sent` | `+= len(outcomes)` | OK |

### 1.6 Stage / Phase
| Факт | Источник | Статус |
|------|----------|--------|
| `pstate.current_phase` (FSM) | PHASE_ORDER инкремент каждые 2 цикла | **НЕ СООТВЕТСТВУЕТ** реальной работе |
| `_compute_active_phase()` | вычисляется из `current_adapter` | **УЖЕ ПРАВИЛЬНО ИСПОЛЬЗУЕТСЯ** в heartbeat |

### 1.7 Queue
| Факт | Источник | Статус |
|------|----------|--------|
| `queue_recon/in_scope/out_of_scope/external` | `_run_initial_recon()` | ОК, перезаписываются при каждом recon |

---

## Раздел 2. Удаляемые поля

### 2.1 Мёртвые поля (никем не читаются)

| Поле (линия объявления) | Причина удаления |
|------------------------|-----------------|
| `last_cycle_time` (L65) | Записывается, никогда не читается |
| `idle_since` (L66) | Записывается, никогда не читается |
| `errors` (L72) | Объявлено, никогда не записывается и не читается |
| `_total_hyps_ever` (L82) | Записывается (`+= len(hypotheses)`), никогда не читается |
| `params_tested` (L87) | Никогда не записывается, никогда не читается |
| `params_total` (L88) | Никогда не записывается, никогда не читается |

### 2.2 Дублирующие поля

| Поле | Почему дублирует | Кого дублирует |
|------|-----------------|----------------|
| `endpoints_tested` (L76) | += len(targets) | `vuln_coverage` по каждому cap |
| `active_hypotheses` (L79) | = len(hypotheses) от from_graph | `hg.get_hypotheses_summary()` |
| `potential_findings` (L80) | += vuln_count | `hg._hypothesis_state` (high_prob + confirmed) |
| `verified_findings` (L81) | всегда 0 | `hg.get_hypotheses_summary()["confirmed"]` |

### 2.3 `_stats` в HypothesisGenerator

| Поле | Альтернатива |
|------|-------------|
| `total_generated` | `len(_hypothesis_state)` |
| `total_unique` | `len(_hypothesis_state)` |
| `total_verified` | `count(status == "confirmed")` из `_hypothesis_state` |
| `total_rejected` | `count(status == "rejected")` из `_hypothesis_state` |

**Решение**: удалить `_stats`, всё вычислять из `_hypothesis_state`.

---

## Раздел 3. Что должно вычисляться

### 3.1 Из AttackGraph.nodes
```python
discovered_endpoints = len(self.attack_graph.nodes)
in_scope_endpoints = count(n for n in nodes if governance.is_in_scope(n))
testable_endpoints = count(n for n in nodes if n.status_code < 500)
```

### 3.2 Из vuln_coverage (единственный источник покрытия)
```python
tested_endpoints = max(cov["tested"] for cov in vuln_coverage.values())
```

### 3.3 Из _hypothesis_state
```python
total_hyps = len(_hypothesis_state)
pending = count(status == "pending")
suspicion = count(status == "suspicion")
high_probability = count(status == "high_probability")
confirmed = count(status == "confirmed")
rejected = count(status == "rejected")
potential_findings = high_probability + confirmed
verified_findings = confirmed
```

---

## Раздел 4. Что должно храниться (после очистки)

### PipelineState (минимальный набор)
| Поле | Назначение |
|------|-----------|
| `status` | IDLE / RUNNING / PAUSED / STOPPED / RECOVERY / FATAL |
| `cycle_count` | номер цикла |
| `consecutive_idle` | последовательных холостых циклов |
| `total_idle_threshold` | порог для автозавершения |
| `last_checkpoint_at` | id последнего чекпоинта |
| `last_heartbeat_at` | время последнего heartbeat |
| `heartbeat_interval` | интервал heartbeat |
| `requests_sent` | HTTP запросов отправлено (сессионный) |
| `payloads_executed` | payload'ов выполнено (сессионный) |
| `targets_blocked_by_scope` | заблокировано governance (сессионный) |
| `vuln_coverage` | покрытие по типам уязвимостей `{"SQLi": {"tested": N, "total": M}, ...}` |
| `queue_recon/in_scope/out_of_scope/external` | классификация очереди |
| `current_adapter` | имя текущего адаптера |
| `current_endpoint` | текущий тестируемый URL |
| `current_action` | описание текущего действия |
| `last_activity_at` | время последней активности |
| `_last_notified_phase` | фаза последнего уведомления |
| `_seen_phases` | отправленные фазовые уведомления |
| `_last_idle_alarm` | время последнего idle alarm |

### HypothesisGenerator
| Поле | Назначение |
|------|-----------|
| `_hypothesis_state` | **ЕДИНСТВЕННЫЙ ИСТОЧНИК** гипотез |
| `_vuln_test_results` | сырые результаты тестов |
| `_seen_hypotheses` | дедупликация |
| `tm` | TargetManager |
| `_notification_manager` | уведомления |

### AttackGraph
| Поле | Назначение |
|------|-----------|
| `nodes` | **ЕДИНСТВЕННЫЙ ИСТОЧНИК** графа |

---

## Раздел 5. Инварианты

### Инвариант 1: Гипотезы
```
total = pending + suspicion + high_probability + confirmed + rejected
```
`"tested"` удалить — никогда не записывается, всегда 0.

### Инвариант 2: Покрытие
```
для каждого cap: vuln_coverage[cap]["tested"] <= vuln_coverage[cap]["total"]
coverage_pct <= 100%
```

### Инвариант 3: Эндпоинты
```
tested_endpoints <= in_scope_endpoints <= discovered_endpoints
```

### Инвариант 4: Target
```
current_endpoint.domain == current_target.domain
В любой момент времени только ОДИН активный target.
```

### Инвариант 5: Graph
```
При смене программы: graph.nodes полностью очищается.
Graph содержит узлы только текущей программы.
```

### Инвариант 6: Очередь
```
queue в TargetManager == targets в Pipeline._run_initial_recon
```

### Инвариант 7: Стадия
```
stage == _compute_active_phase() всегда
FSM (pstate.current_phase) не должен использоваться для отображения.
```

### Инвариант 8: Findings
```
potential_findings == high_probability + confirmed (из _hypothesis_state)
verified_findings == confirmed (из _hypothesis_state)
```

---

## Раздел 6. AttackGraph — жизненный цикл

### Текущее поведение (БАГ)
1. start → `_run_initial_recon` → graph заполняется meesho.com узлами
2. программа meesho.com завершается
3. start Robinhood → graph НЕ очищается
4. к узлам Robinhood добавляются старые meesho.com узлы

### Требуемое поведение
```
on_program_change():
    self.attack_graph.nodes.clear()
    self.attack_graph.edges.clear()
    self.pstate.vuln_coverage.clear()
    self.pstate.endpoints_tested = 0  (если останется)
    self.pstate.potential_findings = 0  (если останется)
    self.pstate.verified_findings = 0  (если останется)
    self.pstate.active_hypotheses = 0  (если останется)
    self.hg._hypothesis_state.clear()
    self.decision_engine.clear_queue()
```

---

## Раздел 7. Hypothesis — полный жизненный цикл

### Текущие переходы (БАГ: "tested" никогда не используется)
```
from_graph() → ["pending"]
feed_vuln_results():
    conf >= 0.95 → "confirmed" (терминальное)
    0.80 <= conf < 0.95 → "high_probability" (терминальное)
    0.60 <= conf < 0.80 → "suspicion" (терминальное)
    conf < 0.60 → "rejected" (терминальное)
```

Проблема: все переходы терминальные. Нельзя перейти из "suspicion" в "confirmed".

### Требуемые переходы
```
from_graph() → "pending"
_adapter_test()  → "pending" → "tested"
feed_vuln_results():
    "tested":
        conf >= 0.95 → "confirmed"
        0.80 <= conf < 0.95 → "high_probability"
        0.60 <= conf < 0.80 → "suspicion"
        conf < 0.60 → "rejected"
    "suspicion":
        дополнительное тестирование → "confirmed" | "rejected"
```

---

## Раздел 8. Coverage — формула

### Текущая формула (БАГ)
```python
vuln_coverage[cap]["tested"] += len(targets)  # накапливается без сброса
vuln_coverage[cap]["total"] = _count_testable_endpoints()  # из графа
coverage_pct = tested / total * 100  # → 6/3 = 200% → показано как 100%
```

### Требуемая формула
```python
# total = число эндпоинтов, к которым ПРИМЕНИМ этот тип уязвимости
vuln_coverage[cap]["total"] = count_testable_for_cap(cap, graph)

# tested = число эндпоинтов, к которым УЖЕ ПРИМЕНЁН этот адаптер
vuln_coverage[cap]["tested"] += len(targets_fresh)  # только новые эндпоинты

# coverage = сколько процентов применимых эндпоинтов протестировано
coverage_pct = min(100, tested / total * 100)

# СБРОС при смене программы:
vuln_coverage.clear()
```

---

## Раздел 9. Telegram — аудит

### Результат аудита
Telegram provider **НЕ ВЫЧИСЛЯЕТ** никакие значения. Только:
1. Эмодзи по severity
2. MarkdownV2 escaping
3. Разбиение длинных сообщений
4. Добавление `HH:MM UTC` таймстемпа
5. Rate limiting
6. Retry

Все числа приходят из Pipeline callback'ов предвычисленными.

### БАГ: push-уведомления (builder.py) всегда показывают `verified_findings = 0`
- **Причина**: `ProgressData.verified_findings` читает `pstate.verified_findings`, которое всегда 0
- **Не затрагивает**: pull-команды (`/findings`, `/stats`) — они читают `hg.get_hypotheses_summary()` напрямую
- **Исправление**: удалить pstate.verified_findings; builder читает `hg.get_hypotheses_summary()["confirmed"]`

### БАГ: push-уведомления всегда показывают `potential_findings` из pstate
- **Причина**: `ProgressData.potential_findings` читает `pstate.potential_findings`, который растёт независимо
- **Не затрагивает**: pull-команды (`/status`) — уже исправлено, читает из hsum
- **Исправление**: удалить pstate.potential_findings; builder читает `hg.get_hypotheses_summary()["high_probability"] + [...]["confirmed"]`

---

## Раздел 10. Этапы рефакторинга

### Шаг 1: Удалить мёртвые поля из PipelineState
```
- last_cycle_time
- idle_since
- errors
- _total_hyps_ever
- params_tested
- params_total
```

### Шаг 2: Удалить дублирующие гипотезные поля
```
- active_hypotheses
- potential_findings
- verified_findings
ВСЕ читатели этих полей → заменить на hg.get_hypotheses_summary()
```

### Шаг 3: Удалить `_stats` в HypothesisGenerator
```
Все чтения _stats → заменить на вычисление из _hypothesis_state
```

### Шаг 4: Удалить `endpoints_tested` из PipelineState
```
Все чтения endpoints_tested → заменить на max(vuln_coverage[*]["tested"], default=0)
```

### Шаг 5: Phase — использовать только `_compute_active_phase()`
```
Убрать PHASE_ORDER из отображения.
pstate.current_phase оставить только для внутреннего FSM.
```

### Шаг 6: AttackGraph — очистка при смене программы
```
Добавить _reset_for_new_program() в PipelineOrchestrator
Вызывать при первом цикле новой программы.
```

### Шаг 7: TargetManager — единственный активный target
```
Только один target.status == SCANNING в любой момент.
При смене: старый → COMPLETED/EXHAUSTED, новый → QUEUED → SCANNING.
```

### Шаг 8: Hypothesis — добавить "tested" в жизненный цикл
```
from_graph() → "pending"
_run_vuln_tests() → "pending" → "tested"
feed_vuln_results() → "tested" → "confirmed" | "high_probability" | "suspicion" | "rejected"
```

### Шаг 9: Coverage — исправить формулу
```
total = count_testable_for_cap(cap)
tested = count фактически протестированных (с dedup по endpoint)
coverage = min(100, tested / total * 100)
```

### Шаг 10: Builder — читать из гипотез
```
ProgressData.verified_findings → hg.get_hypotheses_summary()["confirmed"]
ProgressData.potential_findings → hg.get_hypotheses_summary()["high_probability"] + ["confirmed"]
ProgressData.hypotheses_remaining → hg.get_hypotheses_summary()["total"]
ProgressData.endpoints_tested → max(vuln_coverage[*]["tested"])
```
