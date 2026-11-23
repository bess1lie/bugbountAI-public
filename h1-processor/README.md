# HackerOne Vulnerability Processor

Автоматизированный инструмент для проверки, анализа и подготовки уязвимостей к отправке на HackerOne.

## 🎯 Функционал

- ✅ **Автоматическая проверка на дубликаты** на HackerOne
- ✅ **Оценка валидности** (reproducibility, impact, scope)
- ✅ **Анализ потенциала баунти** (tier, estimated range, payout probability)
- ✅ **Генерация PoC скриптов** (готовые к запуску)
- ✅ **Создание полных HackerOne репортов** (markdown format)
- ✅ **Приоритизация** по потенциалу заработка
- ✅ **JSON output** для дальнейшей обработки

## 📋 Требования

- Node.js v16+
- npm или yarn
- Доступ к Anthropic Claude API (обработан через fetch, без явного API key)

## 🚀 Установка и запуск

### 1. Клонирование / Копирование файлов

```bash
# Копируй эти файлы в папку:
# - hackerone-vulnerability-processor.js
# - vulnerabilities.json
# - README.md (этот файл)

mkdir h1-processor
cd h1-processor
cp hackerone-vulnerability-processor.js .
cp vulnerabilities.json .
```

### 2. Установка зависимостей

```bash
npm init -y
# Никаких дополнительных npm пакетов не требуется!
# Используются встроенные Node.js модули (fs, path, fetch)
```

### 3. Запуск скрипта

```bash
node hackerone-vulnerability-processor.js
```

Скрипт начнет обрабатывать уязвимости по очереди, делая 2-секундные паузы между запросами.

## 📊 Структура `vulnerabilities.json`

Каждая уязвимость должна содержать:

```json
{
  "name": "Название уязвимости",
  "repo": "vercel/repo-name",
  "type": "XSS|SSRF|RCE|Auth Bypass|etc",
  "package": "npm-package-name",
  "description": "Подробное описание как работает уязвимость",
  "files": ["path/to/file.ts:123-145"],
  "severity": "CRITICAL|HIGH|MEDIUM|LOW",
  "prerequisites": ["list", "of", "requirements"],
  "cve": null
}
```

## 📁 Структура выходных данных

После запуска создается папка `h1-reports/` со следующей структурой:

```
h1-reports/
├── SUMMARY.json                          # Общая статистика
├── turborepo-ssrf-token-leak/
│   ├── analysis.json                     # Полный анализ от Claude
│   ├── poc.js                            # Готовый PoC скрипт
│   └── HACKERONE_REPORT.md              # Отформатированный отчет для H1
├── swr-ssr-data-leak/
│   ├── analysis.json
│   ├── poc.js
│   └── HACKERONE_REPORT.md
└── [другие уязвимости]/
```

## 📋 Как использовать выходные данные

### 1. Просмотр приоритизированного списка

После запуска скрипта в консоли выводится таблица:

```
Rank | Vulnerability Name | Tier | Bounty | Probability | CVSS | Directory
------|----|----|---------|---------|-----|--------
1    | Turborepo SSRF | CRITICAL | $5000-10000 | 85% | 9.1 | h1-reports/turborepo-ssrf...
2    | SWR SSR Data Leak | CRITICAL | $3000-7000 | 78% | 8.7 | h1-reports/swr-ssr...
```

### 2. Проверка анализа для конкретной уязвимости

```bash
cat h1-reports/turborepo-ssrf-token-leak/analysis.json | jq
```

Ключевые поля:
- `h1_duplicate_check.status` - есть ли дубликат на HackerOne
- `validity_assessment.score` - оценка валидности (0-5)
- `bounty_analysis.tier` - категория баунти
- `bounty_analysis.payout_probability_percent` - вероятность выплаты

### 3. Тестирование PoC

```bash
# Каждый PoC содержит инструкции в начале файла
cat h1-reports/turborepo-ssrf-token-leak/poc.js

# Запуск (если это Node.js скрипт)
node h1-reports/turborepo-ssrf-token-leak/poc.js
```

### 4. Отправка на HackerOne

```bash
# Копируй содержимое HACKERONE_REPORT.md
cat h1-reports/turborepo-ssrf-token-leak/HACKERONE_REPORT.md

# Вставь в форму HackerOne (предпочтительно markdown формат)
# Прикрепи как attachment полный PoC из poc.js
```

## 🔧 Как модифицировать скрипт

### Добавить свои уязвимости

1. Отредактируй `vulnerabilities.json`
2. Добавь новый объект в массив
3. Запусти скрипт заново

### Изменить мастер-промт

Отредактируй константу `MASTER_PROMPT` в скрипте (строка ~40). Скрипт будет использовать новый промт для анализа.

### Изменить модель Claude

В константе `MODEL` (строка ~13) измени на нужную версию:
```javascript
const MODEL = 'claude-opus-4-6'; // или claude-sonnet-4-6
```

## 📊 SUMMARY.json - пример

```json
{
  "generated_at": "2024-01-15T10:23:45.123Z",
  "total_processed": 10,
  "submitted": [
    {
      "name": "Turborepo SSRF + Token Leak",
      "tier": "CRITICAL",
      "bounty": "5000-10000",
      "probability": 85,
      "report_dir": "h1-reports/turborepo-ssrf-token-leak"
    }
  ],
  "skipped": [
    {
      "name": "Some Vuln",
      "reason": "Duplicate of report #12345"
    }
  ],
  "priority_order": [
    "1. Turborepo SSRF + Token Leak",
    "2. SWR SSR Data Leak"
  ]
}
```

## 🛡️ Что проверяет скрипт

Для каждой уязвимости Claude анализирует:

### ✅ HackerOne Duplicate Check
- Поиск идентичных report на HackerOne
- Проверка похожих уязвимостей в том же репо
- Проверка похожих attack vector'ов

### ✅ Validity Assessment (Score 0-5)
- [ ] Real Impact? - Есть ли реальный impact?
- [ ] Reproducible? - Можно ли воспроизвести?
- [ ] Severity Justified? - Оценка корректна?
- [ ] Company's Scope? - В scope ли компании?
- [ ] Unique Finding? - Первый ли раз это находится?

**Пороговое значение**: Score должен быть >= 4 для сабмита

### ✅ Bounty Analysis
- Исторические данные о выплатах похожих уязвимостей
- Прогноз tier'а (CRITICAL/HIGH/MEDIUM/LOW)
- Estimated range в USD
- Probability выплаты (%)

**Пороговое значение**: Probability должен быть >= 70% для сабмита

### ✅ PoC Generation
- Автоматическая генерация working PoC скрипта
- На языке подходящем для уязвимости
- С комментариями и инструкциями
- Готовый к copy-paste использованию

### ✅ HackerOne Report
- Markdown отчет в стандартной H1 структуре
- Включает CVSS score и vector
- Attack scenario с пошаговыми инструкциями
- Impact assessment (Confidentiality/Integrity/Availability)
- Remediation recommendations

## 🎨 Что делать если скрипт упал?

### Ошибка: "vulnerabilities.json not found"
```bash
# Убедись что файл vulnerabilities.json есть в текущей папке
ls vulnerabilities.json
```

### Ошибка: "API Error"
- Проверь интернет соединение
- Убедись что API endpoint доступен
- Попробуй запустить снова (может быть временная ошибка API)

### Ошибка: "No JSON found in response"
- Claude вернул текст вместо JSON
- Скрипт пытается распарсить и может упасть
- Проверь содержимое `h1-reports/*/analysis.json` для debug

## 📈 Лучшие практики

1. **Перед запуском**:
   - Проверь что все уязвимости в `vulnerabilities.json` имеют правильную структуру
   - Убедись что репозитории в scope HackerOne программ
   - Найти последние условия программ (bounty ranges меняются)

2. **После запуска**:
   - Перепроверь analysis.json для каждой уязвимости
   - Вручную обновить CVSS score если нужно
   - Добавить свои детали и уточнения в HACKERONE_REPORT.md
   - Протестировать PoC перед отправкой

3. **При отправке**:
   - Отправляй в порядке приоритета (сверху вниз)
   - Включай PoC как attachment или inline code block
   - Используй H1 Template feature если доступно
   - Добавь screenshots/videos если applicable

## 🚀 Примеры использования

### Обработка только CRITICAL уязвимостей

Отредактируй `vulnerabilities.json` и оставь только:
```json
[
  { "name": "Turborepo SSRF...", ... },
  { "name": "SWR SSR Data Leak", ... },
  { "name": "Vercel CLI RCE...", ... }
]
```

### Запуск и сохранение логов

```bash
node hackerone-vulnerability-processor.js | tee processing.log
```

### Генерация только репортов (повторный запуск)

Скрипт перезапишет все файлы в `h1-reports/`. Если нужны старые версии - сделай backup:
```bash
cp -r h1-reports h1-reports-backup-$(date +%s)
```

## 📞 Troubleshooting

| Проблема | Решение |
|----------|---------|
| Медленный запуск | Скрипт делает паузы между запросами - это нормально для rate limiting |
| Много SKIP'нутых | Проверь validity_assessment в analysis.json - может быть недостаточный score |
| PoC не работает | Некоторые PoC автогенерируемые - может потребоваться ручное редактирование |
| Отчет слишком короткий | Возможно Claude недостаточно context'а - добавь больше деталей в vulnerabilities.json |

## 📝 License

Используй результаты ответственно и только для authorized security testing.

---

**Версия**: 1.0  
**Последнее обновление**: 2024-01-15  
**Автор**: Security Automation Tool
