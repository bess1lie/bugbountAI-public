# 🚀 HackerOne Vulnerability Processor - Quick Start Guide

## 5-Minute Setup

### 1. Скопируй эти файлы в одну папку:
```
project-folder/
├── hackerone-vulnerability-processor.js
├── vulnerabilities.json
├── README.md
├── QUICK-START.md (этот файл)
└── EXAMPLE-analysis.json (для reference)
```

### 2. Убедись что установлен Node.js:
```bash
node --version  # Should be v16 or higher
npm --version
```

### 3. Запусти скрипт:
```bash
node hackerone-vulnerability-processor.js
```

**Это всё!** Скрипт начнет обрабатывать уязвимости из `vulnerabilities.json`.

---

## ⏱️ Что происходит во время выполнения

```
[1/10] Processing: Turborepo SSRF + Token Leak
════════════════════════════════════════════════════════════
📡 Calling Claude API...
🔍 Parsing response...
✍️  Generating PoC...
📋 Generating HackerOne Report...
✅ SUBMITTED

[2/10] Processing: SWR SSR Data Leak
════════════════════════════════════════════════════════════
📡 Calling Claude API...
...
```

### После завершения ты увидишь:
```
================================================================================
🎯 PRIORITY RANKING FOR HACKERONE SUBMISSION
================================================================================

Rank | Vulnerability Name | Tier | Bounty | Probability | CVSS | Directory
------|----|----|---------|---------|-----|--------
1    | Turborepo SSRF | CRITICAL | $5000-10000 | 85% | 8.6 | h1-reports/turborepo-ssrf...
2    | SWR SSR Data Leak | CRITICAL | $3000-7000 | 78% | 8.7 | h1-reports/swr-ssr...
3    | Vercel CLI RCE | CRITICAL | $4000-8000 | 82% | 8.9 | h1-reports/vercel-cli-rce...
...

✅ Ready to submit: 8 vulnerabilities
⏭️  Skipped: 1
❌ Errors: 1

📂 Reports saved to: /full/path/to/h1-reports
```

---

## 📂 Где найти результаты

Все результаты сохраняются в папке **`h1-reports/`**:

```
h1-reports/
├── SUMMARY.json                     # Общая статистика в JSON
├── turborepo-ssrf-token-leak/
│   ├── analysis.json               # ✅ Полный анализ от Claude
│   ├── poc.js                      # ✅ Рабочий PoC скрипт
│   └── HACKERONE_REPORT.md         # ✅ Готовый репорт для H1
├── swr-ssr-data-leak/
│   ├── analysis.json
│   ├── poc.js
│   └── HACKERONE_REPORT.md
└── ...остальные уязвимости...
```

---

## 📋 Как использовать результаты

### 1️⃣ Просмотр приоритизированного списка

```bash
cat h1-reports/SUMMARY.json | jq
```

Или просто посмотри консольный вывод скрипта - там уже приоритизированный список.

### 2️⃣ Проверить анализ конкретной уязвимости

```bash
cat h1-reports/turborepo-ssrf-token-leak/analysis.json | jq '.bounty_analysis'
```

Ключевые поля для проверки:
- `.h1_duplicate_check.status` - есть ли дубликат?
- `.validity_assessment.score` - валидна ли уязвимость?
- `.bounty_analysis.tier` - какой баунти?
- `.recommendation` - отправлять ли на H1?

### 3️⃣ Проверить PoC

```bash
cat h1-reports/turborepo-ssrf-token-leak/poc.js
# PoC содержит полные инструкции в комментариях
```

### 4️⃣ Прочитать готовый HackerOne репорт

```bash
cat h1-reports/turborepo-ssrf-token-leak/HACKERONE_REPORT.md
# Скопируй содержимое и вставь в H1 форму
```

---

## 🎯 Как отправить на HackerOne

### Для каждой уязвимости (в порядке приоритета):

1. **Открой HackerOne форму**:
   - Перейди на https://hackerone.com/dashboard
   - Выбери нужную программу (vercel, next.js, etc)
   - Нажми "Report vulnerability"

2. **Заполни форму**:
   - **Title**: Скопируй из `HACKERONE_REPORT.md` (строка с `#`)
   - **Vulnerability Report**: Скопируй весь контент из `HACKERONE_REPORT.md`
   - **Attachment**: Прикрепи файл `poc.js`
   - **Severity**: Выбери на основе `analysis.json` → `.bounty_analysis.tier`

3. **Проверь перед отправкой**:
   - Все ссылки рабочие
   - PoC скрипт приложен
   - CVSS score указан корректно
   - Нет личной информации в тексте

4. **Отправь**:
   - Нажми "Submit"
   - Сохрани номер репорта

---

## 🔧 Как модифицировать для своих уязвимостей

### Вариант 1: Добавить уязвимость в vulnerabilities.json

Отредактируй `vulnerabilities.json` и добавь новый объект:

```json
[
  {
    "name": "My New Vulnerability",
    "repo": "company/repo",
    "type": "XSS|SSRF|RCE|etc",
    "package": "npm-package-name",
    "description": "Detailed description of how it works...",
    "files": ["path/to/vulnerable/file.ts:123-145"],
    "severity": "CRITICAL",
    "prerequisites": ["what's needed to exploit"],
    "cve": null
  }
]
```

Затем запусти скрипт снова:
```bash
node hackerone-vulnerability-processor.js
```

### Вариант 2: Обработать только CRITICAL уязвимости

Отредактируй `vulnerabilities.json`, оставив только нужные:

```bash
# Backup original
cp vulnerabilities.json vulnerabilities.json.backup

# Отредактируй и оставь только top vulnerabilities
nano vulnerabilities.json

# Запусти
node hackerone-vulnerability-processor.js
```

### Вариант 3: Улучшить generated PoC

Generated PoC можно и нужно редактировать:

```bash
# Отредактируй PoC после генерации
nano h1-reports/turborepo-ssrf-token-leak/poc.js

# Протестируй локально
node h1-reports/turborepo-ssrf-token-leak/poc.js

# Обновленный PoC вставь в H1 репорт
```

---

## ⚠️ Важные замечания

### 1. Дубликаты на HackerOne
Скрипт проверяет на дубликаты, но это не 100% гарантия. Перед отправкой:
```bash
# Сам проверь в análysis.json:
cat h1-reports/XXX/analysis.json | jq '.h1_duplicate_check'

# Если статус "clear" - отправляй смело
# Если "duplicate_found" - смотри ссылку и skipни эту уязвимость
```

### 2. Rate Limiting
Скрипт делает 2-секундные паузы между запросами. Это нормально - соблюдаем limits API.

### 3. Генерируемый PoC
Автогенерируемый PoC может требовать небольших правок:
- Заполни placeholder значения (`<TARGET_URL>`, `<API_KEY>`)
- Адаптируй под конкретную версию пакета
- Протестируй перед отправкой

### 4. Валидность оценки
Claude дает консервативную оценку. Если ты думаешь что уязвимость более серьёзная:
- Добавь больше деталей в `description` в vulnerabilities.json
- Улучши анализ в `analysis.json` вручную
- Повысь CVSS score если нужно

---

## 🚨 Troubleshooting

### "vulnerabilities.json not found"
```bash
# Убедись что файл в текущей папке
ls -la vulnerabilities.json
```

### "API Error"
- Проверь интернет
- Попробуй запустить снова
- Может быть временная ошибка API

### "Node: command not found"
```bash
# Установи Node.js
# macOS:
brew install node

# Ubuntu/Debian:
sudo apt-get install nodejs npm

# Windows: Download from nodejs.org
```

### PoC не работает
- Проверь что все dependencies установлены
- Посмотри комментарии в poc.js файле
- Отредактируй placeholder значения
- Протестируй локально перед H1

### Скрипт медленный
- Это нормально - он делает паузы между API запросами
- Каждый анализ занимает 30-60 сек
- Для 10 уязвимостей нужно ~5-10 минут

---

## 📊 Пример: От запуска до H1 сабмита

### Шаг 1: Запусти скрипт
```bash
node hackerone-vulnerability-processor.js
```

### Шаг 2: Дождись завершения
```
[10/10] Processing complete!
📊 Results saved to: /full/path/to/h1-reports
```

### Шаг 3: Проверь результаты
```bash
cat h1-reports/SUMMARY.json
# Видишь что готово? Отлично!
```

### Шаг 4: Возьми TOP 3 уязвимости
```bash
# 1. Turborepo SSRF - CRITICAL - $5000-10000
# 2. SWR SSR Data Leak - CRITICAL - $3000-7000  
# 3. Vercel CLI RCE - CRITICAL - $4000-8000
```

### Шаг 5: Отправь на HackerOne
```bash
# Для каждой (в порядке приоритета):
# 1. Открой https://hackerone.com/vercel
# 2. "Report vulnerability"
# 3. Вставь содержимое h1-reports/*/HACKERONE_REPORT.md
# 4. Прикрепи h1-reports/*/poc.js
# 5. Отправь
```

### Шаг 6: Жди ответа
- H1 обычно отвечает в течение 24-48 часов
- Если есть вопросы - ответишь на них
- Если принято - ждешь фикса компании
- Когда fixed - получаешь баунти! 💰

---

## 📞 Полезные команды

```bash
# Показать приоритет-лист в красивом формате
cat h1-reports/SUMMARY.json | jq '.priority_order'

# Показать только SUBMITTED уязвимости
cat h1-reports/SUMMARY.json | jq '.submitted[] | .name'

# Показать оценки валидности
for dir in h1-reports/*/; do 
  echo "$(basename $dir): $(cat $dir/analysis.json | jq '.validity_assessment.score')"
done

# Показать только HIGH/CRITICAL
cat h1-reports/SUMMARY.json | jq '.submitted[] | select(.tier=="CRITICAL" or .tier=="HIGH")'

# Backup результатов
cp -r h1-reports h1-reports-backup-$(date +%s)

# Очистить и запустить заново
rm -rf h1-reports && node hackerone-vulnerability-processor.js
```

---

## 💡 Pro Tips

1. **Запускай несколько раз**: Claude может давать разные оценки. Если сомневаешься - запусти еще раз.

2. **Персонализируй репорты**: Автогенерируемые репорты - это основа. Добавь свои детали, скриншоты, видео.

3. **Группируй похожие**: Если несколько уязвимостей в одном пакете - сначала отправь самую серьезную.

4. **Версия важна**: Всегда указывай точные версии где уязвимость найдена и где fixed.

5. **Ответственное раскрытие**: Дай компании 90 дней на фикс перед публичным раскрытием.

---

## 🎓 Дальнейшее обучение

- **Про CVSS**: https://www.first.org/cvss/
- **HackerOne Best Practices**: https://docs.hackerone.com/en/articles/7942979
- **Responsible Disclosure**: https://securityinitiative.org/disclosure/
- **CWE Reference**: https://cwe.mitre.org/

---

## ✅ Чек-лист перед отправкой

Для каждой уязвимости перед H1 сабмитом:

- [ ] Проверил что это не дубликат (`analysis.json` → `h1_duplicate_check`)
- [ ] Валидность score >= 4 (`analysis.json` → `validity_assessment.score`)
- [ ] PoC работает локально (запустил и протестировал)
- [ ] HACKERONE_REPORT.md имеет правильный формат
- [ ] CVSS score корректный для severity
- [ ] Нет personal information в тексте
- [ ] Все ссылки рабочие
- [ ] PoC файл приложен
- [ ] Выбрана правильная программа на H1

---

**Удачи! 🚀 Надеюсь на большие баунти!**

Если возникнут вопросы - смотри README.md для более подробной документации.
