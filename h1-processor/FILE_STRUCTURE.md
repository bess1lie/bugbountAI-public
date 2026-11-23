# 📁 HackerOne Vulnerability Processor - File Structure

## 🎯 Главные файлы (используй для запуска)

### 1. **hackerone-vulnerability-processor.js** ⭐
- **Что это**: Главный скрипт, который обрабатывает уязвимости
- **Размер**: ~500 строк кода
- **Как запустить**: `node hackerone-vulnerability-processor.js`
- **Что делает**:
  - Читает `vulnerabilities.json`
  - Для каждой уязвимости вызывает Claude API
  - Генерирует PoC и HackerOne репорты
  - Сохраняет результаты в папке `h1-reports/`
  - Выводит приоритизированный список в консоль
- **Требования**:
  - Node.js v16+
  - Файл `vulnerabilities.json` в текущей папке
  - Доступ в интернет (для Claude API)
- **Время выполнения**: ~5-10 минут для 10 уязвимостей

### 2. **vulnerabilities.json** ⭐
- **Что это**: Входной файл со списком уязвимостей для анализа
- **Формат**: JSON массив объектов
- **Структура одной уязвимости**:
  ```json
  {
    "name": "Название уязвимости",
    "repo": "owner/repo",
    "type": "Тип (XSS, SSRF, RCE, etc)",
    "package": "npm-package-name",
    "description": "Детальное описание...",
    "files": ["path/file.ts:lines"],
    "severity": "CRITICAL|HIGH|MEDIUM|LOW",
    "prerequisites": ["requirement 1", "requirement 2"],
    "cve": null
  }
  ```
- **Как использовать**:
  - Отредактируй для своих уязвимостей
  - Добавляй или удаляй элементы массива
  - Убедись что JSON валидный (используй jsonlint.com)
  - Сохрани и запусти скрипт

---

## 📚 Документация (читай для понимания)

### 3. **README.md** 📖
- **Что это**: Подробная техническая документация
- **Содержит**:
  - Полное описание функционала
  - Инструкции по установке
  - Структуру выходных данных
  - Best practices
  - Troubleshooting
- **Когда читать**: Когда нужны полные детали о том как работает система

### 4. **QUICK-START.md** 🚀
- **Что это**: Краткое руководство для быстрого начала
- **Содержит**:
  - 5-минутная setup инструкция
  - Пошаговые примеры
  - Как использовать результаты
  - Как отправить на HackerOne
  - Pro tips и troubleshooting
- **Когда читать**: Когда срочно нужно начать работу
- **Для кого**: Для новичков или когда торопишься

### 5. **FILE_STRUCTURE.md** (этот файл) 📋
- **Что это**: Описание всех файлов в проекте
- **Помогает**: Найти нужный файл и понять его назначение
- **Когда читать**: Когда не знаешь где найти нужную информацию

---

## 📊 Выходные данные (автоматически генерируются)

### Папка: `h1-reports/` (создается автоматически)

```
h1-reports/
├── SUMMARY.json                    # Общая статистика и приоритет-лист
├── vulnerability-name-1/           # Папка для каждой уязвимости
│   ├── analysis.json              # Полный анализ от Claude
│   ├── poc.js                     # Готовый PoC скрипт
│   └── HACKERONE_REPORT.md        # Готовый отчет для H1
├── vulnerability-name-2/
│   ├── analysis.json
│   ├── poc.js
│   └── HACKERONE_REPORT.md
└── ...
```

#### Что находится в каждой папке уязвимости:

**analysis.json** (для внутреннего анализа):
```json
{
  "h1_duplicate_check": {
    "status": "clear|duplicate_found|unable_to_verify",
    "duplicate_link": "url or null",
    "reasoning": "explanation"
  },
  "validity_assessment": {
    "score": 0-5,
    "real_impact": true/false,
    "reproducible": true/false,
    // ... остальные поля
  },
  "bounty_analysis": {
    "tier": "CRITICAL|HIGH|MEDIUM|LOW",
    "estimated_bounty_usd": "$X-$Y",
    "payout_probability_percent": 0-100
  },
  // ... остальные поля анализа
}
```

**poc.js** (для тестирования):
- Автоматически генерируемый скрипт
- Полностью функциональный
- Содержит инструкции в комментариях
- Можно запустить как: `node poc.js`
- Рекомендуется отредактировать перед отправкой

**HACKERONE_REPORT.md** (для сабмита на H1):
- Markdown формат готовый для копирования
- Содержит:
  - Заголовок и summary
  - Classification (CWE, CVSS, severity)
  - Technical details
  - Attack scenario
  - PoC код
  - Impact assessment
  - Remediation
  - References

**SUMMARY.json** (в корне h1-reports):
```json
{
  "generated_at": "2024-01-15T...",
  "total_processed": 10,
  "submitted": [
    {
      "name": "Vulnerability Name",
      "tier": "CRITICAL",
      "bounty": "5000-10000",
      "probability": 85,
      "report_dir": "h1-reports/..."
    }
  ],
  "skipped": [...],
  "priority_order": ["1. ...", "2. ..."]
}
```

---

## 🔍 Примеры файлов (для reference)

### 6. **EXAMPLE-analysis.json** 📝
- **Что это**: Пример заполненного файла analysis.json
- **Показывает**: Как выглядит полный анализ от Claude
- **Используй как**: Шаблон для понимания структуры результатов
- **Для чего**: Reference когда нужно понять как интерпретировать результаты

### 7. **EXAMPLE-poc.js** 💻
- **Что это**: Пример автогенерируемого PoC скрипта
- **Показывает**: Как выглядит готовый PoC
- **Содержит**:
  - Полностью функциональный код
  - Подробные комментарии
  - Инструкции по использованию
  - Примеры эксплуатации
- **Используй как**: Шаблон или reference для своего PoC

### 8. **EXAMPLE-HACKERONE_REPORT.md** 📄
- **Что это**: Пример готового HackerOne репорта
- **Показывает**: Как должен выглядеть финальный отчет
- **Содержит**:
  - Правильный формат
  - Все необходимые секции
  - Примеры текста
  - Структура CVSS
- **Используй как**: Шаблон для своих репортов или reference

---

## ⚙️ Конфигурационные файлы

### 9. **package.json** ⚡
- **Что это**: npm конфигурация проекта
- **Содержит**:
  - Информацию о проекте
  - Scripts для удобного запуска
  - Требования к Node.js версии
- **Useful scripts**:
  - `npm start` → запустить скрипт
  - `npm run clean` → удалить результаты
  - `npm run reset` → очистить и запустить заново

---

## 🗂️ Рекомендуемая структура папок

### Для одного проекта:
```
hackerone-processor/
├── hackerone-vulnerability-processor.js
├── vulnerabilities.json
├── package.json
├── README.md
├── QUICK-START.md
├── FILE_STRUCTURE.md
├── h1-reports/  (автогенерируется)
│   ├── SUMMARY.json
│   ├── vuln-1/
│   ├── vuln-2/
│   └── ...
└── backups/  (опционально)
    └── h1-reports-2024-01-15.zip
```

### Для нескольких проектов:
```
hackerone-projects/
├── common/
│   ├── hackerone-vulnerability-processor.js
│   ├── README.md
│   └── QUICK-START.md
├── vercel-hunt/
│   ├── vulnerabilities.json
│   ├── h1-reports/
│   └── notes.md
├── nextjs-hunt/
│   ├── vulnerabilities.json
│   ├── h1-reports/
│   └── notes.md
└── other-hunt/
    ├── vulnerabilities.json
    ├── h1-reports/
    └── notes.md
```

---

## 📖 Как использовать эти файлы

### Сценарий 1: "Хочу быстро начать"
1. Прочитай **QUICK-START.md** (5 минут)
2. Отредактируй **vulnerabilities.json** для своих уязвимостей
3. Запусти: `node hackerone-vulnerability-processor.js`
4. Используй результаты из **h1-reports/**

### Сценарий 2: "Нужны полные детали"
1. Прочитай **README.md** полностью
2. Посмотри **EXAMPLE-analysis.json**, **EXAMPLE-poc.js**, **EXAMPLE-HACKERONE_REPORT.md**
3. Отредактируй **vulnerabilities.json**
4. Запусти скрипт
5. Вручную улучши полученные результаты

### Сценарий 3: "Что-то не работает"
1. Прочитай **QUICK-START.md** → Troubleshooting section
2. Если не помогает, прочитай **README.md** → Troubleshooting section
3. Проверь:
   - Node.js версия: `node --version`
   - JSON валидность: используй jsonlint.com
   - API доступ: проверь интернет соединение

### Сценарий 4: "Хочу модифицировать скрипт"
1. Прочитай **README.md** → "Как модифицировать скрипт"
2. Отредактируй **hackerone-vulnerability-processor.js**
3. Тестируй изменения на одной уязвимости
4. Запусти полный процесс

---

## 🎯 Файлы которые ты НЕ должен редактировать

❌ **hackerone-vulnerability-processor.js** - только если ты хочешь изменить логику
❌ **package.json** - только если добавляешь зависимости
❌ **README.md, QUICK-START.md** - только если нашел ошибку

---

## ✅ Файлы которые ты ДОЛЖЕН отредактировать

✅ **vulnerabilities.json** - добавь свои уязвимости
✅ **h1-reports/*/HACKERONE_REPORT.md** - персонализируй перед отправкой
✅ **h1-reports/*/poc.js** - улучши PoC если нужно

---

## 📊 Размеры файлов (примерно)

| Файл | Размер | Тип |
|------|--------|-----|
| hackerone-vulnerability-processor.js | 15KB | JavaScript |
| vulnerabilities.json | 10-50KB | JSON |
| h1-reports/*/analysis.json | 5-10KB | JSON |
| h1-reports/*/poc.js | 5-20KB | JavaScript |
| h1-reports/*/HACKERONE_REPORT.md | 10-20KB | Markdown |
| README.md | 30KB | Markdown |
| QUICK-START.md | 20KB | Markdown |

---

## 🔄 Workflow: От начала до конца

```
1. Отредактируй vulnerabilities.json
   ↓
2. Запусти: node hackerone-vulnerability-processor.js
   ↓
3. Скрипт генерирует h1-reports/
   ├── SUMMARY.json (приоритет-лист)
   └── каждая уязвимость/
       ├── analysis.json (оценка)
       ├── poc.js (PoC)
       └── HACKERONE_REPORT.md (отчет)
   ↓
4. Проверь SUMMARY.json для приоритета
   ↓
5. Для каждой уязвимости (в порядке приоритета):
   ├── Прочитай analysis.json (валидна ли?)
   ├── Улучши poc.js (если нужно)
   ├── Персонализируй HACKERONE_REPORT.md
   └── Отправь на HackerOne
   ↓
6. Жди ответа от H1
   ↓
7. Получи баунти! 🎉
```

---

## 🆘 Где найти помощь

- **Технические вопросы**: Смотри **README.md** → Troubleshooting
- **Быстрые вопросы**: Смотри **QUICK-START.md** → FAQ
- **Как использовать результаты**: Смотри **QUICK-START.md** → Usage section
- **Детали анализа**: Смотри **EXAMPLE-analysis.json**
- **Как должен выглядеть PoC**: Смотри **EXAMPLE-poc.js**
- **Как должен выглядеть репорт**: Смотри **EXAMPLE-HACKERONE_REPORT.md**

---

**Версия**: 1.0  
**Последнее обновление**: 2024-01-15  
**Все файлы готовы к использованию!** ✅
