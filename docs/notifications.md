# Notifications

## Architecture

```
Pipeline → NotificationManager → FilterEngine → Deduplicator → SeverityFilter → Queue → Providers
```

## Providers

| Provider | Status | Use |
|----------|--------|-----|
| **Telegram** | Active | Primary — operational events |
| **Console** | Active | Debug logging |
| Email | Available | SMTP-based delivery |
| Webhook | Available | Generic HTTP POST |
| Matrix | Available | Matrix/Synapse rooms |

## Operational Events (Telegram)

Only 9 events reach Telegram. All internal diagnostics are logged only.

| # | Event | Trigger | Action Required? |
|---|-------|---------|-----------------|
| 1 | 🚀 Hunt Started | Session begins | No |
| 2 | 🎯 New Target | Pipeline switches host | No |
| 3 | 📊 Heartbeat | Every 30 minutes | No |
| 4 | 🧠 High Confidence Hypothesis | Confidence ≥ 80% | Review later |
| 5 | 🟡 Potential Finding | Vulnerability detected | Review soon |
| 6 | 🔴 Verified Finding | Exploit confirmed | **YES — open laptop** |
| 7 | ✅ Target Exhausted | Target fully tested | No |
| 8 | 🏁 Program Exhausted | All targets done | Review results |
| 9 | ❌ Critical Error | Pipeline crash/recovery fail | **YES — investigate** |

## Notification Format

### Hunt Started
```
🚀 Hunt Started

Program: Robinhood HackerOne
Target: robinhood.com

Queue:
1. robinhood.com
2. api.robinhood.com
3. invest.robinhood.com
```

### Heartbeat
```
📊 Hunt Status

Runtime: 2h 11m

Targets completed: 2/8
Endpoints tested: 3874
Requests sent: 68123

Current module: SSRF
Current target: api.robinhood.com

Findings: 0 verified, 2 under verification
```

### Verified Finding
```
🔴 VERIFIED

Program: Robinhood
Severity: High
Category: IDOR

Evidence saved.
Generating report...
```

## Configuration

```bash
# .env
TELEGRAM_BOT_TOKEN=your_bot_token
TELEGRAM_CHAT_ID=your_chat_id
```

## Filter Rules

The notification system applies these filters before delivery:

1. **Deduplication** — identical events suppressed within 60-second window
2. **Severity gate** — configurable minimum severity
3. **Rate limiting** — max messages per minute per provider
4. **Event filter** — only 9 operational events pass through

## Design Principle

> Every notification must answer: "Do I need to open my laptop right now?"
> If the answer is no, the notification stays in logs.
