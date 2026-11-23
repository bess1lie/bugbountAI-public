# Notifications

Implemented in `framework/notifications/` and `framework/events/`. Console
delivery is always registered; external delivery requires explicit
configuration. No live provider was contacted while writing this document.

## Architecture

```
EventBus → subscribers → NotificationManager (filter → dedup → severity → queue)
         → providers (Console always; Telegram when configured)
```

`NotificationManager` is created in `framework/cli/main.py::_load_components()`.
`NotificationConfig.from_env()` reads `.env` / environment; `ConsoleProvider` is
added unconditionally and `TelegramProvider` only when both bot token and chat
ID are set (`is_valid()`). Other provider classes (Email, Webhook, Matrix,
Slack, Discord) are importable but are **not** auto-registered by the manager.

## Providers

| Provider | Status in manager | Use |
|---|---|---|
| Console | Always registered | Structured debug/operational logging |
| Telegram | Only with `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID` | Optional operational events |
| Email / Webhook / Matrix / Slack / Discord | Classes exist, not auto-registered | Require manual wiring via `add_provider()` |

Telegram delivery uses a guarded `httpx` client and first checks
`https://api.telegram.org/` with `RequestGuard`; with the public synthetic
scope this destination is out of scope, so live Telegram notifications are
disabled unless the operator explicitly changes the scope outside the tracked
example (see [docs/SCOPE_SETUP.md](SCOPE_SETUP.md)).

## Event model

`framework/events/models.py::EventType` defines the runtime events actually
published on the bus: target lifecycle (`TARGET_DISCOVERED`, `TARGET_QUEUED`,
`TARGET_STARTED`, `TARGET_PAUSED`, `TARGET_FINISHED`), finding lifecycle
(`FINDING_CREATED`, `FINDING_VALIDATED`, `FINDING_REJECTED`), reports,
recovery, pipeline start/finish, system errors/checkpoints and
`SYSTEM_HALT`/`SHUTDOWN_REQUEST`.

`framework/notifications/models.py::NotificationEvent` lists the notification
event names (including `HIGH_CONFIDENCE_FINDING`, `BUG_FOUND`,
`TARGET_EXHAUSTED`, `PROGRAM_EXHAUSTED`, `CRITICAL_ERROR`, discovery events).
`framework/notifications/subscribers.py` maps bus events to notification
messages; the mapping is partial — not every `NotificationEvent` has a
subscriber in this snapshot. Treat the enum as a vocabulary, not a guarantee
that each event is delivered.

The older "exactly 9 Telegram events" statement is historical design intent,
not an enforced allowlist in the current code.

## Message format

Messages are built in `framework/notifications/builder.py` and use
MarkdownV2-compatible escaping in the Telegram provider (see
`framework/notifications/providers/telegram_provider.py`). A legacy
`TelegramNotifier` in `framework/notifications/telegram.py` also exists with a
10-minute heartbeat helper; it is separate from the provider used by
`NotificationManager`. Do not assume both paths are active in the same run.

Illustrative message (synthetic target only):

```text
🔴 VERIFIED
Program: Fictional Lab
Severity: High
Category: IDOR
Evidence saved. Generating report...
```

Program/target names in examples are fictional; never send real program data to
an external provider without authorization (see
[DATA_HANDLING.md](../DATA_HANDLING.md)).

## Configuration

```bash
# .env — placeholders only in this repository
TELEGRAM_BOT_TOKEN=replace-with-dummy-token
TELEGRAM_CHAT_ID=000000000

NOTIFICATIONS_ENABLED=true
NOTIFICATION_MODE=normal          # normal | verbose
NOTIFY_LOW=false
NOTIFY_MEDIUM=true
NOTIFY_HIGH=true
NOTIFY_CRITICAL=true
NOTIFY_PIPELINE=false
NOTIFY_CHECKPOINT=false
NOTIFY_REPORTS=true

RATE_LIMIT_PER_MINUTE=20
DEDUP_WINDOW_SECONDS=300
BATCH_INTERVAL_SECONDS=1800
RETRY_COUNT=3
MAX_MESSAGE_LENGTH=4000
```

All keys above are read by `NotificationConfig.from_env()`; see `.env.example`
for the minimal placeholders. Config values are not a DLP control: outbound
messages may contain target-derived evidence.

## Filters and delivery behavior

Applied in `NotificationManager.notify()` / supporting modules:

1. **Event filters** — `NotificationFilterEngine` with predicates such as
   severity/target/program filters (wired selectively).
2. **Deduplication** — `NotificationDeduplicator` with
   `dedup_window_seconds` (default 300s; *not* 60s as older notes said).
3. **Severity gate** — `should_notify_severity()` uses `notify_low/medium/high/critical`.
4. **Queue** — `NotificationQueue` with priority deques and an optional
   per-second limiter (not enabled by default in `NotificationManager`).
5. **Provider rate limit / retry** — Telegram provider enforces
   `rate_limit_per_minute` (default 20) and `retry_count` (default 3).
6. **Batching** — `NotificationBatcher` summarizes buffered messages on a
   `batch_interval_seconds` (default 1800s) cycle.

## Telegram console commands

`framework/notifications/telegram_runtime.py::CommandHandler.COMMANDS` defines
commands including `/start`, `/help`, `/status`, `/stats`, `/history`,
`/findings`, `/reports`, `/logs`, `/graph`, `/queue`, `/pause`, `/resume`,
`/stop`, `/restart`, `/settings`, `/test` and others. They are code definitions,
not a validated live bot; telemetry/console behavior has not been validated
end-to-end in this snapshot.

## Design principle

> Every external notification should answer: "Do I need to open my laptop right
> now?" If the answer is no, keep it in the logs.
