# Доставка уведомлений: durable outbox 3.8.0 (§7)

## Принцип: save-first, then send

`send_alerts()` и `sec:tsend` **сначала** сохраняют событие в
`notification_outbox` (+ строки `notification_deliveries` на каждого
получателя), и только потом пытаются отправить. Краш между этими шагами
не теряет уведомление: событие лежит в БД и подхватится планировщиком.

## Состояния

Outbox-событие: `PENDING → SENDING → SENT` | `RETRY` | `DEAD_LETTER`.
Delivery (на получателя): те же состояния, `UNIQUE(outbox_id, user_id)`.

- `SENDING` дольше `SENDING_STALE_SECONDS=300` считается брошенным крашем
  и пере-кламится (`outbox_claim`).
- `DEAD_LETTER` — исчерпан бюджет попыток (`outbox_max_attempts`, дефолт 8)
  или постоянная ошибка чата (`CAT_CHAT`). Доступен retry вручную
  (`outbox_retry_dead`) из Security Center.

## Получатели

Только `authorized_accounts`: вошёл пароль хотя бы раз + не заблокирован +
`notify_enabled`. **Нет fallback'а на ADMIN_ID**: пустой список получателей
→ событие сохраняется, доставка пропускается безопасно. Блокировка или
mute получателя после постановки в очередь → delivery уходит в
DEAD_LETTER без retry-шторма.

## Идемпотентность

`make_idempotency_key(incident, transition)` — UNIQUE-ключ в БД.
Алерты: digest текста + 5-минутное окно (`int(time/300)`) — повторяющийся
инцидент не флудит очередь, но distintas-события (отличающийся текст/окно)
не теряются.

## Ретраи

Exponential backoff + jitter:
`delay = min(3600, 30 * 2^(attempts-1)) + jitter`
(`BACKOFF_BASE_SECONDS=30`, `BACKOFF_CAP_SECONDS=3600`; jitter —
детерминизирован через injectable `jitter` в тестах).

Категории ошибок (`_classify_telegram_error`):

| Категория | Триггер | Поведение |
|---|---|---|
| `rate_limit` | «Too Many Requests» / retry_after | ретрай, honoring retry_after |
| `network` | timeout/connection | ретрай по backoff |
| `chat` | chat not found / bot blocked / deactivated | сразу DEAD_LETTER (permanent) |
| `unknown` | прочее | ретрай по backoff до лимита |

## Планировщик

`outbox_dispatch_job` — job каждые 30 c: claim до 5 due-событий, доставка
per-recipient, запись результата каждой доставки. Никогда не роняет
приложение (исключения глотаются, логируются классом).

## Логирование

Текст уведомлений и ID получателей в логи не пишутся; только имя класса
ошибки и счётчики прохода.

## Тесты

`tests/unit/test_outbox_dispatch.py`, `tests/unit/test_alert_integration.py`:
save-first порядок, дедупликация, backoff-расписание, stale SENDING reclaim,
permanent-chat → DLQ, retry из DLQ, skip не-авторизованных получателей.