# mysw_bot 3.7.1 — Network Reliability & Alert Delivery

QA-документация релиза 3.7.1.

## Состав раздела

| Файл | Содержание |
|---|---|
| `architecture.md` | Изменения архитектуры: gateway-диагностика, фазовые HTTPS-пробы, job-guard |
| `security.md` | Модель админ-доступа (allowlist), что НЕ изменилось в безопасности |
| `network-diagnostics.md` | Диагностика Tailscale gateway + фазовые HTTPS-пробы (DNS/TCP/TLS/HTTP) |
| `alert-delivery.md` | Аудит netc_alerts_job (12 пунктов), поведение при ошибках доставки |
| `deployment-rollback.md` | Деплой через `/usr/local/sbin/mybot-deploy`, откат, блокировка без ADMIN_IDS |
| `qa-report.md` | Результаты тестирования: 448 unit-тестов, CI |
| `final-report.md` | Финальный отчёт по спецификации 3.7.1 |

## Ключевые решения релиза

1. **Админ-модель**: назначенные админы только из `ADMIN_IDS` (env). `/start` не назначает админов. `ALLOW_ANY_AUTHENTICATED_ADMIN` по умолчанию `"0"`.
2. **Gateway-диагностика**: read-only `tailscale ping` до peer `mysw-gw` (latency/loss/path Direct/DERP/Unknown). CLI отсутствует или нет ответа → UNKNOWN, никогда 0 ms / 0% / Healthy.
3. **Фазовые HTTPS-пробы**: DNS → TCP → TLS → HTTP измеряются отдельно; недостижённая фаза остаётся `None` (никогда 0); timeout не повышается, чтобы спрятать медленность.
4. **netc_alerts_job**: re-entry guard (asyncio.Lock), изоляция ошибок проверок (`return_exceptions=True`), состояние сохраняется каждый тик.
5. **UNKNOWN ≠ аварийa и ≠ восстановление**: движок алертов при None не открывает и не закрывает инциденты.

## Статус релиза

- Код: готов (commit `b3a85ec`), 448/448 тестов зелёные.
- CI: green (см. `qa-report.md`).
- Production deploy: **НЕ выполнен**. Причина: (1) ADMIN_IDS владельца не подтверждён — деплой запрещён спецификацией §3.3/§13; (2) сервер GMKtec был недоступен на момент релиза.