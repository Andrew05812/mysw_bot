# Сетевая диагностика 3.7.1

## 1. Tailscale gateway (§4)

### Механизм

`_netc_gateway_ping` выполняет на хосте (через `host_run`, ssh на 172.17.0.1):

```
timeout <T> tailscale ping -c <N> mysw-gw
```

- peer валидируется regex `^[A-Za-z0-9._-]{1,63}$`, иначе fallback `mysw-gw`
  (защита от инъекции в команду);
- attempts клампится 2..8, timeout 5..60 с;
- команда read-only; сетевые настройки не меняются (§8).

### Парсинг и честность

`parse_tailscale_ping_output` recognises только строки вида
`pong from ... via X in N ms` (latency 0..60000 мс). Пути: `direct` (через
peer-адрес) и `derp` (`via derp(...)`).

`summarize_tailscale_ping`:

| Ситуация | ok | latency | loss |
|---|---|---|---|
| есть pong | True | avg/min/max по ответам | % без ответа |
| явное «down or offline»/«no reply» | False | None | 100.0 |
| CLI отсутствует / пустой вывод / SSH-ошибка | **None (UNKNOWN)** | **None** | **None** |

UNKNOWN никогда не интерпретируется движком как авария или восстановление
(правило `BOOL_HEALTH_RULES` в `alert_engine`: value None -> состояние сохраняется).

### Пороги (network_config, секция `tailscale_gateway`)

warn: latency > 200 мс, loss > 20%; crit: latency > 500 мс, loss > 50%
(warn — только информация в UI; алерты только crit, confirm=2, cooldown 1800 с).

### UI

Кнопка «🌉 Gateway» (`netc:gw`) в Network Center; экран показывает статус,
latency (avg/min/max), loss, путь (Direct/DERP relay/Unknown). Неизвестные
значения не заменяются нулями.

## 2. Фазовые HTTPS-пробы (§5)

### Зачем

Симптом: HTTPS-пробы показывали ~5.3-5.5 с при timeout 5 с, тогда как TCP-пробы
к тем же целям — 50/88 мс. Ранняя версия (один `urllib.request` с общим timeout)
не позволяла определить, какая фаза съедает время. Выводы без измерений
запрещены — поэтому probe разбит на фазы.

### Реализация

```
dns_ms   socket.getaddrinfo(host, port)        # системный резолвер
tcp_ms   socket.socket + connect(addr)          # первый работоспособный адрес
tls_ms   ssl.create_default_context().wrap_socket(sock, server_hostname=host)
http_ms  raw HEAD-запрос, чтение status line
total_ms честная сумма.elapsed по monotonic
```

Семантика:

- фаза не достигнута -> `None` (в UI `?`, никогда 0);
- ошибка: `"<фаза>: <деталь>"`; `timeout` отличается от прочих (`isinstance(e, socket.timeout)`);
- HTTP status: 200..399 -> ok=True; иначе ok=False, `error="status=NNN"`;
- `http://`-цели: TLS-фаза отсутствует (None), не «пропущена с 0»;
- timeout передаётся сокету как есть — НЕ повышается для сокрытия медленности;
- суммарное время может превышать timeout (DNS + TCP + TLS + HTTP per-phase) —
  это честно и видно в разбивке;
- TLS-верификация включена; сокеты закрываются в `finally`.

### Ограничение DNS-фазы

`socket.getaddrinfo` не принимает timeout. Медленный системный резолвер
отразится в `dns_ms` (и в общем total), но прервать его нельзя без отдельего
резолвера. Если `dns_ms` >> остального — проблема в resolv.conf/DNS-сервере,
а не в удалённом сайте. Это и есть назначение фазовой разбивки: 5.3 с теперь
будет атрибутированы (например `dns:5200 tcp:50 tls:? http:?`).

### Интерпретация в UI

`render_connectivity` / пробы: `[dns:5 tcp:48 tls:120 http:80]` — видно, где
задержка. Недостижённые: `[dns:5 tcp:48 tls:? http:?]` при `tls: timeout`.

## 3. Тесты

- `tests/unit/test_gateway_diagnostics.py` — 33 теста (§4, commit 228ab08);
- `tests/unit/test_https_phases.py` — 16 тестов (§5, commit b3a85ec);
- все детерминированные, без реальной сети и Telegram API (§10).