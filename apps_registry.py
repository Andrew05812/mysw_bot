"""Application/service registry for mysw_bot 3.6.0.

Pure module: registry data + rendering only, no telegram/docker/IO imports.
Entries describe REAL services verified on the host (docker containers and
systemd units). Third-party projects are read-only info cards: the bot never
changes their configuration (spec 3.6.0 §6/§14). Only TG-VIDEO keeps its
existing manage menu (callback app_tgvideo) as it did before 3.6.0.
"""
from __future__ import annotations

# category id -> human label (display order matters)
CATEGORIES = [
    ("media", "Медиа"),
    ("net", "Сеть"),
    ("infra", "Инфраструктура"),
    ("monitor", "Мониторинг"),
]
CAT_LABELS = dict(CATEGORIES)

STATUS_ICON = {
    "running": "🟢", "active": "🟢",
    "exited": "🔴", "inactive": "🔴", "dead": "🔴", "failed": "🔴",
}

APPS = [
    {
        "id": "tgvideo",
        "name": "TG-VIDEO",
        "emoji": "🎬",
        "cat": "media",
        "kind": "systemd",
        "target": "tg-video.service",
        "desc": "Панель пересылки видео: статус, источники, бэкапы, управление службой.",
        "manage": "app_tgvideo",
    },
    {
        "id": "mybot",
        "name": "mysw_bot",
        "emoji": "🤖",
        "cat": "infra",
        "kind": "docker",
        "target": "mybot",
        "desc": "Этот бот: панель управления сервером GMKtec.",
        "manage": None,
    },
    {
        "id": "uptimekuma",
        "name": "Uptime Kuma",
        "emoji": "🩺",
        "cat": "monitor",
        "kind": "docker",
        "target": "uptime-kuma",
        "desc": "Мониторинг доступности сервисов. Read-only.",
        "manage": None,
    },
    {
        "id": "railwaywizzard",
        "name": "RailwayWizzard",
        "emoji": "🚂",
        "cat": "infra",
        "kind": "docker_prefix",
        "target": "railwaywizzard-",
        "desc": "Стек RailwayWizzard (app, bot_service, postgres). Read-only.",
        "manage": None,
    },
    {
        "id": "samba",
        "name": "Samba",
        "emoji": "📂",
        "cat": "infra",
        "kind": "docker",
        "target": "samba",
        "desc": "Файловый доступ SMB. Read-only.",
        "manage": None,
    },
    {
        "id": "xray",
        "name": "Xray",
        "emoji": "🛡",
        "cat": "net",
        "kind": "systemd",
        "target": "xray",
        "desc": "Прокси-сервер VLESS/REALITY. Read-only.",
        "manage": None,
    },
    {
        "id": "cloudflared",
        "name": "Cloudflare Tunnel",
        "emoji": "☁️",
        "cat": "net",
        "kind": "systemd",
        "target": "cloudflared",
        "desc": "Туннель Cloudflare. Read-only.",
        "manage": None,
    },
    {
        "id": "tailscale",
        "name": "Tailscale",
        "emoji": "🔒",
        "cat": "net",
        "kind": "systemd",
        "target": "tailscaled",
        "desc": "Приватная mesh-сеть между устройствами. Read-only.",
        "manage": None,
    },
    {
        "id": "dashboard",
        "name": "mysw-dashboard",
        "emoji": "📟",
        "cat": "monitor",
        "kind": "systemd",
        "target": "mysw-dashboard",
        "desc": "Веб-дашборд сервера. Read-only.",
        "manage": None,
    },
    {
        "id": "tgwsproxy",
        "name": "tg-ws-proxy-test",
        "emoji": "🧪",
        "cat": "net",
        "kind": "docker",
        "target": "tg-ws-proxy-test",
        "desc": "Тестовый WebSocket-прокси Telegram. Read-only.",
        "manage": None,
    },
]

APP_BY_ID = {a["id"]: a for a in APPS}


def status_icon(status):
    """Map a docker/systemd state string to an icon; unknown -> ⚪️."""
    if not status:
        return "⚪️"
    return STATUS_ICON.get(str(status).lower(), "🟡")


def systemd_units():
    return [a["target"] for a in APPS if a["kind"] == "systemd"]


def docker_targets():
    """Exact container names (kind=docker) plus prefixes (kind=docker_prefix)."""
    exact, prefixes = [], []
    for a in APPS:
        if a["kind"] == "docker":
            exact.append(a["target"])
        elif a["kind"] == "docker_prefix":
            prefixes.append(a["target"])
    return exact, prefixes


def grouped_apps():
    """Yield (cat_id, cat_label, [apps]) in CATEGORIES order; skips empty cats."""
    out = []
    for cat_id, label in CATEGORIES:
        items = [a for a in APPS if a["cat"] == cat_id]
        if items:
            out.append((cat_id, label, items))
    return out


def apps_list_text(statuses: dict) -> str:
    """statuses: app_id -> state string ('running'/'active'/... or None)."""
    lines = ["📱 *Приложения и сервисы*\n"]
    for _cat_id, cat_label, items in grouped_apps():
        lines.append(f"*{cat_label}*")
        for a in items:
            st = statuses.get(a["id"])
            lines.append(f"{status_icon(st)} {a['emoji']} {a['name']}")
        lines.append("")
    lines.append("Нажми на приложение для подробностей.")
    return "\n".join(lines).rstrip()


def app_card_text(app: dict, status) -> str:
    st = str(status).lower() if status else None
    kind_label = {"docker": "Docker-контейнер",
                  "docker_prefix": "Docker (группа контейнеров)",
                  "systemd": "systemd-юнит"}.get(app["kind"], app["kind"])
    icon = status_icon(st)
    state = st if st else "н/д"
    manage_note = ("Управление доступно в разделе TG-VIDEO."
                   if app.get("manage") else "Только просмотр (read-only).")
    return (
        f"{app['emoji']} *{app['name']}*\n\n"
        f"Категория: {CAT_LABELS.get(app['cat'], app['cat'])}\n"
        f"Тип: {kind_label}\n"
        f"Цель: `{app['target']}`\n"
        f"Статус: {icon} `{state}`\n\n"
        f"{app['desc']}\n{manage_note}"
    )


def apps_kb_rows():
    """[(label, callback_data)] rows: manage-callback for TG-VIDEO, info cards otherwise."""
    rows = []
    row = []
    for a in APPS:
        cb = a.get("manage") or f"appinfo_{a['id']}"
        row.append((f"{a['emoji']} {a['name']}", cb))
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    rows.append([("🔙 Назад", "apps_back")])
    return rows