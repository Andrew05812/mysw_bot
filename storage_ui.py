"""Pure helpers for Storage & Backup Center (mysw_bot 3.9.0 §6).

No telegram, docker or IO imports: fixed command templates, pure parsers and
renderers. bot.py only runs the returned command via host_run and renders the
returned text, so every behaviour is unit-testable without the host.

Spec constraints implemented here:
  * directory usage only over a FIXED allowlist - never scan the whole FS;
  * backup inventory reports NOT_CONFIGURED when backups are not configured;
  * no global docker prune anywhere in this module (read-only listings only).
"""
from __future__ import annotations

import shlex

# Directory-usage allowlist (§6): only these roots may be measured, and only
# their immediate children. Deliberately excludes / and /var/lib/docker -
# those scans are either unbounded or belong to the Docker Center.
DIR_USAGE_ALLOWLIST = (
    "/home/adelf/backups",
    "/home/adelf/projects",
    "/home/adelf/all_project",
)

# Hard cap so a pathological tree can never stall the bot.
DU_MAX_SECONDS = 45


def is_allowlisted(path: str) -> bool:
    """Strict allowlist check: exact prefix match, absolute, no traversal."""
    p = (path or "").strip()
    if not p.startswith("/") or ".." in p.split("/"):
        return False
    return any(p == root or p.startswith(root + "/") for root in DIR_USAGE_ALLOWLIST)


def dir_usage_cmd(paths: list) -> str:
    """Build the fixed du command for allowlisted roots (children, bytes).

    -x stays on one filesystem, -d 1 bounds the depth, sort shows the biggest
    first. Paths are shlex-quoted; callers must pass allowlisted roots only.
    """
    safe = [p for p in paths if is_allowlisted(p)]
    if not safe:
        return ""
    quoted = " ".join(shlex.quote(p) for p in safe)
    return (
        f"du -x -B1 -d 1 {quoted} 2>/dev/null | sort -rn | head -40"
    )


def parse_du_output(text: str) -> list:
    """Parse `du -B1 -d1` lines ("12345\t/path") -> [{"path", "bytes"}].

    Unparseable lines are skipped; garbage output yields [] (never a fake 0).
    """
    out = []
    for line in (text or "").splitlines():
        size, _, path = line.partition("\t")
        size = size.strip()
        path = path.strip()
        if not size.isdigit() or not path.startswith("/"):
            continue
        out.append({"path": path, "bytes": int(size)})
    return out


def render_dir_usage(entries: list, error: str | None = None) -> str:
    lines = ["📊 *Размеры каталогов*", ""]
    if error:
        lines.append(f"⚪️ Сбор недоступен: `{error}`")
        return "\n".join(lines)
    if not entries:
        lines.append("⚪️ Нет данных (du не вернул строки).")
        return "\n".join(lines)
    for e in entries[:20]:
        lines.append(f"  `{fmt_bytes(e['bytes'])}` — `{e['path']}`")
    if len(entries) > 20:
        lines.append(f"  … и ещё {len(entries) - 20}")
    return "\n".join(lines)


def inventory_cmd(backup_root: str) -> str:
    """Fixed GNU-find listing of backup archives: "<size> <mtime> <name>"."""
    root = (backup_root or "").strip()
    if not root.startswith("/") or ".." in root.split("/"):
        return ""
    q = shlex.quote(root)
    return (
        f"test -d {q} && "
        f"find {q} -maxdepth 1 -type f -name '*.tar.gz' "
        f"-printf '%s|%T@|%f\\n' 2>/dev/null | sort -t'|' -k2 -nr | head -20 || true"
    )


def root_exists_cmd(backup_root: str) -> str:
    root = (backup_root or "").strip()
    if not root.startswith("/"):
        return ""
    return f"test -d {shlex.quote(root)} && echo YES || echo NO"


def parse_inventory_output(text: str) -> list:
    """Parse find lines ("size|epoch|name") -> newest-first row list."""
    out = []
    for line in (text or "").splitlines():
        parts = line.strip().split("|")
        if len(parts) != 3:
            continue
        size, mtime, name = parts
        if not size.isdigit() or not name:
            continue
        try:
            ts = int(float(mtime))
        except ValueError:
            continue  # garbage mtime -> skip the row, never fake ts=0
        out.append({"name": name, "bytes": int(size), "ts": ts,
                    "has_checksum": name + ".sha256"})
    return out


def inventory_status(backup_root: str | None, root_exists=None) -> dict:
    """Honest state: NOT_CONFIGURED / MISSING_ROOT / EMPTY / OK (§6).

    root_exists: True/False from the host probe, None when unknown.
    """
    root = (backup_root or "").strip()
    if not root or not root.startswith("/"):
        return {"status": "NOT_CONFIGURED", "root": root or None}
    if root_exists is False:
        return {"status": "MISSING_ROOT", "root": root}
    if root_exists is None:
        return {"status": "UNKNOWN", "root": root}
    return {"status": "OK", "root": root}


def render_backup_inventory(status: dict, rows: list, now_ts: int | None = None) -> str:
    lines = ["📦 *Резервные копии*", ""]
    st = (status or {}).get("status") or "UNKNOWN"
    root = (status or {}).get("root")
    if st == "NOT_CONFIGURED":
        lines.append("⚪️ Статус: `NOT_CONFIGURED`")
        lines.append("Каталог резервного копирования не настроен.")
        return "\n".join(lines)
    lines.append(f"Каталог: `{root}`")
    if st == "MISSING_ROOT":
        lines.append("⚪️ Каталог не существует — резервные копии не сохранялись.")
        return "\n".join(lines)
    if st == "UNKNOWN":
        lines.append("⚪️ Состояние каталога проверить не удалось (UNKNOWN).")
        return "\n".join(lines)
    if not rows:
        lines.append("⚪️ Архивов нет (`EMPTY`).")
        return "\n".join(lines)
    lines.append(f"Архивов (посл. 20): `{len(rows)}`")
    lines.append("")
    for r in rows[:10]:
        age = ""
        if now_ts and r.get("ts"):
            age = f" ({_age(now_ts - r['ts'])})"
        lines.append(f"  💾 `{r['name']}` — `{fmt_bytes(r['bytes'])}`{age}")
    if len(rows) > 10:
        lines.append(f"  … и ещё {len(rows) - 10}")
    return "\n".join(lines)


def fmt_bytes(n) -> str:
    """Human-readable size; None/garbage -> "н/д", never a fake 0."""
    if n is None:
        return "н/д"
    try:
        v = float(n)
    except (TypeError, ValueError):
        return "н/д"
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if v < 1024 or unit == "ТБ":
            return f"{v:.0f} {unit}" if unit == "Б" else f"{v:.1f} {unit}"
        v /= 1024
    return "н/д"


def _age(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds}с"
    if seconds < 3600:
        return f"{seconds // 60}м"
    if seconds < 86400:
        return f"{seconds // 3600}ч {(seconds % 3600) // 60}м"
    return f"{seconds // 86400}д"