"""Per-interface network traffic analytics (mysw_bot 3.7.0, Etap E).

Pure, stateless computation over two counter samples. Reset-safe: when a
counter goes backwards (interface recreated, driver reset) the delta is
DISCARDED and reported as "reset" - never as a huge bogus rate
(spec 3.7.0 section 13). Missing data stays UNKNOWN, never zero.

Only physical / wifi / vpn interfaces are aggregated. lo, veth*, docker*
and br-* are excluded: their traffic is already counted on the underlying
physical interface, so including them would double-count.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

# Interface kinds whose counters are summed into the total.
TRACKED_KINDS = ("ethernet", "wifi", "vpn_tunnel")

MAX_TG_LEN = 4096


def _b(v: Any) -> Optional[int]:
    return v if isinstance(v, (int, float)) and v >= 0 else None


def rates_from(prev_counters: Optional[Dict[str, Dict[str, Any]]],
               curr_counters: Optional[Dict[str, Dict[str, Any]]],
               ts_prev: Optional[float],
               ts_now: Optional[float],
               ifaces: Optional[List[Dict[str, Any]]]
               ) -> Dict[str, Any]:
    """Compute rx/tx rates per tracked interface from two counter samples.

    Returns {"ok": bool, "reason": str|None, "window_sec": float|None,
             "per_iface": [{name, status, rx_bps, tx_bps}], "total": {...}|None}
    where status is one of: ok | reset | no_data.
    """
    if not prev_counters or not curr_counters:
        return {"ok": False, "reason": "no_samples", "window_sec": None,
                "per_iface": [], "total": None}
    if ts_prev is None or ts_now is None:
        return {"ok": False, "reason": "no_samples", "window_sec": None,
                "per_iface": [], "total": None}
    dt = float(ts_now) - float(ts_prev)
    if dt <= 0:
        return {"ok": False, "reason": "bad_window", "window_sec": None,
                "per_iface": [], "total": None}

    per: List[Dict[str, Any]] = []
    total_rx = 0.0
    total_tx = 0.0
    total_known = False
    for iface in ifaces or []:
        if iface.get("kind") not in TRACKED_KINDS:
            continue
        name = iface.get("name") or ""
        p = prev_counters.get(name) or {}
        c = curr_counters.get(name) or {}
        prx, ptx = _b(p.get("rx_bytes")), _b(p.get("tx_bytes"))
        crx, ctx = _b(c.get("rx_bytes")), _b(c.get("tx_bytes"))
        if prx is None or ptx is None or crx is None or ctx is None:
            per.append({"name": name, "status": "no_data",
                        "rx_bps": None, "tx_bps": None})
            continue
        if crx < prx or ctx < ptx:
            # Counter reset: discard, do NOT fabricate traffic.
            per.append({"name": name, "status": "reset",
                        "rx_bps": None, "tx_bps": None})
            continue
        rxb = (crx - prx) / dt
        txb = (ctx - ptx) / dt
        per.append({"name": name, "status": "ok",
                    "rx_bps": rxb, "tx_bps": txb})
        total_rx += rxb
        total_tx += txb
        total_known = True

    total = ({"rx_bps": total_rx, "tx_bps": total_tx}
             if total_known else None)
    return {"ok": True, "reason": None, "window_sec": dt,
            "per_iface": per, "total": total}


def format_bps(v: Optional[float]) -> str:
    if v is None:
        return "н/д"
    v = float(v)
    for unit, div in (("Гбит/с", 1e9), ("Мбит/с", 1e6), ("Кбит/с", 1e3)):
        if v >= div:
            return f"{v / div:.1f} {unit}"
    return f"{v:.0f} бит/с"


_STATUS_LABELS = {
    "ok": None,
    "reset": "счётчик сброшен — замер отброшен",
    "no_data": "нет данных счётчика",
}


def render_rates(analysis: Optional[Dict[str, Any]]) -> str:
    """Telegram-ready text. UNKNOWN is shown as UNKNOWN, never as zero."""
    if not analysis or not analysis.get("ok"):
        reason = (analysis or {}).get("reason")
        if reason == "no_samples":
            return ("📈 *Аналитика трафика*\n\n"
                    "_Нет предыдущего замера. Обновите экран ещё раз через "
                    "несколько секунд — скорость считается по дельте двух "
                    "замеров._")
        return ("📈 *Аналитика трафика*\n\n"
                "_Замер не выполнен (некорректное окно времени)._")

    lines = ["📈 *Аналитика трафика*",
             f"_Окно замера: {analysis['window_sec']:.0f} c_", ""]
    any_ok = False
    for e in analysis.get("per_iface") or []:
        label = _STATUS_LABELS.get(e.get("status"), "н/д")
        if e.get("status") == "ok":
            any_ok = True
            lines.append(f"`{e['name']}`: ↓{format_bps(e['rx_bps'])} / "
                         f"↑{format_bps(e['tx_bps'])}")
        else:
            lines.append(f"`{e['name']}`: _{label}_")
    total = analysis.get("total")
    if total:
        lines.append("")
        lines.append(f"Σ физических: ↓{format_bps(total['rx_bps'])} / "
                     f"↑{format_bps(total['tx_bps'])}")
    if not any_ok:
        lines.append("")
        lines.append("_Скорости unknown: валидных замеров нет._")
    lines.append("")
    lines.append("_lo, veth и docker-мосты исключены: их трафик уже учтён "
                 "на физическом интерфейсе._")
    text = "\n".join(lines)
    return text[:MAX_TG_LEN]