"""P3 3.5.5: полный список источников в боте — пагинация/сортировка/фильтр/данные.

unit:
- tgv_sources_all: все источники (mock host_run_json), не только top-8
- tgv_sources_page: сортировка (активность/имя), фильтр (все/активн./пауза),
  пагинация (10/стр), граничные (0 элементов, page > pages)
- tgv_sources_full_text: стр. X/Y, заголовок сортировки/фильтра, строки источников
- tgv_sources_full_kb: кнопки паузы/возобновления, навигация по стр.,
  переключатели сортировки/фильтра, переход к топ-8 и назад
"""
from __future__ import annotations
import pytest

from conftest import *
import bot


# --- tgv_sources_all -----------------------------------------------------------

def test_sources_all_returns_all(monkeypatch):
    """Все источники (mock), не только топ-8."""
    data = [
        {"id": 1, "title": "A", "done": 5, "inq": 0, "paused": False, "resume_at": None},
        {"id": 2, "title": "B", "done": 3, "inq": 1, "paused": True, "resume_at": 1e18},
        {"id": 3, "title": "C", "done": 0, "inq": 0, "paused": False, "resume_at": None},
    ]
    monkeypatch.setattr(bot, "host_run_json", lambda cmd, **kw: data)
    got = bot.tgv_sources_all()
    assert got == data  # все 3 (а не топ-8)


def test_sources_all_bad_json_empty(monkeypatch):
    monkeypatch.setattr(bot, "host_run_json", lambda cmd, **kw: None)
    assert bot.tgv_sources_all() == []


# --- tgv_sources_page ----------------------------------------------------------

def _items():
    return [
        {"id": 1, "title": "Zeta", "done": 1, "inq": 0, "paused": False, "resume_at": None},
        {"id": 2, "title": "Alpha", "done": 10, "inq": 0, "paused": False, "resume_at": None},
        {"id": 3, "title": "Mid", "done": 10, "inq": 2, "paused": False, "resume_at": None},
        {"id": 4, "title": "Beta", "done": 5, "inq": 0, "paused": True, "resume_at": 1e18},
        {"id": 5, "title": "Gamma", "done": 0, "inq": 0, "paused": True, "resume_at": None},
    ]


def test_page_activity_sort_default():
    items, total, pages, page = bot.tgv_sources_page(_items(), "a", "all", 1)
    # активность: done desc, inq desc, then name: Mid(10,2), Alpha(10,0), Beta(5), Zeta(1), Gamma(0)
    assert [s["id"] for s in items] == [3, 2, 4, 1, 5]
    assert total == 5 and pages == 1 and page == 1


def test_page_name_sort():
    items, *_ = bot.tgv_sources_page(_items(), "n", "all", 1)
    assert [s["title"] for s in items] == ["Alpha", "Beta", "Gamma", "Mid", "Zeta"]


def test_page_filter_active():
    items, total, *_ = bot.tgv_sources_page(_items(), "a", "act", 1)
    assert total == 3  # только не-пауза (Zeta, Alpha, Mid)
    assert all(not s["paused"] for s in items)


def test_page_filter_paused():
    items, total, *_ = bot.tgv_sources_page(_items(), "a", "pau", 1)
    assert total == 2  # Beta, Gamma
    assert all(s["paused"] for s in items)


def test_page_pagination_10_per_page():
    big = [{"id": i, "title": f"S{i:02d}", "done": i, "inq": 0, "paused": False, "resume_at": None}
           for i in range(1, 26)]  # 25 источников
    items, total, pages, page = bot.tgv_sources_page(big, "a", "all", 2)
    assert total == 25 and pages == 3
    assert page == 2 and len(items) == 10
    # страница 2 по активности (done desc): позиции 10..19 = S15..S6
    assert items[0]["id"] == 15 and items[-1]["id"] == 6


def test_page_first_page_order():
    big = [{"id": i, "title": f"S{i:02d}", "done": i, "inq": 0, "paused": False, "resume_at": None}
           for i in range(1, 26)]
    items, *_ = bot.tgv_sources_page(big, "a", "all", 1)
    # страница 1: S25..S16 (done desc)
    assert items[0]["id"] == 25 and items[-1]["id"] == 16


def test_page_clamps_to_last_page():
    items, total, pages, page = bot.tgv_sources_page(_items(), "a", "all", 99)
    assert page == 1 and total == 5  # clamped


def test_page_empty():
    items, total, pages, page = bot.tgv_sources_page([], "a", "all", 1)
    assert items == [] and total == 0 and pages == 1 and page == 1


# --- tgv_sources_full_text -----------------------------------------------------

def test_full_text_header_and_rows():
    items = [
        {"id": 1, "title": "Alpha", "done": 10, "inq": 2, "paused": False, "resume_at": None},
        {"id": 2, "title": "Beta", "done": 5, "inq": 0, "paused": True, "resume_at": None},
    ]
    t = bot.tgv_sources_full_text(items, 1, 3, "a", "all", 23)
    assert "Все источники" in t and "стр. 1/3" in t
    assert "всего: 23" in t
    assert "Alpha" in t and "оч. `2`" in t
    assert "Beta" in t and "⏸∞" in t  # бессрочная пауза


def test_full_text_empty():
    t = bot.tgv_sources_full_text([], 1, 1, "a", "all", 0)
    assert "пусто" in t


# --- tgv_sources_full_kb -------------------------------------------------------

def _cbs(kb):
    out = []
    for row in kb:
        out.extend(b.callback_data for b in row)
    return out


def test_full_kb_per_source_actions():
    items = [
        {"id": 1, "title": "Alpha", "done": 1, "inq": 0, "paused": False, "resume_at": None},
        {"id": 2, "title": "Beta", "done": 1, "inq": 0, "paused": True, "resume_at": None},
    ]
    kb = bot.tgv_sources_full_kb(items, 1, 1, "a", "all")
    cbs = _cbs(kb)
    assert "tgv_srp_1" in cbs  # Alpha активен → пауза
    assert "tgv_srr_2" in cbs  # Beta на паузе → возобновить
    # навигации нет (1 страница), но сортировка/фильтр/обзор/назад есть
    assert "tgv_sf_n_all_1" in cbs       # переключатель сортировки (→ имя)
    assert "tgv_sf_a_act_1" in cbs       # переключатель фильтра (→ активные)
    assert "tgv_src" in cbs and "tgv_menu" in cbs


def test_full_kb_pagination_buttons():
    items = [{"id": 1, "title": "A", "done": 1, "inq": 0, "paused": False, "resume_at": None}]
    kb = bot.tgv_sources_full_kb(items, 2, 3, "a", "all")
    cbs = _cbs(kb)
    assert "tgv_sf_a_all_1" in cbs  # ← предыдущая
    assert "tgv_sf_a_all_3" in cbs  # → следующая


def test_full_kb_truncates_long_names():
    items = [{"id": 1, "title": "A" * 50, "done": 1, "inq": 0, "paused": False, "resume_at": None}]
    kb = bot.tgv_sources_full_kb(items, 1, 1, "a", "all")
    label = kb[0][0].text
    assert len(label) <= 24  # "⏸ " + 21 + "…"
    assert label.endswith("…")
