"""B-8 regression: the bot's per-source pause/resume (tgv_source_set_paused).

Same pattern as the B5 queue-pause tests (test_b5_queue_pause.py): the
embedded python code the bot would run on the host is executed against a
scratch DB with the production schema (sources/source_pause/admin_audit)
via a fake host_run_json - no SSH, no server.
"""
import json
import shlex
import sqlite3
import subprocess
import sys

import pytest

import bot

SID = -1001234567890  # a realistic Telegram channel id (negative)


@pytest.fixture
def scratch(tmp_path, monkeypatch):
    db = tmp_path / "scratch.db"
    conn = sqlite3.connect(db)
    conn.executescript(
        "CREATE TABLE sources (channel_id INTEGER PRIMARY KEY, "
        "category_id INTEGER NOT NULL);"
        "CREATE TABLE source_pause (source_id INTEGER PRIMARY KEY, "
        "paused_at REAL NOT NULL, resume_at REAL, reason TEXT);"
        "CREATE TABLE admin_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "ts REAL NOT NULL, action TEXT NOT NULL, target TEXT, "
        "user_id INTEGER, detail TEXT);"
    )
    conn.execute(
        "INSERT INTO sources(channel_id, category_id) VALUES(?, 1)", (SID,))
    conn.commit()
    conn.close()

    def fake_host_run_json(command, timeout=30):
        try:
            argv = shlex.split(command)
            if len(argv) < 3 or argv[0] != "python3":
                return None
            result = subprocess.run(
                [sys.executable, "-c", argv[2]],
                capture_output=True, text=True, timeout=30)
            if result.returncode != 0:
                return None
            return json.loads(result.stdout.strip().splitlines()[-1])
        except Exception:
            return None

    monkeypatch.setattr(bot, "TGV_DB", str(db))
    monkeypatch.setattr(bot, "host_run_json", fake_host_run_json)
    return db


def _conn(db):
    return sqlite3.connect(db)


def test_pause_creates_row_and_audit(scratch):
    assert bot.tgv_source_set_paused(SID, True) is True
    c = _conn(scratch)
    row = c.execute(
        "SELECT paused_at, resume_at, reason FROM source_pause "
        "WHERE source_id=?", (SID,)).fetchone()
    assert row is not None
    assert row[0] is not None       # paused_at set
    assert row[1] is None           # indefinite pause
    assert row[2] == "mysw_bot"     # reason mirrors the API-side audit
    audit = c.execute(
        "SELECT action, target FROM admin_audit "
        "WHERE action='source.pause'").fetchall()
    assert len(audit) == 1
    assert audit[0][1] == str(SID)
    c.close()


def test_resume_removes_row_and_audits(scratch):
    assert bot.tgv_source_set_paused(SID, True) is True
    assert bot.tgv_source_set_paused(SID, False) is True
    c = _conn(scratch)
    assert c.execute("SELECT COUNT(*) FROM source_pause").fetchone()[0] == 0
    assert c.execute(
        "SELECT COUNT(*) FROM admin_audit WHERE action='source.resume'"
    ).fetchone()[0] == 1
    c.close()


def test_re_pause_updates_existing_row(scratch):
    assert bot.tgv_source_set_paused(SID, True) is True
    assert bot.tgv_source_set_paused(SID, True) is True  # idempotent
    c = _conn(scratch)
    assert c.execute("SELECT COUNT(*) FROM source_pause").fetchone()[0] == 1
    c.close()


def test_invalid_ids_rejected_without_touching_db(scratch):
    for bad in ("1; DROP TABLE source_pause", "", None, True, "abc"):
        assert bot.tgv_source_set_paused(bad, True) is False
    c = _conn(scratch)
    assert c.execute(
        "SELECT name FROM sqlite_master WHERE name='source_pause'"
    ).fetchone() is not None  # table still exists
    assert c.execute("SELECT COUNT(*) FROM admin_audit").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM source_pause").fetchone()[0] == 0
    c.close()


def test_host_failure_returns_honest_false(scratch, monkeypatch):
    monkeypatch.setattr(bot, "host_run_json", lambda *a, **k: None)
    assert bot.tgv_source_set_paused(SID, True) is False


# --- tgv_sources_data (read-only top-N list) ------------------------------

FULL_SCHEMA = """
CREATE TABLE categories (id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL, topic_id INTEGER NOT NULL,
    min_seconds INTEGER NOT NULL DEFAULT 30);
CREATE TABLE sources (channel_id INTEGER PRIMARY KEY,
    category_id INTEGER NOT NULL);
CREATE TABLE sent (chat_id INTEGER NOT NULL, msg_id INTEGER NOT NULL,
    PRIMARY KEY(chat_id, msg_id));
CREATE TABLE archived (channel_id INTEGER PRIMARY KEY,
    archived_at INTEGER NOT NULL);
CREATE TABLE source_pause (source_id INTEGER PRIMARY KEY,
    paused_at REAL NOT NULL, resume_at REAL, reason TEXT);
CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL, etype TEXT NOT NULL, source_id INTEGER,
    source_title TEXT);
CREATE TABLE queue (id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id INTEGER NOT NULL, tg_msg_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending');
"""


@pytest.fixture
def full_db(tmp_path, monkeypatch):
    import time as _t
    db = tmp_path / "full.db"
    conn = sqlite3.connect(db)
    conn.executescript(FULL_SCHEMA)
    now = _t.time()
    # two sources: A active (5 delivered), B paused (1 delivered, paused)
    for i in range(5):
        conn.execute(
            "INSERT INTO events(ts, etype, source_id, source_title) "
            "VALUES(?, 'video.delivered', 111, 'Alpha')", (now - i * 60,))
    conn.execute(
        "INSERT INTO events(ts, etype, source_id, source_title) "
        "VALUES(?, 'video.delivered', 222, 'Beta')", (now - 60,))
    conn.execute(
        "INSERT INTO source_pause(source_id, paused_at, resume_at, reason) "
        "VALUES(222, ?, NULL, 'mysw_bot')", (now - 30,))
    conn.execute(
        "INSERT INTO queue(source_id, tg_msg_id, status) VALUES (111, 1, 'pending')")
    conn.commit()
    conn.close()

    def fake_host_run_json(command, timeout=30):
        try:
            argv = shlex.split(command)
            if len(argv) < 3 or argv[0] != "python3":
                return None
            result = subprocess.run(
                [sys.executable, "-c", argv[2]],
                capture_output=True, text=True, timeout=30)
            if result.returncode != 0:
                return None
            return json.loads(result.stdout.strip().splitlines()[-1])
        except Exception:
            return None

    monkeypatch.setattr(bot, "TGV_DB", str(db))
    monkeypatch.setattr(bot, "host_run_json", fake_host_run_json)
    return db


def test_sources_data_topn_and_pause_flags(full_db):
    text, top = bot.tgv_sources_data()
    assert [s["id"] for s in top] == [111, 222]  # ordered by done desc
    a, b = top
    assert a["title"] == "Alpha" and a["done"] == 5 and a["inq"] == 1
    assert a["paused"] is False
    assert b["title"] == "Beta" and b["done"] == 1
    assert b["paused"] is True and b["resume_at"] is None  # indefinite
    assert "Alpha" in text and "Beta" in text
    assert "⏸∞" in text  # indefinite pause badge
    kb = bot.tgv_sources_kb(top)
    cb = [btn.callback_data for row in kb for btn in row]
    assert "tgv_srp_111" in cb   # not paused -> pause button
    assert "tgv_srr_222" in cb   # paused -> resume button


def test_sources_data_expired_pause_not_flagged(full_db):
    import time as _t
    c = sqlite3.connect(full_db)
    c.execute("UPDATE source_pause SET resume_at=? WHERE source_id=222",
              (_t.time() - 10,))  # expired an hour ago
    c.commit()
    c.close()
    _text, top = bot.tgv_sources_data()
    b = [s for s in top if s["id"] == 222][0]
    assert b["paused"] is False  # expired pauses treated as lifted


def test_sources_data_survives_host_failure(monkeypatch):
    monkeypatch.setattr(bot, "host_run_json", lambda *a, **k: None)
    text, top = bot.tgv_sources_data()
    assert top == []
    assert "н/д" in text  # graceful degradation, no crash


# --- P2 3.5.5: timed pause durations in the bot (aligned with Mini App) ---

def test_timed_pause_24h_sets_resume_at(scratch):
    import time as _t
    target = _t.time() + 24 * 3600
    assert bot.tgv_source_set_paused(SID, True, until=target) is True
    c = _conn(scratch)
    row = c.execute("SELECT resume_at FROM source_pause WHERE source_id=?", (SID,)).fetchone()
    assert row is not None and row[0] is not None
    assert abs(row[0] - target) < 1.0  # within clock granularity
    assert c.execute(
        "SELECT COUNT(*) FROM admin_audit WHERE action='source.pause'"
    ).fetchone()[0] == 1
    c.close()


def test_indefinite_pause_resume_at_null(scratch):
    assert bot.tgv_source_set_paused(SID, True, until=None) is True
    c = _conn(scratch)
    assert c.execute(
        "SELECT resume_at FROM source_pause WHERE source_id=?", (SID,)
    ).fetchone()[0] is None
    c.close()


def test_all_durations_match_miniapp_offsets(scratch):
    # The bot's duration offsets must equal the Mini App's _resume_ts
    # (app/api/ops.py): 1h/6h/12h/24h; indefinite -> None.
    import time as _t
    expected = {"1h": 3600, "6h": 6 * 3600, "12h": 12 * 3600, "24h": 24 * 3600, "inf": None}
    assert bot.TGV_PAUSE_SECONDS == expected
    for code, secs in expected.items():
        until = None if secs is None else _t.time() + secs
        assert bot.tgv_source_set_paused(SID, True, until=until) is True
        c = _conn(scratch)
        ra = c.execute("SELECT resume_at FROM source_pause WHERE source_id=?", (SID,)).fetchone()[0]
        if secs is None:
            assert ra is None
        else:
            assert ra is not None
        c.close()
        bot.tgv_source_set_paused(SID, False)  # clear between iterations


def test_re_pause_updates_resume_at_keeps_paused_at(scratch):
    import time as _t
    t1 = _t.time() + 24 * 3600
    bot.tgv_source_set_paused(SID, True, until=t1)
    c = _conn(scratch)
    paused_at_1 = c.execute("SELECT paused_at FROM source_pause WHERE source_id=?", (SID,)).fetchone()[0]
    c.close()
    t2 = _t.time() + 3600
    assert bot.tgv_source_set_paused(SID, True, until=t2) is True
    c = _conn(scratch)
    row = c.execute("SELECT paused_at, resume_at FROM source_pause WHERE source_id=?", (SID,)).fetchone()
    assert abs(row[0] - paused_at_1) < 1.0  # paused_at unchanged (first pause)
    assert abs(row[1] - t2) < 1.0           # resume_at reset to the new value
    assert row[1] < t1                       # now shorter
    c.close()


def test_resume_idempotent_no_error(scratch):
    import time as _t
    bot.tgv_source_set_paused(SID, True, until=_t.time() + 3600)
    assert bot.tgv_source_set_paused(SID, False) is True
    assert bot.tgv_source_set_paused(SID, False) is True  # 2nd resume = no-op, still ok
    c = _conn(scratch)
    assert c.execute("SELECT COUNT(*) FROM source_pause").fetchone()[0] == 0
    assert c.execute(
        "SELECT COUNT(*) FROM admin_audit WHERE action='source.resume'"
    ).fetchone()[0] == 2  # each resume recorded, no error state
    c.close()


def test_duration_menu_kb_shape(scratch):
    kb = bot.tgv_pause_duration_kb(123)
    cb = [btn.callback_data for row in kb for btn in row]
    for code in ("1h", "6h", "12h", "24h", "inf"):
        assert f"tgv_spd_123_{code}" in cb
    assert "tgv_src" in cb  # back to the sources list
    assert len(cb) == 6     # 5 durations + 1 back


def test_pause_confirm_text_timed_and_indefinite(scratch):
    import time as _t
    inf = bot.tgv_pause_confirm_text("Alpha", None)
    assert "бессрочно" in inf and "Alpha" in inf
    t = _t.time() + 24 * 3600
    timed = bot.tgv_pause_confirm_text("Alpha", t)
    end = _t.strftime("%d.%m.%Y %H:%M", _t.localtime(t))
    assert end in timed and "Alpha" in timed and "бессрочно" not in timed


def test_source_name_from_events_and_fallback(scratch):
    import time as _t
    c = _conn(scratch)
    c.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, "
              "ts REAL NOT NULL, etype TEXT NOT NULL, source_id INTEGER, source_title TEXT)")
    c.execute("INSERT INTO events(ts, etype, source_id, source_title) "
              "VALUES(?, 'video.delivered', ?, 'My Channel')", (_t.time(), SID))
    c.commit(); c.close()
    assert bot.tgv_source_name(SID) == "My Channel"
    assert bot.tgv_source_name(999999) == "999999"  # no events -> id fallback
    assert bot.tgv_source_name("bad-id") == "bad-id"  # non-numeric -> as-is
