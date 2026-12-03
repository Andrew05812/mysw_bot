"""B5 regression (3.5.3, local): tgv_queue_set_paused is atomic and audited.

Executes the exact embedded SQL the bot generates, but against a throwaway
SQLite file with the production tables - never the real production DB and
never the SSH host. Covers: pause, resume, audit rows, readback semantics
and the honest-failure path.
"""
import json
import shlex
import sqlite3
import subprocess
import sys

import pytest

import bot

SCHEMA = """
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE admin_audit (
    ts REAL, action TEXT, target TEXT, user_id TEXT, detail TEXT);
"""


@pytest.fixture
def scratch_db(tmp_path, monkeypatch):
    db = tmp_path / "b5-queue.db"
    conn = sqlite3.connect(str(db))
    conn.executescript(SCHEMA)
    conn.close()
    monkeypatch.setattr(bot, "TGV_DB", str(db))

    def fake_host_run_json(command, timeout=30):
        # The bot builds "python3 -c <quoted code>"; run that code with the
        # current interpreter so the generated SQL is really executed.
        code = shlex.split(command)[2]
        proc = subprocess.run([sys.executable, "-c", code],
                              capture_output=True, text=True, timeout=timeout)
        return json.loads(proc.stdout)

    monkeypatch.setattr(bot, "host_run_json", fake_host_run_json)
    return db


def _state(db):
    conn = sqlite3.connect(str(db))
    try:
        value = conn.execute(
            "SELECT value FROM settings WHERE key='queue_paused'").fetchone()
        audit = conn.execute(
            "SELECT action, detail FROM admin_audit ORDER BY ts").fetchall()
        return (value[0] if value else None), audit
    finally:
        conn.close()


def test_pause_writes_setting_and_audit(scratch_db):
    assert bot.tgv_queue_set_paused(True) is True
    value, audit = _state(scratch_db)
    assert value == "1"
    assert ("queue.pause", "mysw_bot") in audit


def test_resume_writes_setting_and_audit(scratch_db):
    assert bot.tgv_queue_set_paused(True) is True
    assert bot.tgv_queue_set_paused(False) is True
    value, audit = _state(scratch_db)
    assert value == "0"
    actions = [a for a, _ in audit]
    assert actions == ["queue.pause", "queue.resume"]


def test_pause_is_idempotent_for_same_state(scratch_db):
    assert bot.tgv_queue_set_paused(True) is True
    assert bot.tgv_queue_set_paused(True) is True
    value, audit = _state(scratch_db)
    assert value == "1"
    assert [a for a, _ in audit] == ["queue.pause", "queue.pause"]


def test_host_failure_reports_false(monkeypatch):
    monkeypatch.setattr(bot, "host_run_json", lambda *a, **k: {"ok": False})
    assert bot.tgv_queue_set_paused(True) is False


def test_invalid_readback_reports_false(monkeypatch):
    monkeypatch.setattr(bot, "host_run_json", lambda *a, **k: {"value": None})
    assert bot.tgv_queue_set_paused(False) is False
