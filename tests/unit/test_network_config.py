"""Unit tests for network_config (pure, no bot import, no host access)."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
import network_config as nc  # noqa: E402


def test_defaults_not_shared_between_calls():
    a = nc.validate_config({})
    a["probe"]["tcp_targets"].append({"host": "evil.example", "port": 443})
    a["critical"]["interfaces"].append("hacked0")
    b = nc.validate_config({})
    assert all(t["host"] != "evil.example" for t in b["probe"]["tcp_targets"])
    assert "hacked0" not in b["critical"]["interfaces"]


def test_non_dict_raw_returns_defaults():
    assert nc.validate_config(None) == nc.DEFAULT_CONFIG
    assert nc.validate_config("garbage") == nc.DEFAULT_CONFIG


def test_command_injection_target_rejected():
    cfg = {"probe": {"tcp_targets": [{"host": "a; rm -rf /", "port": 443},
                                     {"host": "1.1.1.1", "port": 443}]}}
    out = nc.validate_config(cfg)
    hosts = [t["host"] for t in out["probe"]["tcp_targets"]]
    assert "1.1.1.1" in hosts
    assert not any((";" in h) or (" " in h) or ("$" in h) for h in hosts)


def test_bad_port_rejected_valid_kept():
    cfg = {"probe": {"tcp_targets": [{"host": "8.8.8.8", "port": 99999},
                                     {"host": "8.8.8.8", "port": 53},
                                     {"host": "8.8.8.8", "port": 0}]}}
    out = nc.validate_config(cfg)
    ports = [t["port"] for t in out["probe"]["tcp_targets"]]
    assert 53 in ports          # valid kept
    assert 0 not in ports       # invalid dropped
    assert 65535 in ports       # out-of-range clamped to upper bound


def test_https_targets_only_https_safe_hosts():
    cfg = {"probe": {"https_targets": ["http://evil", "https://1.1.1.1/",
                                       "https://ok.example.com/x", "ftp://x"]}}
    out = nc.validate_config(cfg)
    assert out["probe"]["https_targets"] == ["https://1.1.1.1/",
                                             "https://ok.example.com/x"]


def test_interval_and_timeout_bounds():
    out = nc.validate_config({"collect_interval_sec": 10,
                              "probe": {"timeout_sec": 0.001}})
    assert out["collect_interval_sec"] == 60
    assert out["probe"]["timeout_sec"] == 1.0
    out2 = nc.validate_config({"collect_interval_sec": 99999})
    assert out2["collect_interval_sec"] == 3600


def test_unknown_keys_dropped():
    out = nc.validate_config({"evil_key": 1, "collect_interval_sec": 400})
    assert "evil_key" not in out
    assert out["collect_interval_sec"] == 400


def test_load_missing_file_returns_defaults(tmp_path):
    cfg = nc.load_network_config(str(tmp_path))
    assert cfg["collect_interval_sec"] == 300
    assert cfg == nc.DEFAULT_CONFIG


def test_corrupt_file_returns_defaults(tmp_path):
    (tmp_path / nc.CONFIG_FILENAME).write_text("{broken json")
    cfg = nc.load_network_config(str(tmp_path))
    assert cfg["collect_interval_sec"] == 300


def test_save_load_roundtrip(tmp_path):
    cfg = {"collect_interval_sec": 600,
           "probe": {"tcp_targets": [{"host": "1.1.1.1", "port": 443}]}}
    assert nc.save_network_config(cfg, str(tmp_path)) is True
    loaded = nc.load_network_config(str(tmp_path))
    assert loaded["collect_interval_sec"] == 600
    assert loaded["probe"]["tcp_targets"] == [{"host": "1.1.1.1", "port": 443}]


def test_saved_file_is_valid_json(tmp_path):
    nc.save_network_config({}, str(tmp_path))
    data = json.loads((tmp_path / nc.CONFIG_FILENAME).read_text())
    assert data["collect_interval_sec"] == 300
