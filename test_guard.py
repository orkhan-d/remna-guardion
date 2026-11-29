from datetime import UTC

import pytest

import guard
from detector import Detector, Limits, parse


def test_parser():
    line = "2026/11/29 11:00:00.123 from [2001:db8::1]:1234 accepted tcp:example.org:443 [in >> DIRECT] email: bob"
    assert parse(line, UTC)[1:] == (
        "bob",
        "2001:db8::1",
        "example.org",
        443,
        "in >> DIRECT",
    )
    assert parse(line.split(" email:")[0], UTC) is None


@pytest.mark.parametrize("kind", ["tcp_flood", "port_scan", "ip_scan"])
def test_sustained(kind):
    d = Detector(Limits(3, 0.9, 3, 3))
    reports = []
    for t in (0, 10, 20):
        for i in range(3):
            host = f"198.51.100.{i}" if kind == "ip_scan" else "198.51.100.1"
            port = 100 + i if kind == "port_scan" else 443
            reports += d.feed((t, "alice", "192.0.2.1", host, port, "direct"))
    assert not reports
    assert [r["detector"] for r in d.advance(3)] == [kind]


def test_default_dry_run(tmp_path, monkeypatch):
    monkeypatch.setattr(guard, "DB", str(tmp_path / "db"))
    monkeypatch.delenv("DRY_RUN", raising=False)
    db = guard.database()
    report = {"source": "192.0.2.1", "window_end": 1}
    guard.record(db, report, False)
    guard.record(db, report, False)
    assert db.execute(
        "select count(*),json_extract(body,'$.decision') from events"
    ).fetchone() == (1, "dry_run")


@pytest.mark.parametrize("scope", ["*", "explicit", ""])
def test_active_safety_limits(tmp_path, monkeypatch, scope):
    monkeypatch.setattr(guard, "DB", str(tmp_path / "db"))
    monkeypatch.setenv("DRY_RUN", "false")
    ips = [f"192.0.2.{i}" for i in range(1, 6)]
    monkeypatch.setenv("DEDICATED_IPS", ",".join(ips) if scope == "explicit" else scope)
    calls = []
    monkeypatch.setattr(guard, "execute_ban", calls.append)
    db = guard.database()
    for i, ip in enumerate(ips):
        guard.record(
            db, {"source": ip, "window_end": int(guard.time.time())}, shared=i == 0
        )
    if not scope:
        assert not calls
        return
    assert calls == ips[1:4]
    assert db.execute(
        "SELECT json_extract(body,'$.decision') FROM events ORDER BY rowid DESC LIMIT 1"
    ).fetchone() == ("circuit_open",)


def test_webhook_retries(tmp_path, monkeypatch):
    import io
    import json
    from unittest.mock import Mock

    monkeypatch.setattr(guard, "DB", str(tmp_path / "db"))
    monkeypatch.setattr(guard, "secret", lambda key, default=None: "test-secret")
    handler = object.__new__(guard.Receiver)
    handler.path = "/ddos-webhook"
    handler.send_response = Mock()
    handler.send_error = Mock()
    handler.end_headers = Mock()

    def request(node, token):
        data = json.dumps({"event_id": "a" * 64, "node": node}).encode()
        handler.headers = {
            "Content-Length": str(len(data)),
            "Authorization": "Bearer " + token,
        }
        handler.rfile = io.BytesIO(data)
        handler.do_POST()

    request("node", "bad")
    handler.send_error.assert_called_once_with(401)
    for node, status in [("node", 201), ("node", 200), ("other", 409)]:
        request(node, "test-secret")
        handler.send_response.assert_called_with(status)


def test_remote_controls(tmp_path, monkeypatch):
    from control import AgentControl

    agent = AgentControl("https://control.example", "de", "token", tmp_path / "enabled")
    monkeypatch.setattr(
        "control.request_json", lambda *a: {"enabled": True, "bans": True}
    )
    agent.sync()
    assert agent.bans()
    monkeypatch.setattr(
        "control.request_json", lambda *a: {"enabled": False, "bans": True}
    )
    agent.sync()
    assert not agent.enabled and not agent.bans()
    assert not AgentControl(agent.url, "de", "token", agent.path).enabled
