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


def test_bot_buttons_check_admin_and_set_explicit_state(monkeypatch):
    import tgbot

    node = "n" * 64
    state = {
        "seen": "0",
        "enabled": "1",
        "bans": "0",
        "actual_enabled": "1",
        "actual_bans": "0",
    }

    class Store:
        def smembers(self, key):
            return {node}

        def hgetall(self, key):
            return state.copy()

        def hset(self, key, field, value):
            state[field] = str(value)

    store = Store()
    monkeypatch.setattr(tgbot, "registry", lambda: store)
    _, rows = tgbot.panel(store, "node", tgbot.node_key(node))
    data = rows[1][0]["callback_data"]
    assert len(data.encode()) <= 64
    update = {
        "callback_query": {
            "data": data,
            "from": {"id": 1},
            "message": {"chat": {"id": 1, "type": "private"}, "message_id": 2},
        }
    }
    assert tgbot.handle_update(update, {3}) is None
    assert state["bans"] == "0"
    for _ in range(2):
        method, payload = tgbot.handle_update(update, {1})
        assert method == "editMessageText"
        assert "Блокировки: выключены\n   Запрошено включение" in payload["text"]
    assert state["bans"] == "1"


def test_telegram_retries_only_failed_admin(tmp_path, monkeypatch):
    import json

    monkeypatch.setattr(guard, "DB", str(tmp_path / "events.db"))
    monkeypatch.setattr(guard, "secret", lambda *args: "test-token")
    monkeypatch.setenv("TELEGRAM_ADMIN_IDS", "1, 2, 2")
    calls = []

    def send(url, body, token):
        admin = json.loads(body)["chat_id"]
        calls.append(admin)
        if calls == [1]:
            raise OSError

    monkeypatch.setattr(guard, "post", send)
    db = guard.database()
    db.execute("INSERT INTO events(id,body) VALUES ('event','alert')")
    db.commit()
    guard.notify_admins(db)
    assert calls == [1, 2]
    assert db.execute("SELECT sent FROM events").fetchone() == (0,)
    guard.notify_admins(db)
    guard.notify_admins(db)
    assert calls == [1, 2, 1]
    assert db.execute("SELECT sent FROM events").fetchone() == (1,)
    db.close()
