import hashlib
import hmac
import json
import logging
import os
import sqlite3
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit
from urllib.request import Request
from zoneinfo import ZoneInfo

from control import AgentControl, heartbeat
from detector import Detector, parse
from secret_config import load_secrets, require_secret, secret, telegram_admin_ids

logger = logging.getLogger(__name__)
DB = os.getenv("DB_PATH", "guardion.sqlite3")
LOG = Path(os.getenv("ACCESS_LOG", "/var/log/remnanode/access.log"))
NODE = os.getenv("NODE_ID", "")
URL = os.getenv("WEBHOOK_URL", "").strip()


def database():
    db = sqlite3.connect(DB, timeout=5)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, body TEXT NOT NULL, sent INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS telegram_delivery(event_id TEXT, admin_id INTEGER, PRIMARY KEY(event_id, admin_id));
        CREATE INDEX IF NOT EXISTS pending_events ON events(sent) WHERE sent=0;
        CREATE TABLE IF NOT EXISTS reservations(ip TEXT PRIMARY KEY, ts INTEGER NOT NULL);
    """)
    return db


def record(db, report, shared, control=None):
    if control and not control.enabled:
        return
    body = dict(report, node=NODE)
    identity = json.dumps(body, sort_keys=True).encode()
    eid = hashlib.sha256(identity).hexdigest()
    now = int(time.time())
    ip = report["source"]
    with db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM events WHERE id=?", (eid,)).fetchone():
            return
        decision = "dry_run"
        if os.getenv("DRY_RUN", "true").lower() == "false" and (
            control is None or control.bans()
        ):
            decision = "observe"
            scope = os.getenv("DEDICATED_IPS", "").strip()
            if (
                not shared
                and (scope == "*" or ip in {item.strip() for item in scope.split(",")})
                and 0 <= now - report["window_end"] <= 20
            ):
                db.execute("DELETE FROM reservations WHERE ts <= ?", (now - 600,))
                if db.execute("SELECT count(*) FROM reservations").fetchone()[0] >= 3:
                    decision = "circuit_open"
                elif db.execute(
                    "INSERT OR IGNORE INTO reservations VALUES (?,?)", (ip, now)
                ).rowcount:
                    decision = "reserved"
        body.update(event_id=eid, decision=decision, shared_ip=shared)
        db.execute("INSERT INTO events(id,body) VALUES (?,?)", (eid, json.dumps(body)))
    if decision == "reserved":
        try:
            execute_ban(ip)
            body["decision"] = "ban_requested_600s"
        except OSError, ValueError, KeyError, subprocess.SubprocessError:
            body["decision"] = "execution_unconfirmed"
        with db:
            db.execute("UPDATE events SET body=? WHERE id=?", (json.dumps(body), eid))


def execute_ban(ip):
    backend = os.getenv("EXECUTOR")
    if backend == "nft":
        name = "blocked4" if ip_address(ip).version == 4 else "blocked6"
        subprocess.run(
            [
                "nft",
                "add",
                "element",
                "inet",
                "guardion",
                name,
                "{",
                ip,
                "timeout",
                "600s",
                "}",
            ],
            check=True,
            timeout=5,
        )
    elif backend == "remnawave":
        # Operator supplies the verified command contract for their panel version.
        template = json.loads(os.environ["REMNA_BODY_JSON"])

        def render(value):
            if isinstance(value, dict):
                return {key: render(item) for key, item in value.items()}
            if isinstance(value, list):
                return [render(item) for item in value]
            if value == "{ip}":
                return ip
            if value == "{seconds}":
                return 600
            return value

        raw = json.dumps(template)
        if '"{ip}"' not in raw or '"{seconds}"' not in raw:
            raise ValueError("Missing IP or TTL placeholder")
        post(
            os.environ["REMNA_COMMAND_URL"],
            json.dumps(render(template)),
            secret("REMNA_TOKEN", ""),
        )
    else:
        raise ValueError("Missing executor")


def post(url, body, token):
    if not url.startswith("https://"):
        raise ValueError("HTTPS required")
    req = Request(
        url,
        data=body.encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token,
        },
    )
    from urllib.request import HTTPRedirectHandler, build_opener

    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None

    with build_opener(NoRedirect).open(req, timeout=5) as response:
        return response.status


def alert_text(body):
    try:
        event = json.loads(body)
    except ValueError:
        return body[:3500]
    if not isinstance(event, dict):
        return body[:3500]
    labels = {
        "tcp_flood": "Всплеск TCP-соединений",
        "ip_scan": "Возможный перебор адресов",
        "port_scan": "Возможный перебор портов",
    }
    decisions = {
        "dry_run": "Наблюдение без блокировки",
        "observe": "Только наблюдение",
        "ban_requested_600s": "Запрошен бан на 10 минут",
        "circuit_open": "Достигнут лимит банов",
        "execution_unconfirmed": "Исполнение бана не подтверждено",
    }
    return "\n".join(
        [
            labels.get(event.get("detector"), "Событие Guardion")
            if isinstance(event.get("detector"), str)
            else "Событие Guardion",
            f"Нода: {event.get('node', '—')} · Пользователь: {event.get('user', '—')}",
            f"Источник: {event.get('source', '—')} · Цель: {event.get('target', '—')}",
            f"Значение детектора: {event.get('count', '—')} · Сессий за последнее окно: {event.get('sessions', '—')}",
            f"Окон подряд: {event.get('windows', '—')}",
            decisions.get(str(event.get("decision")), "Решение не указано"),
        ]
    )[:3500]


def notify_admins(db):
    admins = sorted(telegram_admin_ids())
    if not admins:
        return
    url = "https://api.telegram.org/bot" + secret("TELEGRAM_TOKEN", "") + "/sendMessage"
    recipients = ",".join("?" for _ in admins)
    for admin in admins:
        pending = db.execute(
            """SELECT id,body FROM events
               WHERE sent=0 AND NOT EXISTS (
                   SELECT 1 FROM telegram_delivery WHERE event_id=events.id AND admin_id=?
               ) ORDER BY rowid LIMIT 30""",
            (admin,),
        ).fetchall()
        for eid, body in pending:
            try:
                post(url, json.dumps({"chat_id": admin, "text": alert_text(body)}), "")
            except OSError as exc:
                logger.warning(
                    "Telegram delivery pending for admin %s (%s)",
                    admin,
                    type(exc).__name__,
                )
                continue
            with db:
                db.execute(
                    "INSERT OR IGNORE INTO telegram_delivery VALUES (?,?)", (eid, admin)
                )
                db.execute(
                    f"""UPDATE events SET sent=1 WHERE id=? AND (
                        SELECT count(*) FROM telegram_delivery
                        WHERE event_id=? AND admin_id IN ({recipients})
                    )=?""",
                    (eid, eid, *admins, len(admins)),
                )


def deliver(receiver=False):
    while True:
        try:
            db = database()
            try:
                if receiver:
                    notify_admins(db)
                    time.sleep(5)
                    continue
                for eid, body in db.execute(
                    "SELECT id,body FROM events WHERE sent=0 AND json_extract(body,'$.decision') IS NOT 'reserved' ORDER BY rowid LIMIT 30"
                ).fetchall():
                    post(URL, body, secret("WEBHOOK_SECRET", ""))
                    with db:
                        db.execute("UPDATE events SET sent=1 WHERE id=?", (eid,))
            finally:
                db.close()
        except (OSError, sqlite3.Error, ValueError, KeyError) as exc:
            logger.warning("Delivery pending (%s)", type(exc).__name__)
        time.sleep(5)


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == "/guardion-control":
            return heartbeat(self)
        if self.path != "/ddos-webhook":
            return self.send_error(404)
        if not hmac.compare_digest(
            self.headers.get("Authorization", "").encode(),
            ("Bearer " + secret("WEBHOOK_SECRET", "")).encode(),
        ):
            return self.send_error(401)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 16384:
                return self.send_error(413)
            event = json.loads(self.rfile.read(size))
            eid = event["event_id"]
            if (
                not isinstance(eid, str)
                or len(eid) != 64
                or not isinstance(event["node"], str)
            ):
                raise ValueError
            body = json.dumps(event, sort_keys=True)
        except TypeError, ValueError, KeyError:
            return self.send_error(400)
        db = database()
        try:
            with db:
                new = db.execute(
                    "INSERT OR IGNORE INTO events(id,body) VALUES (?,?)", (eid, body)
                ).rowcount
                same = (
                    db.execute("SELECT body FROM events WHERE id=?", (eid,)).fetchone()[
                        0
                    ]
                    == body
                )
            self.send_response(201 if new else 200 if same else 409)
            self.end_headers()
        finally:
            db.close()


def follow(control=None):
    zone = ZoneInfo(os.environ["LOG_TZ"])
    db = database()
    with db:
        db.execute("""UPDATE events SET body=json_set(body,'$.decision','execution_unconfirmed')
                      WHERE json_extract(body,'$.decision')='reserved'""")
    detector = Detector()
    owners = {}
    first = True
    while True:
        try:
            with LOG.open("rb") as stream:
                if first:
                    stream.seek(0, 2)
                    first = False
                pending = b""
                revision = control.revision if control else 0
                while True:
                    if control and (
                        not control.enabled or revision != control.revision
                    ):
                        stream.seek(0, 2)
                        pending = b""
                        detector = Detector()
                        revision = control.revision
                        if not control.enabled:
                            time.sleep(0.25)
                            continue
                    line = stream.readline()
                    if line:
                        pending += line
                        if not pending.endswith(b"\n"):
                            continue
                        event = parse(pending.decode(errors="replace"), zone)
                        pending = b""
                        if event:
                            ts, user, ip, *_ = event
                            owners.setdefault(ip, {})[user] = ts
                            for report in detector.feed(event):
                                record(
                                    db,
                                    report,
                                    len(owners.get(report["source"], {})) > 1,
                                    control,
                                )
                        continue
                    now = int(time.time())
                    if detector.bucket is not None and now // 10 > detector.bucket:
                        for report in detector.advance(now // 10):
                            record(
                                db,
                                report,
                                len(owners.get(report["source"], {})) > 1,
                                control,
                            )
                        owners = {
                            ip: {u: t for u, t in users.items() if now - t < 3600}
                            for ip, users in owners.items()
                        }
                        owners = {ip: users for ip, users in owners.items() if users}
                    stat = LOG.stat()
                    if (
                        stat.st_ino != os.fstat(stream.fileno()).st_ino
                        or stat.st_size < stream.tell()
                    ):
                        break
                    time.sleep(0.25)
        except (OSError, sqlite3.Error) as exc:
            logger.warning("Observation interrupted (%s)", type(exc).__name__)
            detector = Detector()
            first = True
            time.sleep(2)


if __name__ == "__main__":
    load_secrets()
    require_secret("WEBHOOK_SECRET")
    if (
        os.getenv("EXECUTOR") == "remnawave"
        and os.getenv("DRY_RUN", "true").lower() == "false"
    ):
        require_secret("REMNA_TOKEN")
    receiver = sys.argv[1:] == ["receiver"]
    if not receiver and (not URL.startswith("https://") or not urlsplit(URL).hostname):
        sys.exit("Set WEBHOOK_URL to the full HTTPS webhook URL in .env")
    if receiver or NODE:
        if not receiver or secret("TELEGRAM_TOKEN"):
            Thread(target=deliver, args=(receiver,), daemon=True).start()
        if receiver:
            ThreadingHTTPServer(("0.0.0.0", 8080), Receiver).serve_forever()
        else:
            control = None
            if os.getenv("CONTROL_URL"):
                require_secret("CONTROL_TOKEN")
                control = AgentControl(
                    os.environ["CONTROL_URL"],
                    NODE,
                    secret("CONTROL_TOKEN", ""),
                    DB + ".enabled",
                )
                Thread(target=control.run, daemon=True).start()
            follow(control)
    else:
        sys.exit("Configure NODE_ID")
