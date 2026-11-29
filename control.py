"""Optional outbound control channel for a Guardion node."""

import hmac
import json
import logging
import os
import re
import sqlite3
import time
from contextlib import closing
from functools import lru_cache
from http.client import HTTPException
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from secret_config import secret

ERRORS = (
    OSError,
    ValueError,
    KeyError,
    TypeError,
    sqlite3.Error,
    HTTPException,
)
NODE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request_json(url, payload, token=None, timeout=8):
    if urlsplit(url).scheme != "https" or not urlsplit(url).hostname:
        raise ValueError("HTTPS endpoint required")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = Request(url, data=json.dumps(payload).encode(), headers=headers)
    with build_opener(NoRedirect).open(req, timeout=timeout) as response:
        return json.load(response)


PREFIX = "guardion:node:"
INDEX = "guardion:nodes"
migration_lock = Lock()


@lru_cache(maxsize=1)
def registry():
    from redis import Redis

    store = Redis.from_url(
        secret("VALKEY_URL") or os.getenv("VALKEY_URL", "redis://valkey:6379/0"),
        decode_responses=True,
        socket_timeout=3,
        socket_connect_timeout=3,
    )
    # Both central services may start together. HSETNX preserves newer settings.
    with migration_lock:
        marker = "guardion:migrated:nodes:v1"
        if not store.exists(marker):
            with closing(sqlite3.connect(os.environ["DB_PATH"])) as legacy:
                legacy.row_factory = sqlite3.Row
                with store.pipeline() as pipe:
                    if legacy.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='nodes'"
                    ).fetchone():
                        for row in legacy.execute("SELECT * FROM nodes"):
                            node = row["node"]
                            pipe.sadd(INDEX, node)
                            for field in (
                                "enabled",
                                "bans",
                                "seen",
                                "actual_enabled",
                                "actual_bans",
                            ):
                                pipe.hsetnx(PREFIX + node, field, int(row[field] or 0))
                    pipe.set(marker, 1)
                    pipe.execute()
    return store


def observe(store, node, enabled, bans):
    key = PREFIX + node
    with store.pipeline() as pipe:
        pipe.sadd(INDEX, node)
        pipe.hsetnx(key, "enabled", 1)
        pipe.hsetnx(key, "bans", 0)
        pipe.hset(
            key,
            mapping={
                "seen": int(time.time()),
                "actual_enabled": int(enabled),
                "actual_bans": int(bans),
            },
        )
        pipe.hmget(key, "enabled", "bans")
        policy = pipe.execute()[-1]
    return {"enabled": bool(int(policy[0])), "bans": bool(int(policy[1]))}


def heartbeat(handler):
    from redis import RedisError

    try:
        size = int(handler.headers.get("Content-Length", "0"))
        if not 0 < size <= 2048:
            return handler.send_error(413)
        data = json.loads(handler.rfile.read(size))
        node = data["node"]
        if not isinstance(node, str) or not NODE_NAME.fullmatch(node):
            raise ValueError
        tokens = secret("CONTROL_NODE_TOKENS", {})
        token = tokens.get(node)
        if not token or not hmac.compare_digest(
            handler.headers.get("Authorization", "").encode(),
            ("Bearer " + token).encode(),
        ):
            return handler.send_error(403)
        if any(type(data[key]) is not bool for key in ("enabled", "bans")):
            raise ValueError
        body = json.dumps(
            observe(registry(), node, data["enabled"], data["bans"])
        ).encode()
    except RedisError, sqlite3.Error:
        return handler.send_error(503)
    except KeyError, TypeError, ValueError:
        return handler.send_error(400)
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class AgentControl:
    def __init__(self, url, node, token, state_file):
        self.url, self.node, self.token = url, node, token
        self.path = Path(state_file)
        self.enabled = True
        if self.path.exists():
            self.enabled = self.path.read_text() == "on"
        self.deadline = 0.0
        self.revision = 0

    def bans(self):
        return self.enabled and time.monotonic() < self.deadline

    def sync(self):
        actual = (
            self.bans()
            and os.getenv("DRY_RUN", "true").lower() == "false"
            and bool(os.getenv("DEDICATED_IPS", "").strip())
            and os.getenv("EXECUTOR") in ("nft", "remnawave")
        )
        reply = request_json(
            self.url,
            {"node": self.node, "enabled": self.enabled, "bans": actual},
            self.token,
        )
        if any(type(reply[k]) is not bool for k in ("enabled", "bans")):
            raise ValueError("invalid policy")
        enabled = reply["enabled"]
        if enabled != self.enabled:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text("on" if enabled else "off")
            tmp.replace(self.path)
            self.revision += 1
        self.enabled = enabled
        self.deadline = time.monotonic() + 30 if enabled and reply["bans"] else 0

    def run(self):
        while True:
            try:
                self.sync()
            except ERRORS as exc:
                self.deadline = 0
                logging.getLogger(__name__).warning(
                    "Control sync failed (%s)", type(exc).__name__
                )
            time.sleep(5)
