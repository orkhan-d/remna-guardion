import logging
import os
import sqlite3
import time
from contextlib import closing

from redis import RedisError

from control import ERRORS, INDEX, PREFIX, registry, request_json
from secret_config import require_secret

BOT_ERRORS = (*ERRORS, RedisError)


def describe(row):
    age = max(0, int(time.time()) - int(row["seen"]))

    def state(value):
        return "on" if int(value) else "off"

    return (
        f"{row['node']} · связь {age} с назад\n"
        f"Запрошено: guard {state(row['enabled'])}, bans {state(row['bans'])}\n"
        f"Последний ответ: guard {state(row['actual_enabled'])}, bans {state(row['actual_bans'])}"
    )


def command(store, text):
    args = text.split()
    if args == ["/nodes"]:
        names = sorted(store.smembers(INDEX))
        with store.pipeline(transaction=False) as pipe:
            for node in names:
                pipe.hgetall(PREFIX + node)
            rows = [
                dict(data, node=node)
                for node, data in zip(names, pipe.execute(), strict=True)
                if data
            ]
        return (
            "\n\n".join(describe(row) for row in rows) or "Пока нет подключённых нод."
        )
    if len(args) in (2, 3):
        verb, node = args[:2]
        row = store.hgetall(PREFIX + node)
        if not row:
            return "Нода не найдена."
        if verb == "/status" and len(args) == 2:
            return describe(dict(row, node=node))
        if verb in ("/guard", "/ban") and len(args) == 3 and args[2] in ("on", "off"):
            column = "enabled" if verb == "/guard" else "bans"
            store.hset(PREFIX + node, column, int(args[2] == "on"))
            return f"{node}: настройка сохранена. Подтверждение агента — /status {node}"
    return "/nodes\n/status NODE\n/guard NODE on|off\n/ban NODE on|off"


def main():
    token = require_secret("TELEGRAM_TOKEN")
    admins = {int(x) for x in os.environ["TELEGRAM_ADMIN_IDS"].split(",")}
    if not token or not admins:
        raise SystemExit("Configure TELEGRAM_TOKEN and TELEGRAM_ADMIN_IDS")
    api = f"https://api.telegram.org/bot{token}/"
    with closing(sqlite3.connect(os.environ["DB_PATH"])) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS bot_cursor(id INTEGER PRIMARY KEY CHECK(id=1), offset INTEGER)"
        )
        while True:
            try:
                row = db.execute("SELECT offset FROM bot_cursor WHERE id=1").fetchone()
                updates = request_json(
                    api + "getUpdates",
                    {
                        "offset": row[0] if row else 0,
                        "timeout": 20,
                        "allowed_updates": ["message"],
                    },
                    timeout=30,
                )
                for update in updates["result"]:
                    msg = update.get("message", {})
                    chat = msg.get("chat", {})
                    reply = ""
                    with db:
                        if (
                            chat.get("type") == "private"
                            and chat.get("id") in admins
                            and msg.get("from", {}).get("id") == chat["id"]
                            and isinstance(msg.get("text"), str)
                        ):
                            reply = (
                                command(registry(), msg["text"])
                                if time.time() - msg["date"] < 120
                                else "Команда устарела. Отправьте её повторно."
                            )
                        db.execute(
                            "INSERT OR REPLACE INTO bot_cursor VALUES(1,?)",
                            (update["update_id"] + 1,),
                        )
                    for start in range(0, len(reply), 3500):
                        request_json(
                            api + "sendMessage",
                            {
                                "chat_id": chat["id"],
                                "text": reply[start : start + 3500],
                            },
                        )
            except BOT_ERRORS as exc:
                logging.getLogger(__name__).warning(
                    "Telegram unavailable (%s)", type(exc).__name__
                )
                time.sleep(3)


if __name__ == "__main__":
    main()
