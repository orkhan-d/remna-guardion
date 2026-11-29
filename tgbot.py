import hashlib
import logging
import os
import sqlite3
import time
from contextlib import closing
from urllib.error import HTTPError

from redis import RedisError

from control import ERRORS, INDEX, PREFIX, registry, request_json
from secret_config import require_secret, telegram_admin_ids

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
            "\n\n".join(describe(row) for row in rows)
            or "Ждём первую ноду. Запусти агент и нажми «Обновить»."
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


def button(label, data):
    return {"text": label, "callback_data": data}


def node_key(name):
    return hashlib.sha256(name.encode()).hexdigest()[:32]


def panel(store, action="list", key="0"):
    names = sorted(store.smembers(INDEX))
    if action == "list":
        page = min(int(key), max(0, (len(names) - 1) // 8))
        start = page * 8
        visible = names[start : start + 8]
        rows = []
        now = int(time.time())
        with store.pipeline(transaction=False) as pipe:
            for name in visible:
                pipe.hmget(PREFIX + name, "seen", "actual_enabled", "actual_bans")
            for name, (seen, enabled, bans) in zip(
                visible, pipe.execute(), strict=True
            ):
                if seen is None or now - int(seen) > 30:
                    status = "⚪ Нет связи"
                elif not int(enabled or 0):
                    status = "⏸ Пауза"
                elif int(bans or 0):
                    status = "🛡 Блокировки"
                else:
                    status = "🟢 Наблюдение"
                rows.append([button(f"{name} · {status}", "node:" + node_key(name))])
        navigation = []
        if page:
            navigation.append(button("← Назад", f"list:{page - 1}"))
        navigation.append(button("↻ Обновить", f"list:{page}"))
        if start + 8 < len(names):
            navigation.append(button("Далее →", f"list:{page + 1}"))
        rows.append(navigation)
        title = f"RemnaGuardion · нод: {len(names)}"
        hint = (
            "Нажми на ноду, чтобы посмотреть детали или изменить режим."
            if names
            else "Ждём первую ноду. Запусти агент и нажми «Обновить»."
        )
        return title + "\n" + hint, rows

    node = next((name for name in names if node_key(name) == key), None)
    row = store.hgetall(PREFIX + node) if node else {}
    if not row:
        return "Нода не найдена.", [[button("← К списку", "list:0")]]
    settings = {
        "guard-on": ("enabled", 1),
        "guard-off": ("enabled", 0),
        "ban-on": ("bans", 1),
        "ban-off": ("bans", 0),
    }
    if action in settings:
        field, value = settings[action]
        store.hset(PREFIX + node, field, value)
        row[field] = value

    age = max(0, int(time.time()) - int(row["seen"]))
    lines = [
        node,
        f"Последняя связь: {age} с назад" + (" · данные устарели" if age > 30 else ""),
    ]
    rows = []
    for label, field, prefix in (
        ("Наблюдение", "enabled", "guard"),
        ("Блокировки", "bans", "ban"),
    ):
        desired = bool(int(row[field]))
        actual = bool(int(row["actual_" + field]))
        state = "включено" if actual else "выключено"
        if field == "bans":
            state = "разрешены" if actual else "выключены"
        lines.append(f"{label}: {state}")
        if desired != actual:
            lines.append(
                "   Запрошено включение" if desired else "   Запрошено отключение"
            )
        rows.append(
            [
                button(
                    f"{'Выключить' if desired else 'Включить'} {label.lower()}",
                    f"{prefix}-{'off' if desired else 'on'}:{key}",
                )
            ]
        )
    if int(row["bans"]) and not int(row["actual_bans"]):
        lines.append(
            "Если блокировки остаются выключенными, проверь наблюдение, DRY_RUN и настройки исполнителя."
        )
    rows.append([button("← К списку", "list:0"), button("↻ Обновить", "node:" + key)])
    return "\n".join(lines), rows


def handle_update(update, admins):
    callback = update.get("callback_query")
    msg = callback.get("message", {}) if callback else update.get("message", {})
    chat = msg.get("chat", {})
    sender = (callback or msg).get("from", {}).get("id")
    if (
        chat.get("type") != "private"
        or sender not in admins
        or sender != chat.get("id")
    ):
        return None

    payload = {"chat_id": chat["id"]}
    method = "sendMessage"
    if callback:
        action, _, key = callback.get("data", "").partition(":")
        if (
            action == "list"
            and key.isascii()
            and key.isdecimal()
            and len(key) <= 6
            or action in ("node", "guard-on", "guard-off", "ban-on", "ban-off")
            and len(key) == 32
        ):
            text, rows = panel(registry(), action, key)
        else:
            return None
        method = "editMessageText"
        payload["message_id"] = msg["message_id"]
    elif isinstance(msg.get("text"), str):
        text = msg["text"].strip()
        rows = None
        if time.time() - msg["date"] >= 120:
            text = "Команда устарела. Отправьте её повторно."
        elif text in ("/start", "/nodes", "/help"):
            text, rows = panel(registry())
        else:
            text = command(registry(), text)
    else:
        return None

    payload["text"] = text
    if rows:
        payload["reply_markup"] = {"inline_keyboard": rows}
    return method, payload


def main():
    token = require_secret("TELEGRAM_TOKEN")
    admins = telegram_admin_ids()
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
                        "allowed_updates": ["message", "callback_query"],
                    },
                    timeout=30,
                )
                for update in updates["result"]:
                    callback = update.get("callback_query")
                    with db:
                        response = handle_update(update, admins)
                        db.execute(
                            "INSERT OR REPLACE INTO bot_cursor VALUES(1,?)",
                            (update["update_id"] + 1,),
                        )
                    if callback:
                        request_json(
                            api + "answerCallbackQuery",
                            {"callback_query_id": callback["id"]},
                        )
                    if response:
                        method, payload = response
                        try:
                            request_json(api + method, payload)
                        except HTTPError as exc:
                            if (
                                method != "editMessageText"
                                or exc.code != 400
                                or b"message is not modified" not in exc.read(4096)
                            ):
                                raise
            except BOT_ERRORS as exc:
                logging.getLogger(__name__).warning(
                    "Telegram unavailable (%s)", type(exc).__name__
                )
                time.sleep(3)


if __name__ == "__main__":
    main()
