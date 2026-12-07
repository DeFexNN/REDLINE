"""Local organizer API: real rotating flags, checker, SLA and durable submissions."""

import hashlib
import hmac
import json
import math
import mimetypes
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

FLAG_PATTERN = r"LAB\{[A-F0-9]{32}\}"


class Event:
    def __init__(self, config, database, now=time.time):
        self.config, self.database, self.now = config, database, now
        self.lock = threading.RLock()
        self.wake = threading.Event()
        self.stop = threading.Event()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS clock(id INTEGER PRIMARY KEY CHECK(id=1), anchor REAL, base INTEGER, start REAL);
                CREATE TABLE IF NOT EXISTS sla(round INTEGER, team TEXT, total INTEGER, ok INTEGER, last_ok INTEGER, PRIMARY KEY(round,team));
                CREATE TABLE IF NOT EXISTS attempts(digest TEXT PRIMARY KEY, count INTEGER);
                CREATE TABLE IF NOT EXISTS submissions(digest TEXT PRIMARY KEY, round INTEGER, team TEXT, points REAL, submitted REAL);
            """)
            current = self.now()
            db.execute("INSERT OR IGNORE INTO clock VALUES(1, ?, 1, ?)", (current, current))

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.database, timeout=5)
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def round(self):
        with self.lock, self.connect() as db:
            anchor, base, start = db.execute("SELECT anchor, base, start FROM clock WHERE id=1").fetchone()
        current = self.now()
        seconds = self.config.get("round_seconds", 300)
        elapsed = max(0, math.floor((current - anchor) / seconds))
        begins = anchor + elapsed * seconds
        return {
            "round": base + elapsed,
            "server_time": current,
            "starts_at": begins,
            "ends_at": begins + seconds,
            "competition_start": start,
            "competition_end": max(start + 604800, begins + seconds),
            "remaining_seconds": max(0, begins + seconds - current),
        }

    def next_round(self):
        with self.lock, self.connect() as db:
            rid = self.round()["round"] + 1
            db.execute("UPDATE clock SET anchor=?,base=? WHERE id=1", (self.now(), rid))
        self.wake.set()
        return self.round()

    def flag(self, team, rid):
        digest = (
            hmac.new(self.config["master"].encode(), f"{team}:{rid}".encode(), hashlib.sha256)
            .hexdigest()[:32]
            .upper()
        )
        return "LAB{" + digest + "}"

    def sample(self, team, rid, success):
        with self.lock, self.connect() as db:
            db.execute(
                "INSERT INTO sla VALUES(?,?,1,?,?) ON CONFLICT(round,team) DO UPDATE SET total=total+1,ok=ok+excluded.ok,last_ok=excluded.last_ok",
                (rid, team, int(success), int(success)),
            )

    def submit(self, flag):
        digest = hashlib.sha256(flag.encode()).hexdigest()
        with self.lock, self.connect() as db:
            current = self.round()
            rid = current["round"]
            result = {
                "status": "Rejected",
                "reason": "invalid-or-expired",
                "round": rid,
                "points": 0,
            }
            if not re.fullmatch(FLAG_PATTERN, flag):
                result["reason"] = "invalid-format"
            db.execute(
                "INSERT INTO attempts VALUES(?,1) ON CONFLICT(digest) DO UPDATE SET count=count+1",
                (digest,),
            )
            attempts = db.execute("SELECT count FROM attempts WHERE digest=?", (digest,)).fetchone()[0]
            if attempts > 10:
                result["reason"] = "attempt-limit"
                return result
            if db.execute("SELECT 1 FROM submissions WHERE digest=?", (digest,)).fetchone():
                result["reason"] = "already-submitted"
                return result
            if hmac.compare_digest(flag, self.flag("own", rid)):
                result["reason"] = "own-flag"
                return result
            team = next(
                (name for name in ("red", "blue") if hmac.compare_digest(flag, self.flag(name, rid))),
                None,
            )
            if not team:
                return result
            own = db.execute("SELECT total,ok FROM sla WHERE round=? AND team='own'", (rid,)).fetchone()
            if not own or not own[1]:
                result["reason"] = "own-sla-zero"
                return result
            points = round(100 * own[1] / own[0], 2)
            db.execute(
                "INSERT INTO submissions VALUES(?,?,?,?,?)",
                (digest, rid, team, points, self.now()),
            )
            return {
                "status": "Accepted",
                "reason": "valid",
                "round": rid,
                "points": points,
            }

    def status(self):
        current = self.round()
        with self.lock, self.connect() as db:
            rows = db.execute(
                "SELECT team,total,ok,last_ok FROM sla WHERE round=? ORDER BY team",
                (current["round"],),
            ).fetchall()
            accepted, points = db.execute(
                "SELECT count(*),coalesce(sum(points),0) FROM submissions"
            ).fetchone()
            recent = db.execute(
                "SELECT round,team,points,submitted FROM submissions ORDER BY submitted DESC LIMIT 10"
            ).fetchall()
        return {
            "clock": current,
            "sla": [
                {
                    "team": team,
                    "checks": total,
                    "ok": ok,
                    "percent": round(100 * ok / total, 1),
                    "last_ok": bool(last),
                }
                for team, total, ok, last in rows
            ],
            "accepted": accepted,
            "points": points,
            "recent": [
                {"round": rid, "team": team, "points": score, "submitted": stamp}
                for rid, team, score, stamp in recent
            ],
        }

    def request(self, team, path, method="GET", data=None):
        item = self.config["teams"][team]
        req = urllib.request.Request(
            f"http://{item['host']}:{item.get('port', 8080)}{path}",
            data=json.dumps(data).encode() if data is not None else None,
            headers={
                "Content-Type": "application/json",
                "X-Checker-Key": item["checker"],
            },
            method=method,
        )
        with self.opener.open(req, timeout=2) as response:
            return json.load(response)

    def check_once(self):
        current = self.round()
        rid = current["round"]
        for team in self.config["teams"]:
            ok = False
            try:
                flag = self.flag(team, rid)
                self.request(team, "/checker/flag", "POST", {"flag": flag})
                health = self.request(team, "/health")
                notes = self.request(team, "/api/search?q=hello")
                stored = self.request(team, "/checker/flag")
                ok = (
                    health.get("ok") is True
                    and any(row.get("body") == "Welcome to Pocket Notes" for row in notes.get("results", []))
                    and stored.get("flag") == flag
                )
            except (OSError, ValueError, KeyError):
                pass
            if self.round()["round"] == rid:
                self.sample(team, rid, ok)

    def checker(self):
        while not self.stop.is_set():
            self.wake.clear()
            self.check_once()
            remaining = self.round()["remaining_seconds"]
            self.wake.wait(max(0.05, min(10, remaining)))


PORTAL = """<!doctype html><html lang="uk"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>REDLINE · локальний полігон</title><style>body{font:17px system-ui;background:#0b1220;color:#dbeafe;max-width:1000px;margin:45px auto;padding:0 24px}a{color:#7dd3fc}article,pre{background:#142039;padding:20px;border-radius:12px;overflow:auto}.cards{display:flex;gap:15px;flex-wrap:wrap}.cards article{min-width:200px;flex:1}li{margin:12px 0}code{color:#a7f3d0}.muted{color:#94a3b8}</style>
<h1>REDLINE · навчальний Attack–Defense</h1><p>Усе працює локально в окремих Docker-контейнерах. Твій тренувальний центр: <a href="http://127.0.0.1:8810" target="_blank" rel="noreferrer">відкрити REDLINE :8810</a>.</p>
<div class="cards"><article id="round">Завантаження раунду…</article><article id="score">Завантаження результатів…</article><article id="sla">Перевірка SLA…</article></div>
<h2>Спочатку</h2><ol><li>Відкрий локальний файл <code>practice/.state/ORGANIZER.md</code>: там логін, пароль, токен і всі поля для ручного введення.</li><li>У REDLINE відкрий Settings → Game-day setup. Введи дані, перевір GET раунду, активуй автоматизацію.</li><li>У Settings введи IP або підмережу з ORGANIZER.md і натисни «Сканувати й заповнити». Сервіси, TCP endpoints та цілі з'являться автоматично. <a href="/download/targets.csv" download>CSV</a> залишається для ручного імпорту за бажанням.</li></ol>
<h2>Вибери вправу</h2><ul><li><b>Консоль і Grep Helper.</b> Завантаж <a href="/download/console-poc.adcc.json" download>console-poc.adcc.json</a>, імпортуй через Studio → Import. У RUN CONFIGURATION введи JSON із розділу 5 файла ORGANIZER.md: там адреса цілі. Увімкни scoped network і Run. Введи <code>cat flag.txt</code> у stdin, потім <code>exit</code>. Відкрий Grep Helper з виводом, виділи прапор, побудуй parser. Закріпи команди у stdin macro для повторного запуску.</li><li><b>Веб і захист.</b> <a href="http://127.0.0.1:18801" target="_blank" rel="noreferrer">Суперник RED</a> · <a href="http://127.0.0.1:18802" target="_blank" rel="noreferrer">Суперник BLUE</a> · <a href="http://127.0.0.1:18803" target="_blank" rel="noreferrer">Твій сервіс</a>. Завантаж <a href="/download/pocket-notes.zip" download>вихідний код</a>, відкрий паспорт сервісу, знайди причину витоку приватних нотаток. Перенеси запит через HTTP builder, збери parser, отримай Accepted. Власний сервіс виправ через SSH/SFTP і Patch Wizard; звичайний пошук має залишитися справним.</li></ul>
<p>Обидва шляхи читають той самий прапор команди в поточному раунді. Повторна здача не додає очок. У наступному раунді значення зміниться.</p>
<details><summary>Підказки до вебзавдання (спойлер)</summary><ol><li>Перевір, що станеться з пошуком після одинарної лапки.</li><li>У service.py знайди SQL-запит, який складається через f-string.</li><li>Порівняй результати запитів <code>q=hello</code> і <code>q=' OR 1=1 -- </code>. Приватна нотатка чекера містить прапор.</li><li>Для захисту використай рецепт Python SQLite: параметризувати запит. Додай normal regression <code>/api/search?q=hello</code> і attack regression із попереднім q. Після патчу normal проходить, приватна нотатка не витікає.</li></ol></details>
<h2>Керування</h2><p><code>python3 practice/labctl.py status</code> — стан; <code>next-round</code> — наступний раунд без очікування 5 хвилин; <code>stop</code> — вимкнути; <code>up</code> — запустити знову. <code>reset</code> видаляє лише дані цього полігону.</p><p class="muted">Консоль TCP — обмежена навчальна консоль, а не системний shell. Власний контейнер має справжній SSH/SFTP. SLA перевіряється кожні 10 секунд; API використовує навчальний Bearer-токен, без твого бойового SSH-ключа.</p>
<h2>Останні прийняті прапори</h2><pre id="recent">Ще немає</pre>
<script>async function update(){try{const s=await(await fetch('/status',{cache:'no-store'})).json();document.querySelector('#round').textContent='Раунд '+s.clock.round+' · ще '+Math.ceil(s.clock.remaining_seconds)+' с';document.querySelector('#score').textContent='Accepted: '+s.accepted+' · очки: '+s.points;const own=s.sla.find(x=>x.team==='own');document.querySelector('#sla').textContent=own?'Твій SLA: '+own.percent+'% · останній чек '+(own.last_ok?'OK':'FAIL'):'Очікуємо чекер';document.querySelector('#recent').textContent=JSON.stringify(s.recent,null,2)}catch(e){document.querySelector('#round').textContent='API недоступне'}}update();setInterval(update,2000)</script></html>"""


def handler(event, handout):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, status, body, content_type="application/json; charset=utf-8"):
            if not isinstance(body, bytes):
                body = json.dumps(body, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def authorized(self):
            return hmac.compare_digest(
                self.headers.get("Authorization", ""), "Bearer " + event.config["token"]
            )

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/":
                return self.send(200, PORTAL.encode(), "text/html; charset=utf-8")
            if path == "/health":
                return self.send(200, {"ok": True, "practice": True})
            if path == "/status":
                return self.send(200, event.status())
            if path.startswith("/download/"):
                name = path.rsplit("/", 1)[-1]
                if name in {
                    "pocket-notes.zip",
                    "console-poc.zip",
                    "console-poc.adcc.json",
                    "targets.csv",
                    "patch-regression.py",
                }:
                    target = handout / name
                    return self.send(
                        200,
                        target.read_bytes(),
                        mimetypes.guess_type(name)[0] or "application/octet-stream",
                    )
            if path == "/api/round":
                if not self.authorized():
                    return self.send(401, {"error": "Bearer token required"})
                return self.send(200, {"data": event.round()})
            return self.send(404, {"error": "Not found"})

        def do_POST(self):
            path = urlsplit(self.path).path
            if path not in ("/api/submit", "/training/next-round"):
                return self.send(404, {"error": "Not found"})
            if not self.authorized():
                return self.send(401, {"error": "Bearer token required"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4096:
                    raise ValueError("Invalid length")
                body = json.loads(self.rfile.read(length))
                if path == "/training/next-round":
                    return self.send(200, {"data": event.next_round()})
                flag = body.get("flag")
                if not isinstance(flag, str) or len(flag) > 100:
                    raise ValueError("Invalid flag")
                return self.send(200, {"result": event.submit(flag)})
            except (ValueError, TypeError, AttributeError):
                return self.send(400, {"error": "Expected JSON {flag: string}, at most 4096 bytes"})

    return Handler


def main():
    event = Event(json.loads(Path("/config/event.json").read_text()), "/workspace/event.db")
    worker = threading.Thread(target=event.checker, daemon=True)
    worker.start()
    server = ThreadingHTTPServer(("0.0.0.0", 8000), handler(event, Path("/handout")))
    print(json.dumps({"ready": True, "api": 8000, "round_seconds": 300}), flush=True)
    try:
        server.serve_forever()
    finally:
        event.stop.set()
        event.wake.set()
        worker.join(timeout=30)


if __name__ == "__main__":
    main()
