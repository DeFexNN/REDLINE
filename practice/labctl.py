#!/usr/bin/env python3
"""Create/start/stop the separate local practice event. Never configures REDLINE."""

import argparse
import ipaddress
import json
import os
import secrets
import socket
import subprocess
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
STATE = HERE / ".state"
PRIVATE = STATE / "private"
PUBLIC = STATE / "public"
ENV = HERE / ".env"


def run(*args, timeout=30, capture=False):
    return subprocess.run(
        args,
        cwd=HERE,
        timeout=timeout,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def compose(*args, timeout=120):
    return run(
        "docker",
        "compose",
        "--env-file",
        str(ENV),
        "-f",
        str(HERE / "compose.yaml"),
        *args,
        timeout=timeout,
    )


def choose_prefix():
    names = run("docker", "network", "ls", "-q", capture=True).stdout.split()
    networks = json.loads(run("docker", "network", "inspect", *names, capture=True).stdout) if names else []
    used = [
        ipaddress.ip_network(item["Subnet"])
        for network in networks
        for item in (network.get("IPAM", {}).get("Config") or [])
        if item.get("Subnet")
    ]
    try:
        routes = json.loads(run("ip", "-j", "-4", "route", "show", "table", "all", capture=True).stdout)
        used += [
            ipaddress.ip_network(route["dst"], strict=False)
            for route in routes
            if route.get("dst") not in (None, "default")
        ]
    except (OSError, ValueError, subprocess.CalledProcessError):
        pass
    for third in range(66, 96):
        candidate = ipaddress.ip_network(f"172.30.{third}.0/24")
        if not any(candidate.overlaps(other) for other in used if other.version == 4):
            return f"172.30.{third}"
    raise SystemExit("No free practice subnet in 172.30.66.0–172.30.95.0/24")


def initialize():
    if (PRIVATE / "event.json").exists():
        if not ENV.exists():
            raise SystemExit("Practice secrets exist but .env is missing; restore it before starting")
        config = json.loads((PRIVATE / "event.json").read_text())
        variables = dict(line.split("=", 1) for line in ENV.read_text().splitlines() if "=" in line)
        export_handout(config, variables["LAB_CENTER_PASSWORD"])
        return config
    for port in (8810, 8811, 18801, 18802, 18803, 18822, 19001, 19002):
        with socket.socket() as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                raise SystemExit(f"Local port {port} is occupied; no services changed") from None
    prefix = choose_prefix()
    STATE.mkdir(mode=0o700, exist_ok=True)
    PRIVATE.mkdir(mode=0o700, exist_ok=True)
    PUBLIC.mkdir(mode=0o755, exist_ok=True)
    config = {
        "token": secrets.token_hex(32),
        "master": secrets.token_hex(32),
        "round_seconds": 300,
        "prefix": prefix,
        "teams": {
            team: {"host": f"{prefix}.{suffix}", "checker": secrets.token_hex(32)}
            for team, suffix in (("own", 20), ("red", 31), ("blue", 32))
        },
    }
    for team, item in config["teams"].items():
        path = PRIVATE / f"{team}-checker.txt"
        path.write_text(item["checker"])
        path.chmod(0o600)
    for name in ("own-key", "host-key"):
        run(
            "ssh-keygen",
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "redline-practice-only",
            "-f",
            str(PRIVATE / name),
            timeout=10,
            capture=True,
        )
    password = secrets.token_urlsafe(24)
    ENV.write_text(
        f"LAB_PREFIX={prefix}\nLAB_CENTER_PASSWORD={password}\nLAB_DOCKER_GID={Path('/var/run/docker.sock').stat().st_gid}\nLAB_UID={os.getuid()}\nLAB_GID={os.getgid()}\n"
    )
    ENV.chmod(0o600)
    (PRIVATE / "event.json").write_text(json.dumps(config))
    (PRIVATE / "event.json").chmod(0o600)
    export_handout(config, password)
    return config


def export_handout(config, password):
    prefix = config["prefix"]
    participant = STATE / "PARTICIPANT.txt"
    participant.write_text(
        "Навчальний полігон: http://127.0.0.1:8810\n"
        f"Логін: captain\nПароль: {password}\n\n"
        "1. Відкрий «Режим оператора».\n"
        f"2. Встав IP суперника: {prefix}.31\n"
        "3. Натисни «Перевірити IP». Дочекайся результатів нижче.\n"
        "4. Біля сервісу натисни «Подивитися відповідь». Текст можна скопіювати.\n\n"
        "Щоб програма впізнавала та здавала навчальні флаги:\n"
        "«Здача флагів» → «Підставити навчальні дані».\n"
        "Потім повернися до перевірки IP.\n"
        f"Другий суперник: {prefix}.32\n"
        "Очки: http://127.0.0.1:8811\n"
    )
    participant.chmod(0o600)
    profile = PRIVATE / "participant-setup.json"
    temporary = PRIVATE / "participant-setup.tmp"
    temporary.write_text(json.dumps({
        "round_url": f"http://{prefix}.10:8000/api/round",
        "submit_url": f"http://{prefix}.10:8000/api/submit",
        "token": config["token"],
        "flag_pattern": r"LAB\{[A-F0-9]{32}\}",
    }))
    temporary.chmod(0o444)
    temporary.replace(profile)
    host_key = (PRIVATE / "host-key.pub").read_text().strip()
    own = {
        "name": "Pocket Notes / own",
        "body": {
            "url": f"http://{prefix}.20:8080/health",
            "source_root": "/srv/app",
            "unit": "notes.service",
            "ssh": {
                "host": f"{prefix}.20",
                "port": 2222,
                "username": "operator",
                "key_secret": "practice-own",
                "host_key": host_key,
            },
            "integrity_paths": ["service.py"],
            "health_interval_seconds": 15,
        },
    }
    (PUBLIC / "targets.csv").write_text(
        f"team,host,service,rank\nRED,{prefix}.31,http-8080,1\nBLUE,{prefix}.32,http-8080,2\nRED,{prefix}.31,tcp-9001,1\nBLUE,{prefix}.32,tcp-9001,2\n"
    )
    (PUBLIC / "patch-regression.py").write_text((HERE / "patch_regression.py").read_text())
    with zipfile.ZipFile(PUBLIC / "pocket-notes.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(HERE / "service.py", "service.py")
        archive.writestr(
            "README.txt",
            "Pocket Notes: Python 3.12 / WSGI / SQLite, HTTP 8080.\nEntry point: service.app. DB path: LAB_DATABASE environment variable.\nPublic note: /api/notes/1. Search: /api/search?q=hello.\nSource reloads per request. Keep ordinary search working.\n",
        )
    files = {
        "main.py": (HERE / "console_poc.py").read_text(),
        "adcc.py": (HERE.parent / "sdk/adcc.py").read_text(),
    }
    project = {
        "format": "adcc/v1",
        "kind": "scripts",
        "documents": [
            {
                "name": "Practice console PoC",
                "body": {"language": "python", "entrypoint": "main.py", "files": files},
            }
        ],
    }
    (PUBLIC / "console-poc.adcc.json").write_text(json.dumps(project, ensure_ascii=False, indent=2))
    with zipfile.ZipFile(PUBLIC / "console-poc.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for name, source in files.items():
            archive.writestr(name, source)
    run_config = {
        "timeout": 120,
        "network_enabled": True,
        "env": {"ADCC_INPUT_JSON": json.dumps({"host": f"{prefix}.31", "port": 9001})},
    }
    text = f"""# Дані навчального організатора · REDLINE PRACTICE

Це окремий локальний полігон, підготовлений до змагального дня. Увесь REDLINE заповнюєш сам.
Бойовий центр на :8808 не використовується. Тут немає бойових токенів або твоїх справжніх SSH-ключів.

## 1. Вхід

- Навчальний REDLINE: http://127.0.0.1:8810
- Стартова сторінка / результати: http://127.0.0.1:8811
- Логін: `captain`
- Пароль: `{password}`

## 2. Settings → Game-day setup: значення полів

Токен рівно 64 друковані символи. Встав його в поле токена й натисни
«Зберегти тільки токен у vault» — додаткових галочок немає.

```text
{config["token"]}
```

| Поле | Значення |
|---|---|
| Повний GET URL інформації про раунд | `http://{prefix}.10:8000/api/round` |
| Повний POST URL здачі флагів | `http://{prefix}.10:8000/api/submit` |
| Справжній regex флага | `LAB\\{{[A-F0-9]{{32}}\\}}` |
| Result path об'єкта раунду | `data` |
| Одиниці часу API | `Unix seconds` |
| Поля раунду / mapping | **Усі 5 полів залишити порожніми**: API вже повертає стандартні назви |
| Шлях до результату здачі | `result.status` |
| Значення Accepted | `Accepted` |
| Значення Rejected | `Rejected` |

У блоці **«Додати мережу за IP або підмережею»** введи один рядок:

```text
{prefix}.0/24
```

Натисни **«Сканувати й заповнити»**. REDLINE сам знайде HTTP 8080, TCP 9001 та SSH 2222,
заповнить scope, origins, ігрові сервіси, TCP endpoints і цілі. Власна машина отримає
мережеві правила для захисту; до атакувальних цілей полігону вона не додається.
Організатор і службові адреси полігону виключені автоматично. Дочекайся завершення:
імена сервісів будуть `http-8080` та `tcp-9001`. Для короткої перевірки можна ввести
один IP, наприклад `{prefix}.31`; решту адрес додати наступним запуском.

Поле **«Порти (необов’язково)»** залиш порожнім — скануються топ-1000 TCP-портів.
Автоматичного повного скану немає. За потреби введи `8080,9001,2222` або діапазон
на кшталт `8000-9010`. Для всіх портів потрібно явно ввести `1-65535`.

Ручний редактор CIDR/origins/сервісів/TCP JSON заховано в «Ручне налаштування мережі».

Збережи токен → збережи live-конфігурацію →
«GET раунд / перевірити mapping» → одразу «Активувати». Якщо минуло понад 30 секунд,
спочатку повтори GET раунду. Після активації годинник синхронізується кожні 10 секунд.

Фактична структура GET (часи наведені схематично; API віддає поточні числа):

```json
{{"data": {{"round": 1, "server_time": 1796572800, "starts_at": 1796572800,
"ends_at": 1796573100, "competition_start": 1796572800,
"competition_end": 1797177600, "remaining_seconds": 300}}}}
```

POST: JSON `{{"flag":"рядок"}}`; заголовок `Authorization: Bearer <токен>`.
Відповідь: `{{"result":{{"status":"Accepted","reason":"valid","round":1,"points":100}}}}`.
Відхилення: `result.status = Rejected`, пояснення в `result.reason`.
Раунд 300 секунд, прапор дійсний лише в поточному раунді; максимум 10 спроб для одного прапора.
Один прапор команди на раунд спільний для HTTP та console: вдруге не зараховується.
Очки = 100 × твій SLA цього раунду. При SLA=0 прапор відхиляється.

## 3. Цілі

Сканер уже додав цілі. Відкрий **Оператор → Ціль** або **Script Studio** й обери
знайдений IP/порт. `targets.csv` потрібен лише для необов'язкового ручного імпорту;
після сканування цей крок можна пропустити. Свій .20 використовується для захисту.

## 4. Браузер і мережа REDLINE

| Сервіс | Браузер на ноутбуці | Адреса в REDLINE / SDK |
|---|---|---|
| RED | http://127.0.0.1:18801 | `http://{prefix}.31:8080` |
| BLUE | http://127.0.0.1:18802 | `http://{prefix}.32:8080` |
| Твій | http://127.0.0.1:18803 | `http://{prefix}.20:8080` |
| Організатор | http://127.0.0.1:8811 | `http://{prefix}.10:8000` |

У налаштуваннях використовуй праву колонку: `127.0.0.1` усередині контейнера означає сам REDLINE.
Вразливості шукай у RED/BLUE; API та checker не є атакувальними цілями.

## 5. Вправа console → stdin → Grep → Accepted

1. Завантаж http://127.0.0.1:8811/download/console-poc.adcc.json і імпортуй через **Studio → Import**.
   Це звичайний Python PoC + SDK; JSON не містить прапора, токена або налаштувань API.
2. Відкрий проєкт **Practice console PoC**. У **RUN CONFIGURATION** встав:

```json
{json.dumps(run_config, indent=2)}
```

3. Натисни Run. Після `cmd> ` введи в «Команда / ввід для запущеного PoC» спочатку
   `cat flag.txt` → Send line, потім `exit` → Send line. Timeout 120 секунд — якщо він минув, запускай знову.
4. Натисни **Stdout → Grep helper**. Виділи повний `LAB{{…}}` у зразку, побудуй regex.
   Перевір одне повне співпадіння, збережи parser у проєкт, додай знайдене у чергу.
   Автоздача повинна дати **Accepted**, у порталі :8811 з'являться очки.
5. Збережи stdin macro: крок `cat flag.txt`, wait_for `cmd> `; потім `exit`, wait_for `cmd> `;
   close_after увімкнений. Повтори у наступному раунді: значення інше, regex той самий.
6. Після успішного запуску створи кампанію для сервісу `tcp-9001`, перевір її, підтвердь як Captain.
   Кампанія передасть кожну ціль у ADCC_TARGET_JSON; PoC підхопить її автоматично.

Консоль підтримує лише help / pwd / ls / id / cat flag.txt / exit; це обмежена навчальна консоль.
Для справжнього SSH є тільки твоя власна машина нижче. Прапор може автоматично потрапити у чергу
ще під час першого stdout, бо глобальний regex уже задано; Grep Helper зберігає parser для наступних запусків.

## 6. Вправа web → HTTP builder → parser → кампанія

Відкрий RED у браузері, перевір пошук `hello`. Завантаж `pocket-notes.zip`, відкрий його в
«Оператор → Паспорт сервісу». Знайди, як прочитати приватну нотатку чекера.
Перенеси вдалий запит у HTTP builder як cURL, обери ціль `http-8080`, збережи flow і запусти.
З виводу побудуй parser; дочекайся Accepted. Підказки — у закритому блоці на :8811.

## 7. Власний сервіс / захист

- SSH з ноутбука: `ssh -i {PRIVATE / "own-key"} -o IdentitiesOnly=yes -p 18822 operator@127.0.0.1`
- SFTP з ноутбука: `sftp -i {PRIVATE / "own-key"} -P 18822 operator@127.0.0.1`
- REDLINE SSH: `{prefix}.20`, порт `2222`, користувач `operator`.
- Імпортуй **лише навчальний** ключ `{PRIVATE / "own-key"}` у SSH vault під іменем `practice-own`.
- Публічний ключ SSH-сервера для pinning:

```text
{host_key}
```

У **Defense Center** створи сервіс із такими name/body (або заповни однойменні поля):

```json
{json.dumps(own, ensure_ascii=False, indent=2)}
```

source_root `/srv/app`, файл `service.py`. SFTP показує корінь робочої машини;
в SSH shell реальний шлях `/workspace/srv/app/service.py`.
Сервіс перечитує source на кожен HTTP-запит; перезбірка не потрібна.
`notes.service` — навчальна команда restart, яка перевіряє завантаження коду; systemd у контейнері немає.
Застосуй патч тільки до власної машини, перевір normal/attack regression і SLA на :8811.

Для **Patch Manager** є готовий offline regression:
http://127.0.0.1:8811/download/patch-regression.py. Встав його в поле regression test,
збережи пропозицію та запусти тест. Він створює тимчасову SQLite з public/private нотатками:
на вихідному коді падає через витік, на правильному патчі друкує `normal: PASS` і `attack: PASS`.
Тест не змінює робочу БД і не містить справжніх прапорів.
Після успішного тесту переглянь diff та застосуй патч. Перевір health, normal/attack і SLA;
за бажанням спробуй rollback, перевір повернення попереднього коду та застосуй патч знову.

## 8. Керування полігоном

З кореня репозиторію:

```sh
python3 practice/labctl.py status
python3 practice/labctl.py next-round
python3 practice/labctl.py stop
python3 practice/labctl.py up
```

`next-round` прискорює лише цей полігон. Дочекайся чекера та синхронізації REDLINE (до 10 секунд),
або сам натисни GET раунду. Природна ротація відбувається кожні 5 хвилин.

`python3 practice/labctl.py reset` **видаляє всі навчальні дані, патчі й налаштування :8810**,
залишаючи бойовий :8808 незмінним. Після нього `up` починає нову спробу з тими самими навчальними ключами.
Вимкнення зберігає дані. Секрети у .state і .env не додавати в git.
"""
    path = STATE / "ORGANIZER.md"
    path.write_text(text)
    path.chmod(0o600)


def official(path, method="GET"):
    config = json.loads((PRIVATE / "event.json").read_text())
    request = urllib.request.Request(
        "http://127.0.0.1:8811" + path,
        data=b"{}" if method == "POST" else None,
        headers={
            "Authorization": "Bearer " + config["token"],
            "Content-Type": "application/json",
        },
        method=method,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=10) as response:
        return json.load(response)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("init", "up", "stop", "status", "next-round", "reset"))
    args = parser.parse_args()
    if args.command in ("init", "up"):
        initialize()
        if args.command == "up":
            compose("build", "organizer", "center", timeout=120)
            compose("up", "-d", "--no-build", "--wait", "--wait-timeout", "60", timeout=90)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            for port, path in (
                (8810, "/api/health"),
                (8811, "/health"),
                (18801, "/health"),
                (18802, "/health"),
                (18803, "/health"),
            ):
                with opener.open(f"http://127.0.0.1:{port}{path}", timeout=5) as response:
                    if response.status != 200:
                        raise SystemExit(f"Practice is not ready: localhost port {port}")
        print(
            f"Practice ready: http://127.0.0.1:8810 · briefing http://127.0.0.1:8811\nКоротка інструкція та вхід: {STATE / 'PARTICIPANT.txt'}"
        )
    elif args.command == "stop":
        compose("stop", timeout=90)
    elif args.command == "reset":
        compose("down", "--volumes", "--remove-orphans", timeout=90)
        print("Only redline-practice containers and named volumes removed. Run up for a fresh attempt.")
    elif args.command == "next-round":
        print(json.dumps(official("/training/next-round", "POST"), indent=2))
    else:
        print(json.dumps(official("/status"), indent=2))


if __name__ == "__main__":
    main()
