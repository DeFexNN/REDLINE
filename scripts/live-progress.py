#!/usr/bin/env python3
"""Локальний журнал повідомлень: запис, перегляд і оновлення в терміналі."""

import argparse
import base64
import binascii
import os
import sys
import time
from datetime import datetime
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("write", "watch"), nargs="?", default="watch")
    parser.add_argument("--file", type=Path, default=Path(__file__).resolve().parents[1] / ".progress" / "updates.b64")
    parser.add_argument("--message", "-m", help="Повідомлення для режиму write; інакше читається stdin")
    parser.add_argument("--once", action="store_true", help="Показати поточний журнал і завершити")
    args = parser.parse_args()
    if args.message is not None and args.mode != "write":
        parser.error("--message використовується з write")
    if args.once and args.mode != "watch":
        parser.error("--once використовується з watch")
    args.file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.mode == "write":
        message = args.message if args.message is not None else sys.stdin.read()
        if not message.strip():
            return
        stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        data = base64.b64encode(f"[{stamp}] {message.rstrip()}".encode("utf-8")) + b"\n"
        fd = os.open(args.file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            # Serialize writers so a partial write cannot split another record.
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
            pending = memoryview(data)
            while pending:
                size = os.write(fd, pending)
                if size == 0:
                    raise OSError("Не вдалося записати повідомлення")
                pending = pending[size:]
        finally:
            os.close(fd)
        return
    print(f"Журнал: {args.file}\nCtrl+C — закрити перегляд\n", flush=True)
    offset, identity, pending = 0, None, b""
    try:
        while True:
            try:
                stat = args.file.stat()
                current = (stat.st_dev, stat.st_ino)
                if current != identity or stat.st_size < offset:
                    offset, pending, identity = 0, b"", current
                with args.file.open("rb") as source:
                    source.seek(offset)
                    pending += source.read()
                    offset = source.tell()
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    if not line:
                        continue
                    try:
                        text = base64.b64decode(line, validate=True).decode("utf-8")
                    except (ValueError, UnicodeError, binascii.Error):
                        print("[Некоректний base64-запис пропущено]", flush=True)
                        continue
                    print(text, flush=True)
            except FileNotFoundError:
                pass
            if args.once:
                break
            time.sleep(0.2)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
