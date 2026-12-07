"""Training console client. Load main.py + adcc.py into Python Script Studio.

The target is supplied by REDLINE. Type commands in the run's stdin field.
This is a small read-only training console, not an operating-system shell.
"""

import json
import os
import sys

import adcc

target = json.loads(os.environ.get("ADCC_TARGET_JSON", "{}")) or adcc.input_data()
host = target.get("host")
port = int(target.get("port", 9001))
if not host or port != 9001:
    raise SystemExit("Select a console target (TCP 9001) before running this PoC")
print(
    "Pocket Notes maintenance console. Commands: help, ls, pwd, id, cat flag.txt, exit",
    flush=True,
)
while True:
    print("cmd> ", flush=True)
    command = sys.stdin.readline()
    if not command or command.strip() == "exit":
        break
    response = adcc.tcp_exchange(host, port, command.encode() + b"\nexit\n")
    print(response.decode(errors="replace"), flush=True)
