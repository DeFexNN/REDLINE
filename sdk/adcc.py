"""Offline automation SDK with an optional scoped Unix-socket network capability.
Copy into a Script Studio project. Direct Internet access remains unavailable.
"""

import base64
import json
import os
import socket
import sys


class RequestDenied(RuntimeError):
    pass


def _rpc(operation, **arguments):
    path, token = os.getenv("ADCC_RPC_SOCKET"), os.getenv("ADCC_RPC_TOKEN")
    if not path or not token:
        raise RequestDenied("This run has no scoped network capability")
    request = {"token": token, "operation": operation, **arguments}
    encoded = json.dumps(request).encode() + b"\n"
    if len(encoded) > 98304:
        raise RequestDenied("Request exceeds 96 KiB")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(30)
        connection.connect(path)
        connection.sendall(encoded)
        result = bytearray()
        while b"\n" not in result:
            chunk = connection.recv(65536)
            if not chunk or len(result) + len(chunk) > 1500000:
                raise RequestDenied("Gateway response incomplete or too large")
            result.extend(chunk)
    response = json.loads(result)
    if not response["ok"]:
        raise RequestDenied(response["error"])
    return response["result"]


def http(method, url, json_body=None, headers=None, content=None):
    arguments = {"method": method, "url": url, "headers": headers or {}}
    if json_body is not None:
        arguments["json"] = json_body
    if content is not None:
        arguments["content_b64"] = base64.b64encode(content).decode()
    result = _rpc("http", **arguments)
    result["body"] = base64.b64decode(result.pop("body_b64"))
    return result


def get_json(url, headers=None):
    result = http("GET", url, headers=headers)
    if result["status"] >= 400:
        raise RequestDenied("Scoped service returned HTTP " + str(result["status"]))
    return json.loads(result["body"])


def tcp_exchange(host, port, payload=b"", max_bytes=65536):
    result = _rpc(
        "tcp", host=host, port=port, payload_b64=base64.b64encode(payload).decode(), max_bytes=max_bytes
    )
    return base64.b64decode(result["data_b64"])


def emit(value):
    print(json.dumps(value, ensure_ascii=False), flush=True)


def log(message):
    print(str(message), file=sys.stderr, flush=True)


def flag(value):
    print(str(value), flush=True)


def input_data():
    return json.loads(os.environ.get("ADCC_INPUT_JSON", "{}"))


def dry_run():
    return os.environ.get("ADCC_DRY_RUN") == "1"
