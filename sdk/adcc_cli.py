"""Bash bridge: python /work/adcc_cli.py http GET http://allowed-ip:port/path"""

import argparse
import base64
import json

import adcc

parser = argparse.ArgumentParser()
parser.add_argument("operation", choices=["http", "tcp"])
parser.add_argument("destination")
parser.add_argument("argument")
parser.add_argument("--json")
parser.add_argument("--payload-base64", default="")
args = parser.parse_args()
if args.operation == "http":
    result = adcc.http(
        args.destination, args.argument, json_body=json.loads(args.json) if args.json else None
    )
    result["body"] = result["body"].decode(errors="replace")
else:
    result = {
        "data_b64": base64.b64encode(
            adcc.tcp_exchange(
                args.destination, int(args.argument), base64.b64decode(args.payload_base64, validate=True)
            )
        ).decode()
    }
adcc.emit(result)
