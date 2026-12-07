"""PCAP parsing in an offline Docker worker; uploaded captures never reach host tshark."""

import asyncio
import json
import shutil
import uuid

PARSER = r"""
import csv,io,json,subprocess,sys
from pathlib import Path
p=Path('/tmp/capture.pcap')
p.write_bytes(sys.stdin.buffer.read(10485761))
fields=['frame.time_epoch','ip.src','ip.dst','_ws.col.Protocol','http.request.method','http.request.uri','http.response.code','http.request.line','http.response.line','http.file_data']
command=['tshark','-n','-r',str(p),'-c','500','-T','fields','-E','separator=\t','-E','quote=d']
for f in fields: command.extend(['-e',f])
proc=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
keys=['time','source','destination','protocol','method','uri','status','request_headers','response_headers','body_hex']
rows=[]
budget=0
for row in csv.reader(proc.stdout,delimiter='\t'):
    record={k:v[:2048] for k,v in zip(keys,row)}
    budget+=len(json.dumps(record))
    if budget>524288:
        proc.kill()
        break
    rows.append(record)
proc.wait(timeout=10)
if proc.returncode not in (0,-9): raise SystemExit(2)
print(json.dumps(rows))
"""


async def analyze_pcap(data):
    from .runner import runner

    if not shutil.which("docker"):
        raise ValueError("Docker runtime required for capture analysis")
    if len(data) > 10 * 1024 * 1024:
        raise ValueError("Capture size limit is 10 MiB")
    if data[:4] not in (
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x0a\x0d\x0d\x0a",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
    ):
        raise ValueError("Invalid PCAP/PCAPNG magic")
    code, _, _ = await runner.docker("image", "inspect", "adcc-worker-traffic:local")
    if code:
        raise ValueError("Build the traffic worker: scripts/build-workers.sh")
    name = runner.prefix + "-traffic-" + uuid.uuid4().hex[:10]
    command = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--name",
        name,
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=32",
        "--memory=256m",
        "--memory-swap=256m",
        "--cpus=.5",
        "--user=65534:65534",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=32m",
        "adcc-worker-traffic:local",
        "python",
        "-c",
        PARSER,
    ]
    proc = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        output, _ = await asyncio.wait_for(proc.communicate(data), 20)
        if proc.returncode or len(output) > 1048576:
            raise ValueError("Capture cannot be decoded within the parser budget")
        return json.loads(output)
    finally:
        await runner.docker("rm", "-f", name)
        if proc.returncode is None:
            proc.kill()
            await proc.communicate()
