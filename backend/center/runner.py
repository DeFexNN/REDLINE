"""Docker-backed, offline script execution. No host-shell fallback or daemon socket in workers."""

import asyncio
import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path, PurePosixPath

from sqlalchemy import select

from .config import clock, settings
from .db import DATA, DB, Document, Run, now
from .flags import extract
from .security import decrypt, encrypt

IMAGES = {name: f"adcc-worker-{name}:local" for name in ("python", "bash", "javascript", "go")}
FILES = {"python": "main.py", "bash": "main.sh", "javascript": "main.js", "go": "main.go"}
INTERPRETERS = {"python": ["python", "-u"], "bash": ["bash"], "javascript": ["node"], "go": ["go", "run"]}


def project_files(body):
    from .grep_helper import validate_extractor

    validate_extractor(body.get("flag_extractor", ""))
    from .recipes import env_bindings

    env_bindings(body.get("secret_bindings", {}))
    if not isinstance(body.get("collect_flags", True), bool):
        raise ValueError("collect_flags має бути boolean")
    macro = body.get("stdin_macro", {})
    if not isinstance(macro, dict) or set(macro) - {"enabled", "steps", "close_after"}:
        raise ValueError("Некоректний stdin macro")
    steps = macro.get("steps", [])
    if (
        not isinstance(macro.get("enabled", False), bool)
        or not isinstance(macro.get("close_after", True), bool)
        or (macro.get("enabled") and not steps)
    ):
        raise ValueError("Macro потребує boolean enabled/close_after та хоча б одного кроку")
    if not isinstance(steps, list) or len(steps) > 16:
        raise ValueError("До 16 macro-кроків")
    for step in steps:
        if not isinstance(step, dict) or set(step) - {"data", "wait_for", "timeout", "delay_ms"}:
            raise ValueError("Некоректний macro-крок")
        if (
            not isinstance(step.get("data"), str)
            or len(step["data"].encode()) > 1023
            or any(c in step["data"] for c in "\r\n\x00")
        ):
            raise ValueError("Macro: один рядок до 1023 bytes на крок")
        if not isinstance(step.get("wait_for", ""), str) or len(step.get("wait_for", "")) > 200:
            raise ValueError("Prompt — literal text до 200 символів")
        if (
            not isinstance(step.get("timeout", 10), (int, float))
            or not 1 <= step.get("timeout", 10) <= 30
            or not isinstance(step.get("delay_ms", 200), int)
            or not 0 <= step.get("delay_ms", 200) <= 1000
        ):
            raise ValueError("Macro: timeout 1–30 s, delay 0–1000 ms")
    language = body.get("language", "python")
    if language not in IMAGES:
        raise ValueError("Unsupported language")
    files = dict(body.get("files", {}))
    entrypoint = body.get("entrypoint", FILES[language])
    if not files:
        files = {entrypoint: body.get("code", "")}
    if entrypoint not in files:
        raise ValueError("Entrypoint must exist in project files")
    if len(files) > 50:
        raise ValueError("Project exceeds 50 files")
    total = 0
    for name, value in files.items():
        path = PurePosixPath(name)
        if (
            not re.fullmatch(r"[A-Za-z0-9_./-]{1,160}", name)
            or path.is_absolute()
            or ".." in path.parts
            or name != str(path)
            or name.startswith("-")
            or any(p.startswith(".") for p in path.parts)
        ):
            raise ValueError("Invalid project path")
        if not isinstance(value, str):
            raise ValueError("Project files must be text")
        total += len(value.encode())
    if total > 262144:
        raise ValueError("Project exceeds 256 KiB")
    return files, entrypoint


class Runner:
    def __init__(self):
        self.tasks = {}
        self.processes = {}
        self.redactions = {}
        self.rounds = {}
        self.external_tasks = set()
        self.prefix = "adcc-" + hashlib.sha256((DATA / "vault.key").read_bytes()).hexdigest()[:10]
        self.semaphore = asyncio.Semaphore(3)
        self.max_output = 262144

    def names(self, rid):
        return tuple(f"{self.prefix}-{kind}-{rid}" for kind in ("run", "stage", "src"))

    def launch(self, script, options):
        if settings().emergency:
            raise ValueError("Emergency Stop is active")
        if len(self.tasks) >= 10:
            raise ValueError("Queue limit reached")
        project_files(script.body)
        options = {
            **options,
            "secrets": {**script.body.get("secret_bindings", {}), **options.get("secrets", {})},
        }
        current = clock()
        with DB.begin() as db:
            run = Run(document_id=script.id)
            db.add(run)
            db.flush()
            rid = run.id
            from .fleet import digest

            profile = {k: options[k] for k in ("args", "env", "secrets", "memory_mb", "cpus") if k in options}
            reserved = {
                "ADCC_TARGET_JSON",
                "ADCC_INPUT_JSON",
                "ADCC_ROUND",
                "ADCC_RPC_SOCKET",
                "ADCC_RPC_TOKEN",
                "ADCC_DRY_RUN",
            }
            profile["env"] = {k: v for k, v in profile.get("env", {}).items() if k not in reserved}
            if len(json.dumps(profile)) > 64000:
                raise ValueError("Run options перевищують 64 KiB")
            db.add(
                Document(
                    kind="run-receipts",
                    name=str(rid),
                    body={
                        "run_id": rid,
                        "script_id": script.id,
                        "script_revision": script.revision,
                        "script_digest": digest(script.body),
                        "dry_run": bool(options.get("dry_run")),
                        "network_enabled": bool(options.get("network_enabled")),
                        "collect_flags": script.body.get("collect_flags", True),
                        "purpose": "preparation" if options.get("preparation") else "run",
                        "timeout": options.get("timeout", 30),
                        "options_ciphertext": encrypt(json.dumps(profile)),
                        "metrics": {},
                    },
                )
            )
        self.rounds[rid] = -1 if current.get("stale") else current["round"]
        task = asyncio.create_task(self.execute(rid, script.body, options))
        self.tasks[rid] = task
        task.add_done_callback(lambda _: self.tasks.pop(rid, None))
        return rid

    async def docker(self, *args, timeout=10):
        process = await asyncio.create_subprocess_exec(
            "docker", *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            out, err = await asyncio.wait_for(process.communicate(), timeout)
        except (TimeoutError, asyncio.CancelledError):
            process.kill()
            await process.wait()
            raise
        return process.returncode, out, err

    async def execute(self, rid, body, options):
        name, stage, volume = self.names(rid)
        language = body.get("language", "python")
        browser_mode = bool(options.get("native_browser"))
        image = (
            "adcc-worker-browser:local"
            if browser_mode
            else "adcc-worker-scanners:local"
            if options.get("native_scanner")
            else IMAGES[language]
        )
        process, temp, capability = None, None, None
        redact = []
        try:
            async with self.semaphore:
                if settings().emergency:
                    raise ValueError("Emergency Stop is active")
                if not shutil.which("docker"):
                    raise ValueError("Docker runtime unavailable")
                code, _, _ = await self.docker("image", "inspect", image)
                if code:
                    raise ValueError("Worker image missing; run scripts/build-workers.sh")
                temp = Path(tempfile.mkdtemp(prefix="adcc-run-"))
                work = temp / "work"
                work.mkdir(mode=0o755)
                files, entrypoint = project_files(body)
                for filename, content in files.items():
                    target = work / filename
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content)
                    target.chmod(0o444)
                for folder in work.rglob("*"):
                    if folder.is_dir():
                        folder.chmod(0o755)
                env = dict(options.get("env", {}))
                redact.extend(v for v in env.values() if v)
                self.redactions[rid] = redact
                with DB() as db:
                    for key, secret_name in options.get("secrets", {}).items():
                        secret = db.scalar(
                            select(Document).where(Document.kind == "secrets", Document.name == secret_name)
                        )
                        if (
                            not secret
                            or secret.body.get("type", "token") != "token"
                            or secret_name == settings().token_secret
                        ):
                            raise ValueError("Requested token secret not found")
                        value = decrypt(secret.body["ciphertext"])
                        if "PRIVATE KEY" in value or "\n" in value:
                            raise ValueError("Invalid worker secret")
                        env[key] = value
                        redact.append(value)
                env.update(
                    {"ADCC_DRY_RUN": "1" if options.get("dry_run") else "0", "PYTHONDONTWRITEBYTECODE": "1"}
                )
                extra_mount = None
                if options.get("network_enabled") and not options.get("dry_run"):
                    from .bridge import bridge

                    if not options.get("preparation") and clock()["round"] != self.rounds.get(rid):
                        raise ValueError("Queued run crossed its authorized round boundary")
                    capability = bridge.issue(
                        rid,
                        options.get("target"),
                        preparation=bool(options.get("preparation")),
                        scanner=bool(options.get("native_scanner")),
                        browser=browser_mode,
                        auth_origin=options.get("auth_origin", ""),
                        browser_origin=options.get("browser_origin", ""),
                    )
                    extra_mount, socket_path = bridge.mount()
                    env.update(ADCC_RPC_SOCKET=socket_path, ADCC_RPC_TOKEN=capability.token)
                    redact.append(capability.token)
                    if capability.auth_origin:
                        from .scanner_auth import load, redaction_values

                        jar, _ = load(capability.auth_origin)
                        redact.extend(redaction_values(jar))
                if browser_mode:
                    env.update(WAYLAND_DISPLAY="/tmp/wayland-socket", XDG_RUNTIME_DIR="/tmp/browser-runtime")
                env["ADCC_ROUND"] = str(self.rounds.get(rid, -1))
                env_path = temp / "env"
                env_path.write_text("\n".join(f"{k}={v}" for k, v in env.items()))
                env_path.chmod(0o600)
                # A stopped staging container copies source into a dedicated volume.
                # The executing worker mounts that volume read-only. This also works
                # when the backend itself is in Compose: no host bind paths involved.
                code, _, _ = await self.docker(
                    "create",
                    "--pull=never",
                    "--name",
                    stage,
                    "--network=none",
                    "--read-only",
                    "--cap-drop=ALL",
                    "--mount",
                    f"type=volume,src={volume},dst=/work",
                    image,
                    "true",
                )
                if code:
                    raise ValueError("Cannot stage sandbox")
                code, _, _ = await self.docker("cp", str(work) + "/.", stage + ":/work")
                if code:
                    raise ValueError("Cannot copy project into sandbox")
                mem = options.get("memory_mb", 512 if language == "go" else 256)
                cpu = options.get("cpus", 1 if language == "go" else 0.5)
                tmp = ("/tmp:rw,nosuid,size=384m" if browser_mode else "/tmp:rw,nosuid,size=192m") + (
                    ",exec" if language == "go" else ",noexec"
                )
                cmd = [
                    "run",
                    "-i",
                    "--name",
                    name,
                    "--rm",
                    "--pull=never",
                    "--network=none",
                    "--read-only",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--pids-limit=192" if browser_mode else "--pids-limit=64",
                    f"--memory={mem}m",
                    f"--memory-swap={mem}m",
                    f"--cpus={cpu}",
                    "--ulimit",
                    "nofile=1024:1024" if browser_mode else "nofile=128:128",
                    f"--user={os.getenv('CENTER_BROWSER_UID', '1000')}:{os.getenv('CENTER_BROWSER_UID', '1000')}"
                    if browser_mode
                    else "--user=65534:65534",
                    "--tmpfs",
                    tmp,
                    "--mount",
                    f"type=volume,src={volume},dst=/work,readonly",
                    "--env-file",
                    str(env_path),
                    image,
                ]
                if browser_mode:
                    socket = os.getenv("CENTER_BROWSER_WAYLAND_SOCKET", "")
                    if not socket.startswith("/") or any(c in socket for c in (",", "\n", "\r")):
                        raise ValueError("Desktop browser is not configured")
                    cmd[-1:-1] = ["--mount", f"type=bind,src={socket},dst=/tmp/wayland-socket,readonly"]
                if extra_mount:
                    cmd[-1:-1] = ["--mount", extra_mount]
                command = [*INTERPRETERS[language], "/work/" + entrypoint, *options.get("args", [])]
                if language == "go":
                    parent = PurePosixPath(entrypoint).parent
                    go_files = sorted(
                        name
                        for name in files
                        if name.endswith(".go")
                        and not name.endswith("_test.go")
                        and PurePosixPath(name).parent == parent
                    )
                    command = ["go", "run", *("/work/" + name for name in go_files), *options.get("args", [])]
                if options.get("dry_run"):
                    validation = {
                        "python": [
                            "python",
                            "-c",
                            'import ast,pathlib; [ast.parse(p.read_text()) for p in pathlib.Path("/work").rglob("*.py")]; print("Syntax OK")',
                        ],
                        "bash": ["bash", "-n", "/work/" + entrypoint],
                        "javascript": ["node", "--check", "/work/" + entrypoint],
                        "go": ["gofmt", "-e", "/work/" + entrypoint],
                    }
                    command = validation[language]
                with DB.begin() as db:
                    db.get(Run, rid).status = "Running"
                process = await asyncio.create_subprocess_exec(
                    "docker",
                    *cmd,
                    *command,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )

                self.processes[rid] = process
                macro_state = {"text": "", "event": asyncio.Event()}

                async def consume(stream, field):
                    total, pending = 0, b""
                    while chunk := await stream.read(4096):
                        macro_state["text"] = (macro_state["text"] + chunk.decode(errors="replace"))[-8192:]
                        macro_state["event"].set()
                        total += len(chunk)
                        if total > self.max_output:
                            raise ValueError("Output limit exceeded")
                        pending += chunk
                        while b"\n" in pending:
                            line, pending = pending.split(b"\n", 1)
                            self.record(
                                rid,
                                field,
                                line.decode(errors="replace") + "\n",
                                redact,
                                options.get("dry_run") or not body.get("collect_flags", True),
                                body.get("flag_extractor"),
                            )
                        if len(pending) > (65536 if options.get("native_scanner") else 8192):
                            # Do not flush an incomplete sensitive line into storage.
                            raise ValueError("Output line exceeds its capture limit")
                    if pending:
                        self.record(
                            rid,
                            field,
                            pending.decode(errors="replace"),
                            redact,
                            options.get("dry_run") or not body.get("collect_flags", True),
                            body.get("flag_extractor"),
                        )

                io_tasks = [
                    asyncio.create_task(consume(process.stdout, "output")),
                    asyncio.create_task(consume(process.stderr, "error")),
                    asyncio.create_task(process.wait()),
                ]
                macro = body.get("stdin_macro", {})
                if macro.get("enabled") and not options.get("dry_run"):

                    async def play_macro():
                        for step in macro.get("steps", []):
                            prompt = step.get("wait_for", "")
                            async with asyncio.timeout(step.get("timeout", 10)):
                                while prompt and prompt not in macro_state["text"]:
                                    macro_state["event"].clear()
                                    if prompt not in macro_state["text"]:
                                        await macro_state["event"].wait()
                            macro_state["text"] = ""
                            await asyncio.sleep(step.get("delay_ms", 200) / 1000)
                            line = re.sub(
                                r"\{\{([A-Z_][A-Z0-9_]*)\}\}", lambda m: env[m.group(1)], step["data"]
                            )
                            await self.write_input(rid, line + "\n")
                            with DB.begin() as db:
                                receipt = db.scalar(
                                    select(Document).where(
                                        Document.kind == "run-receipts", Document.name == str(rid)
                                    )
                                )
                                metrics = dict(receipt.body.get("metrics", {}))
                                metrics["macro_sent"] = metrics.get("macro_sent", 0) + 1
                                receipt.body = {**receipt.body, "metrics": metrics}
                        if macro.get("close_after", True) and process.stdin:
                            process.stdin.close()

                    io_tasks.append(asyncio.create_task(play_macro()))
                try:
                    async with asyncio.timeout(options.get("timeout", 30)):
                        await asyncio.gather(*io_tasks)
                finally:
                    for task in io_tasks:
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(*io_tasks, return_exceptions=True)
                with DB.begin() as db:
                    run = db.get(Run, rid)
                    run.exit_code = process.returncode
                    run.status = "Succeeded" if process.returncode == 0 else "Failed"
        except asyncio.CancelledError:
            with DB.begin() as db:
                db.get(Run, rid).status = "Cancelled"
        except TimeoutError:
            with DB.begin() as db:
                db.get(Run, rid).status = "TimedOut"
        except Exception as exc:
            with DB.begin() as db:
                run = db.get(Run, rid)
                run.status = "Failed"
                run.error += (
                    f"\n{type(exc).__name__}: {str(exc)[:180]}"
                    if isinstance(exc, ValueError)
                    else "\nSandbox runtime error"
                )
        finally:
            # A bounded, shielded cleanup must finish even if cancellation arrives
            # while the task is queued or while the Docker client is starting.
            async def cleanup():
                async def ensure_gone(remove, inspect):
                    # Killing the docker client can race with the daemon creating the
                    # container, so retry until it is really absent instead of one shot.
                    for _ in range(20):
                        try:
                            await self.docker(*remove)
                        except Exception:
                            pass
                        try:
                            code, _, _ = await self.docker(*inspect)
                        except Exception:
                            code = 1
                        if code:
                            return
                        await asyncio.sleep(0.1)

                async def gone_containers():
                    for _ in range(20):
                        try:
                            await self.docker("rm", "-f", name, stage)
                        except Exception:
                            pass
                        codes = []
                        for candidate in (name, stage):
                            try:
                                codes.append((await self.docker("container", "inspect", candidate))[0])
                            except Exception:
                                codes.append(1)
                        if all(codes):
                            return
                        await asyncio.sleep(0.1)

                await gone_containers()
                await ensure_gone(("volume", "rm", "-f", volume), ("volume", "inspect", volume))
                if process:
                    if process.returncode is None:
                        process.kill()
                    try:
                        await asyncio.wait_for(process.communicate(), 3)
                    except TimeoutError:
                        process._transport.close()
                if capability:
                    from .bridge import bridge

                    bridge.revoke(capability.token)
                self.rounds.pop(rid, None)
                self.processes.pop(rid, None)
                self.redactions.pop(rid, None)
                if temp:
                    shutil.rmtree(temp, ignore_errors=True)
                with DB.begin() as db:
                    db.get(Run, rid).ended = now()
                    receipt = db.scalar(
                        select(Document).where(Document.kind == "run-receipts", Document.name == str(rid))
                    )
                    if receipt:
                        receipt.body = {
                            **receipt.body,
                            "metrics": {
                                **receipt.body.get("metrics", {}),
                                "network_requests": capability.requests if capability else 0,
                            },
                        }
                from .operations import event

                event("task-complete", f"Script #{rid} finished")

            await asyncio.shield(cleanup())

    def record(self, rid, field, output, secrets_values, dry_run, extractor=None):
        stats = {}
        if field == "output" and not dry_run:
            stats = extract(output, f"script:{rid}", self.rounds.get(rid), pattern=extractor)
        size = len(output.encode())
        for value in secrets_values:
            output = output.replace(value, "[REDACTED]")
        # The shared terminal stays masked. Authorized flag operators can explicitly
        # open this encrypted, credential-redacted copy in Grep Helper.
        original = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x08\x0b-\x1f\x7f]", "", output)
        import regex

        cfg = settings()
        if cfg.flag_pattern:
            try:
                output = regex.sub(cfg.flag_pattern, "[FLAG → INBOX]", output, timeout=0.02)
            except TimeoutError:
                output = "[redaction timeout]\n"
        from .redaction import FLAG_CANDIDATE

        output = FLAG_CANDIDATE.sub("[FLAG CANDIDATE]", output)
        output = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x08\x0b-\x1f\x7f]", "", output)
        with DB.begin() as db:
            run = db.get(Run, rid)
            setattr(run, field, getattr(run, field) + output)
            if field == "output":
                captured = db.scalar(
                    select(Document).where(Document.kind == "run-stdout", Document.name == str(rid))
                )
                previous = decrypt(captured.body["ciphertext"]) if captured else ""
                payload = {"ciphertext": encrypt((previous + original)[-self.max_output :])}
                if captured:
                    captured.body, captured.updated = payload, now()
                else:
                    db.add(Document(kind="run-stdout", name=str(rid), body=payload))
            receipt = db.scalar(
                select(Document).where(Document.kind == "run-receipts", Document.name == str(rid))
            )
            if receipt:
                metrics = dict(receipt.body.get("metrics", {}))
                key = "stdout_bytes" if field == "output" else "stderr_bytes"
                metrics[key] = metrics.get(key, 0) + size
                for name, value in stats.items():
                    metrics[name] = metrics.get(name, 0) + value
                receipt.body = {**receipt.body, "metrics": metrics}

    async def stop(self, rid):
        task = self.tasks.get(rid)
        if not task:
            return False
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        return True

    async def write_input(self, rid, value, secret=False):
        process = self.processes.get(rid)
        if not process or not process.stdin or process.returncode is not None:
            raise ValueError("Run is not accepting input")
        if len(value.encode()) > 1024:
            raise ValueError("Input chunk exceeds 1 KiB")
        if secret and value.strip():
            values = self.redactions.get(rid, [])
            if len(values) >= 64:
                raise ValueError("Sensitive input limit reached")
            values.append(value.strip())
        process.stdin.write(value.encode())
        await asyncio.wait_for(process.stdin.drain(), 2)

    async def stop_all(self):
        current = asyncio.current_task()
        external = [t for t in self.external_tasks if t is not current]
        for task in external:
            task.cancel()
        await asyncio.gather(*external, return_exceptions=True)
        await asyncio.gather(*(self.stop(rid) for rid in list(self.tasks)))


runner = Runner()
