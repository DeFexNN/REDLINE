"""Run real integration checks in a disposable copy of the entire practice event."""

import copy
import json
import os
import secrets
import signal
import subprocess
import tempfile
from pathlib import Path

import labctl


def main():
    # Ensure an interrupted foreground verification still reaches Compose cleanup.
    def interrupted(signum, frame):
        raise SystemExit("Verification interrupted; cleaning up disposable resources")

    signal.signal(signal.SIGTERM, interrupted)
    config = copy.deepcopy(labctl.initialize())
    prefix = labctl.choose_prefix()
    project = "redline-practice-verify-" + secrets.token_hex(4)
    config.update(
        prefix=prefix,
        token=secrets.token_hex(32),
        master=secrets.token_hex(32),
        center_password=secrets.token_urlsafe(24),
    )
    for team, suffix in (("own", 20), ("red", 31), ("blue", 32)):
        config["teams"][team]["host"] = f"{prefix}.{suffix}"
    environment = {
        **os.environ,
        "LAB_PREFIX": prefix,
        "LAB_CENTER_PASSWORD": config["center_password"],
    }
    with tempfile.TemporaryDirectory(prefix="redline-practice-verify-") as temporary:
        temporary = Path(temporary)
        event = temporary / "event.json"
        event.write_text(json.dumps(config))
        event.chmod(0o600)
        override = temporary / "override.json"
        override.write_text(
            json.dumps(
                {
                    "services": {
                        "organizer": {
                            "volumes": [
                                {
                                    "type": "bind",
                                    "source": str(event),
                                    "target": "/config/event.json",
                                    "read_only": True,
                                }
                            ]
                        },
                        "center": {
                            "environment": {
                                "CENTER_RPC_VOLUME": project + "_script-rpc",
                                "CENTER_PRACTICE_VERIFY": "1",
                            }
                        },
                    }
                }
            )
        )
        command = [
            "docker",
            "compose",
            "--env-file",
            str(labctl.ENV),
            "-f",
            str(labctl.HERE / "compose.yaml"),
            "-f",
            str(override),
            "-p",
            project,
        ]
        try:
            subprocess.run(
                [
                    *command,
                    "up",
                    "-d",
                    "--no-build",
                    "--wait",
                    "--wait-timeout",
                    "40",
                    "organizer",
                    "own",
                    "rival-red",
                    "rival-blue",
                    "center",
                ],
                env=environment,
                timeout=50,
                check=True,
            )
            config["own_key"] = (labctl.PRIVATE / "own-key").read_text()
            config["host_key"] = (labctl.PRIVATE / "host-key.pub").read_text().strip()
            config["console_project"] = json.loads((labctl.PUBLIC / "console-poc.adcc.json").read_text())[
                "documents"
            ][0]
            config["patch_regression"] = (labctl.PUBLIC / "patch-regression.py").read_text()
            script = "CONFIG = " + repr(config) + "\n" + (labctl.HERE / "smoke.py").read_text()
            subprocess.run(
                [*command, "exec", "-T", "center", "python", "-"],
                input=script,
                env=environment,
                text=True,
                timeout=120,
                check=True,
            )
        finally:
            subprocess.run(
                [*command, "down", "--volumes", "--remove-orphans", "--timeout", "5"],
                env=environment,
                timeout=20,
                check=True,
            )


if __name__ == "__main__":
    main()
