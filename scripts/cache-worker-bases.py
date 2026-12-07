#!/usr/bin/env python3
"""Pull verified Docker Hub layers through the client network path, then docker load.
Useful when a local daemon has no registry connectivity. Does not modify Docker/VPN configuration.
"""

import gzip
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path


def fetch(url, headers=None):
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=30)


def pull(repo, tag):
    ref = f"{repo}:{tag}"
    token = json.load(
        fetch(
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/"
            + repo
            + ":pull"
        )
    )["token"]
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
    }
    base = "https://registry-1.docker.io/v2/library/" + repo
    manifest = json.load(fetch(base + "/manifests/" + tag, headers))
    if "manifests" in manifest:
        target = next(
            m
            for m in manifest["manifests"]
            if m.get("platform", {}).get("os") == "linux"
            and m.get("platform", {}).get("architecture") == "amd64"
        )
        manifest = json.load(fetch(base + "/manifests/" + target["digest"], headers))
    with tempfile.TemporaryDirectory(prefix="adcc-image-") as tmp:
        root = Path(tmp)
        paths = []
        for index, entry in enumerate([manifest["config"], *manifest["layers"]]):
            digest = entry["digest"].split(":")[1]
            blob = root / (digest + ".blob")
            with fetch(base + "/blobs/" + entry["digest"], headers) as response, blob.open("wb") as out:
                shutil.copyfileobj(response, out)
            assert hashlib.sha256(blob.read_bytes()).hexdigest() == digest, "Digest mismatch"
            if index == 0:
                config = digest + ".json"
                blob.rename(root / config)
            else:
                layer = digest + "/layer.tar"
                (root / digest).mkdir()
                with blob.open("rb") as f:
                    magic = f.read(2)
                if magic == b"\x1f\x8b":
                    with gzip.open(blob, "rb") as src, (root / layer).open("wb") as dest:
                        shutil.copyfileobj(src, dest)
                else:
                    blob.rename(root / layer)
                blob.unlink(missing_ok=True)
                paths.append(layer)
            print(ref, "verified blob", index + 1, flush=True)
        (root / "manifest.json").write_text(
            json.dumps([{"Config": config, "RepoTags": [ref], "Layers": paths}])
        )
        archive = root / "image.tar"
        with tarfile.open(archive, "w") as tar:
            for path in ["manifest.json", config, *paths]:
                tar.add(root / path, arcname=path, recursive=False)
        subprocess.run(["docker", "load", "-i", str(archive)], timeout=60, check=True)


if __name__ == "__main__":
    allowed = {"python:3.12-alpine", "alpine:3.21", "node:22-alpine", "golang:1.24-alpine"}
    for ref in sys.argv[1:]:
        if ref not in allowed:
            raise SystemExit("Only the project worker base images are allowed")
        pull(*ref.split(":", 1))
