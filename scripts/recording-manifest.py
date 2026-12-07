#!/usr/bin/env python3
"""Local recording metadata + SHA-256 manifest. Never captures, edits or uploads video."""

import argparse
import hashlib
import json
import re
import subprocess
from datetime import datetime, timedelta
from fractions import Fraction
from pathlib import Path
from zoneinfo import ZoneInfo


def inspect(path, width, height):
    path = path.resolve(strict=True)
    before = path.stat()
    if not path.is_file() or path.suffix.lower() != ".mkv":
        raise ValueError("Only existing MKV files are accepted")
    name = re.fullmatch(r"ChU_CTF_2026_(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})\.mkv", path.name)
    if not name:
        raise ValueError("Filename must follow ChU_CTF_2026_YYYY-MM-DD_hh-mm-ss.mkv")
    result = subprocess.run(
        ["ffprobe", "-v", "error", "-show_streams", "-show_format", "-of", "json", str(path)],
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    metadata = json.loads(result.stdout)
    streams = metadata["streams"]
    videos = [s for s in streams if s["codec_type"] == "video"]
    failures = []
    if len(videos) != 1:
        failures.append("Exactly one combined video stream is required")
    video = videos[0] if videos else {}
    fps = float(Fraction(video.get("avg_frame_rate", "0/1")))
    for ok, message in [
        (video.get("codec_name") == "h264", "Codec must be H.264"),
        (
            video.get("width") == width and video.get("height") == height,
            "Resolution differs from supplied combined canvas",
        ),
        (fps >= 1, "Frame rate is below 1 fps"),
        (video.get("has_b_frames") == 0, "B-frames must be disabled"),
        (not any(s["codec_type"] == "audio" for s in streams), "Audio must be disabled"),
    ]:
        if not ok:
            failures.append(message)
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    after = path.stat()
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise ValueError("Recording changed during hashing; finalize the recording first")
    duration = float(metadata["format"]["duration"])
    start = datetime.strptime(name[1], "%Y-%m-%d_%H-%M-%S").replace(tzinfo=ZoneInfo("Europe/Kyiv"))
    return {
        "file": str(path),
        "bytes": before.st_size,
        "sha256": digest.hexdigest(),
        "start_from_filename": start.isoformat(),
        "end_from_duration": (start + timedelta(seconds=duration)).isoformat(),
        "width": video.get("width"),
        "height": video.get("height"),
        "fps": fps,
        "duration_seconds": duration,
        "metadata_failures": failures,
        "manual_verification_required": [
            "All screens and cursor visible throughout",
            "CRF <= 16, libx264, no buffering",
            "Keyframe interval <= 5 frames",
            "Real start/end times and any interruptions confirmed with judge",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", type=Path, nargs="+")
    parser.add_argument("--width", type=int, required=True, help="Combined native canvas width")
    parser.add_argument("--height", type=int, required=True, help="Combined native canvas height")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Output exists; refusing to overwrite a previous manifest")
    records = [inspect(p, args.width, args.height) for p in args.files]
    with args.output.open("x") as output:
        json.dump(
            {
                "created": datetime.now(ZoneInfo("Europe/Kyiv")).isoformat(),
                "local_only": True,
                "recordings": records,
            },
            output,
            indent=2,
            ensure_ascii=False,
        )
    print(
        f"Manifest saved: {args.output}; files: {len(records)}; metadata failures: {sum(len(r['metadata_failures']) for r in records)}"
    )
    return 1 if any(r["metadata_failures"] for r in records) else 0


if __name__ == "__main__":
    raise SystemExit(main())
