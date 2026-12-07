"""Encrypted, bounded note attachments; downloads are always attachments, never executable pages."""

import hashlib
import uuid
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, HTTPException, Response, UploadFile
from sqlalchemy import select

from .db import DATA, DB, Document
from .security import require, vault

router = APIRouter(prefix="/api")


@router.post("/notes/{did}/attachments")
async def upload_attachment(did: int, file: UploadFile = File(...), user=Depends(require("notes"))):
    with DB() as db:
        note = db.get(Document, did)
    if not note or note.kind != "notes":
        raise HTTPException(404, "Note missing")
    data = await file.read(5 * 1024 * 1024 + 1)
    if len(data) > 5 * 1024 * 1024:
        raise ValueError("Attachment exceeds 5 MiB")
    name = (file.filename or "attachment").replace("\\", "/").split("/")[-1][:120]
    name = "".join(c for c in name if c.isprintable() and c not in "\r\n")
    suffix = name.rsplit(".", 1)[-1].lower()
    if suffix in ("txt", "md", "json", "log", "csv"):
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Text attachment requires UTF-8") from exc
        if b"\x00" in data:
            raise ValueError("Binary content in a text attachment")
    elif suffix == "png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("PNG signature mismatch")
    elif suffix in ("jpg", "jpeg"):
        if not data.startswith(b"\xff\xd8\xff"):
            raise ValueError("JPEG signature mismatch")
    elif suffix == "pdf":
        if not data.startswith(b"%PDF-"):
            raise ValueError("PDF signature mismatch")
    else:
        raise ValueError("Allowed attachments: UTF-8 text, Markdown, JSON, CSV, logs, PNG, JPEG, PDF")
    storage = uuid.uuid4().hex
    folder = DATA / "attachments"
    folder.mkdir(exist_ok=True, mode=0o700)
    target = folder / storage
    target.write_bytes(vault.encrypt(data))
    target.chmod(0o600)
    with DB.begin() as db:
        doc = Document(
            kind="attachments",
            name=name,
            body={
                "note_id": did,
                "storage": storage,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "author": user.name,
            },
        )
        db.add(doc)
        db.flush()
    return {"id": doc.id, "name": name, "size": len(data)}


@router.get("/notes/{did}/attachments")
def list_attachments(did: int, user=Depends(require("read"))):
    with DB() as db:
        return [
            {"id": d.id, "name": d.name, "size": d.body["size"], "author": d.body["author"]}
            for d in db.scalars(
                select(Document).where(
                    Document.kind == "attachments", Document.body["note_id"].as_integer() == did
                )
            )
        ]


@router.get("/attachments/{aid}")
def download_attachment(aid: int, user=Depends(require("read"))):
    with DB() as db:
        doc = db.get(Document, aid)
    if not doc or doc.kind != "attachments":
        raise HTTPException(404)
    storage = doc.body.get("storage", "")
    if len(storage) != 32 or any(c not in "0123456789abcdef" for c in storage):
        raise HTTPException(404)
    path = DATA / "attachments" / storage
    if not path.is_file():
        raise HTTPException(404)
    data = vault.decrypt(path.read_bytes())
    return Response(
        data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": "attachment; filename*=UTF-8''" + quote(doc.name, safe=""),
            "Content-Security-Policy": "sandbox; default-src 'none'",
        },
    )
