import regex
from sqlalchemy import select

from .config import settings
from .db import DB, Document
from .security import decrypt


def redact(text, *, flags=True):
    with DB() as db:
        for secret in db.scalars(select(Document).where(Document.kind == "secrets")):
            value = decrypt(secret.body["ciphertext"])
            if value:
                text = text.replace(value, "[REDACTED]")
    text = regex.sub(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
        "[PRIVATE KEY REDACTED]",
        text,
    )
    text = regex.sub(
        r'(?i)(authorization\s*[:=]\s*bearer\s+|(?:api[_-]?key|password|passwd|secret|token)\s*["\x27]?\s*[:=]\s*["\x27]?)[^\s"\x27,;}]+',
        r"\1[REDACTED]",
        text,
    )
    cfg = settings()
    if flags and cfg.flag_pattern:
        try:
            text = regex.sub(cfg.flag_pattern, "[FLAG REDACTED]", text, timeout=0.05)
        except TimeoutError:
            return "[Content omitted: redaction budget exceeded]"
    return text
