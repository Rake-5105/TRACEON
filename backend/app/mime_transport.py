"""Decode MIME transfer encoding without interpreting attachment content."""

import base64
import re
from email.message import Message


def transfer_bytes(part: Message) -> bytes:
    cte = str(part.get("Content-Transfer-Encoding", "")).strip().lower()
    if part.is_multipart() or part.defects:
        raise ValueError("invalid_part")
    value: object
    if cte == "base64":
        encoded = part.get_payload()
        if not isinstance(encoded, str):
            raise ValueError("invalid_encoding")
        value = base64.b64decode(re.sub(r"[\r\n\t ]", "", encoded), validate=True)
    elif cte in {"", "quoted-printable", "8bit", "7bit", "binary"}:
        value = part.get_payload(decode=True)
    else:
        raise ValueError("invalid_encoding")
    if not isinstance(value, bytes) or part.defects:
        raise ValueError("invalid_encoding")
    return value
