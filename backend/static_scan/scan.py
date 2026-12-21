"""Bounded document inspection. This module runs only inside the Linux helper."""

import base64
import hashlib
import io
import json
import re
import resource
import subprocess
import sys
import time
import unicodedata
import warnings
import zipfile
from contextlib import suppress
from email import policy
from email.parser import BytesParser
from urllib.parse import urlsplit

import filetype
import zxingcpp
from defusedxml.ElementTree import fromstring
from features import LINK, parse_url
from PIL import Image
from pypdf import PdfReader

LIMIT = 1024 * 1024
TEXT = 12000
IMAGE_PIXELS = 4_000_000
Image.MAX_IMAGE_PIXELS = IMAGE_PIXELS
warnings.simplefilter("error", Image.DecompressionBombWarning)
VERSION = "attachment-static-1"
EXEC = {"exe", "dll", "bat", "cmd", "ps1", "vbs", "js", "msi", "scr", "com", "lnk", "sh"}
EXTENSIONS = {
    "pdf": {"pdf"},
    "png": {"png"},
    "jpg": {"jpg", "jpeg"},
    "zip": {"zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm"},
}


def name(value):
    value = re.split(r"[/\\:]", str(value or ""))[-1]
    value = "".join(c for c in value if unicodedata.category(c)[0] != "C").strip(" .")
    if re.fullmatch(r"(?i)(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?", value):
        value = "device-name"
    return value[:96] or "unnamed"


class Findings:
    def __init__(self, ocr):
        self.ocr = ocr
        self.urls = []
        self.hosts = {}
        self.entries = 0
        self.inflated = 0
        self.pixels = 0

    def values(self, value, part, method, page=None, explicit=False):
        if not isinstance(value, str):
            return
        matches = [value] if explicit else LINK.findall(value[:TEXT])
        for raw in matches[:24]:
            if len(self.urls) >= 48 or len(raw) > 2048:
                break
            try:
                # Keep only host, scheme and normalized status. Do not return path or query.
                trimmed = raw.strip().rstrip(".,;)")
                host, _ = parse_url(trimmed)
                scheme = urlsplit(trimmed).scheme
                key = hashlib.sha256(trimmed.encode()).digest()
                index = self.hosts.setdefault(key, len(self.hosts) + 1)
                self.urls.append(
                    dict(
                        part=part,
                        method=method,
                        page=page,
                        host=host,
                        scheme=scheme,
                        url_group=index,
                        status="normalized",
                    )
                )
            except (ValueError, UnicodeError):
                self.urls.append(
                    dict(part=part, method=method, page=page, status="unsupported_or_invalid")
                )

    def image(self, raw, row):
        with Image.open(io.BytesIO(raw), formats=["PNG", "JPEG"]) as image:
            pixels = image.width * image.height
            if pixels <= 0 or pixels > IMAGE_PIXELS or self.pixels + pixels > IMAGE_PIXELS * 2:
                row["status"] = "limit"
                return
            if getattr(image, "n_frames", 1) != 1:
                row["status"] = "unsupported"
                return
            self.pixels += pixels
            image.thumbnail((1800, 1800))
            gray = image.convert("L")
        qr = zxingcpp.read_barcodes(
            gray, formats=zxingcpp.BarcodeFormat.QRCode, try_rotate=True, try_invert=False
        )
        row["qr_status"] = "observed" if qr else "none_detected"
        row["qr"] = []
        for code in qr[:8]:
            if len(code.bytes) > 2048:
                row["qr"].append("oversize")
                continue
            text = code.text
            lower = text.lower()
            kind = next(
                (
                    label
                    for prefix, label in (
                        ("http:", "url"),
                        ("https:", "url"),
                        ("wifi:", "wifi"),
                        ("mailto:", "mailto"),
                        ("upi:", "payment"),
                        ("bitcoin:", "payment"),
                    )
                    if lower.startswith(prefix)
                ),
                "other",
            )
            row["qr"].append(kind)
            if kind == "url":
                self.values(text, row["part"], "qr", explicit=True)
        if not self.ocr:
            return
        buffer = io.BytesIO()
        gray.save(buffer, format="PNG")
        try:
            result = subprocess.run(
                [
                    "/usr/bin/tesseract",
                    "stdin",
                    "stdout",
                    "-l",
                    "eng",
                    "--oem",
                    "1",
                    "--psm",
                    "11",
                    "tsv",
                ],
                input=buffer.getvalue(),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=3,
            )
        except (OSError, subprocess.SubprocessError):
            row["ocr_status"] = "unavailable_or_timeout"
            return
        words = []
        confidences = []
        for line in result.stdout[:32768].decode("utf-8", "replace").splitlines()[1:]:
            fields = line.split("\t", 11)
            if len(fields) == 12 and fields[0] == "5" and fields[-1].strip():
                words.append(fields[-1].strip())
                with suppress(ValueError):
                    confidences.append(float(fields[-2]))
        text = " ".join(words)
        row.update(
            ocr_status="observed" if words else "empty",
            ocr_words=len(words),
            ocr_language="eng",
            ocr_chars=len(text),
        )
        if confidences:
            row["ocr_confidence"] = round(sum(confidences) / len(confidences), 1)
        self.values(text, row["part"], "ocr")

    def pdf(self, raw, row):
        pdf = PdfReader(io.BytesIO(raw), strict=True)
        if pdf.is_encrypted:
            row["status"] = "encrypted"
            return
        root = pdf.trailer["/Root"]
        rules = row["rules"]
        for key, rule in (
            ("/OpenAction", "automatic_action"),
            ("/AA", "automatic_action"),
            ("/AcroForm", "form_present"),
        ):
            if key in root:
                rules.append(rule)
        names = root.get("/Names")
        if names:
            names = names.get_object()
            if "/JavaScript" in names:
                rules.append("script_structure")
            if "/EmbeddedFiles" in names:
                rules.append("embedded_file")
        row.update(pages=min(len(pdf.pages), 5), pages_total=len(pdf.pages))
        for i, page in enumerate(pdf.pages[:5], 1):
            text = page.extract_text()[:TEXT]
            self.values(text, row["part"], "pdf_text", i)
            if not text.strip():
                row["status"] = "partial"
                rules.append("raster_page_rendering_unavailable")
            for reference in (page.get("/Annots") or [])[:24]:
                annotation = reference.get_object()
                action = annotation.get("/A")
                if action:
                    action = action.get_object()
                    if action.get("/S") == "/URI":
                        self.values(action.get("/URI"), row["part"], "pdf_annotation", i, True)
                    elif action.get("/S") in ("/JavaScript", "/Launch", "/GoToR"):
                        rules.append("external_or_active_action")
        if len(pdf.pages) > 5:
            row["status"] = "partial"
            rules.append("page_limit")

    def archive(self, raw, row, depth=1):
        if depth > 2:
            row["status"] = "limit"
            row["rules"].append("archive_depth")
            return
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            self.entries += len(entries)
            if self.entries > 60:
                row["status"] = "limit"
                return
            seen = set()
            names = {e.filename for e in entries}
            office = "[Content_Types].xml" in names and any(
                n in names for n in ("word/document.xml", "xl/workbook.xml", "ppt/presentation.xml")
            )
            if office and depth == 1:
                row["detected"] = "ooxml"
            for entry in entries:
                path = entry.filename.replace("\\", "/")
                mode = (entry.external_attr >> 16) & 0o170000
                if (
                    path.startswith("/")
                    or ":" in path
                    or ".." in path.split("/")
                    or path.casefold() in seen
                    or mode not in (0, 0o100000, 0o040000)
                ):
                    row["rules"].append("unsafe_or_duplicate_archive_member")
                    row["status"] = "partial"
                    continue
                seen.add(path.casefold())
                lower = path.lower()
                ext = lower.rsplit(".", 1)[-1]
                if entry.flag_bits & 1:
                    row["status"] = "encrypted"
                    continue
                if ext in EXEC:
                    row["rules"].append("script_or_executable_name")
                if lower.endswith("vbaproject.bin"):
                    row["rules"].append("macro_present")
                if "/embeddings/" in lower:
                    row["rules"].append("embedded_file")
                relationships = office and lower.endswith(".rels")
                office_text = office and lower in ("word/document.xml", "xl/sharedstrings.xml")
                wanted = relationships or office_text or ext in ("txt", "csv", "zip")
                if not wanted or entry.is_dir():
                    continue
                if (
                    entry.file_size > 131072
                    or entry.file_size > 100 * max(1, entry.compress_size)
                    or self.inflated + entry.file_size > 2 * LIMIT
                ):
                    row["status"] = "limit"
                    row["rules"].append("archive_size_or_ratio")
                    return
                with archive.open(entry) as stream:
                    content = stream.read(131073)
                self.inflated += len(content)
                if len(content) != entry.file_size or self.inflated > 2 * LIMIT:
                    row["status"] = "limit"
                    return
                if relationships or office_text:
                    node = fromstring(
                        content, forbid_dtd=True, forbid_entities=True, forbid_external=True
                    )
                    for element in list(node.iter())[:300]:
                        if relationships and element.get("TargetMode") == "External":
                            row["rules"].append("external_relationship")
                            self.values(
                                element.get("Target"),
                                row["part"],
                                "office_relationship",
                                explicit=True,
                            )
                        elif office_text and element.tag.split("}")[-1] == "t":
                            self.values(element.text, row["part"], "office_text")
                elif ext == "zip":
                    self.archive(content, row, depth + 1)
                else:
                    self.values(content.decode("utf-8", "replace"), row["part"], "archive_text")

    def dispatch(self, raw, row, ext):
        detected = filetype.guess(raw[:8192])
        kind = detected.extension if detected else "unknown"
        if raw.startswith(b"MZ") or raw.startswith(b"\x7fELF"):
            kind = "executable_like"
        if kind == "unknown" and ext in {"txt", "csv", "log"} and b"\0" not in raw:
            kind = "text"
        if kind in {"docx", "xlsx", "pptx"}:
            kind = "zip"  # Confirm OOXML from the bounded central directory.
        row["detected"] = kind
        if kind in EXTENSIONS and ext and ext not in EXTENSIONS[kind]:
            row["rules"].append("extension_mismatch")
        expected = detected.mime if detected else None
        if (
            expected
            and kind != "zip"
            and row["declared"] not in (expected, "application/octet-stream")
        ):
            row["rules"].append("mime_mismatch")
        if ext in EXEC or kind == "executable_like":
            row["rules"].append("script_or_executable_name")
        if kind in ("png", "jpg"):
            self.image(raw, row)
        elif kind == "pdf":
            self.pdf(raw, row)
        elif kind == "zip":
            self.archive(raw, row)
        elif kind == "text":
            text = raw[:TEXT].decode("utf-8", "replace")
            if len(raw) > TEXT or "\ufffd" in text:
                row["status"] = "partial"
            self.values(text, row["part"], "text")
        else:
            row["status"] = "unsupported"


def inspect(raw, ocr):
    started = time.monotonic()
    parsed = BytesParser(policy=policy.default).parsebytes(raw)
    findings = Findings(ocr)
    stack = [(parsed, "1", 0)]
    rows = []
    count = 0
    limited = False
    while stack:
        item, path, depth = stack.pop()
        count += 1
        if count > 100 or depth > 10 or len(rows) >= 20:
            limited = True
            break
        declared = item.get_content_type()[:80]
        disposition = item.get_content_disposition()
        filename = item.get_filename()
        candidate = disposition == "attachment" or bool(filename) or declared.startswith("image/")
        if item.is_multipart() and not candidate and item.get_content_maintype() == "multipart":
            if item.defects:
                limited = True
                continue
            children = list(item.iter_parts())
            stack.extend(
                (child, f"{path}.{i}", depth + 1)
                for i, child in reversed(list(enumerate(children, 1)))
            )
        if not candidate:
            continue
        safe = name(filename)
        ext = safe.rsplit(".", 1)[-1].lower() if "." in safe else ""
        cte = str(item.get("Content-Transfer-Encoding", "")).strip().lower()
        row = dict(
            part=path,
            filename=safe,
            declared=declared,
            inline=disposition != "attachment",
            transfer=cte if cte in {"base64", "quoted-printable", "8bit", "7bit", "binary"} else "",
            decoded=None,
            sha256=None,
            detected="unknown",
            status="observed",
            rules=[],
        )
        if len(safe.split(".")) > 2:
            row["rules"].append("multiple_extensions")
        rows.append(row)
        try:
            if item.is_multipart() or item.defects:
                row["status"] = "unsupported" if item.is_multipart() else "invalid_encoding"
                continue
            if cte == "base64":
                encoded = item.get_payload()
                value = base64.b64decode(re.sub(r"[\r\n\t ]", "", encoded), validate=True)
            elif cte not in {"", "quoted-printable", "8bit", "7bit", "binary"}:
                row["status"] = "invalid_encoding"
                continue
            else:
                value = item.get_payload(decode=True)
            if value is None or item.defects:
                row["status"] = "invalid_encoding"
                continue
        except (TypeError, ValueError):
            row["status"] = "invalid_encoding"
            continue
        if len(value) > 786432:
            row["status"] = "limit"
            continue
        row.update(decoded=len(value), sha256=hashlib.sha256(value).hexdigest())
        try:
            findings.dispatch(value, row, ext)
        except Exception:
            row["status"] = "malformed"
        row["rules"] = sorted(set(row["rules"]))[:16]
    if parsed.defects:
        limited = True
    return dict(
        status="partial"
        if limited or any(row["status"] != "observed" for row in rows)
        else "observed",
        schema=VERSION,
        acquisition_sha256=hashlib.sha256(raw).hexdigest(),
        parts=rows,
        urls=findings.urls,
        ocr=ocr,
        antivirus="disabled",
        coverage_limited=limited,
        scan_ms=round((time.monotonic() - started) * 1000, 2),
    )


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_CPU, (6, 7))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1048576, 1048576))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (320 * LIMIT, 320 * LIMIT))
    value = sys.stdin.buffer.read(LIMIT + 1)
    if not 1 <= len(value) <= LIMIT or value.count(b"\n") > 20000:
        print('{"status":"size_limit"}')
    else:
        try:
            print(
                json.dumps(inspect(value, sys.argv[1] == "1"), ensure_ascii=True, allow_nan=False)
            )
        except Exception:
            print('{"status":"failed"}')
