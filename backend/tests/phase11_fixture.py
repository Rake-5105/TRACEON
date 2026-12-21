"""Generate harmless synthetic EML to stdout using the isolated image."""

import io
import sys
import zipfile
from email.message import EmailMessage

import zxingcpp
from PIL import Image, ImageDraw, ImageFont
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject


def archive(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, payload in entries:
            z.writestr(name, payload)
    return output.getvalue()


def png():
    image = Image.new("L", (980, 380), 255)
    for text, x, angle in (
        ("https://example.org/qr-fixture", 80, 0),
        ("WIFI:T:WPA;S:Fixture;P:PRIVATE-FIXTURE-TOKEN;;", 390, 90),
    ):
        code = memoryview(zxingcpp.write_barcode(zxingcpp.BarcodeFormat.QRCode, text, 210, 210))
        rows, cols = code.shape
        image.paste(Image.frombytes("L", (cols, rows), code.tobytes()).rotate(angle), (x, 10))
    font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 38)
    ImageDraw.Draw(image).text((28, 265), "https://example.net/ocr-fixture", fill=0, font=font)
    output = io.BytesIO()
    image.save(output, format="PNG")
    return output.getvalue()


def pdf(encrypt=False):
    writer = PdfWriter()
    page = writer.add_blank_page(360, 180)
    stream = DecodedStreamObject()
    stream.set_data(b"BT /F1 12 Tf 40 90 Td (https://example.org/pdf-fixture) Tj ET")
    page[NameObject("/Contents")] = writer._add_object(stream)
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    page[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font})}
    )
    if encrypt:
        writer.encrypt("fixture-only")
    output = io.BytesIO()
    writer.write(output)
    return output.getvalue()


def envelope(mode="full"):
    mail = EmailMessage()
    mail["From"] = "fixture@example.org"
    mail["Subject"] = "Harmless attachment fixtures"
    mail.set_content("Synthetic static analysis test only.")
    if mode in ("full", "image"):
        mail.add_attachment(
            png(),
            maintype="image",
            subtype="png",
            filename="qr.png",
            disposition="inline",
            cid="<fixture@example.org>",
        )
    if mode == "image":
        return mail.as_bytes()
    if mode in ("full", "plain", "malformed"):
        mail.add_attachment(
            b"https://example.org/plain", maintype="text", subtype="plain", filename="example.txt"
        )
        if mode == "malformed":
            list(mail.iter_attachments())[0].set_payload("a!!!!!!")
        if mode != "full":
            return mail.as_bytes()
    mail.add_attachment(pdf(), maintype="application", subtype="pdf", filename="fixture.pdf")
    mail.add_attachment(pdf(True), maintype="application", subtype="pdf", filename="locked.pdf")
    office = archive(
        [
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", b"<p><t>https://example.org/document-fixture</t></p>"),
            (
                "word/_rels/document.xml.rels",
                b'<Relationships><Relationship Target="https://example.org/external-fixture" '
                b'TargetMode="External"/></Relationships>',
            ),
            ("word/vbaProject.bin", b"harmless text marker"),
        ]
    )
    mail.add_attachment(
        office, maintype="application", subtype="octet-stream", filename="demo.docx"
    )
    nested = archive(
        [
            ("../never-written.txt", b"boundary marker"),
            ("second.zip", archive([("nested.txt", b"https://example.org/zip")])),
        ]
    )
    mail.add_attachment(nested, maintype="application", subtype="zip", filename="nested.zip")
    return mail.as_bytes()


if __name__ == "__main__":
    sys.stdout.buffer.write(envelope(sys.argv[1] if len(sys.argv) > 1 else "full"))
