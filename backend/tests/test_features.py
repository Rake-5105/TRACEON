"""Synthetic, reserved-domain fixtures only."""

from dataclasses import asdict
from email.message import EmailMessage

import pytest

from app.features import Message, extract, normalize, parse_message, parse_url


def test_plain_mime_matches_research_text():
    msg = EmailMessage()
    msg["Subject"] = "Résumé"
    msg["Received"] = "by example.invalid"
    msg["Reply-To"] = "team@example.invalid"
    msg["Authentication-Results"] = "example.invalid; none"
    msg.set_content("Ｃａｆé  \u200bnotes\nfrom Team@example.invalid", cte="base64")
    msg.add_alternative("<p>Alternative</p>", subtype="html")
    msg.add_attachment(b"excluded", maintype="application", subtype="octet-stream")
    live = extract(parse_message(msg.as_bytes()))
    offline = extract(Message("Résumé", "Café notes from [EMAIL_ADDRESS]"))
    assert live.text == offline.text == "résumé café notes from [redacted]"
    assert live.received_count == 1
    assert live.has_reply_to and live.has_auth_results
    assert live.link_count == 0 and offline.link_count is None
    assert offline.received_count is None and offline.has_reply_to is None
    assert "source" not in asdict(live)


def test_html_offline_only(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *_: pytest.fail("unexpected DNS"))
    raw = (
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b"<head><style>skip</style></head><script>skip</script>"
        b'<a href="https://example.invalid/path">Click &amp; read</a>'
        b'<img src="https://example.invalid/external">'
    )
    msg = parse_message(raw)
    assert msg.links == ("https://example.invalid/path",)
    assert extract(msg).text == "click & read"
    assert msg.subject is None


@pytest.mark.parametrize(
    "raw",
    [
        b"x" * 1048577,
        b"Content-Type: multipart/mixed\r\n\r\nbroken",
        b"Content-Type: text/plain; charset=x-unrecognized\r\n\r\ntext",
        b"Content-Disposition: attachment\r\n\r\nprivate",
        b"\r\n" + b"https://example.invalid/ " * 257,
    ],
)
def test_message_limits(raw):
    with pytest.raises(ValueError):
        parse_message(raw)


def test_empty_and_oversize_are_rejected():
    with pytest.raises(ValueError, match="empty"):
        extract(Message(None, " [NAME]  "))
    with pytest.raises(ValueError, match="oversize"):
        normalize("x" * 128001)


@pytest.mark.parametrize(
    "value",
    [
        "file:///example",
        "https://[",
        "http://abc.invalid:99999",
        "https://x y",
        "https://example.invalid/" + "a" * 8192,
    ],
)
def test_bad_urls(value):
    with pytest.raises(ValueError, match="invalid_url"):
        parse_url(value)


def test_urls_are_lexical_only():
    host, features = parse_url("https://a@bücher.invalid/test%20a/b?x=2&y=3")
    assert host == "xn--bcher-kva.invalid"
    assert features.punycode and features.https and features.userinfo
    assert features.path_depth == features.query_fields == 2
    assert features.escapes == 1
    assert parse_url("http://[2001:db8::1]/")[1].ip_literal
    assert parse_url("http://192.0.2.1/")[1].ip_literal
