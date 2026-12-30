"""The two senders with the network replaced."""
import asyncio
import json
import smtplib

import httpx
import pytest
from loguru import logger

from api.core.config.settings import get_settings
from api.db.documents import Address
from api.services import delivery

EMAIL, PHONE = Address("email", "ada@example.com"), Address("phone_number", "+14155550123")


@pytest.fixture
def smtp(monkeypatch):
    """What the servers received, and the set of hosts that refuse."""
    sent, refusing = [], set()

    class FakeSMTP:
        secure = False

        def __init__(self, host, port, timeout, context=None):
            self.host, self.port = host, port

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def close(self):
            pass

        def starttls(self, context):
            assert context.verify_mode and context.check_hostname
            self.secure = True

        def login(self, username, password):
            assert self.secure  # never a password over an open connection

        def send_message(self, mail):
            assert self.secure
            if self.host in refusing:
                raise smtplib.SMTPDataError(451, b"over quota for ada@example.com")
            sent.append((self.host, mail))

    class FakeSMTPSSL(FakeSMTP):
        secure = True

        def __init__(self, host, port, timeout, context):
            assert context.verify_mode and context.check_hostname
            super().__init__(host, port, timeout)

    monkeypatch.setattr(delivery.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(delivery.smtplib, "SMTP_SSL", FakeSMTPSSL)
    settings = get_settings()
    monkeypatch.setattr(settings.smtp, "host", "first.test")
    monkeypatch.setattr(settings.smtp, "username", "user")
    monkeypatch.setattr(settings.smtp_fallback, "host", "second.test")
    return sent, refusing


@pytest.mark.parametrize("port", [587, 465])
def test_the_code_email_uses_tls_and_keeps_the_code_out_of_the_subject(smtp, monkeypatch, port):
    monkeypatch.setattr(get_settings().smtp, "port", port)
    asyncio.run(delivery.send_code(EMAIL, "123456"))
    host, mail = smtp[0][0]
    text, html = (part.get_content() for part in mail.iter_parts())
    assert host == "first.test" and "123456" not in mail["Subject"] and "123456" in text and "123456" in html
    assert mail["Date"] and mail["Message-ID"].endswith("@example.com>")  # spam filters want both


def test_a_domain_with_other_letters_is_written_the_way_every_mail_server_accepts(smtp):
    asyncio.run(delivery.send_code(Address("email", "ada@bücher.example.com"), "123456"))
    assert smtp[0][0][1]["To"] == "ada@xn--bcher-kva.example.com"


def test_the_second_provider_takes_over_and_two_refusals_raise(smtp):
    sent, refusing = smtp
    refusing.add("first.test")
    asyncio.run(delivery.send_code(EMAIL, "123456"))
    assert [host for host, _ in sent] == ["second.test"]
    refusing.add("second.test")
    with pytest.raises(smtplib.SMTPDataError):
        asyncio.run(delivery.send_code(EMAIL, "123456"))
    asyncio.run(delivery.send_notice(EMAIL.value, "MFA is off."))  # a lost notice never raises


def _meta(monkeypatch, *answers):
    asked, left, real = [], list(answers), httpx.AsyncClient

    def handle(request):
        asked.append(request)
        return left.pop(0)

    monkeypatch.setattr(delivery.httpx, "AsyncClient", lambda **kwargs: real(transport=httpx.MockTransport(handle)))
    return asked


def test_the_whatsapp_code_goes_out_as_a_template(monkeypatch):
    asked = _meta(monkeypatch, httpx.Response(200, json={"messages": [{"id": "wamid.1"}]}))
    asyncio.run(delivery.send_code(PHONE, "123456"))
    body = json.loads(asked[0].content)
    assert str(asked[0].url) == "https://graph.invalid/v1/42/messages" and body["type"] == "template"
    assert asked[0].headers["authorization"] == "Bearer token"
    assert [part["parameters"][0]["text"] for part in body["template"]["components"]] == ["123456", "123456"]


@pytest.mark.parametrize("answer", [httpx.Response(400, json={"error": {"code": 131026, "message": "+14155550123"}}),
                                    httpx.Response(502, text="<html>Bad gateway</html>")])
def test_a_whatsapp_refusal_raises_and_logs_no_number(monkeypatch, answer):
    _meta(monkeypatch, answer)
    logged = []
    sink = logger.add(logged.append)
    try:
        with pytest.raises(RuntimeError):
            asyncio.run(delivery.send_code(PHONE, "123456"))
    finally:
        logger.remove(sink)
    assert str(answer.status_code) in "".join(logged)
    assert "4155550123" not in "".join(logged) and "123456" not in "".join(logged)


@pytest.mark.parametrize("address", [EMAIL, PHONE])
def test_codes_are_printed_only_in_local_development(monkeypatch, capsys, address):
    settings = get_settings()
    monkeypatch.setattr(settings.smtp, "host", "")
    monkeypatch.setattr(settings.whatsapp, "api_url", "")
    with pytest.raises(RuntimeError):
        asyncio.run(delivery.send_code(address, "123456"))
    assert "123456" not in capsys.readouterr().out
    monkeypatch.setattr(settings.app, "env", "local")
    asyncio.run(delivery.send_code(address, "123456"))
    assert "123456" in capsys.readouterr().out
