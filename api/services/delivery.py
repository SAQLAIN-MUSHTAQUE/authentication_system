"""Delivers codes and security notices: email over SMTP, WhatsApp through Meta's Cloud API. Every sender raises when
the message was not accepted, and none of them logs a code."""
import asyncio
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from html import escape

import httpx
from email_validator import validate_email
from loguru import logger

from api.core.config.settings import SmtpSettings, get_settings
from api.db.documents import Address

CODE_EMAIL_HTML = """<!doctype html>
<html lang="en"><body style="margin:0;padding:32px 12px;background:#f5f6f8;font-family:Arial,Helvetica,sans-serif">
<table role="presentation" align="center" width="100%" style="max-width:480px;background:#ffffff;border-radius:12px">
<tr><td style="padding:32px;color:#1f2933;font-size:16px;line-height:24px">
<h1 style="margin:0 0 16px;font-size:22px">{heading}</h1>
<p>Use this one-time code to continue. It expires in 10 minutes.</p>
<p style="font-size:32px;font-weight:700;letter-spacing:4px;text-align:center">{code}</p>
<p style="font-size:14px;color:#52606d">Never share this code. If you didn't ask for it, ignore this email.</p>
</td></tr></table></body></html>"""


async def send_code(address: Address, code: str) -> None:
    settings = get_settings()
    by_email = address.field == "email"
    if settings.smtp.host if by_email else settings.whatsapp.api_url:
        await (_send_code_email if by_email else _send_code_whatsapp)(address.value, code)
    elif settings.app.is_local:
        print(f"\n  LOCAL ONLY: the code for {address.value} is {code}\n", flush=True)
    else:
        logger.error("A code was asked for by {}, which isn't set up", address.field)
        raise RuntimeError("This channel is not set up")


# ── Email ────────────────────────────────────────────────────────────────────

def _connect(provider: SmtpSettings) -> smtplib.SMTP:
    """Always over TLS, with the server's certificate checked."""
    context = ssl.create_default_context()
    if provider.port == 465:
        return smtplib.SMTP_SSL(provider.host, provider.port, timeout=15, context=context)
    smtp = smtplib.SMTP(provider.host, provider.port, timeout=15)
    try:
        smtp.starttls(context=context)
    except Exception:
        smtp.close()
        raise
    return smtp


def _send_mail(mail: EmailMessage) -> None:
    """Blocking: run it in a thread. The second provider takes over when the first refuses or is down."""
    settings = get_settings()
    error: Exception = RuntimeError("No SMTP provider is configured")
    for provider in (settings.smtp, settings.smtp_fallback):
        if not provider.host:
            continue
        try:
            with _connect(provider) as smtp:
                if provider.username:
                    smtp.login(provider.username, provider.password.get_secret_value())
                smtp.send_message(mail)
            return
        except OSError as exc:  # SMTPException is an OSError: refused, over quota or unreachable
            logger.warning("Email not sent via {}: {}", provider.host, type(exc).__name__)
            error = exc
    raise error


def _mail(to: str, subject: str, text: str) -> EmailMessage:
    sender, mail = get_settings().smtp.sender, EmailMessage()
    # The xn-- form of a domain like bücher.example: not every mail server accepts the other one.
    mail["To"] = validate_email(to, check_deliverability=False).ascii_email or to
    mail["From"], mail["Subject"], mail["Date"] = sender, subject, formatdate()
    mail["Message-ID"] = make_msgid(domain=parseaddr(sender)[1].rpartition("@")[2])
    mail.set_content(text)
    return mail


async def _send_code_email(to: str, code: str) -> None:
    heading = f"Your {get_settings().app.name} code"  # never the code itself: subjects show on lock screens
    mail = _mail(to, heading, f"Your code: {code}\n\nIt expires in 10 minutes. Never share this code. "
                              "If you didn't ask for it, ignore this email.")
    mail.add_alternative(CODE_EMAIL_HTML.format(heading=escape(heading), code=code), subtype="html")
    await asyncio.to_thread(_send_mail, mail)


async def send_notice(to: str | None, text: str) -> None:
    """Tell the owner about a change to their sign-in security. Never breaks the change itself."""
    settings = get_settings()
    if not to or not settings.smtp.host:
        logger.warning("Security notice not sent: no email address or no SMTP provider")
        return
    try:
        await asyncio.to_thread(_send_mail, _mail(
            to, f"Security change on your {settings.app.name} account",
            f"{text}\n\nIf this wasn't you, email {settings.app.support_email} right away."))
    except Exception as exc:
        logger.warning("Security notice not sent: {}", type(exc).__name__)


# ── WhatsApp ─────────────────────────────────────────────────────────────────

async def _send_code_whatsapp(phone: str, code: str) -> None:
    """Through an approved Authentication template, the kind Meta delivers to someone who hasn't written to you in the
    last 24 hours. The code goes in twice: once in the text, once in the copy button."""
    settings = get_settings().whatsapp
    async with httpx.AsyncClient(timeout=httpx.Timeout(15, connect=5)) as client:
        answer = await client.post(
            f"{settings.api_url.rstrip('/')}/messages",
            headers={"Authorization": f"Bearer {settings.access_token.get_secret_value()}"},
            json={
                "messaging_product": "whatsapp", "to": phone, "type": "template",
                "template": {
                    "name": settings.code_template, "language": {"code": settings.template_language},
                    "components": [
                        {"type": "body", "parameters": [{"type": "text", "text": code}]},
                        {"type": "button", "sub_type": "url", "index": "0",
                         "parameters": [{"type": "text", "text": code}]},
                    ],
                },
            })
    if answer.status_code >= 400:
        logger.warning("Meta refused the message: HTTP {}, code {}", answer.status_code, _meta_error(answer))
        raise RuntimeError("Meta refused the message")


def _meta_error(answer: httpx.Response) -> int | None:
    """Only the number: Meta's error text can repeat the phone number."""
    try:
        return answer.json()["error"]["code"]
    except (ValueError, KeyError, TypeError):
        return None
