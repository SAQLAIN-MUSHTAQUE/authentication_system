"""Signing in with a code by email or WhatsApp, and adding an address to an account.

New and existing people take the same two steps. The answer to the first step never depends on whether an account
exists, and an account is created only once its address is proven."""

import phonenumbers
from fastapi import HTTPException, status
from loguru import logger

from api.core.config.settings import get_settings
from api.db import store
from api.db.documents import Address, User
from api.services import codes, delivery, sessions

SIGN_IN = "signin"


def clean_address(email: str | None, phone_number: str | None) -> Address:
    """One stored form for each address. The country code is required: guessing it would send codes to strangers."""
    if email:
        return Address("email", email.strip().lower())
    try:
        parsed = phonenumbers.parse(phone_number or "", None)
    except phonenumbers.NumberParseException:
        parsed = None
    if not parsed or not phonenumbers.is_valid_number(parsed):
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            "Enter your number with its country code, like +1 201 555 0123.")
    return Address("phone_number", phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164))


async def _send(purpose: str, address: Address, ip: str) -> dict:
    await codes.limit_ip(ip)
    challenge_id, code = await codes.issue_code(purpose, address)
    try:
        if address.field == "phone_number":
            await _keep_whatsapp_budget()
        await delivery.send_code(address, code)
    except Exception as exc:
        await codes.withdraw_code(purpose, address, challenge_id)
        logger.warning("Code not sent by {}: {}", address.field, type(exc).__name__)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "We couldn't send the code right now. Please try again, or use the other option.") from None
    return {"status": "sent", "challenge_id": challenge_id, "resend_in": codes.RESEND_SECONDS}


async def _keep_whatsapp_budget() -> None:
    """Every message costs money. This stops an attack that uses many IP addresses and many numbers."""
    if await codes.count("auth:whatsapp:sends", codes.HOUR) > get_settings().whatsapp.max_per_hour:
        logger.error("WhatsApp codes stopped: WHATSAPP_MAX_PER_HOUR is reached")
        raise RuntimeError("WhatsApp budget reached")


async def start(address: Address, ip: str) -> dict:
    return await _send(SIGN_IN, address, ip)


async def verify(address: Address, challenge_id: str, code: str, ip: str) -> tuple[User, bool]:
    """(the account of this address, whether it was created just now)."""
    await codes.limit_ip(ip)
    await codes.check_code(SIGN_IN, address, challenge_id, code)
    if user := await store.find_user(address):
        return user, False
    try:
        user = await store.create_user(address)
    except store.AddressTaken:  # the same person finished in another tab at the same moment
        if user := await store.find_user(address):
            return user, False
        raise
    logger.info("Account created: user {}", user.id)
    return user, True


async def start_new_address(user_id: str, address: Address, ip: str) -> dict:
    """Send a code to an address the signed-in person says is theirs. Nothing changes until the code comes back."""
    return await _send(f"add:{user_id}", address, ip)


async def verify_new_address(user: User, session_id: str, address: Address, challenge_id: str, code: str,
                             ip: str) -> None:
    """Save the address on this account. It can then be used to sign in. When it replaces another one, every other
    session ends: whoever got in through the old address must not stay."""
    await codes.limit_ip(ip)
    await codes.check_code(f"add:{user.id}", address, challenge_id, code)
    try:
        await store.set_address(user.id, address)
    except store.AddressTaken:  # said only to somebody who has just proven the address
        raise HTTPException(status.HTTP_409_CONFLICT,
                            "Another account already uses this address. Sign in to it and delete it first.") from None
    logger.info("Address changed ({}) for user {}", address.field, user.id)
    if getattr(user, address.field):
        await sessions.end_all(user.id, keep=session_id)
