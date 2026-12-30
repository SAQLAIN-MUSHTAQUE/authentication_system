"""MFA: an authenticator app (TOTP, RFC 6238) plus one-use backup codes. Asked at sign-in.

Also the pass: for 15 minutes after signing in or giving an MFA code, a session may do sensitive things."""
import base64
import hmac
import re
import secrets
import time
from hashlib import sha1
from urllib.parse import quote

from cryptography.fernet import InvalidToken
from fastapi import HTTPException, status
from loguru import logger

from api.core.config.settings import get_settings
from api.db import store
from api.db.documents import User, UserMfa
from api.services import sessions
from api.services.codes import DAY, GUESSES_PER_DAY, count
from api.utils.crypto import decrypt, encrypt, keyed_hash, sha256
from api.utils.redis_client import get_redis

PASS_SECONDS, SETUP_SECONDS, LOGIN_SECONDS, LOGIN_TRIES = 900, 900, 300, 5
STEP_SECONDS, BACKUP_CODES = 30, 10
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"  # no I, L, O or U: 10 characters are 50 random bits
WRONG_CODE = "That code isn't right. Please try the newest code in your app."
LOGIN_EXPIRED = "This sign-in has expired. Please start again."


# ── Codes ────────────────────────────────────────────────────────────────────

def totp(secret: str, step: int) -> str:
    digest = hmac.new(base64.b32decode(secret), step.to_bytes(8, "big"), sha1).digest()
    at = digest[-1] & 15
    return f"{(int.from_bytes(digest[at:at + 4], 'big') & 0x7FFFFFFF) % 10**6:06d}"


def _matching_step(secret: str, code: str) -> int | None:
    """The 30-second step `code` belongs to: now, or one step either side for a phone clock that is off."""
    if not re.fullmatch(r"[0-9]{6}", code):
        return None
    now = int(time.time()) // STEP_SECONDS
    return next((step for step in (now, now - 1, now + 1) if hmac.compare_digest(totp(secret, step), code)), None)


def _digits(code: str) -> str:
    return re.sub(r"\s", "", code)


def _backup_hash(user_id: str, code: str) -> str:
    """People misread letters: O is taken as 0, and I and L as 1. Dashes, spaces and case don't matter."""
    plain = re.sub(r"[^0-9A-Z]", "", code.upper()).replace("O", "0").replace("I", "1").replace("L", "1")
    return keyed_hash("backup", f"{user_id}:{plain}")


def _new_backup_codes(user_id: str) -> tuple[list[str], list[str]]:
    """Ten codes to show once, and the hashes to keep."""
    plain = ["".join(secrets.choice(ALPHABET) for _ in range(10)) for _ in range(BACKUP_CODES)]
    return [f"{code[:5]}-{code[5:]}" for code in plain], [_backup_hash(user_id, code) for code in plain]


async def _use_code(user_id: str, code: str) -> bool:
    """Whether `code` is the current app code or an unused backup code. Either works once."""
    record = await store.get_mfa(user_id)
    if not record:
        return False
    if re.fullmatch(r"[0-9]{6}", _digits(code)):
        secret = decrypt(record.secret)
        step = _matching_step(secret, _digits(code))
        # Encrypted again each time, so everybody who signs in moves to the newest key.
        return step is not None and await store.use_step(user_id, step, encrypt(secret))
    return await store.use_backup_code(user_id, _backup_hash(user_id, code))


def _wrong_key(where: str, user_id: str) -> str:
    return f"mfa:wrong:{where}:{user_id}"


async def check(user_id: str, code: str, where: str) -> None:
    """Raise unless `code` is right. Wrong ones are counted per person and per `where` ("login" or "app"), so a
    stranger stuck at the sign-in step can't lock the owner out of their own settings."""
    key = _wrong_key(where, user_id)
    if await count(key, DAY) > GUESSES_PER_DAY:  # counted before the check, so parallel guesses count too
        logger.warning("MFA codes locked for a day ({}) for user {}", where, user_id)
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many wrong codes. Please try again tomorrow, or "
                                                               f"email {get_settings().app.support_email}.")
    try:
        right = await _use_code(user_id, code)
    except InvalidToken:
        await count(key, DAY, by=-1)
        logger.error("AUTH_ENCRYPTION_KEYS no longer has the key for the authenticator of user {}", user_id)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "We can't check codes from your app right now. Please use a backup code.") from None
    if not right:
        logger.warning("Wrong MFA code ({}) for user {}", where, user_id)
        raise HTTPException(status.HTTP_400_BAD_REQUEST, WRONG_CODE)
    await get_redis().delete(key)


# ── The second step of a sign-in ─────────────────────────────────────────────

async def is_on(user_id: str) -> bool:
    return await store.get_mfa(user_id) is not None


async def start_login(user_id: str) -> dict:
    """The answer to a right first code when MFA is on: a five-minute token for the second step, and no session."""
    token = secrets.token_urlsafe(32)
    await get_redis().set(f"mfa:login:{sha256(token)}", user_id, ex=LOGIN_SECONDS)
    return {"mfa_required": True, "mfa_token": token, "support_email": get_settings().app.support_email}


async def finish_login(token: str, code: str) -> User:
    """The person, for a right code. The token works once and dies after five wrong codes."""
    redis, key = get_redis(), f"mfa:login:{sha256(token)}"
    user_id = await redis.get(key)
    if not user_id:
        raise HTTPException(status.HTTP_410_GONE, LOGIN_EXPIRED)
    if await count(f"{key}:tries", LOGIN_SECONDS) > LOGIN_TRIES:
        await redis.delete(key)
        raise HTTPException(status.HTTP_410_GONE, "Too many wrong codes. Please sign in again.")
    await check(user_id, code, "login")
    if not await redis.delete(key) or not (user := await store.get_user(user_id)):
        raise HTTPException(status.HTTP_410_GONE, LOGIN_EXPIRED)
    return user


# ── The 15-minute pass before a sensitive action ─────────────────────────────

async def give_pass(session_id: str) -> None:
    """Tied to the session, so it covers this browser only and is worthless once the session ends."""
    await get_redis().set(f"auth:pass:{session_id}", "1", ex=PASS_SECONDS)


async def require_pass(user_id: str, session_id: str) -> None:
    """403 unless this session signed in or gave an MFA code in the last 15 minutes."""
    if await get_redis().exists(f"auth:pass:{session_id}"):
        return
    on = await is_on(user_id)
    raise HTTPException(status.HTTP_403_FORBIDDEN, {
        "error": "mfa_required" if on else "sign_in_again",
        "message": "Enter the code from your authenticator app to continue." if on
        else "For your safety, please sign in again to do this.",
        "support_email": get_settings().app.support_email})


# ── Turning it on and off ────────────────────────────────────────────────────

async def overview(user_id: str) -> dict:
    record = await store.get_mfa(user_id)
    return {"enabled": bool(record), "backup_codes_left": len(record.backup_codes) if record else 0,
            "support_email": get_settings().app.support_email}


def _setup_key(session_id: str) -> str:
    """One setup per browser, never per person. Otherwise somebody else in the account could start one, keep the secret,
    and wait for the owner to turn that same one on."""
    return f"mfa:setup:{session_id}"


async def start_setup(user: User, session_id: str) -> dict:
    """The key for the authenticator app. Asking again within 15 minutes gives the same one, so a reloaded page still
    matches the code already scanned. MFA stays off until confirm_setup."""
    if await is_on(user.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is already on.")
    redis, key = get_redis(), _setup_key(session_id)
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    if not await redis.set(key, encrypt(secret), nx=True, ex=SETUP_SECONDS):
        if held := await redis.get(key):
            secret = decrypt(held)
    app = get_settings().app.name
    label = quote(f"{app}:{user.email or user.phone_number}", safe="")
    return {"secret": secret, "otpauth_uri": f"otpauth://totp/{label}?secret={secret}&issuer={quote(app, safe='')}"}


async def confirm_setup(user_id: str, code: str, session_id: str) -> list[str]:
    """Turn MFA on once the app shows a right code, and sign out every other session. Returns the backup codes, shown
    this once."""
    redis, key = get_redis(), _setup_key(session_id)
    held = await redis.get(key)
    if not held:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This setup has expired. Please start again.")
    if await count(f"{key}:tries", SETUP_SECONDS) > GUESSES_PER_DAY:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many wrong codes. Please try again in 15 minutes.")
    step = _matching_step(decrypt(held), _digits(code))
    if step is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, WRONG_CODE)
    shown, hashes = _new_backup_codes(user_id)
    if not await store.add_mfa(UserMfa(id=user_id, secret=held, last_step=step, backup_codes=hashes)):
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is already on.")
    await sessions.end_all(user_id, keep=session_id)
    await redis.delete(key, f"{key}:tries")
    await give_pass(session_id)
    logger.info("MFA turned on for user {}", user_id)
    return shown


async def new_backup_codes(user_id: str) -> list[str]:
    shown, hashes = _new_backup_codes(user_id)
    await store.set_backup_codes(user_id, hashes)
    logger.info("New backup codes for user {}", user_id)
    return shown


async def turn_off(user_id: str) -> None:
    """Forgets the wrong codes too, or a lock from before would meet the person after they set MFA up again."""
    await store.delete_mfa(user_id)
    await get_redis().delete(*(_wrong_key(where, user_id) for where in ("login", "app")))
    logger.info("MFA turned off for user {}", user_id)
