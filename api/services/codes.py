"""One-time 6-digit codes in Redis, whatever the channel that delivers them. Kept only as keyed hashes, used once,
never logged.

A code belongs to one request (its challenge id), one purpose and one address. The limits belong to the address, so
asking again, or for another purpose, doesn't give more guesses."""
import hmac
import secrets

from fastapi import HTTPException, status
from loguru import logger

from api.core.config.settings import get_settings
from api.db.documents import Address
from api.utils.crypto import keyed_hash, sha256
from api.utils.redis_client import get_redis

CODE_SECONDS = 600
CODE_TRIES = 5
RESEND_SECONDS = 60
CODES_PER_HOUR = 5
GUESSES_PER_DAY = 10
HOUR, DAY = 3600, 24 * 3600

EXPIRED = "This code has expired. Please ask for a new one."
LOCKED = "Too many wrong codes. Please try again tomorrow, or use your other sign-in option."


def _who(address: Address) -> str:
    """Keyed, so Redis holds no list of emails and numbers."""
    return f"{address.field}:{keyed_hash('address', address.value)}"


def _code_key(purpose: str, address: Address, challenge_id: str) -> str:
    return f"auth:code:{purpose}:{_who(address)}:{sha256(challenge_id)}"


def _too_many(message: str) -> HTTPException:
    return HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, message)


async def count(key: str, seconds: int, by: int = 1) -> int:
    """Add to a counter that ends `seconds` after its first use. One transaction, so a counter can never be left
    without an expiry. EXPIRE NX needs Redis 7."""
    async with get_redis().pipeline(transaction=True) as pipe:
        total, _ = await pipe.incrby(key, by).expire(key, seconds, nx=True).execute()
    return total


async def limit_ip(ip: str) -> None:
    if await count(f"auth:ip:{keyed_hash('ip', ip)}", HOUR) > get_settings().auth.ip_requests_per_hour:
        logger.warning("Sign-in requests from one network are over the hourly limit")
        raise _too_many("Too many requests. Please try again later.")


async def issue_code(purpose: str, address: Address) -> tuple[str, str]:
    """(challenge id, code), after the limits. The caller delivers the code and returns the challenge id."""
    redis, who = get_redis(), _who(address)
    if int(await redis.get(f"auth:guesses:{who}") or 0) >= GUESSES_PER_DAY:
        raise _too_many(LOCKED)
    if not await redis.set(f"auth:wait:{who}", "1", nx=True, ex=RESEND_SECONDS):
        wait = max(await redis.ttl(f"auth:wait:{who}"), 1)
        raise _too_many(f"Please wait {wait} seconds before asking for a new code.")
    if await count(f"auth:sends:{who}", HOUR) > CODES_PER_HOUR:
        raise _too_many("Too many codes asked for. Please try again in an hour.")
    challenge_id, code = secrets.token_urlsafe(32), f"{secrets.randbelow(10**6):06d}"
    key = _code_key(purpose, address, challenge_id)
    await redis.set(key, keyed_hash("code", f"{key}:{code}"), ex=CODE_SECONDS)
    return challenge_id, code


async def withdraw_code(purpose: str, address: Address, challenge_id: str) -> None:
    """The code could not be delivered: forget it, don't count it, and let the person ask again at once."""
    await get_redis().delete(_code_key(purpose, address, challenge_id), f"auth:wait:{_who(address)}")
    await count(f"auth:sends:{_who(address)}", HOUR, by=-1)


async def check_code(purpose: str, address: Address, challenge_id: str, code: str) -> None:
    """Raise unless `code` is the live code of this request. A right code works once."""
    redis, key, guesses_key = get_redis(), _code_key(purpose, address, challenge_id), f"auth:guesses:{_who(address)}"
    stored = await redis.get(key)
    if not stored:  # not counted: only somebody holding the challenge id can use up guesses
        raise HTTPException(status.HTTP_400_BAD_REQUEST, EXPIRED)
    # Both counted before comparing, so guesses sent in parallel are all counted.
    tries = await count(f"{key}:tries", CODE_SECONDS)
    guesses = await count(guesses_key, DAY)
    if guesses > GUESSES_PER_DAY:
        logger.warning("An address is locked for a day after too many wrong codes")
        raise _too_many(LOCKED)
    if tries > CODE_TRIES:
        await redis.delete(key)
        raise _too_many("Too many tries. Please ask for a new code.")
    if not hmac.compare_digest(stored, keyed_hash("code", f"{key}:{code}")):
        logger.warning("Wrong code by {} (try {} of {})", address.field, tries, CODE_TRIES)
        left = CODE_TRIES - tries
        if not left:
            await redis.delete(key)
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "That code isn't right. Please ask for a new one.")
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            f"That code isn't right. {left} {'try' if left == 1 else 'tries'} left.")
    if not await redis.delete(key):  # a request arriving at the same moment already used it
        raise HTTPException(status.HTTP_400_BAD_REQUEST, EXPIRED)
    await redis.delete(f"{key}:tries", guesses_key)
