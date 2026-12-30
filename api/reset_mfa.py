"""For the operator, after checking who is asking: turns MFA off for somebody who lost both their authenticator and
their backup codes, and signs them out everywhere.

    python -m api.reset_mfa ada@example.com
    python -m api.reset_mfa +14155550123
"""
import asyncio
import sys

from fastapi import HTTPException

from api.db import mongo, store
from api.services import mfa, sessions
from api.services.delivery import send_notice
from api.services.sign_in import clean_address
from api.utils import redis_client


async def reset(typed: str) -> str:
    user = await store.find_user(clean_address(typed, None) if "@" in typed else clean_address(None, typed))
    if not user:
        return "No account has this address."
    if not await mfa.is_on(user.id):
        return "MFA is already off for this account."
    await mfa.turn_off(user.id)
    await sessions.end_all(user.id)
    await send_notice(user.email, "Our support team turned off MFA on your account. Sign in to set it up again.")
    return f"MFA is off for user {user.id}, who is signed out everywhere."


async def main(typed: str) -> None:
    await mongo.connect()
    try:
        print(await reset(typed))
    except HTTPException as exc:  # a number without its country code
        sys.exit(exc.detail)
    finally:
        await redis_client.close()
        await mongo.close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    asyncio.run(main(sys.argv[1]))
