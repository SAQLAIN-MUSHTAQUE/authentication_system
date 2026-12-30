"""What a route depends on: `signed_in` for the user id and session, `current_user` for the whole account, and
`recently_confirmed` before a sensitive action.

`signed_in` can accept a session for up to 30 seconds after another server process ended it. The other two can't, and
neither can `signed_in_now`: they ask the database."""
from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address, ip_network

import jwt
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from api.core.config.settings import get_settings
from api.db.documents import User
from api.services import accounts, mfa, sessions
from api.utils.tokens import read_access_token

_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class SignedIn:
    user_id: str
    session_id: str


async def signed_in(bearer: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> SignedIn:
    """Usually without a database read: see sessions.user_of."""
    try:
        claims = read_access_token(bearer.credentials if bearer else "")
    except jwt.PyJWTError:
        raise sessions.signed_out() from None
    if await sessions.user_of(claims["sid"]) != claims["sub"]:
        raise sessions.signed_out()
    return SignedIn(claims["sub"], claims["sid"])


async def signed_in_now(who: SignedIn = Depends(signed_in)) -> SignedIn:
    """Thirty seconds are enough to add an address and own the account, so a change never trusts the memory."""
    if not await sessions.is_live(who.session_id):
        raise sessions.signed_out()
    return who


async def current_user(who: SignedIn = Depends(signed_in_now)) -> User:
    return await accounts.current(who.user_id)


async def recently_confirmed(who: SignedIn = Depends(signed_in_now)) -> SignedIn:
    """Signed in, or gave an MFA code, in the last 15 minutes."""
    await mfa.require_pass(who.user_id, who.session_id)
    return who


def client_ip(request: Request) -> str:
    """For rate limits. Never X-Forwarded-For as it arrives: the caller writes its first entry. An IPv6 user owns a
    whole /64 network, so those count as one."""
    header = get_settings().app.trusted_ip_header
    found = (header and request.headers.get(header)) or (request.client.host if request.client else "")
    try:
        address = ip_address(found.strip())
    except ValueError:
        return "unknown"  # these share one limit, so a missing address never means no limit
    if isinstance(address, IPv6Address):
        return str(address.ipv4_mapped or ip_network((address, 64), strict=False))
    return str(address)
