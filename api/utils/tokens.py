"""Access tokens: short-lived signed JWTs that name a user and a session. The session is checked on every request."""
from datetime import UTC, datetime, timedelta

import jwt

from api.core.config.settings import get_settings

ISSUER, AUDIENCE = "passwordless-auth", "passwordless-auth-api"
ACCESS_TOKEN_SECONDS = 3600


def mint_access_token(user_id: str, session_id: str) -> dict:
    """`session_id` is the session record's id: the hash of the cookie, never the cookie itself."""
    now = datetime.now(UTC)
    claims = {"sub": user_id, "sid": session_id, "iss": ISSUER, "aud": AUDIENCE, "iat": now,
              "exp": now + timedelta(seconds=ACCESS_TOKEN_SECONDS)}
    token = jwt.encode(claims, get_settings().auth.jwt_secret.get_secret_value(), algorithm="HS256")
    return {"access_token": token, "expires_in": ACCESS_TOKEN_SECONDS}


def read_access_token(token: str) -> dict:
    """The claims, or jwt.PyJWTError. The algorithm is fixed here, whatever the token's own header says."""
    return jwt.decode(token, get_settings().auth.jwt_secret.get_secret_value(), algorithms=["HS256"],
                      leeway=10,  # seconds: the clocks of two servers are never quite the same
                      audience=AUDIENCE, issuer=ISSUER, options={"require": ["exp", "iss", "aud", "sub", "sid"]})
