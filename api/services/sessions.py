"""Server-side sessions. The database keeps only hashes. A browser holds two httpOnly cookies and, in memory, a
one-hour access token."""
import asyncio
import secrets
import time
from datetime import timedelta

from fastapi import HTTPException, Request, Response, status
from loguru import logger

from api.core.config.settings import get_settings
from api.db import store
from api.db.documents import AuthSession, utc_now
from api.utils.crypto import keyed_hash, sha256
from api.utils.tokens import mint_access_token

REFRESH_COOKIE_PATH = "/auth/token"  # only the refresh route receives it, as the browser sees the path
REFRESH_RETRY = timedelta(seconds=120)  # a retry or a second tab may still present the previous token this long
CHECK_SECONDS = 2  # the longest a request waits for the session check
MAX_CACHED = 50_000
SIGNED_OUT = "Your session has expired. Please sign in again."

_live: dict[str, tuple[str, float]] = {}  # session id: (user id, trusted until)
_checking: dict[str, asyncio.Task] = {}


def signed_out() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, SIGNED_OUT)


# ── Cookies ──────────────────────────────────────────────────────────────────

def cookie_names() -> tuple[str, str]:
    """(session, refresh). With __Host- a browser accepts the cookie only from this exact host, so another subdomain
    can't plant one. The prefixes need https, which local development doesn't have."""
    return ("session", "refresh") if get_settings().app.is_local else ("__Host-session", "__Secure-refresh")


def _cookie_options() -> dict:
    return {"httponly": True, "secure": not get_settings().app.is_local, "samesite": "lax"}


def _set_cookies(response: Response, session: AuthSession, sid: str, refresh_token: str) -> None:
    left = max(int((session.expires_at - utc_now()).total_seconds()), 0)
    session_cookie, refresh_cookie = cookie_names()
    response.set_cookie(session_cookie, sid, max_age=left, path="/", **_cookie_options())
    response.set_cookie(refresh_cookie, refresh_token, max_age=left, path=REFRESH_COOKIE_PATH, **_cookie_options())


def clear_cookies(response: Response) -> None:
    """The path and options must match how the cookies were set, or the browser keeps them."""
    session_cookie, refresh_cookie = cookie_names()
    response.delete_cookie(session_cookie, path="/", **_cookie_options())
    response.delete_cookie(refresh_cookie, path=REFRESH_COOKIE_PATH, **_cookie_options())


def _values(request: Request, name: str) -> list[str]:
    """Every cookie of this name. Another subdomain can plant a second refresh cookie next to ours. Only spaces are
    stripped: request.cookies also strips bytes a browser takes for letters, which gets around __Host-."""
    pairs = (part.strip(" \t").partition("=") for part in ";".join(request.headers.getlist("cookie")).split(";"))
    return [value for found, _, value in pairs if found == name]


def _session_cookie(request: Request) -> str | None:
    return next(iter(_values(request, cookie_names()[0])), None)


# ── Starting and renewing ────────────────────────────────────────────────────

def _label(user_agent: str) -> str:
    """"Chrome on Windows", for the list of devices. Order matters: Edge also says Chrome, and Chrome says Safari."""
    browsers = (("Edg/", "Edge"), ("Chrome/", "Chrome"), ("Firefox/", "Firefox"), ("Safari/", "Safari"))
    systems = (("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iOS"), ("iPad", "iOS"),
               ("Macintosh", "macOS"), ("Linux", "Linux"))
    browser = next((name for mark, name in browsers if mark in user_agent), "Browser")
    return f"{browser} on {next((name for mark, name in systems if mark in user_agent), 'unknown system')}"


async def start(user_id: str, request: Request, response: Response) -> tuple[str, dict]:
    """A new session: sets both cookies. Returns its id and the access token. The session this browser had before ends,
    or it would live on with nobody able to sign it out."""
    if (old := _session_cookie(request)) and (before := await store.live_session(sha256(old))):
        await end(before.user_id, before.id)
    sid, refresh_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    session = AuthSession(id=sha256(sid), user_id=user_id, refresh_hash=sha256(refresh_token),
                          label=_label(request.headers.get("user-agent", "")),
                          expires_at=utc_now() + timedelta(days=get_settings().auth.session_days))
    await store.add_session(session)
    _set_cookies(response, session, sid, refresh_token)
    logger.info("Signed in: user {}", user_id)
    return session.id, mint_access_token(user_id, session.id)


def _next_refresh(sid: str, token: str) -> str:
    """The refresh token after `token`. Derived, not random, so two tabs or a retry arrive at the same one."""
    return keyed_hash("refresh", f"{sid}:{token}")


async def refresh(request: Request, response: Response) -> dict:
    """A new access token for the browser's cookies, after swapping the refresh token for the next one. An old refresh
    token means somebody copied it: the session ends for everyone holding it. `user_id` lets a page notice that another
    tab signed in as somebody else."""
    origin = request.headers.get("origin")
    if origin and origin not in get_settings().app.allowed_origins:  # the one route that cookies alone can use
        raise HTTPException(status.HTTP_403_FORBIDDEN, "This site isn't allowed to use this service.")
    sid = _session_cookie(request)
    held = {sha256(token): token for token in _values(request, cookie_names()[1])}
    session = await store.live_session(sha256(sid)) if sid and held else None
    if not session:
        raise signed_out()
    if not await store.get_user(session.user_id):  # signed in at the moment the account was deleted
        await end(session.user_id, session.id)
        raise signed_out()
    now = utc_now()
    if token := held.get(session.refresh_hash):
        await store.rotate_refresh(session.id, session.refresh_hash, sha256(_next_refresh(sid, token)), now)
    elif not (token := held.get(session.prev_refresh_hash)) or now - session.rotated_at >= REFRESH_RETRY:
        await end(session.user_id, session.id)
        logger.warning("Old refresh token used again: session ended for user {}", session.user_id)
        raise signed_out()
    _set_cookies(response, session, sid, _next_refresh(sid, token))
    return {**mint_access_token(session.user_id, session.id), "user_id": session.user_id}


# ── The check on every request ───────────────────────────────────────────────

async def _check(session_id: str) -> str | None:
    session = await store.live_session(session_id)
    if not session:
        return None
    # Signing out removes the task from _checking, so an answer read just before it is never cached.
    if _checking.get(session_id) is asyncio.current_task():
        if len(_live) >= MAX_CACHED:
            _live.clear()
        _live[session_id] = (session.user_id, time.monotonic() + get_settings().auth.session_cache_seconds)
    return session.user_id


def _checked(session_id: str, task: asyncio.Task) -> None:
    if _checking.get(session_id) is task:
        del _checking[session_id]
    if not task.cancelled():
        task.exception()  # marks it as seen: the waiting requests report it


async def _in_time(reading):
    """When the database is slow or down the request is refused with 503: letting it through would accept signed-out
    tokens, and a 401 would sign everybody out."""
    try:
        return await asyncio.wait_for(reading, CHECK_SECONDS)
    except (TimeoutError, store.DatabaseError) as exc:
        logger.warning("Session check unavailable, request refused: {}", type(exc).__name__)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "We couldn't check your sign-in. Please try again.") from None


async def user_of(session_id: str) -> str | None:
    """The user id of a live session, or None. One database read per session per 30 seconds in this process, shared by
    requests that arrive together."""
    user_id, until = _live.get(session_id, ("", 0))
    if until > time.monotonic():
        return user_id
    task = _checking.get(session_id)
    if task is None:
        task = _checking[session_id] = asyncio.create_task(_check(session_id))
        task.add_done_callback(lambda done: _checked(session_id, done))
    return await _in_time(asyncio.shield(task))


async def is_live(session_id: str) -> bool:
    """Asks the database, not the memory of this process: see middleware.signed_in_now."""
    return await _in_time(store.live_session(session_id)) is not None


async def overview(user_id: str, current: str) -> list[dict]:
    """Every browser signed in to this account, newest use first."""
    return [{"session_id": s.id, "label": s.label, "created_at": s.created_at, "last_seen_at": s.last_seen_at,
             "current": s.id == current} for s in await store.list_sessions(user_id)]


# ── Ending ───────────────────────────────────────────────────────────────────

async def end(user_id: str, session_id: str) -> bool:
    """Delete first and forget after: the other way round, a request in between would cache the session again."""
    ended = await store.delete_session(user_id, session_id)
    _live.pop(session_id, None)
    _checking.pop(session_id, None)
    if ended:
        logger.info("Session ended for user {}", user_id)
    return ended


async def end_all(user_id: str, keep: str | None = None) -> int:
    ended = await store.delete_sessions(user_id, keep)
    _live.clear()  # everybody's, which costs each active session one database read
    _checking.clear()
    logger.info("{} sessions ended for user {}", ended, user_id)
    return ended
