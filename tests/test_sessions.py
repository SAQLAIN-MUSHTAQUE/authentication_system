import asyncio
import time
from datetime import timedelta

import jwt
import pytest
from fastapi import Request
from fastapi.testclient import TestClient

import api
from api.core.config.settings import get_settings
from api.db import store
from api.db.documents import utc_now
from api.services import sessions
from api.utils.tokens import AUDIENCE, ISSUER
from tests.conftest import SITE
from tests.helpers import ADA, BO, PHONE, ask, bearer, end_elsewhere, give, sign_in

SESSION, REFRESH = "__Host-session", "__Secure-refresh"


def me(env, token):
    return env.client.get("/auth/me", headers=bearer(token)).status_code


def cookies(env):
    return env.client.cookies.get(SESSION), env.client.cookies.get(REFRESH)


def other_browser(env):
    client = TestClient(api.app, base_url=SITE)
    client.portal = env.client.portal  # the same event loop: see conftest._Collection
    return client


def refresh_with(env, sid, token, **headers):
    """(the answer, the next refresh token), from a browser holding these cookies."""
    held = {"Cookie": f"{SESSION}={sid}; {REFRESH}={token}"}
    answer = other_browser(env).post("/auth/token/refresh", headers={**held, **headers})
    return answer, answer.cookies.get(REFRESH)


# ── Cookies ──────────────────────────────────────────────────────────────────

def test_cookies_are_locked_down_and_their_values_never_reach_the_page(env):
    done = give(env, ADA, *ask(env, ADA))
    session, refresh = done.headers.get_list("set-cookie")
    for cookie in (session, refresh):
        assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=lax" in cookie and "Domain" not in cookie
    assert session.startswith(f"{SESSION}=") and "Path=/;" in session
    assert refresh.startswith(f"{REFRESH}=") and f"Path={sessions.REFRESH_COOKIE_PATH};" in refresh
    assert sessions.REFRESH_COOKIE_PATH.endswith("/auth/token")  # /auth/token/refresh is the route that needs it
    assert not any(value in done.text for value in cookies(env))
    assert done.headers["cache-control"] == "no-store"


def test_the_database_and_the_token_hold_only_hashes(env):
    token = sign_in(env)["access_token"]
    record = str(env.db.auth_sessions.find_one())
    claims = jwt.decode(token, options={"verify_signature": False})
    assert not any(value in record or value in str(claims) for value in cookies(env))


# ── Renewing ─────────────────────────────────────────────────────────────────

def test_refresh_rotates_and_two_tabs_get_the_same_token(env):
    sign_in(env)
    sid, first = cookies(env)
    ends = env.db.auth_sessions.find_one()["expires_at"]
    (a, second), (b, same) = refresh_with(env, sid, first), refresh_with(env, sid, first)
    assert a.status_code == b.status_code == 200 and second == same != first
    assert me(env, a.json()["access_token"]) == 200
    assert a.json()["user_id"] == env.db.users.find_one()["_id"]
    assert refresh_with(env, sid, second)[0].status_code == 200
    assert env.db.auth_sessions.find_one()["expires_at"] == ends  # using the app never extends the session


def test_a_copied_refresh_token_ends_the_session_for_everyone(env):
    token = sign_in(env)["access_token"]
    sid, first = cookies(env)
    _, second = refresh_with(env, sid, first)
    _, third = refresh_with(env, sid, second)
    assert refresh_with(env, sid, first)[0].status_code == 401  # two steps old
    assert refresh_with(env, sid, third)[0].status_code == 401
    assert me(env, token) == 401


def test_the_previous_refresh_token_works_for_two_minutes_only(env):
    sign_in(env)
    sid, first = cookies(env)
    refresh_with(env, sid, first)
    env.db.auth_sessions.update_one({}, {"$set": {"rotated_at": utc_now() - timedelta(minutes=3)}})
    assert refresh_with(env, sid, first)[0].status_code == 401
    assert env.db.auth_sessions.count_documents({}) == 0


def test_refresh_needs_both_cookies_and_a_missing_one_ends_nothing(env):
    sign_in(env)
    sid, first = cookies(env)
    client = other_browser(env)
    for held in ("", f"{SESSION}={sid}", f"{REFRESH}={first}", f"{SESSION}=x; {REFRESH}={first}"):
        assert client.post("/auth/token/refresh", headers={"Cookie": held}).status_code == 401
    assert refresh_with(env, sid, first)[0].status_code == 200


def test_a_session_cookie_planted_with_an_odd_space_is_not_ours():
    """Python strips the byte A0 like a space, and a browser may allow it in a name without __Host- protection."""
    raw = b"\xa0__Host-session=planted; __Host-session=ours"
    assert sessions._session_cookie(Request({"type": "http", "headers": [(b"cookie", raw)]})) == "ours"


@pytest.mark.parametrize("order", ["{planted}; {ours}", "{ours}; {planted}"])
def test_a_refresh_cookie_planted_by_another_subdomain_changes_nothing(env, order):
    sign_in(env)
    sid, first = cookies(env)
    held = order.format(planted=f"{REFRESH}=junk", ours=f"{REFRESH}={first}")
    answer = other_browser(env).post("/auth/token/refresh", headers={"Cookie": f"{SESSION}={sid}; {held}"})
    assert answer.status_code == 200 and env.db.auth_sessions.count_documents({}) == 1


def test_a_session_left_behind_by_a_deleted_account_is_not_renewed(env):
    sign_in(env)
    env.db.users.delete_many({})
    assert refresh_with(env, *cookies(env))[0].status_code == 401
    assert env.db.auth_sessions.count_documents({}) == 0


def test_another_site_cannot_use_the_cookies(env):
    sign_in(env)
    sid, first = cookies(env)
    assert refresh_with(env, sid, first, Origin="https://evil.example.com")[0].status_code == 403
    assert refresh_with(env, sid, first, Origin="https://app.example.com")[0].status_code == 200


def test_an_expired_session_is_over_before_the_database_deletes_it(env, monkeypatch):
    monkeypatch.setattr(get_settings().auth, "session_cache_seconds", 0)
    token = sign_in(env)["access_token"]
    env.db.auth_sessions.update_one({}, {"$set": {"expires_at": utc_now() - timedelta(seconds=1)}})
    assert me(env, token) == 401
    assert refresh_with(env, *cookies(env))[0].status_code == 401


@pytest.mark.parametrize("second", [ADA, BO])
def test_signing_in_ends_the_session_this_browser_had(env, second):
    """Its cookies are replaced, so nobody could sign it out any more."""
    first = sign_in(env)["access_token"]
    done = give(env, second, *ask(env, second)).json()  # the same browser, cookies and all
    assert me(env, first) == 401 and me(env, done["access_token"]) == 200
    assert env.db.auth_sessions.count_documents({}) == 1


# ── Access tokens ────────────────────────────────────────────────────────────

def test_forged_tokens_are_refused(env):
    good = jwt.decode(sign_in(env)["access_token"], options={"verify_signature": False})
    other = sign_in(env, BO)["user"]["id"]
    key = "j" * 48
    forged = [
        jwt.encode(good, "", algorithm="none"), jwt.encode(good, key, algorithm="HS512"),
        jwt.encode(good, "k" * 48, algorithm="HS256"), jwt.encode({**good, "exp": 1}, key, algorithm="HS256"),
        jwt.encode({**good, "iss": "other"}, key, algorithm="HS256"),
        jwt.encode({**good, "aud": "other"}, key, algorithm="HS256"),
        jwt.encode({**good, "sid": "other"}, key, algorithm="HS256"),
        jwt.encode({**good, "sub": other}, key, algorithm="HS256"),  # somebody else's session
        *(jwt.encode({k: v for k, v in good.items() if k != gone}, key, algorithm="HS256") for gone in good
          if gone != "iat"), "", "junk"]
    assert [me(env, token) for token in forged] == [401] * len(forged)
    assert env.client.get("/auth/me").status_code == 401
    assert me(env, jwt.encode(good, key, algorithm="HS256")) == 200
    ahead = {**good, "iat": time.time() + 5}  # from a server whose clock is a little fast
    assert me(env, jwt.encode(ahead, key, algorithm="HS256")) == 200
    assert good["iss"] == ISSUER and good["aud"] == AUDIENCE


# ── Signing out ──────────────────────────────────────────────────────────────

def test_signing_out_stops_the_access_token_at_once_and_clears_the_cookies(env):
    token = sign_in(env)["access_token"]
    assert me(env, token) == 200
    assert env.client.post("/auth/signout", headers=bearer(token)).status_code == 200
    assert not env.client.cookies and me(env, token) == 401


def test_signing_out_without_the_cookies_ends_the_session_of_the_token(env):
    token = sign_in(env)["access_token"]
    env.client.cookies.clear()
    assert env.client.post("/auth/signout", headers=bearer(token)).status_code == 200
    assert env.db.auth_sessions.count_documents({}) == 0 and me(env, token) == 401


def test_sessions_are_listed_and_ended_only_by_their_owner(env):
    ada, bo = sign_in(env)["access_token"], sign_in(env, BO)["access_token"]
    listed = env.client.get("/auth/sessions", headers=bearer(ada)).json()["sessions"]
    assert len(listed) == 1 and listed[0]["current"]
    path = f"/auth/sessions/{listed[0]['session_id']}"
    assert env.client.delete(path, headers=bearer(bo)).status_code == 404 and me(env, ada) == 200
    assert env.client.delete(path, headers=bearer(ada)).status_code == 200
    assert me(env, ada) == 401 and me(env, bo) == 200


def test_signing_out_everywhere_ends_every_session_of_this_person_only(env):
    first, bo, second = (sign_in(env, who)["access_token"] for who in (ADA, BO, ADA))
    assert [me(env, token) for token in (first, second, bo)] == [200] * 3
    assert env.client.delete("/auth/sessions", headers=bearer(second)).json()["ended"] == 2
    assert [me(env, token) for token in (first, second, bo)] == [401, 401, 200]


@pytest.mark.parametrize("everywhere", [False, True])
@pytest.mark.parametrize("slow", ["read", "delete"])
def test_a_check_running_during_a_sign_out_is_not_remembered(env, monkeypatch, everywhere, slow):
    """The answer read just before the session ended must not keep its token alive for the next 30 seconds: neither
    when the check started before the sign-out ("read"), nor when it started while the record was being deleted."""
    sign_in(env)
    record = env.db.auth_sessions.find_one()
    session_id, user_id = record["_id"], record["user_id"]
    live, name = store.live_session, "delete_sessions" if everywhere else "delete_session"
    delete = getattr(store, name)

    async def slow_read(*args):
        found = await live(*args)
        await asyncio.sleep(0.05 if slow == "read" else 0)
        return found

    async def slow_delete(*args):
        await asyncio.sleep(0.05 if slow == "delete" else 0)
        return await delete(*args)

    monkeypatch.setattr(store, "live_session", slow_read)
    monkeypatch.setattr(store, name, slow_delete)

    async def race():
        end = sessions.end_all(user_id) if everywhere else sessions.end(user_id, session_id)
        check = sessions.user_of(session_id)
        await asyncio.gather(*((check, end) if slow == "read" else (end, check)))
        return await sessions.user_of(session_id)

    assert env.run(race) is None


def test_a_change_to_the_account_never_trusts_the_remembered_session(env):
    """For 30 seconds this process still knows a session that another one ended. Adding an address in that time would
    give the account away for good."""
    token = sign_in(env)["access_token"]
    end_elsewhere(env, token)
    code = {"code": "123456"}
    calls = [("POST", "/auth/address/start", PHONE),
             ("POST", "/auth/address/verify", {**PHONE, **code, "challenge_id": "x"}), ("DELETE", "/auth/me", None),
             ("PATCH", "/auth/me", {"name": "Eve"}), ("POST", "/auth/mfa/setup", None),
             ("POST", "/auth/mfa/setup/confirm", code), ("POST", "/auth/mfa/backup-codes", code),
             ("POST", "/auth/mfa/disable", code), ("POST", "/auth/mfa/check", code), ("DELETE", "/auth/sessions", None),
             ("DELETE", "/auth/sessions/x", None)]
    answers = [env.client.request(method, path, headers=bearer(token), json=body) for method, path, body in calls]
    assert [answer.status_code for answer in answers] == [401] * len(calls)
    assert env.client.get("/auth/sessions", headers=bearer(token)).status_code == 200  # still remembered: a known limit


# ── The cache ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("seconds, reads", [(30, 1), (0, 3)])
def test_a_live_session_is_read_once_per_cache_time(env, monkeypatch, seconds, reads):
    monkeypatch.setattr(get_settings().auth, "session_cache_seconds", seconds)
    token, asked, live = sign_in(env)["access_token"], [], store.live_session

    async def counted(session_id):
        asked.append(session_id)
        return await live(session_id)

    monkeypatch.setattr(store, "live_session", counted)
    for _ in range(3):
        assert env.client.get("/auth/sessions", headers=bearer(token)).status_code == 200
    assert len(asked) == reads


@pytest.mark.parametrize("slow", [False, True])
def test_a_failing_session_check_refuses_with_503_not_401(env, monkeypatch, slow):
    token, live = sign_in(env)["access_token"], store.live_session
    monkeypatch.setattr(sessions, "CHECK_SECONDS", 0.05)

    async def down(session_id):
        if not slow:
            raise store.DatabaseError("down")
        await asyncio.sleep(0.5)
        return await live(session_id)

    monkeypatch.setattr(store, "live_session", down)
    assert me(env, token) == 503
    session_id = env.db.auth_sessions.find_one()["_id"]
    monkeypatch.setitem(sessions._live, session_id, (env.db.users.find_one()["_id"], float("inf")))
    assert me(env, token) == 503  # also when this process remembers the session
