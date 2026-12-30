import asyncio
import base64

import pytest
from cryptography.fernet import Fernet
from pydantic import SecretStr

from api import reset_mfa
from api.core.config.settings import get_settings
from api.db import store
from api.services import codes, mfa
from tests.helpers import ADA, BO, PHONE, app_code, ask, bearer, forget_passes, give, sign_in, turn_mfa_on


@pytest.mark.parametrize("at, code", [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"),
                                      (1234567890, "005924"), (2000000000, "279037"), (20000000000, "353130")])
def test_codes_match_the_published_values(at, code):
    """RFC 6238, appendix B (the last six digits)."""
    assert mfa.totp(base64.b32encode(b"12345678901234567890").decode(), at // 30) == code


def second_step(env, token, code):
    return env.client.post("/auth/mfa/login", json={"mfa_token": token, "code": code})


# ── Turning it on ────────────────────────────────────────────────────────────

def test_setup_turns_mfa_on_only_with_a_right_code_and_signs_out_the_rest(env):
    other, here = sign_in(env)["access_token"], sign_in(env)["access_token"]
    made = env.client.post("/auth/mfa/setup", headers=bearer(here)).json()
    assert made["otpauth_uri"].startswith("otpauth://totp/Example%3Aada%40example.com?secret=")
    assert env.client.post("/auth/mfa/setup", headers=bearer(here)).json() == made  # a reloaded page still matches
    refused = env.client.post("/auth/mfa/setup/confirm", headers=bearer(here), json={"code": "000000"})
    assert refused.status_code == 400
    assert not env.client.get("/auth/mfa", headers=bearer(here)).json()["enabled"]
    secret, backup = turn_mfa_on(env, here)
    assert len(set(backup)) == 10
    record = str(env.db.user_mfa.find_one())
    assert secret not in record and not any(code in record or code.replace("-", "") in record for code in backup)
    assert [env.client.get("/auth/me", headers=bearer(token)).status_code for token in (other, here)] == [401, 200]
    assert env.client.post("/auth/mfa/setup", headers=bearer(here)).status_code == 409
    assert env.notices[-1][0] == ADA["email"] and "MFA is now on" in env.notices[-1][1]


def test_setup_codes_cannot_be_guessed(env):
    """Whoever turns MFA on receives the backup codes, so a thief with the token must not get there by guessing."""
    token = sign_in(env)["access_token"]
    secret = env.client.post("/auth/mfa/setup", headers=bearer(token)).json()["secret"]
    confirm = lambda code: env.client.post("/auth/mfa/setup/confirm", headers=bearer(token),  # noqa: E731
                                           json={"code": code}).status_code
    assert [confirm("nope") for _ in range(codes.GUESSES_PER_DAY)] == [400] * codes.GUESSES_PER_DAY
    assert confirm(app_code(env, secret)) == 429


def test_a_setup_started_in_one_browser_is_never_confirmed_in_another(env):
    """Somebody in the account could start a setup, keep the secret, and wait for the owner to turn it on."""
    eve, ada = sign_in(env)["access_token"], sign_in(env)["access_token"]
    secret = lambda token: env.client.post("/auth/mfa/setup", headers=bearer(token)).json()["secret"]  # noqa: E731
    known = secret(eve)
    for _ in range(codes.GUESSES_PER_DAY + 1):  # nor can one use up the tries of the other
        env.client.post("/auth/mfa/setup/confirm", headers=bearer(eve), json={"code": "nope"})
    assert secret(ada) != known
    turn_mfa_on(env, ada)
    assert second_step(env, sign_in(env)["mfa_token"], app_code(env, known)).status_code == 400


# ── Signing in ───────────────────────────────────────────────────────────────

def test_sign_in_with_mfa_needs_both_codes(env):
    secret, backup = turn_mfa_on(env, sign_in(env)["access_token"])

    def first_step():
        first = sign_in(env)
        assert set(first) == {"mfa_required", "mfa_token", "support_email"} and not env.client.cookies
        return first["mfa_token"]

    assert env.db.auth_sessions.count_documents({}) == 1
    token, code = first_step(), app_code(env, secret)
    assert env.db.auth_sessions.count_documents({}) == 1  # the first code alone opens nothing
    assert second_step(env, token, "000000").status_code == 400
    assert second_step(env, token, code).json()["user"]["email"] == ADA["email"]
    assert second_step(env, token, app_code(env, secret)).status_code == 410  # the token works once
    assert second_step(env, first_step(), code).status_code == 400  # and so does the code
    assert second_step(env, first_step(), backup[0].lower().replace("-", " ")).status_code == 200
    assert second_step(env, first_step(), backup[0]).status_code == 400
    assert second_step(env, "made-up", app_code(env, secret)).status_code == 410


def test_a_sign_in_that_crosses_turning_mfa_on_opens_nothing(env, monkeypatch):
    turn_mfa_on(env, sign_in(env)["access_token"])
    before, get_mfa, asked = env.db.auth_sessions.count_documents({}), store.get_mfa, []

    async def too_early(user_id):
        asked.append(user_id)
        return await get_mfa(user_id) if len(asked) > 1 else None

    env.client.cookies.clear()
    challenge_id, code = ask(env, ADA)
    monkeypatch.setattr(store, "get_mfa", too_early)
    done = give(env, ADA, challenge_id, code)
    assert done.status_code == 401 and not env.client.cookies
    assert env.db.auth_sessions.count_documents({}) == before


def test_five_wrong_codes_end_the_sign_in_and_ten_lock_it_without_locking_the_settings(env):
    here = sign_in(env)["access_token"]
    secret, _ = turn_mfa_on(env, here)
    for _ in range(2):
        token = sign_in(env)["mfa_token"]
        assert [second_step(env, token, "nope").status_code for _ in range(5)] == [400] * 5
        assert second_step(env, token, app_code(env, secret)).status_code == 410
    assert second_step(env, sign_in(env)["mfa_token"], app_code(env, secret)).status_code == 429
    inside = env.client.post("/auth/mfa/check", headers=bearer(here), json={"code": app_code(env, secret)})
    assert inside.status_code == 200


def test_one_code_sent_twice_at_the_same_moment_works_once(env):
    secret, backup = turn_mfa_on(env, sign_in(env)["access_token"])
    user_id = env.db.users.find_one()["_id"]

    async def twice(code):
        tries = [mfa.check(user_id, code, "app") for _ in range(2)]
        return [result is None for result in await asyncio.gather(*tries, return_exceptions=True)]

    assert sorted(env.run(twice, app_code(env, secret))) == [False, True]
    assert sorted(env.run(twice, backup[0])) == [False, True]


# ── Sensitive actions ────────────────────────────────────────────────────────

def test_a_sensitive_action_needs_a_recent_sign_in_or_mfa_code(env):
    token = sign_in(env)["access_token"]
    actions = [("POST", "/auth/address/start", PHONE), ("POST", "/auth/mfa/setup", None), ("DELETE", "/auth/me", None)]

    def refused():
        answers = [env.client.request(method, path, headers=bearer(token), json=body) for method, path, body in actions]
        assert [answer.status_code for answer in answers] == [403] * 3
        return {answer.json()["detail"]["error"] for answer in answers}

    forget_passes(env)
    assert refused() == {"sign_in_again"}
    token = sign_in(env)["access_token"]
    secret, _ = turn_mfa_on(env, token)
    forget_passes(env)
    assert refused() == {"mfa_required"}
    assert env.client.post("/auth/mfa/check", headers=bearer(token), json={"code": "nope"}).status_code == 400
    assert refused() == {"mfa_required"}
    given = env.client.post("/auth/mfa/check", headers=bearer(token), json={"code": app_code(env, secret)})
    assert given.status_code == 200
    ask(env, PHONE, "/auth/address/start", headers=bearer(token))
    key = env.run(env.redis.keys, "auth:pass:*")[0]
    assert 0 < env.run(env.redis.ttl, key) <= mfa.PASS_SECONDS


# ── Backup codes and turning it off ──────────────────────────────────────────

def test_new_backup_codes_and_turning_off_need_a_code(env):
    token = sign_in(env)["access_token"]
    secret, old = turn_mfa_on(env, token)
    send = lambda path, code: env.client.post(path, headers=bearer(token), json={"code": code})  # noqa: E731
    assert [send("/auth/mfa/check", old[1]).status_code for _ in range(2)] == [200, 400]
    assert env.client.get("/auth/mfa", headers=bearer(token)).json()["backup_codes_left"] == 9
    new = send("/auth/mfa/backup-codes", app_code(env, secret)).json()["backup_codes"]
    assert "backup codes" in env.notices[-1][1]
    assert send("/auth/mfa/disable", old[0]).status_code == 400 and send("/auth/mfa/disable", "").status_code == 400
    assert send("/auth/mfa/disable", new[0]).status_code == 200
    assert not env.client.get("/auth/mfa", headers=bearer(token)).json()["enabled"]
    assert "now off" in env.notices[-1][1] and "access_token" in sign_in(env)


def test_the_encryption_key_can_be_replaced(env, monkeypatch):
    token = sign_in(env)["access_token"]
    secret, _ = turn_mfa_on(env, token)
    old, new = get_settings().auth.encryption_keys.get_secret_value(), Fernet.generate_key().decode()
    check = lambda: env.client.post("/auth/mfa/check", headers=bearer(token),  # noqa: E731
                                    json={"code": app_code(env, secret)}).status_code
    monkeypatch.setattr(get_settings().auth, "encryption_keys", SecretStr(f"{new}, {old}"))
    assert check() == 200
    monkeypatch.setattr(get_settings().auth, "encryption_keys", SecretStr(new))  # that code moved the secret over
    assert check() == 200


def test_after_a_key_is_removed_too_early_the_backup_codes_still_work(env, monkeypatch):
    token = sign_in(env)["access_token"]
    secret, backup = turn_mfa_on(env, token)
    monkeypatch.setattr(get_settings().auth, "encryption_keys", SecretStr(Fernet.generate_key().decode()))
    check = lambda code: env.client.post("/auth/mfa/check", headers=bearer(token), json={"code": code})  # noqa: E731
    for _ in range(codes.GUESSES_PER_DAY + 1):  # these aren't wrong codes, so they lock nothing
        answer = check(app_code(env, secret))
        assert answer.status_code == 503 and "backup code" in answer.json()["detail"]
    assert check(backup[0]).status_code == 200


def test_the_operator_can_reset_somebody_who_lost_everything(env):
    token = sign_in(env)["access_token"]
    turn_mfa_on(env, token)
    assert "No account" in env.run(reset_mfa.reset, BO["email"])
    assert "MFA is off" in env.run(reset_mfa.reset, "ADA@example.com")
    assert env.client.get("/auth/me", headers=bearer(token)).status_code == 401
    assert "support team" in env.notices[-1][1]
    assert "already off" in env.run(reset_mfa.reset, ADA["email"])


def test_a_reset_also_lifts_the_lock_of_wrong_codes(env):
    turn_mfa_on(env, sign_in(env)["access_token"])
    for _ in range(2):
        token = sign_in(env)["mfa_token"]
        assert [second_step(env, token, "nope").status_code for _ in range(5)] == [400] * 5
    env.run(reset_mfa.reset, ADA["email"])
    secret, _ = turn_mfa_on(env, sign_in(env)["access_token"])
    assert second_step(env, sign_in(env)["mfa_token"], app_code(env, secret)).status_code == 200


def test_after_a_reset_the_first_code_is_enough(env):
    turn_mfa_on(env, sign_in(env)["access_token"])
    env.run(reset_mfa.reset, ADA["email"])
    assert give(env, ADA, *ask(env, ADA)).json()["user"]["email"] == ADA["email"]
