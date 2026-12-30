import asyncio
from types import SimpleNamespace

import pytest

from api.core.config.settings import get_settings
from api.db.documents import Address
from api.middleware.auth import client_ip
from api.services import codes, delivery
from api.utils.crypto import sha256
from tests.helpers import ADA, BO, PHONE, ask, bearer, give, sign_in, start, wrong

ADA_ADDRESS = Address("email", ADA["email"])


@pytest.mark.parametrize("address, same", [(ADA, {"email": "ADA@Example.com"}),
                                           (PHONE, {"phone_number": "+1 (415) 555-0123"})])
def test_the_first_code_creates_the_account_and_the_next_one_signs_in(env, address, same):
    first = sign_in(env, address)
    assert first["new_account"] and first["expires_in"] == 3600
    assert first["user"].items() >= address.items()
    again = sign_in(env, same)
    assert not again["new_account"] and again["user"]["id"] == first["user"]["id"]
    assert env.db.users.count_documents({}) == 1


def test_the_answer_never_says_whether_an_account_exists(env):
    sign_in(env)
    known, unknown = start(env, ADA), start(env, BO)
    assert known.status_code == unknown.status_code == 200
    assert {**known.json(), "challenge_id": ""} == {**unknown.json(), "challenge_id": ""}
    assert [to for to, _ in env.sent[-2:]] == [ADA["email"], BO["email"]]  # both get a code
    assert env.db.users.count_documents({}) == 1  # and no account exists before the code comes back


def test_a_code_works_once(env):
    challenge_id, code = ask(env, ADA)
    assert give(env, ADA, challenge_id, code).status_code == 200
    assert give(env, ADA, challenge_id, code).status_code == 400


def test_a_code_works_only_for_the_request_that_asked_for_it(env):
    _, seen = ask(env, ADA)
    other, _ = ask(env, ADA)  # an attacker's own request for the same address
    assert give(env, ADA, other, seen).status_code == 400
    assert give(env, ADA, "made-up", seen).status_code == 400


def test_a_code_works_only_for_its_own_address_and_purpose(env):
    token = sign_in(env)["access_token"]
    challenge_id, code = ask(env, BO)
    assert give(env, ADA, challenge_id, code).status_code == 400
    add = give(env, BO, challenge_id, code, "/auth/address/verify", headers=bearer(token))
    assert add.status_code == 400  # a sign-in code can't add an address
    assert give(env, BO, challenge_id, code).status_code == 200


def test_five_wrong_tries_end_a_code(env):
    challenge_id, code = ask(env, ADA)
    answers = [give(env, ADA, challenge_id, wrong(code, n)) for n in range(1, 6)]
    assert [answer.status_code for answer in answers] == [400] * 5
    assert "4 tries left" in answers[0].json()["detail"] and "1 try left" in answers[3].json()["detail"]
    assert give(env, ADA, challenge_id, code).status_code == 400


def test_ten_wrong_codes_lock_an_address_for_a_day_and_a_right_one_resets_the_count(env):
    for _ in range(2):
        challenge_id, code = ask(env, ADA)
        for n in range(1, 5):
            give(env, ADA, challenge_id, wrong(code, n))
        if not env.db.users.count_documents({}):
            assert give(env, ADA, challenge_id, code).status_code == 200  # eight wrong in all, but not in a row
    challenge_id, code = ask(env, ADA)
    for n in range(1, 6):
        give(env, ADA, challenge_id, wrong(code, n))
    challenge_id, code = ask(env, ADA)
    assert give(env, ADA, challenge_id, wrong(code)).status_code == 400  # the tenth
    assert give(env, ADA, challenge_id, code).status_code == 429
    assert start(env, ADA).status_code == 429
    assert start(env, BO).status_code == 200
    key = env.run(env.redis.keys, "auth:guesses:*")[0]
    assert 0 < env.run(env.redis.ttl, key) <= codes.DAY


def test_guesses_sent_at_the_same_moment_are_all_counted(env):
    challenge_id, code = ask(env, ADA)

    async def attack():
        guesses = [codes.check_code("signin", ADA_ADDRESS, challenge_id, wrong(code, n)) for n in range(1, 40)]
        return await asyncio.gather(*guesses, return_exceptions=True)

    compared = [e for e in env.run(attack) if "isn't right" in str(e.detail)]
    assert len(compared) <= codes.CODE_TRIES


def test_a_right_code_sent_twice_at_the_same_moment_works_once(env):
    challenge_id, code = ask(env, ADA)

    async def twice():
        tries = [codes.check_code("signin", ADA_ADDRESS, challenge_id, code) for _ in range(2)]
        return await asyncio.gather(*tries, return_exceptions=True)

    assert sorted(result is None for result in env.run(twice)) == [False, True]


def test_a_stranger_without_the_challenge_cannot_use_up_guesses(env):
    challenge_id, code = ask(env, ADA)
    for _ in range(codes.GUESSES_PER_DAY + 1):
        assert give(env, ADA, "made-up", "000000").status_code == 400
    mine, _ = ask(env, BO)
    for _ in range(codes.GUESSES_PER_DAY + 1):  # a real challenge, but of another address
        assert give(env, ADA, mine, "000000").status_code == 400
    assert give(env, ADA, challenge_id, code).status_code == 200


def test_resend_wait_and_hourly_limit(env):
    assert start(env, ADA).status_code == 200
    again = env.client.post("/auth/start", json=ADA)
    assert again.status_code == 429 and "seconds" in again.json()["detail"]
    assert [start(env, ADA).status_code for _ in range(5)] == [200] * 4 + [429]


@pytest.mark.parametrize("ips", [["203.0.113.9"] * 4, [f"2001:db8:1:2::{n}" for n in range(1, 5)]])
def test_requests_are_limited_per_network(env, monkeypatch, ips):
    """An IPv6 user owns a whole /64, so changing address inside it must not help."""
    monkeypatch.setattr(get_settings().auth, "ip_requests_per_hour", 3)
    answers = [start(env, {"email": f"x{n}@example.com"}, headers={"x-test-ip": ip}).status_code
               for n, ip in enumerate(ips)]
    assert answers == [200, 200, 200, 429]
    assert start(env, ADA, headers={"x-test-ip": "2001:db8:1:3::1"}).status_code == 200


def test_a_missing_or_invented_ip_header_does_not_remove_the_limit(env, monkeypatch):
    monkeypatch.setattr(get_settings().auth, "ip_requests_per_hour", 2)
    headers = [{}, {"x-forwarded-for": "198.51.100.1"}, {"x-forwarded-for": "198.51.100.2"}, {"x-test-ip": "junk"}]
    answers = [start(env, {"email": f"x{n}@example.com"}, headers=h).status_code for n, h in enumerate(headers)]
    assert answers == [200, 200, 429, 429]


@pytest.mark.parametrize("header, socket, counted", [
    (None, "198.51.100.7", "198.51.100.7"), ("203.0.113.9", "198.51.100.7", "203.0.113.9"),
    ("::ffff:203.0.113.9", None, "203.0.113.9"), ("2001:db8:1:2::9", None, "2001:db8:1:2::/64"),
    (None, None, "unknown")])
def test_the_address_that_is_counted(header, socket, counted):
    request = SimpleNamespace(headers={"x-test-ip": header} if header else {},
                              client=SimpleNamespace(host=socket) if socket else None)
    assert client_ip(request) == counted


def test_a_failed_send_lets_the_person_ask_again_at_once(env, monkeypatch):
    async def refused(address, code):
        raise RuntimeError("refused")
    monkeypatch.setattr(delivery, "send_code", refused)
    tries = codes.CODES_PER_HOUR + 1  # and an outage doesn't use up the codes of this hour
    assert [env.client.post("/auth/start", json=ADA).status_code for _ in range(tries)] == [503] * tries
    assert not env.run(env.redis.keys, "auth:code:*")


def test_whatsapp_stops_at_the_hourly_budget_and_email_goes_on(env, monkeypatch):
    monkeypatch.setattr(get_settings().whatsapp, "max_per_hour", 1)
    assert start(env, PHONE).status_code == 200
    assert start(env, {"phone_number": "+14155550199"}).status_code == 503
    assert start(env, ADA).status_code == 200


def test_every_counter_has_an_end(env):
    """A counter without an expiry would lock somebody out for good."""
    challenge_id, code = ask(env, PHONE)
    give(env, PHONE, challenge_id, wrong(code))
    env.run(env.redis.persist, env.run(env.redis.keys, "auth:sends:*")[0])
    ask(env, PHONE)
    for key in env.run(env.redis.keys, "*"):
        assert env.run(env.redis.ttl, key) > 0, key


def test_redis_holds_no_code_address_or_token(env):
    challenge_id, code = ask(env, ADA)
    keys = env.run(env.redis.keys, "*")
    held = " ".join(keys + [env.run(env.redis.get, key) for key in keys])
    assert ADA["email"] not in held and sha256(ADA["email"]) not in held and challenge_id not in held
    key = next(key for key in keys if key.startswith("auth:code:"))
    # An unkeyed hash of a 6-digit code can be reversed by trying all million of them.
    assert env.run(env.redis.get, key) not in (code, sha256(code), sha256(f"{key}:{code}"))


@pytest.mark.parametrize("body", [{}, {**ADA, **PHONE}, {"email": "not an email"},
                                  {"email": "ada@example.com\r\nBcc: eve@example.com"},
                                  {"email": "=?utf-8?q?=61da?=@example.com"}])  # mail programs read it as ada@
def test_malformed_addresses_send_nothing(env, body):
    assert start(env, body).status_code == 422 and not env.sent


@pytest.mark.parametrize("number", ["4155550123", "+1", "hello", "+1415555012345678"])
def test_a_number_needs_its_country_code_and_must_exist(env, number):
    assert start(env, {"phone_number": number}).status_code == 400 and not env.sent


def test_a_malformed_code_costs_no_try(env):
    challenge_id, code = ask(env, ADA)
    assert [give(env, ADA, challenge_id, bad).status_code for bad in ("", "12345", "abcdef", "1234567")] == [422] * 4
    assert not env.run(env.redis.keys, "auth:guesses:*")
    assert give(env, ADA, challenge_id, f" {code} ").status_code == 200
