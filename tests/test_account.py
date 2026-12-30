import pytest

from api.db import store
from api.db.documents import Address
from tests.helpers import ADA, BO, PHONE, ask, bearer, give, sign_in


def add(env, token, address):
    challenge_id, code = ask(env, address, "/auth/address/start", headers=bearer(token))
    return give(env, address, challenge_id, code, "/auth/address/verify", headers=bearer(token))


def test_a_second_address_signs_in_to_the_same_account(env):
    ada = sign_in(env)
    done = add(env, ada["access_token"], PHONE)
    assert done.status_code == 200 and done.json() == {**ada["user"], **PHONE}
    assert sign_in(env, PHONE)["user"]["id"] == ada["user"]["id"]
    assert "WhatsApp number" in env.notices[-1][1]


def test_replacing_the_email_tells_the_old_one_and_frees_it(env):
    ada = sign_in(env)
    assert add(env, ada["access_token"], {"email": "new@example.com"}).status_code == 200
    assert env.notices[-1][0] == ADA["email"]
    assert sign_in(env, {"email": "new@example.com"})["user"]["id"] == ada["user"]["id"]
    assert sign_in(env)["new_account"]


def test_replacing_an_address_signs_out_the_other_sessions_and_adding_one_does_not(env):
    """Somebody who got in through the old inbox must not stay for the rest of the 30 days."""
    other, here = sign_in(env)["access_token"], sign_in(env)["access_token"]
    status = lambda token: env.client.get("/auth/me", headers=bearer(token)).status_code  # noqa: E731
    assert add(env, here, PHONE).status_code == 200 and [status(other), status(here)] == [200, 200]
    assert add(env, here, {"email": "new@example.com"}).status_code == 200
    assert [status(other), status(here)] == [401, 200]


@pytest.mark.parametrize("change", [{"$set": {"email": "new@example.com"}}, None])
def test_a_sign_in_that_crosses_a_change_or_a_deletion_opens_nothing(env, monkeypatch, change):
    """The code was right for the old address, and the sign-out of the other sessions came before this one existed."""
    sign_in(env)
    env.db.auth_sessions.delete_many({})
    env.client.cookies.clear()
    challenge_id, code = ask(env, ADA)
    add_session = store.add_session

    async def crossed(session):
        env.db.users.update_one({}, change) if change else env.db.users.delete_many({})
        await add_session(session)

    monkeypatch.setattr(store, "add_session", crossed)
    assert give(env, ADA, challenge_id, code).status_code == 401
    assert not env.client.cookies and env.db.auth_sessions.count_documents({}) == 0


def test_an_address_of_another_account_is_refused_only_after_it_is_proven(env):
    sign_in(env, BO)
    token = sign_in(env)["access_token"]
    challenge_id, code = ask(env, BO, "/auth/address/start", headers=bearer(token))  # nothing given away yet
    done = give(env, BO, challenge_id, code, "/auth/address/verify", headers=bearer(token))
    assert done.status_code == 409


def test_a_code_to_add_an_address_works_only_for_the_person_who_asked(env):
    ada, bo = sign_in(env)["access_token"], sign_in(env, BO)["access_token"]
    challenge_id, code = ask(env, PHONE, "/auth/address/start", headers=bearer(ada))
    assert give(env, PHONE, challenge_id, code, "/auth/address/verify", headers=bearer(bo)).status_code == 400
    assert give(env, PHONE, challenge_id, code).status_code == 400  # nor does it sign anybody in


def test_the_database_itself_refuses_one_address_on_two_accounts(env):
    """Two requests can both pass a check in the code before either one writes."""
    ada = env.run(store.create_user, Address("email", ADA["email"]))
    env.run(store.create_user, Address("phone_number", PHONE["phone_number"]))
    with pytest.raises(store.AddressTaken):
        env.run(store.create_user, Address("email", ADA["email"]))
    with pytest.raises(store.AddressTaken):
        env.run(store.set_address, ada.id, Address("phone_number", PHONE["phone_number"]))


def test_a_sign_in_that_finishes_twice_at_once_gives_one_account(env, monkeypatch):
    challenge_id, code = ask(env, ADA)
    first = env.run(store.create_user, Address("email", ADA["email"]))
    find, asked = store.find_user, []

    async def too_early(address):
        asked.append(address)
        return await find(address) if len(asked) > 1 else None

    monkeypatch.setattr(store, "find_user", too_early)
    done = give(env, ADA, challenge_id, code).json()
    assert done["user"]["id"] == first.id and not done["new_account"]


def test_only_the_name_changes_through_the_profile(env):
    ada = sign_in(env)
    send = lambda body: env.client.patch("/auth/me", headers=bearer(ada["access_token"]), json=body)  # noqa: E731
    assert send({"name": "  Ada <b> ", "email": "eve@example.com"}).json() == {**ada["user"], "name": "Ada <b>"}
    assert send({"name": "x" * 81}).status_code == 422
    assert env.client.get("/auth/me", headers=bearer(ada["access_token"])).json()["email"] == ADA["email"]


def test_a_deletion_that_fails_halfway_can_be_repeated(env, monkeypatch):
    token, delete = sign_in(env)["access_token"], store.delete_user

    async def down(user_id):
        raise store.DatabaseError("down")

    monkeypatch.setattr(store, "delete_user", down)
    assert env.client.delete("/auth/me", headers=bearer(token)).status_code == 503
    assert env.db.auth_sessions.count_documents({}) == 0  # nobody stays signed in to a half-deleted account
    monkeypatch.setattr(store, "delete_user", delete)
    token = sign_in(env)["access_token"]
    assert env.client.delete("/auth/me", headers=bearer(token)).status_code == 200
    assert env.db.users.count_documents({}) == 0


def test_deleting_the_account_removes_everything_and_frees_the_address(env):
    first, second = sign_in(env), sign_in(env)
    assert env.client.delete("/auth/me", headers=bearer(second["access_token"])).status_code == 200
    assert not env.client.cookies
    for token in (first["access_token"], second["access_token"]):
        assert env.client.get("/auth/me", headers=bearer(token)).status_code == 401
    assert not any(env.db[name].count_documents({}) for name in ("users", "auth_sessions", "user_mfa"))
    assert sign_in(env)["user"]["id"] != first["user"]["id"]
