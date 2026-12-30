"""The steps a person takes, through the real routes."""
from api.services import mfa

ADA, BO, PHONE = {"email": "ada@example.com"}, {"email": "bo@example.com"}, {"phone_number": "+14155550123"}


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def skip_wait(env):
    if waits := env.run(env.redis.keys, "auth:wait:*"):
        env.run(env.redis.delete, *waits)


def start(env, address, path="/auth/start", **kwargs):
    """Asks for a code and returns the answer, without the 60-second wait."""
    skip_wait(env)
    return env.client.post(path, json=address, **kwargs)


def ask(env, address, path="/auth/start", **kwargs):
    """(challenge id, code) of a code that was sent."""
    answer = start(env, address, path, **kwargs)
    assert answer.status_code == 200, answer.text
    return answer.json()["challenge_id"], env.sent[-1][1]


def give(env, address, challenge_id, code, path="/auth/verify", **kwargs):
    return env.client.post(path, json={**address, "challenge_id": challenge_id, "code": code}, **kwargs)


def sign_in(env, address=ADA):
    """A new session. With MFA on, the answer to the first step."""
    env.client.cookies.clear()
    done = give(env, address, *ask(env, address))
    assert done.status_code == 200, done.text
    return done.json()


def wrong(code, by=1):
    return f"{(int(code) + by) % 10**6:06d}"


def app_code(env, secret):
    """The next code the authenticator app shows: one not used yet."""
    env.clock.now += mfa.STEP_SECONDS
    return mfa.totp(secret, env.clock.now // mfa.STEP_SECONDS)


def turn_mfa_on(env, token):
    secret = env.client.post("/auth/mfa/setup", headers=bearer(token)).json()["secret"]
    done = env.client.post("/auth/mfa/setup/confirm", headers=bearer(token), json={"code": app_code(env, secret)})
    assert done.status_code == 200, done.text
    return secret, done.json()["backup_codes"]


def end_elsewhere(env, token):
    """Another server process ended this session: the record is gone, and this process still remembers it."""
    assert env.client.get("/auth/sessions", headers=bearer(token)).status_code == 200
    env.db.auth_sessions.delete_many({})


def forget_passes(env):
    """As if 15 minutes went by since the last sign-in or MFA code."""
    if passes := env.run(env.redis.keys, "auth:pass:*"):
        env.run(env.redis.delete, *passes)
