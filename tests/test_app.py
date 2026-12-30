"""The settings check at startup, the headers around every answer, and what reaches the logs."""
import os
import re
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from loguru import logger
from pydantic import ValidationError
from redis.exceptions import ConnectionError

import api
from api.core.config.settings import AppSettings, Settings
from api.db import store
from api.services import codes
from tests.conftest import REAL_MONGO
from tests.helpers import ADA, ask, give, sign_in, start

SITE = {"Origin": "https://app.example.com"}


@pytest.mark.parametrize("name, value", [
    ("AUTH_JWT_SECRET", "short"), ("AUTH_HASH_SECRET", ""), ("AUTH_HASH_SECRET", "j" * 48),
    ("AUTH_ENCRYPTION_KEYS", "not a key"), ("APP_ENV", "prod"), ("APP_ORIGINS", "*"), ("APP_ORIGINS", ""),
    ("APP_ORIGINS", "https://app.example.com/"), ("APP_ORIGINS", "app.example.com"), ("SMTP_SENDER", ""),
    ("WHATSAPP_API_URL", "http://graph.example.com"), ("WHATSAPP_ACCESS_TOKEN", ""), ("AUTH_REDIS_URL", ""),
    ("AUTH_REDIS_URL", "localhost:6379"), ("AUTH_REDIS_URL", "redis://"), ("AUTH_REDIS_URL", "redis://:a/b@host:6379"),
    ("APP_ORIGINS", "http://app.example.com"), ("APP_ENV", "local")])
def test_an_unsafe_or_missing_setting_stops_the_app(monkeypatch, name, value):
    Settings()
    monkeypatch.setenv(name, value)
    with pytest.raises(ValidationError):
        Settings()


def test_one_key_cannot_do_two_jobs(monkeypatch):
    monkeypatch.setenv("AUTH_JWT_SECRET", os.environ["AUTH_ENCRYPTION_KEYS"])
    with pytest.raises(ValidationError, match="must be different"):
        Settings()


@pytest.mark.parametrize("name, value", [
    ("AUTH_JWT_SECRET", "a-short-secret"), ("AUTH_ENCRYPTION_KEYS", f"{Fernet.generate_key().decode()},"),
    ("AUTH_REDIS_URL", "user:password@redis.example.com"), ("AUTH_REDIS_URL", "redis://:pass/word@redis.example.com")])
def test_a_refused_start_prints_no_secret(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValidationError) as refused:
        Settings()
    assert not any(part in str(refused.value) for part in (value[:12], "pass'", "input_value"))


def test_other_programs_variables_do_not_matter(monkeypatch):
    for name in ("APP", "AUTH", "MONGO", "SMTP"):
        monkeypatch.setenv(name, "not json")
    Settings()


def test_the_defaults_are_the_safe_ones(monkeypatch):
    monkeypatch.delenv("APP_ENV")
    assert not AppSettings().is_local
    for name in ("SMTP_HOST", "WHATSAPP_API_URL"):
        monkeypatch.delenv(name)
    with pytest.raises(ValidationError, match="nobody can receive a code"):
        Settings()
    monkeypatch.setenv("APP_ENV", "local")
    monkeypatch.setenv("APP_ORIGINS", "http://localhost:5173")
    assert Settings().app.is_local


def test_several_encryption_keys_are_accepted(monkeypatch):
    monkeypatch.setenv("AUTH_ENCRYPTION_KEYS", ", ".join(Fernet.generate_key().decode() for _ in range(2)))
    Settings()


def test_only_listed_sites_may_read_answers(env):
    allowed = lambda origin: env.client.get("/auth/me", headers={"Origin": origin}).headers.get(  # noqa: E731
        "access-control-allow-origin")
    assert allowed("https://app.example.com") == "https://app.example.com"
    assert allowed("https://evil.example.com") is None and allowed("null") is None


def test_every_answer_has_the_security_headers_and_docs_are_off(env):
    for path in ("/health", "/auth/me", "/nothing"):
        headers = env.client.get(path).headers
        assert headers["cache-control"] == "no-store" and headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY" and "max-age" in headers["strict-transport-security"]
    assert env.client.get("/health").json() == {"status": "healthy"}
    assert [env.client.get(path).status_code for path in ("/docs", "/redoc", "/openapi.json")] == [404] * 3


@pytest.mark.parametrize("error, status", [(ValueError, 500), (store.DatabaseError, 503)])
def test_errors_keep_their_cors_headers_and_leak_nothing(env, monkeypatch, error, status):
    challenge_id, code = ask(env, ADA)

    async def broken(address):
        raise error(f"duplicate key: {address.value}")

    monkeypatch.setattr(store, "find_user", broken)
    logged = []
    sink = logger.add(logged.append, diagnose=True, backtrace=True)
    try:
        answer = give(env, ADA, challenge_id, code, headers=SITE)
    finally:
        logger.remove(sink)
    assert answer.status_code == status and answer.headers["access-control-allow-origin"] == SITE["Origin"]
    log = "".join(logged)
    assert error.__name__ in log and "test_app.py" in log
    assert not any(secret in log + answer.text for secret in (ADA["email"], code, challenge_id))


def test_a_redis_outage_answers_503(env, monkeypatch):
    async def down(*args):
        raise ConnectionError("down")
    monkeypatch.setattr(codes, "count", down)
    assert start(env, ADA).status_code == 503


def test_the_app_prints_no_variable_values_in_tracebacks():
    handlers = logger._core.handlers.values()
    assert handlers and not any(h._exception_formatter._diagnose for h in handlers)


def test_json_without_a_content_type_is_refused(env):
    """A form or script on another site can send this without the browser asking first."""
    body = b'{"email": "ada@example.com"}'
    assert env.client.post("/auth/start", content=body).status_code == 422 and not env.sent


def test_a_malformed_request_is_answered_with_a_sentence_and_not_repeated(env):
    broken = b'{"email": "eve\\ud800@example.com"}'  # half of a character: it can't be written back as UTF-8
    answer = env.client.post("/auth/start", content=broken, headers={"Content-Type": "application/json"})
    assert answer.status_code == 422 and answer.json() == {"detail": "Please check what you typed: email."}
    for body in ("{}", '["email"]', "{"):  # nothing to name
        answer = env.client.post("/auth/start", content=body, headers={"Content-Type": "application/json"})
        assert answer.status_code == 422 and answer.json() == {"detail": "Please check what you typed."}


@pytest.mark.skipif(not REAL_MONGO, reason="only a real MongoDB chooses indexes")
def test_finding_a_person_uses_the_index(env):
    sign_in(env)
    assert "IXSCAN" in str(env.db.users.find(ADA).explain()["queryPlanner"]["winningPlan"])


def test_every_setting_is_documented():
    """In .env.example and in the README, and neither names one that doesn't exist."""
    groups = [field.default_factory for field in Settings.model_fields.values()]
    settings = {group.model_config["env_prefix"] + name.upper() for group in groups for name in group.model_fields}
    settings.discard("SMTP_FALLBACK_SENDER")  # the first provider's sender is used for both
    root = Path(__file__).parent.parent
    example = set(re.findall(r"^(?:# )?([A-Z]+_[A-Z_]+)=", (root / ".env.example").read_text(), re.M))
    readme = (root / "README.md").read_text().split("## Settings")[1].split("## API")[0]
    assert example == settings
    assert set(re.findall(r"`((?:APP|AUTH|MONGO|SMTP|WHATSAPP)_[A-Z_]+)`", readme)) == settings


def test_every_route_of_this_project_is_documented():
    root = Path(__file__).parent.parent
    documented = set(re.findall(r"`((?:GET|POST|PATCH|DELETE) /[^`]*)`", (root / "README.md").read_text()))
    schema = api.app.openapi()["paths"]
    assert documented == {f"{method.upper()} {path}" for path, methods in schema.items() for method in methods
                          if path.startswith(("/auth", "/health"))}
