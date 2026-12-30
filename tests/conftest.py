"""The whole app against in-memory stand-ins for MongoDB and Redis, with captured messages. Nothing reaches a real
database, inbox or phone.

With TEST_MONGO_URI and TEST_REDIS_URL set, as in CI, the same tests use real servers instead. That empties the Redis
database it is given, and creates and drops a MongoDB database with a random name. Never point it at real data."""
import asyncio
import os
from uuid import uuid4

from cryptography.fernet import Fernet

REAL_MONGO, REAL_REDIS = os.getenv("TEST_MONGO_URI"), os.getenv("TEST_REDIS_URL")
for name in [name for name in os.environ if name.startswith(("SMTP_", "WHATSAPP_"))]:
    del os.environ[name]  # a developer's own settings must not send anything
os.environ.update({
    "APP_NAME": "Example", "APP_ENV": "production", "APP_SUPPORT_EMAIL": "support@example.com",
    "APP_ORIGINS": "https://app.example.com", "APP_TRUSTED_IP_HEADER": "x-test-ip",
    "AUTH_JWT_SECRET": "j" * 48, "AUTH_HASH_SECRET": "h" * 48, "AUTH_ENCRYPTION_KEYS": Fernet.generate_key().decode(),
    "AUTH_IP_REQUESTS_PER_HOUR": "1000", "AUTH_REDIS_URL": REAL_REDIS or "redis://unused",
    "MONGO_URI": REAL_MONGO or "mongodb://unused", "MONGO_DATABASE": f"auth_test_{uuid4().hex[:12]}",
    "SMTP_HOST": "smtp.invalid", "SMTP_SENDER": "Example <no-reply@example.com>",
    "WHATSAPP_API_URL": "https://graph.invalid/v1/42", "WHATSAPP_ACCESS_TOKEN": "token",
})

from types import SimpleNamespace  # noqa: E402

import fakeredis  # noqa: E402
import mongomock  # noqa: E402
import pymongo  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from api.core.config import settings as settings_module  # noqa: E402

for group in (settings_module.AppSettings, settings_module.AuthSettings, settings_module.MongoSettings,
              settings_module.SmtpSettings, settings_module.SmtpFallbackSettings, settings_module.WhatsAppSettings):
    group.model_config["env_file"] = None  # tests never read a developer's .env

import api  # noqa: E402
from api.db import mongo  # noqa: E402
from api.services import delivery, mfa, sessions  # noqa: E402
from api.utils import redis_client  # noqa: E402

SITE = "https://api.example.com"


class _Cursor:
    def __init__(self, cursor):
        self._cursor = cursor

    def sort(self, *args):
        return _Cursor(self._cursor.sort(*args))

    async def to_list(self, length=None):
        return list(self._cursor)


class _Collection:
    """mongomock is synchronous; this gives its collections the awaitable methods of AsyncCollection, and its rule that
    a client is used only in the event loop that opened it."""
    loop = None

    def __init__(self, collection):
        self._collection = collection

    def find(self, *args, **kwargs):
        return _Cursor(self._collection.find(*args, **kwargs))

    async def create_indexes(self, indexes):
        for index in indexes:  # mongomock's own create_indexes drops partialFilterExpression
            options = dict(index.document)
            options.pop("expireAfterSeconds", None)  # MongoDB deletes expired records late; mongomock would at once
            self._collection.create_index(list(options.pop("key").items()), **options)

    def __getattr__(self, name):
        async def call(*args, **kwargs):
            assert asyncio.get_running_loop() is _Collection.loop, "the real driver refuses a second event loop"
            return getattr(self._collection, name)(*args, **kwargs)
        return call


class _Redis(fakeredis.FakeAsyncRedis):
    """Lets other requests run before every command, as a network does. Without it no test could see a race."""

    async def execute_command(self, *args, **kwargs):
        await asyncio.sleep(0)
        return await super().execute_command(*args, **kwargs)


@pytest.fixture
def stores(monkeypatch):
    """The database as the tests read it. The app gets the same one when it starts."""
    settings = api.get_settings()
    monkeypatch.setattr(redis_client, "_client", None)
    if REAL_MONGO and REAL_REDIS:
        with pymongo.MongoClient(REAL_MONGO, tz_aware=True) as client:
            yield client[settings.mongo.database]
            client.drop_database(settings.mongo.database)
        return
    database = mongomock.MongoClient(tz_aware=True)["test"]

    async def connect():
        _Collection.loop = asyncio.get_running_loop()
        await mongo.ensure_indexes()

    async def ping():
        pass

    monkeypatch.setattr(mongo, "_db", {name: _Collection(database[name])
                                       for name in ("users", "auth_sessions", "user_mfa")})
    monkeypatch.setattr(mongo, "connect", connect)
    monkeypatch.setattr(mongo, "ping", ping)
    monkeypatch.setattr(redis_client, "_client", _Redis(decode_responses=True))
    yield database


@pytest.fixture
def env(monkeypatch, stores):
    clock = SimpleNamespace(now=1_800_000_000)
    monkeypatch.setattr(mfa, "time", SimpleNamespace(time=lambda: clock.now))
    sessions._live.clear()
    sessions._checking.clear()
    sent, notices = [], []

    async def send_code(address, code):
        sent.append((address.value, code))

    def send_mail(mail):
        notices.append((mail["To"], mail.get_content()))

    monkeypatch.setattr(delivery, "send_code", send_code)
    monkeypatch.setattr(delivery, "_send_mail", send_mail)
    with TestClient(api.app, base_url=SITE) as client:
        run = lambda fn, *args: client.portal.call(fn, *args)  # noqa: E731
        run(redis_client.get_redis().flushdb)
        yield SimpleNamespace(client=client, redis=redis_client.get_redis(), db=stores, clock=clock, sent=sent,
                              notices=notices, run=run)
