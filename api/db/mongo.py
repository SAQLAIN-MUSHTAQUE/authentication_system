"""The MongoDB connection, one accessor per collection, and the indexes."""

from pymongo import ASCENDING, AsyncMongoClient, IndexModel
from pymongo.asynchronous.collection import AsyncCollection
from pymongo.asynchronous.database import AsyncDatabase

from api.core.config.settings import get_settings

_client: AsyncMongoClient | None = None
_db: AsyncDatabase | None = None


async def connect() -> None:
    global _client, _db
    settings = get_settings().mongo
    _client = AsyncMongoClient(settings.uri.get_secret_value(), tz_aware=True,
                               serverSelectionTimeoutMS=5000)  # the default holds a request for 30 seconds
    _db = _client[settings.database]
    await ping()
    await ensure_indexes()


async def close() -> None:
    if _client is not None:
        await _client.close()


async def ping() -> None:
    await _db.command("ping")


def users() -> AsyncCollection:
    return _db["users"]


def sessions() -> AsyncCollection:
    return _db["auth_sessions"]


def mfa() -> AsyncCollection:
    return _db["user_mfa"]


async def ensure_indexes() -> None:
    """The unique ones are part of the security: two requests at once can't put one address on two accounts. Their
    filter skips people without that address. {"$type": "string"} would too, but MongoDB then never uses the index to
    find somebody."""
    await users().create_indexes([
        IndexModel([(field, ASCENDING)], name=f"one_account_per_{field}", unique=True,
                   partialFilterExpression={field: {"$gt": ""}})
        for field in ("email", "phone_number")])
    await sessions().create_indexes([
        IndexModel([("user_id", ASCENDING)], name="by_user"),
        IndexModel([("expires_at", ASCENDING)], name="delete_when_expired", expireAfterSeconds=0)])
