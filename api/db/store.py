"""Every database operation. To use another database, rewrite this file and mongo.py.

The functions marked ATOMIC must stay one conditional write: reading first and writing after lets two requests that
arrive together both succeed."""
from datetime import datetime
from uuid import uuid4

from pymongo.errors import DuplicateKeyError, PyMongoError

from api.db import mongo
from api.db.documents import Address, AuthSession, User, UserMfa, utc_now

DatabaseError = PyMongoError  # what the driver raises when the database is slow or down


class AddressTaken(Exception):
    """Another account already has this address."""


# ── Users ────────────────────────────────────────────────────────────────────

async def _user(query: dict) -> User | None:
    found = await mongo.users().find_one(query)
    return User(**found) if found else None


async def get_user(user_id: str) -> User | None:
    return await _user({"_id": user_id})


async def find_user(address: Address) -> User | None:
    return await _user({address.field: address.value})


async def create_user(address: Address) -> User:
    """A new account for an address that was just proven. ATOMIC (unique index)."""
    user = User(id=uuid4().hex, **{address.field: address.value})
    try:
        await mongo.users().insert_one(user.to_mongo())
    except DuplicateKeyError:
        raise AddressTaken from None
    return user


async def set_address(user_id: str, address: Address) -> None:
    """ATOMIC (unique index)."""
    try:
        await mongo.users().update_one({"_id": user_id}, {"$set": {address.field: address.value}})
    except DuplicateKeyError:
        raise AddressTaken from None


async def set_name(user_id: str, name: str) -> None:
    await mongo.users().update_one({"_id": user_id}, {"$set": {"name": name}})


async def delete_user(user_id: str) -> None:
    """The user goes before the MFA record, so a crash in between can't leave an account without its MFA."""
    await mongo.users().delete_one({"_id": user_id})
    await delete_mfa(user_id)


# ── Sessions ─────────────────────────────────────────────────────────────────

async def add_session(session: AuthSession) -> None:
    await mongo.sessions().insert_one(session.to_mongo())


async def live_session(session_id: str) -> AuthSession | None:
    """Checks the date itself: MongoDB deletes expired records about once a minute, not at once."""
    found = await mongo.sessions().find_one({"_id": session_id, "expires_at": {"$gt": utc_now()}})
    return AuthSession(**found) if found else None


async def rotate_refresh(session_id: str, presented: str, following: str, now: datetime) -> None:
    """Swap the refresh hash only if it is still `presented`: of two tabs racing here, one writes. ATOMIC."""
    await mongo.sessions().update_one(
        {"_id": session_id, "refresh_hash": presented},
        {"$set": {"refresh_hash": following, "prev_refresh_hash": presented, "rotated_at": now, "last_seen_at": now}})


async def list_sessions(user_id: str) -> list[AuthSession]:
    cursor = mongo.sessions().find({"user_id": user_id, "expires_at": {"$gt": utc_now()}}).sort("last_seen_at", -1)
    return [AuthSession(**found) for found in await cursor.to_list(length=None)]


async def delete_session(user_id: str, session_id: str) -> bool:
    """Only this user's own session. False when there is none."""
    return (await mongo.sessions().delete_one({"_id": session_id, "user_id": user_id})).deleted_count == 1


async def delete_sessions(user_id: str, keep: str | None = None) -> int:
    """Every session of this user but `keep`. Returns how many ended."""
    return (await mongo.sessions().delete_many({"user_id": user_id, "_id": {"$ne": keep}})).deleted_count


# ── MFA ──────────────────────────────────────────────────────────────────────

async def get_mfa(user_id: str) -> UserMfa | None:
    found = await mongo.mfa().find_one({"_id": user_id})
    return UserMfa(**found) if found else None


async def add_mfa(record: UserMfa) -> bool:
    """False when MFA is already on. ATOMIC (the id is the user's)."""
    try:
        await mongo.mfa().insert_one(record.to_mongo())
    except DuplicateKeyError:
        return False
    return True


async def use_step(user_id: str, step: int, secret: str) -> bool:
    """Spend an authenticator code: True once per 30-second step, and never for an older one. `secret` is the same one,
    encrypted again. ATOMIC."""
    done = await mongo.mfa().update_one({"_id": user_id, "last_step": {"$lt": step}},
                                        {"$set": {"last_step": step, "secret": secret}})
    return done.modified_count == 1


async def use_backup_code(user_id: str, code_hash: str) -> bool:
    """Spend a backup code: True once. ATOMIC."""
    done = await mongo.mfa().update_one({"_id": user_id, "backup_codes": code_hash},
                                        {"$pull": {"backup_codes": code_hash}})
    return done.modified_count == 1


async def set_backup_codes(user_id: str, hashes: list[str]) -> None:
    await mongo.mfa().update_one({"_id": user_id}, {"$set": {"backup_codes": hashes}})


async def delete_mfa(user_id: str) -> None:
    await mongo.mfa().delete_one({"_id": user_id})
