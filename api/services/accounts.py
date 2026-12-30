"""The account itself: its name, and deleting it."""
from loguru import logger

from api.db import store
from api.db.documents import User
from api.services import sessions


async def current(user_id: str) -> User:
    """The account of a signed-in person. 401 when it was deleted."""
    if user := await store.get_user(user_id):
        return user
    raise sessions.signed_out()


async def has_same_addresses(user: User) -> bool:
    """Whether the account still exists with the addresses it had when `user` was read."""
    now = await store.get_user(user.id)
    return now is not None and (now.email, now.phone_number) == (user.email, user.phone_number)


async def rename(user: User, name: str) -> User:
    await store.set_name(user.id, name)
    return user.model_copy(update={"name": name})


async def delete(user: User) -> None:
    """Delete your app's own data about this person here, before the account. The sessions go first: when the database
    fails halfway, the person can sign in and try again."""
    await sessions.end_all(user.id)
    await store.delete_user(user.id)
    logger.info("Account deleted: user {}", user.id)
