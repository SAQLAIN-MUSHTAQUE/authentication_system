from datetime import UTC, datetime
from typing import Literal, NamedTuple

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    return datetime.now(UTC)


class Address(NamedTuple):
    """Where a code is sent, in its one stored form. `field` is also the name of the User field that holds it."""
    field: Literal["email", "phone_number"]
    value: str  # lower-case email, or E.164 number such as +14155550123


class _Document(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")
    id: str = Field(alias="_id")

    def to_mongo(self) -> dict:
        return self.model_dump(by_alias=True, exclude_none=True)


class User(_Document):
    """An address is stored only after its owner entered a code sent to it. Never save an unproven one here."""
    name: str = ""
    email: str | None = None
    phone_number: str | None = None
    created_at: datetime = Field(default_factory=utc_now)


class AuthSession(_Document):
    """A signed-in browser. `id` is the hash of its cookie, so this record can't be used to sign in."""
    user_id: str
    label: str  # "Chrome on Windows"
    refresh_hash: str  # the current refresh token, and the one before it
    prev_refresh_hash: str | None = None
    rotated_at: datetime | None = None
    created_at: datetime = Field(default_factory=utc_now)
    last_seen_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime  # never moves


class UserMfa(_Document):
    """MFA is on when this record exists. `id` is the user's id."""
    secret: str  # encrypted
    last_step: int  # the newest 30-second step used, so a code works once
    backup_codes: list[str]  # keyed hashes of the unused ones
