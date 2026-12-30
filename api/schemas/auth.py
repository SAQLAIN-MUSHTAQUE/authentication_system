from typing import Annotated

from pydantic import BaseModel, EmailStr, Field, StringConstraints, model_validator

from api.db.documents import User

SixDigits = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[0-9]{6}$")]


class AddressRequest(BaseModel):
    """Exactly one of the two."""
    email: EmailStr | None = None
    phone_number: str | None = Field(None, max_length=32, description="With the country code: +1 201 555 0123")

    @model_validator(mode="after")
    def _one_address(self):
        if bool(self.email) == bool(self.phone_number):
            raise ValueError("Give an email or a phone number, not both.")
        if "=?" in (self.email or ""):  # mail programs decode it, so one inbox would have many addresses here
            raise ValueError("This email address can't be used.")
        return self


class VerifyRequest(AddressRequest):
    challenge_id: str = Field(max_length=100, description="From the answer that said the code was sent.")
    code: SixDigits


class CodeRequest(BaseModel):
    code: str = Field(max_length=40, description="A 6-digit authenticator code, or a backup code.")


class MfaLoginRequest(CodeRequest):
    mfa_token: str = Field(max_length=100)


class ProfileRequest(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, max_length=80)]


class UserAnswer(BaseModel):
    """What the browser may see of an account. Listed field by field, so a new database field never leaks."""
    id: str
    name: str
    email: str | None
    phone_number: str | None

    @classmethod
    def of(cls, user: User) -> "UserAnswer":
        return cls(**user.model_dump(include=set(cls.model_fields)))
