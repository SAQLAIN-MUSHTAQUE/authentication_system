"""Every setting, read from the environment or a .env file. The app doesn't start when one is missing or unsafe."""
import re
from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _env(prefix: str) -> SettingsConfigDict:
    # hide_input_in_errors: without it, pydantic prints a mistyped key in the error that stops the app.
    return SettingsConfigDict(env_prefix=prefix, env_file=".env", extra="ignore", hide_input_in_errors=True)


class AppSettings(BaseSettings):
    model_config = _env("APP_")
    name: str = "Example"  # shown in emails and in the authenticator app
    env: Literal["local", "staging", "production"] = "production"  # "local" allows http cookies and printed codes
    support_email: EmailStr
    origins: str  # the sites that may call the API, comma-separated: https://app.example.com
    trusted_ip_header: str | None = None  # the header your own proxy always overwrites, such as x-real-ip

    @field_validator("origins")
    @classmethod
    def _exact_origins(cls, value: str) -> str:
        origins = [origin.strip() for origin in value.split(",") if origin.strip()]
        if not origins or not all(re.fullmatch(r"https?://[^/*\s]+", origin) for origin in origins):
            raise ValueError("List exact origins such as https://app.example.com, without * and without a path")
        return ",".join(origins)

    @model_validator(mode="after")
    def _https_unless_local(self):
        """Both ways: "local" prints codes and drops Secure from the cookies, so a public https site must not use it."""
        scheme = "http://" if self.is_local else "https://"
        if not all(origin.startswith(scheme) for origin in self.allowed_origins):
            raise ValueError(f"With APP_ENV={self.env}, every address in APP_ORIGINS must start with {scheme}")
        return self

    @property
    def is_local(self) -> bool:
        return self.env == "local"

    @property
    def allowed_origins(self) -> list[str]:
        return self.origins.split(",")


class AuthSettings(BaseSettings):
    model_config = _env("AUTH_")
    jwt_secret: SecretStr = Field(min_length=32)  # signs access tokens
    hash_secret: SecretStr = Field(min_length=32)  # keys the hashes of codes, and derives refresh tokens
    encryption_keys: SecretStr  # Fernet keys for the authenticator secrets, comma-separated, newest first
    redis_url: SecretStr
    session_days: int = Field(30, ge=1, le=365)  # from signing in; using the app doesn't extend it
    session_cache_seconds: int = Field(30, ge=0, le=300)  # 0 checks the database on every request
    ip_requests_per_hour: int = Field(30, ge=1)

    @field_validator("encryption_keys")
    @classmethod
    def _are_fernet_keys(cls, value: SecretStr) -> SecretStr:
        for key in value.get_secret_value().split(","):
            Fernet(key.strip())  # raises ValueError when it isn't one
        return value

    @field_validator("redis_url")
    @classmethod
    def _is_a_redis_url(cls, value: SecretStr) -> SecretStr:
        try:
            url = urlsplit(value.get_secret_value())
            usable = url.scheme in ("redis", "rediss") and url.hostname and url.port != 0
        except ValueError:  # its message can hold a piece of the password
            usable = False
        if not usable:
            raise ValueError("Must be redis:// or rediss://, with a host. In a password, write / # ? as %2F %23 %3F")
        return value

    @model_validator(mode="after")
    def _different_secrets(self):
        keys = [self.jwt_secret.get_secret_value(), self.hash_secret.get_secret_value(),
                *(key.strip() for key in self.encryption_keys.get_secret_value().split(","))]
        if len(set(keys)) < len(keys):
            raise ValueError("AUTH_JWT_SECRET, AUTH_HASH_SECRET and each of AUTH_ENCRYPTION_KEYS must be different")
        return self


class MongoSettings(BaseSettings):
    model_config = _env("MONGO_")
    uri: SecretStr
    database: str


class SmtpSettings(BaseSettings):
    model_config = _env("SMTP_")
    host: str = ""  # empty: email is off
    port: int = 587  # 587 is STARTTLS, 465 is TLS from the start
    username: str = ""
    password: SecretStr = SecretStr("")
    sender: str = ""  # Example <no-reply@example.com>


class SmtpFallbackSettings(SmtpSettings):
    """A second provider for when the first one refuses or is down. It sends as SMTP_SENDER too."""
    model_config = _env("SMTP_FALLBACK_")


class WhatsAppSettings(BaseSettings):
    model_config = _env("WHATSAPP_")
    api_url: str = ""  # https://graph.facebook.com/<version>/<phone number id>; empty: WhatsApp is off
    access_token: SecretStr = SecretStr("")
    code_template: str = "sign_in_code"  # an approved template of the Authentication category
    template_language: str = "en"
    max_per_hour: int = Field(500, ge=1)  # for the whole app: every message costs money


class Settings(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)
    app: AppSettings = Field(default_factory=AppSettings)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    mongo: MongoSettings = Field(default_factory=MongoSettings)
    smtp: SmtpSettings = Field(default_factory=SmtpSettings)
    smtp_fallback: SmtpFallbackSettings = Field(default_factory=SmtpFallbackSettings)
    whatsapp: WhatsAppSettings = Field(default_factory=WhatsAppSettings)

    @model_validator(mode="after")
    def _can_deliver(self):
        if self.smtp.host and not self.smtp.sender:
            raise ValueError("SMTP_SENDER is required when SMTP_HOST is set")
        if self.whatsapp.api_url and not self.whatsapp.api_url.startswith("https://"):
            raise ValueError("WHATSAPP_API_URL must start with https://")
        if self.whatsapp.api_url and not self.whatsapp.access_token.get_secret_value():
            raise ValueError("WHATSAPP_ACCESS_TOKEN is required when WHATSAPP_API_URL is set")
        if not self.app.is_local and not self.smtp.host and not self.whatsapp.api_url:
            raise ValueError("Set SMTP_HOST or WHATSAPP_API_URL: without one of them nobody can receive a code")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
