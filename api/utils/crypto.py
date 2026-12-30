import hashlib
import hmac

from cryptography.fernet import Fernet, MultiFernet

from api.core.config.settings import get_settings


def sha256(value: str) -> str:
    """For long random secrets only. Codes, addresses and IPs can be guessed: use keyed_hash for those."""
    return hashlib.sha256(value.encode()).hexdigest()


def keyed_hash(purpose: str, value: str) -> str:
    """An HMAC, so a stolen copy of a store can't be turned back by trying every value. `purpose` keeps uses apart."""
    key = get_settings().auth.hash_secret.get_secret_value().encode()
    return hmac.new(key, f"{purpose}:{value}".encode(), hashlib.sha256).hexdigest()


def _fernet() -> MultiFernet:
    """Encrypts with the first key and decrypts with any of them."""
    keys = get_settings().auth.encryption_keys.get_secret_value().split(",")
    return MultiFernet([Fernet(key.strip()) for key in keys])


def encrypt(text: str) -> str:
    return _fernet().encrypt(text.encode()).decode()


def decrypt(token: str) -> str:
    """Raises InvalidToken on a wrong key or a changed value."""
    return _fernet().decrypt(token.encode()).decode()
