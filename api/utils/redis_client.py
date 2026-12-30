"""One shared Redis client. Redis holds only short-lived things: codes, counters and the MFA steps."""

from redis.asyncio import Redis
from redis.asyncio.retry import Retry
from redis.backoff import ExponentialBackoff
from redis.exceptions import ConnectionError, TimeoutError

from api.core.config.settings import get_settings

_client: Redis | None = None


def get_redis() -> Redis:
    global _client
    if _client is None:
        _client = Redis.from_url(
            get_settings().auth.redis_url.get_secret_value(), decode_responses=True, health_check_interval=30,
            socket_keepalive=True, socket_connect_timeout=5, socket_timeout=5,
            retry=Retry(ExponentialBackoff(), 2), retry_on_error=[ConnectionError, TimeoutError])
    return _client


async def close() -> None:
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None
