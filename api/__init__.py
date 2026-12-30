import sys
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from loguru import logger
from redis.exceptions import RedisError

from api.core.config.settings import get_settings
from api.db import mongo, store
from api.routes.auth import auth_router
from api.routes.mfa import mfa_router
from api.utils import redis_client

# diagnose=True, loguru's default, prints the values of variables in tracebacks: codes, tokens and addresses.
logger.configure(handlers=[{"sink": sys.stderr, "diagnose": False, "backtrace": False}])


@asynccontextmanager
async def lifespan(app: FastAPI):
    await mongo.connect()
    yield
    await redis_client.close()
    await mongo.close()


def _failed(request: Request, exc: Exception, is_local: bool) -> JSONResponse:
    """Outside local development only the place and type are logged: a driver's message can hold an address."""
    at = exc.__traceback__
    while at and at.tb_next:
        at = at.tb_next
    where = f"{at.tb_frame.f_code.co_filename}:{at.tb_lineno}" if at else "unknown"
    logger.opt(exception=exc if is_local else None).error(
        "{} on {} {} at {}", type(exc).__name__, request.method, request.url.path, where)
    if isinstance(exc, (RedisError, store.DatabaseError)):
        return JSONResponse({"detail": "The service is busy. Please try again."}, status_code=503)
    return JSONResponse({"detail": "Something went wrong. Please try again."}, status_code=500)


async def _malformed(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Names the fields. FastAPI's own answer repeats what was sent, and breaks on text that isn't valid Unicode."""
    places = (error["loc"] for error in exc.errors())
    fields = sorted({place[-1] for place in places if len(place) > 1 and isinstance(place[-1], str)})
    return JSONResponse({"detail": f"Please check what you typed{': ' if fields else ''}{', '.join(fields)}."}, 422)


def create_app() -> FastAPI:
    settings = get_settings()  # raises when a setting is missing or unsafe, so a bad deploy never starts
    docs = {} if settings.app.is_local else {"docs_url": None, "redoc_url": None, "openapi_url": None}
    app = FastAPI(title=settings.app.name, lifespan=lifespan,
                  exception_handlers={RequestValidationError: _malformed}, **docs)

    @app.middleware("http")
    async def safe_answers(request: Request, call_next):
        try:
            response = await call_next(request)
        except Exception as exc:
            response = _failed(request, exc, settings.app.is_local)
        response.headers["Cache-Control"] = "no-store"  # answers carry tokens and personal data
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if not settings.app.is_local:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return response

    # Added last, so it wraps everything: a 500 without CORS headers would show up in the browser as a CORS error.
    app.add_middleware(CORSMiddleware, allow_origins=settings.app.allowed_origins, allow_credentials=True,
                       allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                       allow_headers=["Authorization", "Content-Type"], max_age=600)
    app.include_router(auth_router)
    app.include_router(mfa_router)

    @app.get("/health", tags=["Health"])
    async def health():
        await mongo.ping()
        await redis_client.get_redis().ping()
        return {"status": "healthy"}

    return app


app = create_app()
