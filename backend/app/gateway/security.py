"""Security middleware for the DeerFlow API Gateway.

Provides:
- Bearer-token authentication (opt-in via DEER_FLOW_API_KEY env var)
- Per-IP rate limiting (configurable via DEER_FLOW_RATE_LIMIT_RPM env var)
"""

import logging
import time
from collections import defaultdict

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse

from app.gateway.config import get_gateway_config

logger = logging.getLogger(__name__)

# Paths that are always exempt from authentication (health checks, docs).
_AUTH_EXEMPT_PATHS = frozenset({"/health", "/docs", "/redoc", "/openapi.json"})


class AuthMiddleware(BaseHTTPMiddleware):
    """Validates Bearer token on every request when DEER_FLOW_API_KEY is set.

    If the env var is unset the middleware is a no-op (development mode).
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        config = get_gateway_config()
        if config.api_key is None:
            return await call_next(request)

        # Always allow health/docs and CORS preflight
        if request.url.path in _AUTH_EXEMPT_PATHS or request.method == "OPTIONS":
            return await call_next(request)

        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return JSONResponse(status_code=401, content={"detail": "Missing or malformed Authorization header"})

        token = auth_header[len("Bearer "):]
        if token != config.api_key:
            logger.warning("Rejected request with invalid API key from %s", request.client.host if request.client else "unknown")
            return JSONResponse(status_code=403, content={"detail": "Invalid API key"})

        return await call_next(request)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Simple in-memory sliding-window rate limiter per client IP.

    Configured via DEER_FLOW_RATE_LIMIT_RPM (default 60). Set to 0 to disable.
    Not suitable for multi-process deployments — use a Redis-backed limiter there.
    """

    def __init__(self, app: "ASGIApp") -> None:  # noqa: F821
        super().__init__(app)
        # {ip: [timestamp, ...]}
        self._requests: dict[str, list[float]] = defaultdict(list)

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        config = get_gateway_config()
        if config.rate_limit_rpm <= 0:
            return await call_next(request)

        # Always allow health checks
        if request.url.path == "/health" or request.method == "OPTIONS":
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        window = 60.0  # 1 minute

        # Prune old entries
        timestamps = self._requests[client_ip]
        cutoff = now - window
        self._requests[client_ip] = [t for t in timestamps if t > cutoff]
        timestamps = self._requests[client_ip]

        if len(timestamps) >= config.rate_limit_rpm:
            retry_after = int(timestamps[0] + window - now) + 1
            logger.warning("Rate limit exceeded for %s (%d req/min)", client_ip, config.rate_limit_rpm)
            return JSONResponse(
                status_code=429,
                content={"detail": f"Rate limit exceeded. Max {config.rate_limit_rpm} requests per minute."},
                headers={"Retry-After": str(retry_after)},
            )

        timestamps.append(now)
        return await call_next(request)
