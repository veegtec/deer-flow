import os

from pydantic import BaseModel, Field


class GatewayConfig(BaseModel):
    """Configuration for the API Gateway."""

    host: str = Field(default="0.0.0.0", description="Host to bind the gateway server")
    port: int = Field(default=8001, description="Port to bind the gateway server")
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"], description="Allowed CORS origins")

    # API key authentication — set DEER_FLOW_API_KEY env var to enable.
    # When set, all API requests must include "Authorization: Bearer <key>".
    # When empty/unset, authentication is disabled (development mode).
    api_key: str | None = Field(default=None, description="API key for bearer-token authentication (None = disabled)")

    # Rate limiting — requests per minute per client IP.
    rate_limit_rpm: int = Field(default=60, description="Max requests per minute per IP (0 = disabled)")


_gateway_config: GatewayConfig | None = None


def get_gateway_config() -> GatewayConfig:
    """Get gateway config, loading from environment if available."""
    global _gateway_config
    if _gateway_config is None:
        cors_origins_str = os.getenv("CORS_ORIGINS", "http://localhost:3000")
        _gateway_config = GatewayConfig(
            host=os.getenv("GATEWAY_HOST", "0.0.0.0"),
            port=int(os.getenv("GATEWAY_PORT", "8001")),
            cors_origins=cors_origins_str.split(","),
            api_key=os.getenv("DEER_FLOW_API_KEY") or None,
            rate_limit_rpm=int(os.getenv("DEER_FLOW_RATE_LIMIT_RPM", "60")),
        )
    return _gateway_config
