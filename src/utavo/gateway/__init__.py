"""UTAVO Agent Gateway (UAG): transport-independent AI-native verification interface."""

from .contracts import (
    GATEWAY_PROTOCOL_VERSION,
    OPERATION_SCHEMAS,
    DetailLevel,
    GatewayErrorCode,
    GatewayResponse,
)
from .service import AgentGateway

__all__ = [
    "GATEWAY_PROTOCOL_VERSION",
    "OPERATION_SCHEMAS",
    "DetailLevel",
    "GatewayErrorCode",
    "GatewayResponse",
    "AgentGateway",
]
