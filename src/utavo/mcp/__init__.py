"""Local stdio Model Context Protocol (MCP) transport over UTAVO Agent Gateway."""

from .server import MCP_PROTOCOL_VERSION, UtavoMcpServer

__all__ = ["MCP_PROTOCOL_VERSION", "UtavoMcpServer"]
