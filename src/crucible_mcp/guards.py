"""Defensive guards for MCP tool inputs."""

import ipaddress
import re
import socket
from urllib.parse import urlparse

OP_ID_RE = re.compile(r"^op_[a-f0-9]{8}$")
TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

BLOCKED_CIDRS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


class PathTraversalError(Exception):
    """Raised when an op_id contains path traversal sequences."""


class EgressBlockedError(Exception):
    """Raised when a URL resolves to a private or link-local IP."""


class InvalidParamsError(Exception):
    """Raised when tool parameters fail schema validation."""


class DuplicateToolRegistrationError(Exception):
    """Raised when a tool name is already registered."""


def validate_op_id(op_id: str) -> str:
    if not OP_ID_RE.match(op_id):
        raise PathTraversalError(
            f"Invalid op_id '{op_id}': must match op_[8 hex chars]. "
            "Access outside designated workspace root is prohibited."
        )
    return op_id


def validate_url_egress(url: str, scope_allowlist: list[re.Pattern] | None = None) -> str:
    if scope_allowlist:
        for pattern in scope_allowlist:
            if pattern.search(url):
                return url

    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        raise EgressBlockedError(f"Cannot parse hostname from URL: {url}")

    try:
        resolved = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        raise EgressBlockedError(f"Cannot resolve hostname: {hostname}")

    for family, _, _, _, sockaddr in resolved:
        ip = ipaddress.ip_address(sockaddr[0])
        for cidr in BLOCKED_CIDRS:
            if ip in cidr:
                raise EgressBlockedError(
                    f"Egress to private or link-local IP addresses is blocked: "
                    f"{hostname} resolves to {ip} in {cidr}"
                )
    return url


def validate_tool_name(name: str) -> str:
    if not TOOL_NAME_RE.match(name):
        raise InvalidParamsError(
            f"Invalid tool name '{name}': must match ^[a-zA-Z0-9_-]{{1,64}}$"
        )
    return name


def validate_string(value, name: str, max_len: int = 4096) -> str:
    if not isinstance(value, str):
        raise InvalidParamsError(
            f"Parameter '{name}' must be a string, got {type(value).__name__}"
        )
    if len(value) > max_len:
        raise InvalidParamsError(
            f"Parameter '{name}' exceeds max length {max_len}"
        )
    return value


def validate_string_list(value, name: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise InvalidParamsError(
            f"Parameter '{name}' must be a list, got {type(value).__name__}"
        )
    for i, item in enumerate(value):
        if not isinstance(item, str):
            raise InvalidParamsError(
                f"Parameter '{name}[{i}]' must be a string, got {type(item).__name__}"
            )
    return value
