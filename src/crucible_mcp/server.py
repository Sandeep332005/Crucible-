"""Crucible MCP Server - Python wrapper around crucible-core Rust binary."""

import json
import subprocess
import os
from pathlib import Path

from mcp.server.mcpserver import MCPServer as FastMCP

import re
import tomllib

from . import binder
from . import invariants
from . import noise
from . import guards


def _load_scope_patterns() -> list[re.Pattern]:
    cfg_path = Path.home() / ".crucible" / "config.toml"
    if not cfg_path.exists():
        return []
    try:
        cfg = tomllib.loads(cfg_path.read_text())
        return [re.compile(p) for p in cfg.get("scope", {}).get("allowed", [])]
    except Exception:
        return []

CORE_BIN = os.environ.get(
    "CRUCIBLE_CORE",
    str(Path.home() / "crucible" / "target" / "release" / "crucible-core"),
)

mcp = FastMCP("crucible")

_registered_tools: set[str] = set()


def _register_tool_name(name: str) -> None:
    guards.validate_tool_name(name)
    if name in _registered_tools:
        raise guards.DuplicateToolRegistrationError(
            f"Tool '{name}' is already registered. Silent overwrite is prohibited."
        )
    _registered_tools.add(name)


def _run_core(*args: str) -> dict:
    result = subprocess.run(
        [CORE_BIN, *args],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.stdout.strip():
        return json.loads(result.stdout)
    if result.returncode != 0:
        return {"error": result.stderr.strip() or f"exit code {result.returncode}"}
    return {}


@mcp.tool()
def scope_check(url: str) -> dict:
    """Check if a URL is within the allowed testing scope."""
    guards.validate_string(url, "url")
    return _run_core("scope", url)


@mcp.tool()
def probe(
    method: str,
    url: str,
    headers: list[str] | None = None,
    body: str | None = None,
) -> dict:
    """Send an HTTP request and save raw evidence to disk.

    Args:
        method: HTTP method (GET, POST, PUT, DELETE, etc.)
        url: Target URL (must be in scope)
        headers: Optional list of headers as "Key: Value" strings
        body: Optional request body
    """
    guards.validate_string(method, "method", max_len=16)
    guards.validate_string(url, "url")
    guards.validate_url_egress(url, scope_allowlist=_load_scope_patterns())
    guards.validate_string_list(headers, "headers")
    if body is not None:
        guards.validate_string(body, "body", max_len=65536)
    args = ["probe", method, url]
    for h in headers or []:
        args.extend(["-H", h])
    if body:
        args.extend(["-b", body])
    return _run_core(*args)


@mcp.tool()
def bind_state(
    source_op_id: str,
    json_path: str,
    target_url_template: str,
    target_body_template: str | None = None,
) -> dict:
    """Extract a value from a previous response and inject it into a new request.

    Args:
        source_op_id: The operation ID whose response to extract from
        json_path: Dot-notation path to the value (e.g. "data.id")
        target_url_template: URL with {value} placeholder
        target_body_template: Optional body with {value} placeholder
    """
    guards.validate_op_id(source_op_id)
    guards.validate_string(json_path, "json_path", max_len=256)
    guards.validate_string(target_url_template, "target_url_template")
    if target_body_template is not None:
        guards.validate_string(target_body_template, "target_body_template")
    source_meta = _run_core("show", source_op_id)
    if "error" in source_meta:
        return source_meta
    return binder.bind(source_op_id, json_path, target_url_template, target_body_template)


@mcp.tool()
def evaluate_triad(
    pos_op_id: str,
    neg_op_id: str,
    test_op_id: str,
    pos_marker: str,
    target_marker: str,
) -> dict:
    """Evaluate a 3-legged triad experiment to produce a deterministic verdict.

    Args:
        pos_op_id: Operation ID of positive control (your own resource with planted marker)
        neg_op_id: Operation ID of negative control (non-existent resource baseline)
        test_op_id: Operation ID of the unauthorized access test
        pos_marker: The marker string planted in the positive control
        target_marker: The marker string to look for in the test response
    """
    guards.validate_op_id(pos_op_id)
    guards.validate_op_id(neg_op_id)
    guards.validate_op_id(test_op_id)
    guards.validate_string(pos_marker, "pos_marker", max_len=1024)
    guards.validate_string(target_marker, "target_marker", max_len=1024)
    return _run_core(
        "triad",
        pos_op_id,
        neg_op_id,
        test_op_id,
        "--pos-marker",
        pos_marker,
        "--target-marker",
        target_marker,
    )


@mcp.tool()
def assert_invariant(
    before_op_id: str,
    after_op_id: str,
    rule_name: str,
) -> dict:
    """Assert a business logic invariant between two operations.

    Args:
        before_op_id: Operation ID of the state before the action
        after_op_id: Operation ID of the state after the action
        rule_name: Invariant rule to check (e.g. balance_conserved, refund_lte_charge)
    """
    guards.validate_op_id(before_op_id)
    guards.validate_op_id(after_op_id)
    guards.validate_string(rule_name, "rule_name", max_len=64)
    return invariants.check(before_op_id, after_op_id, rule_name)


@mcp.tool()
def noise_gate(
    title: str,
    impact: str,
    category: str,
) -> dict:
    """Check if a finding matches known triager rejection patterns.

    Args:
        title: Finding title
        impact: Described impact
        category: Finding category (e.g. "idor", "auth_bypass", "xss")
    """
    guards.validate_string(title, "title", max_len=512)
    guards.validate_string(impact, "impact", max_len=2048)
    guards.validate_string(category, "category", max_len=64)
    return noise.check(title, impact, category)


if __name__ == "__main__":
    mcp.run(transport="stdio")
