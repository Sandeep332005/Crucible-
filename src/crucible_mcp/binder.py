"""Producer-consumer state binder: extract values from responses, inject into requests."""

import json
from pathlib import Path

def _load_body(op_id: str) -> dict:
    home = Path.home() / ".crucible"
    session_file = home / "current_session"
    if not session_file.exists():
        return {}
    session_id = session_file.read_text().strip()
    body_path = home / "sessions" / session_id / "bodies" / f"{op_id}.bin"
    if not body_path.exists():
        return {}
    try:
        return json.loads(body_path.read_bytes())
    except (json.JSONDecodeError, UnicodeDecodeError):
        return {}


def _extract(data: dict, path: str):
    parts = path.split(".")
    current = data
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list):
            try:
                current = current[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return current


def bind(
    source_op_id: str,
    json_path: str,
    target_url_template: str,
    target_body_template: str | None = None,
) -> dict:
    body = _load_body(source_op_id)
    if not body:
        return {"error": f"cannot load or parse response body for {source_op_id}"}

    value = _extract(body, json_path)
    if value is None:
        return {"error": f"path '{json_path}' not found in {source_op_id} response"}

    value_str = str(value)
    bound_url = target_url_template.replace("{value}", value_str)
    result = {"bound_url": bound_url, "extracted_value": value_str, "source_op": source_op_id}

    if target_body_template:
        result["bound_body"] = target_body_template.replace("{value}", value_str)

    return result
