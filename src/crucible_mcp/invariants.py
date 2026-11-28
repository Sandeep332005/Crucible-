"""Business logic invariant assertions between before/after states."""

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


def _get_num(data: dict, *paths: str) -> float | None:
    for path in paths:
        parts = path.split(".")
        current = data
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                current = None
                break
        if current is not None:
            try:
                return float(current)
            except (ValueError, TypeError):
                continue
    return None


RULES = {}


def rule(name: str):
    def decorator(fn):
        RULES[name] = fn
        return fn
    return decorator


@rule("balance_conserved")
def _balance_conserved(before: dict, after: dict) -> dict:
    b = _get_num(before, "available_credit", "balance", "data.balance", "account.balance")
    a = _get_num(after, "available_credit", "balance", "data.balance", "account.balance")
    if b is None or a is None:
        return {"holds": False, "detail": "balance field not found in one or both responses"}
    holds = abs(a - b) < 0.01
    return {"holds": holds, "detail": f"before={b}, after={a}, delta={a - b}"}


@rule("refund_lte_charge")
def _refund_lte_charge(before: dict, after: dict) -> dict:
    charge = _get_num(before, "amount", "data.amount", "charge.amount")
    refund = _get_num(after, "amount", "data.amount", "refund.amount")
    if charge is None or refund is None:
        return {"holds": False, "detail": "amount field not found in one or both responses"}
    holds = refund <= charge
    return {"holds": holds, "detail": f"charge={charge}, refund={refund}"}


@rule("no_negative_balance")
def _no_negative_balance(_before: dict, after: dict) -> dict:
    bal = _get_num(after, "available_credit", "balance", "data.balance", "account.balance")
    if bal is None:
        return {"holds": False, "detail": "balance field not found in after response"}
    holds = bal >= 0
    return {"holds": holds, "detail": f"balance={bal}"}


@rule("idempotent_delete")
def _idempotent_delete(before: dict, after: dict) -> dict:
    holds = before == after
    return {"holds": holds, "detail": "responses identical" if holds else "responses differ on repeated DELETE"}


@rule("rate_limit_holds")
def _rate_limit_holds(_before: dict, after: dict) -> dict:
    status = after.get("_status")
    holds = status == 429 if status else False
    detail = f"status={status}" if status else "no _status field in after response"
    return {"holds": holds, "detail": detail}


def check(before_op_id: str, after_op_id: str, rule_name: str) -> dict:
    if rule_name not in RULES:
        return {"holds": False, "detail": f"unknown rule: {rule_name}", "available": list(RULES.keys())}

    before = _load_body(before_op_id)
    after = _load_body(after_op_id)

    if not before:
        return {"holds": False, "detail": f"cannot load response body for {before_op_id}"}
    if not after:
        return {"holds": False, "detail": f"cannot load response body for {after_op_id}"}

    result = RULES[rule_name](before, after)
    result["rule"] = rule_name
    result["before_op"] = before_op_id
    result["after_op"] = after_op_id
    return result
