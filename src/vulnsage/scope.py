import ipaddress
import json
import re
from pathlib import Path

HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$")

class ScopeError(ValueError):
    pass

def normalise_target(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not HOST_RE.fullmatch(value) or "*" in value:
            raise ScopeError(f"Invalid or wildcard target: {value}")
        return value

def load_scope(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    targets = data.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ScopeError("Scope must contain a non-empty 'targets' list.")
    allowed = {normalise_target(x) for x in targets}
    excluded = {normalise_target(x) for x in data.get("excluded_targets", [])}
    if allowed & excluded:
        raise ScopeError("A target cannot be both allowed and excluded.")
    if not data.get("authorised_by") or not data.get("purpose"):
        raise ScopeError("Scope requires 'authorised_by' and 'purpose'.")
    data["targets"] = sorted(allowed - excluded)
    return data

def require_confirmation(scope: dict, confirmed: bool) -> None:
    if not confirmed:
        raise ScopeError("Active scanning blocked. Re-run with --confirm-scope after verifying written authorisation.")
