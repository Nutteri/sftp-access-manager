"""Contracts for opt-in SELinux service profiles."""
import json

ROLES = ("api", "worker", "scheduler", "host")


def context(role: str, profile: str = "inventory") -> str:
    if role not in ROLES or profile not in {"inventory", "active"}:
        raise ValueError("Unknown service role")
    if profile == "active":
        role = {"worker": "apply", "host": "provision"}.get(role, role)
    return f"system_u:system_r:sftpm_{role}_t:s0"


def check_domain(role: str, profile: str, actual: str, enforcing: str) -> None:
    if profile not in {"inventory", "active"} or actual != context(role, profile) or enforcing != "1":
        raise PermissionError("Expected enforcing service domain")


def check_inventory(role: str, raw: str) -> None:
    context(role)
    values = json.loads(raw)
    if not isinstance(values, dict) or any(values.get(key, False) is not False for key in (
        "real_execution_enabled", "process_expiry", "enforce_expiry", "queue_repairs",
    )):
        raise PermissionError("Inventory domains require disabled execution, expiry and repairs")
