"""NGFW DDNS status verification runner (fw_verify_ddns_status).

The device exposes the DDNS runtime status through ``GET /api/v1/ddnsstatus``.
The unconfigured device answers ``{"data": false}``; the configured entry shape
is not yet confirmed by the product team, so the parser accepts a bare status
object, a list of entries, or a wrapper carrying a ``vals``/``data``/``list``
array, and matches the entry by its name/domain/id field.

The status vocabulary is also not confirmed: the device has been observed to
use both ``success`` and ``registered`` for a healthy DDNS entry, so both are
accepted for either ``expected_state`` until the design clarifies the mapping.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

DDNS_STATUS_PATH = "/api/v1/ddnsstatus"
DDNS_STATUS_SUCCESS = {200}
EXPECTED_STATES = ("success", "registered")
HEALTHY_STATUSES = frozenset({"success", "registered"})
ENTRY_NAME_FIELDS = ("name", "domain", "ddns_name", "ddnsname", "id")
ENTRY_LIST_FIELDS = ("vals", "data", "list")


def validate_ddns_status_inputs(*, domain: str, expected_state: str) -> None:
    if not isinstance(domain, str) or not domain.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "domain must be a non-empty string.",
            {"field": "domain"},
        )
    if expected_state not in EXPECTED_STATES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "expected_state must be success or registered.",
            {"field": "expected_state", "value": expected_state, "supported": list(EXPECTED_STATES)},
        )


def ddns_status_verdict(
    *,
    payload: dict[str, Any],
    domain: str,
    expected_state: str,
) -> tuple[str, str, str]:
    """Return ``(verdict, reason, observed_status)`` for a ddnsstatus payload."""
    data = payload.get("data")
    if not data:
        return (
            "DDNS_NOT_CONFIGURED",
            f"the device reports no configured DDNS entry for {domain}.",
            "",
        )
    entry = _match_entry(data, domain)
    if entry is None:
        return (
            "DDNS_STATUS_MISMATCH",
            f"no DDNS entry in the device response matches {domain}.",
            "",
        )
    observed = _observed_status(entry)
    if not observed:
        return (
            "DDNS_NEVER_REFRESHED",
            f"the DDNS entry for {domain} carries no status yet.",
            "",
        )
    if observed.lower() in HEALTHY_STATUSES:
        return (
            "PASS",
            f"the DDNS entry for {domain} reports {observed}.",
            observed,
        )
    return (
        "DDNS_STATUS_MISMATCH",
        f"the DDNS entry for {domain} reports {observed}, expected {expected_state}.",
        observed,
    )


# ── dry-run + execute ─────────────────────────────────────


def build_ddns_status_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    domain: str,
    expected_state: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    validate_ddns_status_inputs(domain=domain, expected_state=expected_state)
    return {
        "op_id": "fw_verify_ddns_status",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "GET",
            "url": _ddns_status_url(base_url),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
        },
        "domain": domain,
        "expected_state": expected_state,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_ddns_status(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    domain: str,
    expected_state: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    validate_ddns_status_inputs(domain=domain, expected_state=expected_state)
    session_payload = read_session_file(session_file)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    url = _ddns_status_url(base_url)

    try:
        status_code, payload, _text = request_json(
            "GET", url, headers=headers, json_payload=None,
            timeout=timeout, verify_tls=verify_tls,
        )
    except RunnerError as exc:
        if exc.error_code != "RUNNER_DEVICE_UNREACHABLE":
            raise
        return _result(
            status_code=None, payload={}, domain=domain, expected_state=expected_state,
            verdict="DDNS_TIMEOUT",
            reason="the device did not answer the DDNS status request in time.",
            observed="", auth_header=auth_header,
        )

    if status_code not in DDNS_STATUS_SUCCESS:
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "DDNS status query did not return a success status.",
            {"op_id": "fw_verify_ddns_status", "status_code": status_code},
        )
    verdict, reason, observed = ddns_status_verdict(
        payload=payload, domain=domain, expected_state=expected_state,
    )
    return _result(
        status_code=status_code, payload=payload, domain=domain,
        expected_state=expected_state, verdict=verdict, reason=reason,
        observed=observed, auth_header=auth_header,
    )


# ── helpers ────────────────────────────────────────────────


def _result(
    *,
    status_code: int | None,
    payload: dict[str, Any],
    domain: str,
    expected_state: str,
    verdict: str,
    reason: str,
    observed: str,
    auth_header: str,
) -> dict[str, Any]:
    return {
        "op_id": "fw_verify_ddns_status",
        "status": "success",
        "status_code": status_code,
        "data": {
            "domain": domain,
            "expected_state": expected_state,
            "ddns_status": payload.get("data", payload),
            "observed_status": observed,
            "verdict": verdict,
            "matched": verdict == "PASS",
            "reason": reason,
        },
        "request": {
            "method": "GET",
            "path": DDNS_STATUS_PATH,
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "response": {"status_code": status_code, "result_ref": "<ddns-status-result-ref>"},
    }


def _ddns_status_url(base_url: str) -> str:
    return f"{normalize_base_url(base_url)}{DDNS_STATUS_PATH}"


def _candidate_entries(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict):
        for key in ENTRY_LIST_FIELDS:
            inner = data.get(key)
            if isinstance(inner, list):
                return [entry for entry in inner if isinstance(entry, dict)]
        return [data]
    if isinstance(data, list):
        return [entry for entry in data if isinstance(entry, dict)]
    return []


def _match_entry(data: Any, domain: str) -> dict[str, Any] | None:
    entries = _candidate_entries(data)
    for entry in entries:
        for key in ENTRY_NAME_FIELDS:
            value = entry.get(key)
            if isinstance(value, str) and value.strip() == domain:
                return entry
        inner = entry.get(domain)
        if isinstance(inner, dict):
            return inner
    named = [entry for entry in entries if any(isinstance(entry.get(k), str) for k in ENTRY_NAME_FIELDS)]
    if not named and len(entries) == 1:
        return entries[0]
    return None


def _observed_status(entry: dict[str, Any]) -> str:
    ddns_status = entry.get("ddns_status")
    if isinstance(ddns_status, dict):
        status = ddns_status.get("status")
    elif isinstance(ddns_status, str):
        status = ddns_status
    else:
        status = entry.get("status")
    return status.strip() if isinstance(status, str) else ""
