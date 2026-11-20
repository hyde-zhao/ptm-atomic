"""NGFW domain-object (domainpool) runner.

Domain objects are managed through ``/api/v1/domainpool``:

- POST creates one domain object; the body is ``{"val": {"name": ...,
  "desc": ..., "domainaddrs": [{"domain": ...}, ...]}}``.
- DELETE removes one domain object; the object **name** travels as the
  ``?id=<name>`` query parameter (the device looks the value up in the name
  column, not the numeric domainpool_id) and no JSON body is sent.
- GET lists domain objects with ``?page=&size=`` pagination; ``name=``
  filters by name substring. Each entry carries ``domainpool_id``, ``name``,
  ``refcnt`` and ``domainaddrs``.

Domain entries must satisfy the device syntax rules: total length <= 253,
labels of 1..63 characters separated by single dots, no leading or trailing
dot, and at most one ``*`` wildcard which must lead the first label.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

SUCCESS_STATUS = {200, 201, 202}
GET_SUCCESS_STATUS = {200}

DOMAIN_OBJECT_ENDPOINTS = {
    "fw_config_domain_object": ("POST", "/api/v1/domainpool"),
    "fw_delete_domain_object": ("DELETE", "/api/v1/domainpool"),
    "fw_verify_domain_object": ("GET", "/api/v1/domainpool"),
}
DELETE_OPS = {"fw_delete_domain_object"}
GET_OPS = {"fw_verify_domain_object"}
NO_BODY_OPS = DELETE_OPS | GET_OPS

DOMAIN_OBJECT_OP_IDS = frozenset(DOMAIN_OBJECT_ENDPOINTS)

DOMAIN_MAX_LENGTH = 253
DOMAIN_LABEL_MAX_LENGTH = 63


# ── payload builders ───────────────────────────────────────


def build_domain_object_payload(
    *,
    name: str,
    domains: list[str],
    desc: str = "",
) -> dict[str, Any]:
    """Build the POST body ``{"val": {"name", "desc", "domainaddrs"}}``."""
    _validate_non_empty("name", name)
    if not isinstance(domains, list) or not domains:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain object payload requires a non-empty domains list.",
            {"field": "domains"},
        )
    return {
        "val": {
            "name": name,
            "desc": desc,
            "domainaddrs": [{"domain": validate_domain(domain)} for domain in domains],
        }
    }


def build_domain_object_delete_payload(*, name: str) -> dict[str, str]:
    """Build the delete payload ``{"id": <name>}``; the name goes to ?id=."""
    _validate_non_empty("id", name)
    return {"id": name}


def validate_domain(domain: Any) -> str:
    """Validate one domain entry against the device syntax rules."""
    if not isinstance(domain, str) or not domain.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain entries must be non-empty strings.",
            {"field": "val.domainaddrs[].domain"},
        )
    value = domain.strip()
    if len(value) > DOMAIN_MAX_LENGTH:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain exceeds the 253-character limit.",
            {"field": "val.domainaddrs[].domain", "length": len(value)},
        )
    if value.startswith(".") or value.endswith("."):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain must not start or end with a dot.",
            {"field": "val.domainaddrs[].domain", "value": value},
        )
    if ".." in value:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain must not contain consecutive dots.",
            {"field": "val.domainaddrs[].domain", "value": value},
        )
    labels = value.split(".")
    for label in labels:
        if not label or len(label) > DOMAIN_LABEL_MAX_LENGTH:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Domain labels must be 1..63 characters.",
                {"field": "val.domainaddrs[].domain", "label": label},
            )
    wildcard_indexes = [index for index, label in enumerate(labels) if "*" in label]
    if len(wildcard_indexes) > 1 or (wildcard_indexes and wildcard_indexes[0] != 0):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain allows at most one wildcard, and it must lead the first label.",
            {"field": "val.domainaddrs[].domain", "value": value},
        )
    if wildcard_indexes and not labels[0].startswith("*"):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "The wildcard must be the first character of the domain.",
            {"field": "val.domainaddrs[].domain", "value": value},
        )
    for label in labels:
        if not all(ch.isalnum() or ch in "*-_" for ch in label):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Domain labels may only contain letters, digits, '-', '_' and the leading '*' wildcard.",
                {"field": "val.domainaddrs[].domain", "label": label},
            )
    return value


def validate_domain_object_payload(payload: dict[str, Any]) -> dict[str, Any]:
    val = payload.get("val")
    if not isinstance(val, dict):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain object payload requires a val object.",
            {"field": "val"},
        )
    _validate_non_empty("id", val.get("name") if isinstance(val.get("name"), str) else "")
    addrs = val.get("domainaddrs")
    if not isinstance(addrs, list) or not addrs:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain object payload requires a non-empty val.domainaddrs list.",
            {"field": "val.domainaddrs"},
        )
    for entry in addrs:
        if not isinstance(entry, dict):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Domain object domainaddrs entries must be objects.",
                {"field": "val.domainaddrs"},
            )
        validate_domain(entry.get("domain"))
    return payload


def validate_domain_object_delete_payload(payload: dict[str, Any]) -> dict[str, Any]:
    _validate_non_empty("id", str((payload or {}).get("id") or ""))
    return payload


# ── dry-run + execute ──────────────────────────────────────


def build_domain_object_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    page: int,
    size: int,
    name: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    method, _path = _method_path(op_id)
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _request_url(base_url, op_id, payload=payload, page=page, size=size, name=name),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None if op_id in NO_BODY_OPS else payload,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_domain_object(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    page: int,
    size: int,
    name: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    method, path = _method_path(op_id)
    session_payload = read_session_file(session_file)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    status_code, response_payload, _text = request_json(
        method,
        _request_url(base_url, op_id, payload=payload, page=page, size=size, name=name),
        headers=headers,
        json_payload=None if op_id in NO_BODY_OPS else payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    success_status = GET_SUCCESS_STATUS if method == "GET" else SUCCESS_STATUS
    if status_code not in success_status:
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID" if method == "GET" else "RUNNER_CONFIG_REJECTED",
            "Domain object device request did not return a success status.",
            {
                "op_id": op_id,
                "status_code": status_code,
                "err_code": response_payload.get("errCode") if isinstance(response_payload, dict) else None,
                "err_msg": (response_payload.get("errMsg") or response_payload.get("message")) if isinstance(response_payload, dict) else None,
                "response_keys": sorted(response_payload.keys()) if isinstance(response_payload, dict) else [],
            },
        )
    result: dict[str, Any] = {
        "op_id": op_id,
        "status": "success",
        "status_code": status_code,
        "request": {
            "method": method,
            "path": path,
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "response": response_payload,
    }
    result.update(_extract_domain_object_summary(op_id, response_payload))
    return result


def _extract_domain_object_summary(op_id: str, response_payload: Any) -> dict[str, Any]:
    """Expose the verify listing as ids plus per-entry name/domain detail."""
    summary: dict[str, Any] = {}
    if op_id == "fw_verify_domain_object" and isinstance(response_payload, dict):
        vals = response_payload.get("vals")
        if isinstance(vals, list):
            summary["domain_object_ids"] = [
                item.get("domainpool_id") for item in vals if isinstance(item, dict)
            ]
            summary["domain_object_names"] = [
                item.get("name") for item in vals if isinstance(item, dict)
            ]
            summary["domain_objects"] = [
                {
                    "name": item.get("name"),
                    "domainpool_id": item.get("domainpool_id"),
                    "refcnt": item.get("refcnt"),
                    "domains": [
                        addr.get("domain")
                        for addr in item.get("domainaddrs", [])
                        if isinstance(addr, dict)
                    ],
                }
                for item in vals
                if isinstance(item, dict)
            ]
        summary["count"] = response_payload.get("count")
    return summary


# ── helpers ────────────────────────────────────────────────


def _request_url(
    base_url: str,
    op_id: str,
    *,
    payload: dict[str, Any] | None,
    page: int = 1,
    size: int = 10,
    name: str = "",
) -> str:
    _method, path = _method_path(op_id)
    url = f"{normalize_base_url(base_url)}{path}"
    if op_id in DELETE_OPS:
        entry_id = str((payload or {}).get("id") or "")
        _validate_non_empty("id", entry_id)
        url = f"{url}?{urlencode({'id': entry_id})}"
    elif op_id in GET_OPS:
        query: dict[str, Any] = {"page": _validate_positive_int("page", page), "size": _validate_positive_int("size", size)}
        if name:
            query["name"] = name
        url = f"{url}?{urlencode(query)}"
    return url


def _method_path(op_id: str) -> tuple[str, str]:
    try:
        return DOMAIN_OBJECT_ENDPOINTS[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this domain object operation.",
            {"op_id": op_id},
        ) from exc


def _validate_positive_int(field: str, value: int | str) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain object integer field is invalid.",
            {"field": field, "value": value},
        ) from exc
    if parsed < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain object integer field must be positive.",
            {"field": field, "value": parsed},
        )
    return parsed


def _validate_non_empty(field: str, value: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Required domain object field is empty.",
            {"field": field},
        )


def load_json_payload(*, payload_file: str | None, payload_json: str | None) -> dict[str, Any] | None:
    if payload_file and payload_json:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "--payload-file and --payload-json cannot be used together.",
            {"fields": ["payload_file", "payload_json"]},
        )
    if not payload_file and not payload_json:
        return None
    try:
        raw = Path(payload_file).read_text(encoding="utf-8") if payload_file else str(payload_json)
        payload = json.loads(raw)
    except OSError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain object payload file cannot be read.",
            {"path": payload_file, "reason": exc.__class__.__name__},
        ) from exc
    except json.JSONDecodeError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain object payload must be valid JSON.",
            {"reason": exc.msg},
        ) from exc
    if not isinstance(payload, dict):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Domain object payload JSON root must be an object.",
            {"type": type(payload).__name__},
        )
    return payload
