"""NGFW interface collaboration-group runner for /api/v1/collaboration_group.

Endpoint family (captured live on 2026-11-13 against 10.113.55.33, web-capture
session ``fwcg``):

- ``POST   /api/v1/collaboration_group``          body ``{"val": {"name", "desc", "all_intfs": [...]}}``
- ``GET    /api/v1/collaboration_group``          ``{"vals": [{"id", "name", "desc", "all_intfs"}]}``
- ``PUT    /api/v1/collaboration_group``          body ``{"id": <numeric id>, "val": {...}}``
- ``DELETE /api/v1/collaboration_group?id=<id>``  query id, no body

Unlike an iplink group, the collaboration group is identified by a **numeric
device id**, not by its name. The create response only answers
``{"msg": "success"}`` and carries no id, so a caller must resolve the id with
``fw_verify_collaboration_group`` (filter by name) before update/delete.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from atomic_ops.runner.errors import (
    RunnerError,
    is_resource_not_found,
    raise_if_device_session_rejected,
)
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file


SUCCESS_STATUS = {200, 201, 202}
GET_SUCCESS_STATUS = {200}
COLLAB_ENDPOINTS = {
    "fw_config_collaboration_group": ("POST", "/api/v1/collaboration_group"),
    "fw_update_collaboration_group": ("PUT", "/api/v1/collaboration_group"),
    "fw_delete_collaboration_group": ("DELETE", "/api/v1/collaboration_group"),
    "fw_verify_collaboration_group": ("GET", "/api/v1/collaboration_group"),
}
NO_BODY_OPS = {"fw_delete_collaboration_group", "fw_verify_collaboration_group"}
COLLAB_VAL_FIELDS = ("name", "desc", "all_intfs")
COLLAB_RESULT_FIELDS = ("id", "name", "desc", "all_intfs")
# 设备 UI 规则：接口数量最少 2 个、最多 8 个（2026-11-13 新建对话框原文）。
MIN_INTERFACES = 2
MAX_INTERFACES = 8
# 设备 UI 规则：名称 1-31 字符、描述 0-127 字符（新建对话框原文）。
MAX_NAME_LENGTH = 31
MAX_DESC_LENGTH = 127


# ── payload builders ───────────────────────────────────────


def build_collaboration_group_payload(
    *,
    name: str,
    desc: str = "",
    intfs: list[str] | None = None,
) -> dict[str, Any]:
    """Build the create envelope ``{"val": {...}}`` (POST carries no id)."""
    return {
        "val": _build_collab_val(name=name, desc=desc, intfs=intfs),
    }


def build_collaboration_group_update_payload(
    *,
    entry_id: str | int,
    name: str,
    desc: str = "",
    intfs: list[str] | None = None,
) -> dict[str, Any]:
    """Build the update envelope ``{"id": <numeric id>, "val": {...}}``."""
    return {
        "id": _coerce_entry_id(entry_id),
        "val": _build_collab_val(name=name, desc=desc, intfs=intfs),
    }


def _build_collab_val(
    *,
    name: str,
    desc: str,
    intfs: list[str] | None,
) -> dict[str, Any]:
    _validate_name(name)
    if not isinstance(desc, str):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Collaboration-group desc must be a string.",
            {"field": "desc", "type": type(desc).__name__},
        )
    if len(desc) > MAX_DESC_LENGTH:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Collaboration-group desc is too long.",
            {"field": "desc", "length": len(desc), "max_length": MAX_DESC_LENGTH},
        )
    normalized_intfs = _validate_intfs(intfs)
    return {"name": name, "desc": desc, "all_intfs": normalized_intfs}


def _validate_name(name: Any) -> None:
    if not isinstance(name, str) or not name.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Collaboration-group name is required.",
            {"field": "name"},
        )
    if len(name) > MAX_NAME_LENGTH:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Collaboration-group name is too long.",
            {"field": "name", "length": len(name), "max_length": MAX_NAME_LENGTH},
        )


def _validate_intfs(intfs: list[str] | None) -> list[str]:
    if not isinstance(intfs, list) or not intfs:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Collaboration-group all_intfs must be a non-empty list.",
            {"field": "all_intfs"},
        )
    normalized: list[str] = []
    for item in intfs:
        if not isinstance(item, str) or not item.strip():
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Collaboration-group all_intfs entries must be non-empty strings.",
                {"field": "all_intfs", "value": item},
            )
        if item in normalized:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Collaboration-group all_intfs must not contain duplicates.",
                {"field": "all_intfs", "value": item},
            )
        normalized.append(item)
    if len(normalized) < MIN_INTERFACES or len(normalized) > MAX_INTERFACES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Collaboration-group all_intfs count must be between 2 and 8.",
            {"field": "all_intfs", "count": len(normalized)},
        )
    return normalized


def _coerce_entry_id(value: Any) -> int:
    if isinstance(value, bool):
        value = None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = -1
    if parsed < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Collaboration-group id must be a positive integer.",
            {"field": "id", "value": value},
        )
    return parsed


def validate_collaboration_group_payload(
    payload: dict[str, Any] | None,
    *,
    op_id: str,
) -> dict[str, Any] | None:
    """Validate and normalize a collaboration-group payload for ``op_id``.

    Accepts the canonical envelope as well as a flat list record
    (``{"id", "name", "desc", "all_intfs"}``) so a snapshot readback can be
    replayed through the runner without reshaping it by hand first.
    """
    if op_id == "fw_verify_collaboration_group":
        return None
    if op_id == "fw_delete_collaboration_group":
        entry_id = _extract_flat_id(payload)
        return {"id": entry_id}
    if op_id not in {"fw_config_collaboration_group", "fw_update_collaboration_group"}:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this collaboration-group operation.",
            {"op_id": op_id},
        )
    if not isinstance(payload, dict):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Collaboration-group payload must be an object.",
            {"op_id": op_id, "type": type(payload).__name__},
        )

    val = payload.get("val")
    if not isinstance(val, dict):
        # Flat list record replay: {"id", "name", "desc", "all_intfs"}.
        val = {key: payload[key] for key in COLLAB_VAL_FIELDS if key in payload}
    normalized_val = _normalize_collab_val(val)

    if op_id == "fw_update_collaboration_group":
        entry_id = _coerce_entry_id(payload.get("id"))
        return {"id": entry_id, "val": normalized_val}
    if payload.get("id") is not None:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Collaboration-group create payload must not carry a top-level id.",
            {"field": "id"},
        )
    return {"val": normalized_val}


def _normalize_collab_val(val: dict[str, Any]) -> dict[str, Any]:
    unknown = [key for key in val if key not in COLLAB_VAL_FIELDS]
    if unknown:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Collaboration-group payload contains unknown val field(s).",
            {"unknown_fields": sorted(unknown), "writable": list(COLLAB_VAL_FIELDS)},
        )
    return _build_collab_val(
        name=val.get("name"),
        desc=val.get("desc", ""),
        intfs=val.get("all_intfs"),
    )


def _extract_flat_id(payload: dict[str, Any] | None) -> int:
    if not isinstance(payload, dict):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Collaboration-group delete payload must be an object.",
            {"field": "id"},
        )
    return _coerce_entry_id(payload.get("id"))


# ── dry-run + execute ──────────────────────────────────────


def build_collaboration_group_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    filters: dict[str, str] | None,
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
            "url": _request_url(base_url, op_id, payload=payload),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None if op_id in NO_BODY_OPS else payload,
            "filters": dict(filters) if filters else None,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_collaboration_group(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    filters: dict[str, str] | None,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    method, path = _method_path(op_id)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}

    if op_id == "fw_verify_collaboration_group":
        return _execute_verify(
            base_url=base_url,
            headers=headers,
            auth_header=auth_header,
            verify_tls=verify_tls,
            timeout=timeout,
            filters=filters,
        )

    status_code, response_payload, _text = request_json(
        method,
        _request_url(base_url, op_id, payload=payload),
        headers=headers,
        json_payload=None if op_id in NO_BODY_OPS else payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        _raise_for_failure(op_id, method, status_code, response_payload)
    return {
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


def _execute_verify(
    *,
    base_url: str,
    headers: dict[str, str],
    auth_header: str,
    verify_tls: bool,
    timeout: float,
    filters: dict[str, str] | None,
) -> dict[str, Any]:
    method, path = COLLAB_ENDPOINTS["fw_verify_collaboration_group"]
    normalized_filters = dict(filters or {})
    status_code, response_payload, _text = request_json(
        method,
        f"{normalize_base_url(base_url)}{path}",
        headers=headers,
        json_payload=None,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in GET_SUCCESS_STATUS:
        _raise_for_failure("fw_verify_collaboration_group", method, status_code, response_payload)
    raw_vals = response_payload.get("vals")
    if raw_vals is None:
        raw_vals = []
    if not isinstance(raw_vals, list):
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Collaboration-group query response vals must be a list.",
            {"op_id": "fw_verify_collaboration_group", "type": type(raw_vals).__name__},
        )
    matched = [
        entry
        for entry in raw_vals
        if _entry_matches_filters(entry, normalized_filters)
    ]
    return {
        "op_id": "fw_verify_collaboration_group",
        "status": "success",
        "status_code": status_code,
        "request": {
            "method": method,
            "path": path,
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "filters": normalized_filters or None,
        },
        # 原始响应保留在 response 下：op_mapper 的 id_source=query 解析按
        # data.response.vals 回读记录（POST 不返回 id，创建后需按 name 查数字 id）。
        "response": response_payload,
        "count": len(matched),
        "vals": [_project_entry(entry) for entry in matched],
        "filtered": bool(normalized_filters),
    }


def build_collaboration_group_filters(
    *,
    name: str | None = None,
    entry_id: str | None = None,
) -> dict[str, str]:
    """Return the non-empty client-side filters keyed by API field name."""
    filters: dict[str, str] = {}
    if name is not None:
        text = str(name)
        if not text.strip():
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Collaboration-group name filter must not be empty when supplied.",
                {"field": "name"},
            )
        filters["name"] = text
    if entry_id is not None:
        filters["id"] = str(_coerce_entry_id(entry_id))
    return filters


def _entry_matches_filters(entry: Any, filters: dict[str, str]) -> bool:
    if not isinstance(entry, dict):
        return False
    for field, expected in filters.items():
        if str(entry.get(field)) != expected:
            return False
    return True


def _project_entry(entry: Any) -> dict[str, Any]:
    if not isinstance(entry, dict):
        return {}
    return {field: entry[field] for field in COLLAB_RESULT_FIELDS if field in entry}


def _raise_for_failure(
    op_id: str,
    method: str,
    status_code: int,
    response_payload: dict[str, Any],
) -> None:
    raise_if_device_session_rejected(status_code, response_payload, op_id=op_id)
    details: dict[str, Any] = {
        "op_id": op_id,
        "status_code": status_code,
        "err_code": response_payload.get("errCode"),
        "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
        "response_keys": sorted(response_payload.keys()),
    }
    if op_id == "fw_delete_collaboration_group" and is_resource_not_found(
        status_code, response_payload, op_id=op_id
    ):
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Collaboration group was not found on the device; repeat delete is not treated as success.",
            {**details, "error_type": "RESOURCE_NOT_FOUND"},
        )
    raise RunnerError(
        "RUNNER_RESPONSE_INVALID" if method == "GET" else "RUNNER_CONFIG_REJECTED",
        "Collaboration-group device request did not return a success status.",
        details,
    )


def _request_url(
    base_url: str,
    op_id: str,
    *,
    payload: dict[str, Any] | None = None,
) -> str:
    _method, path = _method_path(op_id)
    url = f"{normalize_base_url(base_url)}{path}"
    if op_id == "fw_delete_collaboration_group":
        entry_id = _extract_flat_id(payload)
        return f"{url}?{urlencode({'id': entry_id})}"
    return url


def _method_path(op_id: str) -> tuple[str, str]:
    try:
        return COLLAB_ENDPOINTS[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this collaboration-group operation.",
            {"op_id": op_id},
        ) from exc
