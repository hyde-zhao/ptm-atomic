"""NGFW ISP route runner for /api/v1/isproute.

Live contract (probed 2026-11-12 on 10.113.55.102):

- The route ``name`` selects an existing ISP address pool of the same family:
  a name without a matching pool answers 400 with field ``ispPool`` ("ISP地址库
  不存在该ISP地址库"). The runner cannot check pool existence offline, so the
  device response is authoritative.
- Exactly one of ``next_hop_addr`` and ``outgoing_interface`` is required; the
  device rejects both together ("不能同时配置出接口和下一跳") and neither
  ("next_hop_addr is required"). The runner rejects both cases locally.
- ``preference`` is 1..255. ``0`` is accepted by the device but silently stored
  as 1, so it is rejected locally to avoid silent drift. Omitting it defaults
  to 1.
- ``health_check`` is optional and is not validated against existing iplink
  objects (a nonexistent iplink name is accepted). The documented shape is
  ``{"type": "iplink", "name": "<iplink-name>"}``.
- ``GET /api/v1/isproute`` lists IPv4 routes; IPv6 routes are listed only with
  the literal query ``is_ip6=true`` (``is_ip6=1`` is treated as false).
- Single delete uses the numeric route id as a query value. Repeat delete
  answers 400 ``eRequestParamWithDetail`` "ISP路由未找到ISP路由" (op-specific
  RESOURCE_NOT_FOUND marker). Batch delete accepts all ids in one batch item.
- ``PUT /api/v1/isproute`` returns 200 with an empty body but does not change
  the route, so no update operation is exposed.
"""

from __future__ import annotations

import json
import re
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from atomic_ops.runner.batch import build_batch_delete_payload
from atomic_ops.runner.errors import (
    RunnerError,
    raise_if_device_session_rejected,
    raise_if_resource_not_found,
)
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file


SUCCESS_STATUS = {200, 201, 202}
GET_SUCCESS_STATUS = {200}
ISP_ROUTE_RESOURCE = "/api/v1/isproute"
ISP_ROUTE_ENDPOINTS = {
    "fw_config_isp_route": ("POST", "/api/v1/isproute"),
    "fw_delete_isp_route": ("DELETE", "/api/v1/isproute"),
    "fw_delete_batch_isp_route": ("POST", "/api/v1/batch"),
    "fw_verify_isp_route": ("GET", "/api/v1/isproute"),
}
GET_OPS = {"fw_verify_isp_route"}
DELETE_OPS = {"fw_delete_isp_route"}
BATCH_OPS = {"fw_delete_batch_isp_route"}
NO_BODY_OPS = GET_OPS | DELETE_OPS

HEALTH_CHECK_TYPE = "iplink"
MIN_PREFERENCE = 1
MAX_PREFERENCE = 255
_POOL_NAME_RE = re.compile(r"^[A-Za-z0-9一-鿿._\-]{1,31}$")
_ROUTE_ID_RE = re.compile(r"^[1-9][0-9]*$")
_ISP_POOL_PREFIXES = {"ipv4": "IPV4_ISP", "ipv6": "IPV6_ISP"}


def build_isp_route_payload(
    *,
    name: str,
    next_hop_addr: str | None = None,
    outgoing_interface: str | None = None,
    is_ip6: bool = False,
    preference: int | str = 1,
    health_check_name: str | None = None,
) -> dict[str, Any]:
    name = _validate_route_name(name)
    next_hop = _blank_to_none(next_hop_addr)
    interface = _blank_to_none(outgoing_interface)
    if (next_hop is None) == (interface is None):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP route requires exactly one of next_hop_addr or outgoing_interface.",
            {"fields": ["next_hop_addr", "outgoing_interface"]},
        )
    preference_value = _validate_preference(preference)
    val: dict[str, Any] = {
        "name": name,
        "is_ip6": bool(is_ip6),
        "preference": preference_value,
    }
    if next_hop is not None:
        val["next_hop_addr"] = _validate_next_hop(next_hop, is_ip6=bool(is_ip6))
    else:
        val["outgoing_interface"] = interface
    health_check = _blank_to_none(health_check_name)
    if health_check is not None:
        val["health_check"] = {"type": HEALTH_CHECK_TYPE, "name": health_check}
    return {"val": val}


def build_isp_route_batch_delete_payload(*, entry_ids: list[str]) -> dict[str, Any]:
    ids = [_validate_route_id(entry_id) for entry_id in entry_ids]
    return build_batch_delete_payload(
        entry_ids=ids,
        resource=ISP_ROUTE_RESOURCE,
        validate_entry=_validate_route_id,
        carrier="single_item",
    )


def validate_isp_route_payload(payload: dict[str, Any], *, op_id: str) -> dict[str, Any]:
    if op_id not in BATCH_OPS:
        return payload
    batch = payload.get("batch")
    if not isinstance(batch, list) or not batch:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Batch delete payload must contain a non-empty batch list.",
            {"field": "batch"},
        )
    for item in batch:
        if not isinstance(item, dict):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED", "Batch item must be an object.", {"field": "batch"}
            )
        if item.get("method") != "DELETE" or item.get("resource") != ISP_ROUTE_RESOURCE:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"Batch ISP route delete only supports DELETE {ISP_ROUTE_RESOURCE} items.",
                {"method": item.get("method"), "resource": item.get("resource")},
            )
        body = item.get("body")
        ids = body.get("id") if isinstance(body, dict) else None
        if not isinstance(ids, list) or not ids:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Batch delete item body.id must be a non-empty list.",
                {"field": "batch"},
            )
        for entry_id in ids:
            _validate_route_id(entry_id)
    return payload


def build_isp_route_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    is_ip6: bool,
    verify_tls: bool,
    timeout: float,
    entry_id: str | None = None,
    name: str | None = None,
    expect_substring: str | None = None,
) -> dict[str, Any]:
    method, _path = _method_path(op_id)
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _request_url(
                base_url, op_id, payload=payload, is_ip6=is_ip6, entry_id=entry_id
            ),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None if op_id in NO_BODY_OPS else payload,
        },
        "id": entry_id,
        "name": name,
        "expect_substring": expect_substring,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_isp_route(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    is_ip6: bool,
    verify_tls: bool,
    timeout: float,
    entry_id: str | None = None,
    name: str | None = None,
    expect_substring: str | None = None,
) -> dict[str, Any]:
    method, path = _method_path(op_id)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    status_code, response_payload, _text = request_json(
        method,
        _request_url(base_url, op_id, payload=payload, is_ip6=is_ip6, entry_id=entry_id),
        headers=headers,
        json_payload=None if op_id in NO_BODY_OPS else payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    success_status = GET_SUCCESS_STATUS if method == "GET" else SUCCESS_STATUS
    if status_code not in success_status:
        raise_if_device_session_rejected(status_code, response_payload)
        raise_if_resource_not_found(status_code, response_payload, op_id=op_id)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID" if method == "GET" else "RUNNER_CONFIG_REJECTED",
            "ISP route device request did not return a success status.",
            {
                "op_id": op_id,
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "response_keys": sorted(response_payload.keys()),
            },
        )
    filtered_payload = response_payload
    route_ids: list[Any] = []
    if op_id in GET_OPS and isinstance(response_payload, dict):
        vals = response_payload.get("vals")
        if isinstance(vals, list):
            selected = [
                item
                for item in vals
                if isinstance(item, dict)
                and _matches_route(item, is_ip6=is_ip6, entry_id=entry_id, name=name)
            ]
            filtered_payload = dict(response_payload)
            filtered_payload["vals"] = selected
            route_ids = [item.get("id") for item in selected]
    result: dict[str, Any] = {
        "op_id": op_id,
        "status": "success",
        "status_code": status_code,
        "request": {
            "method": method,
            "path": path,
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "response": filtered_payload,
    }
    if op_id in GET_OPS:
        result["count"] = len(route_ids)
        result["route_ids"] = route_ids
    if op_id in GET_OPS and expect_substring:
        haystack = json.dumps(filtered_payload, ensure_ascii=False)
        if expect_substring not in haystack:
            raise RunnerError(
                "STATE_MISMATCH",
                "ISP route query response does not contain the expected substring.",
                {
                    "op_id": op_id,
                    "name": name,
                    "id": entry_id,
                    "expect_substring": expect_substring,
                    "response_excerpt": haystack[:2000],
                },
            )
        result["expect_substring"] = expect_substring
        result["matched"] = True
    return result


def _request_url(
    base_url: str,
    op_id: str,
    *,
    payload: dict[str, Any] | None,
    is_ip6: bool,
    entry_id: str | None,
) -> str:
    _method, path = _method_path(op_id)
    url = f"{normalize_base_url(base_url)}{path}"
    if op_id in GET_OPS:
        query = {"is_ip6": "true" if is_ip6 else "false"}
        url = f"{url}?{urlencode(query)}"
    elif op_id in DELETE_OPS:
        route_id = _validate_route_id(str((payload or {}).get("id") or entry_id or ""))
        url = f"{url}?{urlencode({'id': route_id})}"
    return url


def _method_path(op_id: str) -> tuple[str, str]:
    try:
        return ISP_ROUTE_ENDPOINTS[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this ISP route operation.",
            {"op_id": op_id},
        ) from exc


def _validate_route_name(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP route name is required (it must match an existing ISP address pool).",
            {"field": "name"},
        )
    name = value.strip()
    if name in {".", ".."}:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP route name must not be '.' or '..'.",
            {"field": "name", "value": value},
        )
    if not _POOL_NAME_RE.match(name):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP route name must be 1-31 chars of letters, digits, Chinese, hyphen or dot.",
            {"field": "name", "value": value},
        )
    return name


def _validate_next_hop(value: str, *, is_ip6: bool) -> str:
    try:
        parsed = ip_address(value)
    except ValueError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP route next hop must be a valid IP address.",
            {"field": "next_hop_addr", "value": value},
        ) from exc
    expected = 6 if is_ip6 else 4
    if parsed.version != expected:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP route next hop family does not match is_ip6.",
            {"field": "next_hop_addr", "value": value, "version": parsed.version, "expected": expected},
        )
    return value


def _validate_preference(value: int | str) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP route preference must be an integer.",
            {"field": "preference", "value": value},
        ) from exc
    if parsed < MIN_PREFERENCE or parsed > MAX_PREFERENCE:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP route preference must be between 1 and 255 (0 is stored as 1 by the device).",
            {"field": "preference", "value": value},
        )
    return parsed


def _validate_route_id(value: Any) -> str:
    if isinstance(value, bool):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP route id must be a positive integer.",
            {"field": "id", "value": value},
        )
    text = str(value).strip() if value is not None else ""
    if not _ROUTE_ID_RE.match(text):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP route id must be a positive integer.",
            {"field": "id", "value": value},
        )
    return text


def _blank_to_none(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        return str(value)
    text = value.strip()
    return text or None


def _matches_route(
    entry: dict[str, Any],
    *,
    is_ip6: bool,
    entry_id: str | None,
    name: str | None,
) -> bool:
    if bool(entry.get("is_ip6")) != bool(is_ip6):
        return False
    if entry_id is not None and str(entry.get("id")) != str(entry_id):
        return False
    if name is None:
        return True
    entry_name = entry.get("name")
    if not isinstance(entry_name, str):
        return False
    prefix = _ISP_POOL_PREFIXES["ipv6" if is_ip6 else "ipv4"]
    raw = name.strip()
    if raw.startswith(prefix) and len(raw) > len(prefix):
        raw = raw[len(prefix) :]
    return entry_name == raw or entry_name == prefix + raw
