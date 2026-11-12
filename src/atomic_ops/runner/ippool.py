"""NGFW NAT IPv4 address-pool runner for /api/v1/ippool (type=5)."""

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

IPPOOL_ENDPOINTS = {
    "fw_config_ippool": ("POST", "/api/v1/ippool"),
    "fw_update_ippool": ("PUT", "/api/v1/ippool"),
    "fw_delete_ippool": ("DELETE", "/api/v1/ippool"),
    "fw_delete_batch_ippool": ("POST", "/api/v1/batch"),
    "fw_verify_ippool": ("GET", "/api/v1/ippool"),
}
GET_OPS = {"fw_verify_ippool"}
DELETE_OPS = {"fw_delete_ippool"}
BATCH_OPS = {"fw_delete_batch_ippool"}
NO_BODY_OPS = GET_OPS | DELETE_OPS
PAGINATED_OPS = GET_OPS
IPPOOL_RESOURCE = "/api/v1/ippool"
NAT_POOL_TYPE = 5
NAT_POOL_QUERY = {"type": "NAT", "config_source": "0,18"}

_POOL_NAME_RE = re.compile(r"^[A-Za-z0-9一-鿿._\-]{1,31}$")
_PORT_RANGE_RE = re.compile(r"^[^~]+~[^~]+$")


def build_ippool_payload(
    *,
    name: str,
    desc: str = "",
    ranges: list[Any] | None = None,
    blackhole_router: bool = False,
) -> dict[str, Any]:
    name = _validate_pool_name(name)
    return {
        "val": {
            "name": name,
            "desc": desc,
            "type": NAT_POOL_TYPE,
            "networks": [],
            "ranges": _validate_ranges(ranges),
            "blackHoleRouter": bool(blackhole_router),
        }
    }


def build_ippool_update_payload(
    *,
    entry_id: str,
    name: str,
    desc: str = "",
    ranges: list[Any] | None = None,
    blackhole_router: bool = False,
) -> dict[str, Any]:
    entry_id = _validate_pool_name(entry_id)
    config_payload = build_ippool_payload(
        name=name, desc=desc, ranges=ranges, blackhole_router=blackhole_router
    )
    return {"id": entry_id, "val": config_payload["val"]}


def build_ippool_batch_delete_payload(*, entry_ids: list[str]) -> dict[str, Any]:
    """委托 runner/batch.py 构造批量删除（STORY-REM-02-04 的单点锚点）。

    地址池以名字为 id，设备对同 item 多 id 的容忍度未实测，故固定
    ``carrier="per_id_item"``：每个名字一个 batch item，与 v1.0 形态逐字节等价。
    """
    return build_batch_delete_payload(
        entry_ids=entry_ids,
        resource=IPPOOL_RESOURCE,
        validate_entry=_validate_pool_name,
        carrier="per_id_item",
    )


def validate_ippool_payload(payload: dict[str, Any], *, op_id: str) -> dict[str, Any]:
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
            raise RunnerError("RUNNER_VALIDATION_FAILED", "Batch item must be an object.", {"field": "batch"})
        if item.get("method") != "DELETE" or item.get("resource") != IPPOOL_RESOURCE:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"Batch NAT address-pool delete only supports DELETE {IPPOOL_RESOURCE} items.",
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
    return payload


def build_ippool_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    page: int,
    size: int,
    verify_tls: bool,
    timeout: float,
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
            "url": _request_url(base_url, op_id, page=page, size=size, payload=payload),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None if op_id in NO_BODY_OPS else payload,
        },
        "name": name,
        "expect_substring": expect_substring,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_ippool(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    page: int,
    size: int,
    verify_tls: bool,
    timeout: float,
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
        _request_url(base_url, op_id, page=page, size=size, payload=payload),
        headers=headers,
        json_payload=None if op_id in NO_BODY_OPS else payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    success_status = GET_SUCCESS_STATUS if method == "GET" else SUCCESS_STATUS
    if status_code not in success_status:
        raise_if_device_session_rejected(status_code, response_payload)
        # 目标资源不存在 == 目标状态已达成（幂等删除契约，权威门见 errors.py 登记表）
        raise_if_resource_not_found(status_code, response_payload, op_id=op_id)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID" if method == "GET" else "RUNNER_CONFIG_REJECTED",
            "NAT address-pool device request did not return a success status.",
            {
                "op_id": op_id,
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "response_keys": sorted(response_payload.keys()),
            },
        )
    if op_id in GET_OPS and name and isinstance(response_payload, dict):
        # 客户端按 name 收敛（设备 GET 无 name 过滤参数），使 refcnt 等
        # 单条断言不与其他同名无关条目混淆。
        vals = response_payload.get("vals")
        if isinstance(vals, list):
            filtered = [item for item in vals if isinstance(item, dict) and item.get("name") == name]
            response_payload = dict(response_payload)
            response_payload["vals"] = filtered
            response_payload["count"] = len(filtered)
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
    if op_id in GET_OPS and expect_substring:
        haystack = json.dumps(response_payload, ensure_ascii=False)
        if expect_substring not in haystack:
            raise RunnerError(
                "STATE_MISMATCH",
                "NAT address-pool query response does not contain the expected substring.",
                {
                    "op_id": op_id,
                    "name": name,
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
    page: int,
    size: int,
    payload: dict[str, Any] | None,
) -> str:
    _method, path = _method_path(op_id)
    url = f"{normalize_base_url(base_url)}{path}"
    if op_id in PAGINATED_OPS:
        _validate_pagination(page, size)
        query: dict[str, Any] = {"page": page, "size": size}
        query.update(NAT_POOL_QUERY)
        url = f"{url}?{urlencode(query, doseq=True)}"
    elif op_id in DELETE_OPS:
        entry_id = str((payload or {}).get("id") or "")
        _validate_pool_name(entry_id)
        url = f"{url}?{urlencode({'id': entry_id})}"
    return url


def _method_path(op_id: str) -> tuple[str, str]:
    try:
        return IPPOOL_ENDPOINTS[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this NAT address-pool operation.",
            {"op_id": op_id},
        ) from exc


def _validate_pool_name(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "NAT address-pool name is required.",
            {"field": "name"},
        )
    name = value.strip()
    if name in {".", ".."}:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "NAT address-pool name must not be '.' or '..'.",
            {"field": "name", "value": value},
        )
    if not _POOL_NAME_RE.match(name):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "NAT address-pool name must be 1-31 chars of letters, digits, Chinese, hyphen or dot.",
            {"field": "name", "value": value},
        )
    return name


def _validate_ranges(ranges: list[Any] | None) -> list[dict[str, str]]:
    if ranges is None:
        return []
    if not isinstance(ranges, list) or not ranges:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "NAT address-pool ranges must be a non-empty list.",
            {"field": "ranges"},
        )
    normalized: list[dict[str, str]] = []
    for item in ranges:
        if isinstance(item, str):
            if not _PORT_RANGE_RE.match(item):
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "Each range string must use START~END form.",
                    {"field": "ranges", "value": item},
                )
            start, end = item.split("~", 1)
        elif isinstance(item, dict):
            start, end = item.get("start"), item.get("end")
        else:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Each range entry must be a START~END string or an object with start/end.",
                {"field": "ranges"},
            )
        _validate_ipv4("start", start)
        _validate_ipv4("end", end)
        if int(ip_address(start)) > int(ip_address(end)):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "NAT address-pool range start must not be greater than end.",
                {"field": "ranges", "start": start, "end": end},
            )
        normalized.append({"start": start, "end": end})
    return normalized


def _validate_ipv4(field: str, value: Any) -> None:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "NAT address-pool range bounds are required.",
            {"field": field},
        )
    try:
        parsed = ip_address(value)
    except ValueError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "NAT address-pool range bound must be a valid IPv4 address.",
            {"field": field, "value": value},
        ) from exc
    if parsed.version != 4:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "NAT address-pool range bound must be an IPv4 address.",
            {"field": field, "version": parsed.version},
        )


def _validate_pagination(page: int, size: int) -> None:
    _validate_positive_int("page", page)
    _validate_positive_int("size", size)


def _validate_positive_int(field: str, value: int | str) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "NAT address-pool field must be a positive integer.",
            {"field": field},
        ) from exc
    if parsed < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "NAT address-pool field must be a positive integer.",
            {"field": field, "value": value},
        )
    return parsed
