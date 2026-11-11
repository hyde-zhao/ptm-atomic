"""NGFW IP-MAC binding runner for /api/v1/ipmacbind.

契约来源（2026-11-10 DUT3 真机实测，10.113.55.172）：

- 创建 ``POST /api/v1/ipmacbind`` body ``{"val": {name, desc, ipAddress, physAddress, unique}}``
  → ``{"msg": "success"}``（**不返回 id**）。
- 查询 ``GET /api/v1/ipmacbind?page&size&is_ip6=true|false``
  → ``{"count": N, "vals": [{"binds": [ {name, desc, ipAddress, physAddress, unique}, ... ]}]}``
  —— 嵌套结构 ``vals[].binds[]``，条目**没有 id 字段**。
- 编辑 ``PUT /api/v1/ipmacbind`` body ``{"id": <规则名或数字id>, "val": {...}}``
  —— 实测 ``id`` 传**规则名**即可成功（无需设备内部数字 id）。
- 删除 ``DELETE /api/v1/ipmacbind`` body ``{"id": "<规则名>"}``（body 传名称，不是 query）。
- 批量删除 ``POST /api/v1/batch`` body
  ``{"batch": [{"method": "DELETE", "resource": "/api/v1/ipmacbind", "body": {"id": [name, ...]}}]}``。
- 业务错误码：``eIpmacBindIpExists``（IP 已被绑定）、``eIpmacBindUnique``
  （MAC 已被占用，不能启用唯一性）。

语义：``unique=true`` = 严格绑定（IP/MAC 双向唯一校验）；``unique=false`` = 非严格绑定
（允许多对一）。IPv4/IPv6 由 ``ipAddress`` 自动识别（创建 body 无 is_ip6 字段），
查询用 ``is_ip6`` 选择地址族。
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file


SUCCESS_STATUS = {200, 201, 202}
GET_SUCCESS_STATUS = {200}
IPMACBIND_ENDPOINTS = {
    "fw_config_ipmacbind": ("POST", "/api/v1/ipmacbind"),
    "fw_update_ipmacbind": ("PUT", "/api/v1/ipmacbind"),
    "fw_verify_ipmacbind": ("GET", "/api/v1/ipmacbind"),
    # 2026-11-11 DUT1（生产版本）实测：单条 DELETE /api/v1/ipmacbind {"id":"<name>"}
    # 返回 {"msg":"success"} 但**不生效**（条目仍在）；/api/v1/batch 的 DELETE item
    # 才真正删除（DUT3 与 DUT1 均验证）。故单删统一改走 batch 通道（单 id item）。
    "fw_delete_ipmacbind": ("POST", "/api/v1/batch"),
    "fw_delete_batch_ipmacbind": ("POST", "/api/v1/batch"),
}
GET_OPS = {"fw_verify_ipmacbind"}
NO_BODY_OPS = {"fw_verify_ipmacbind"}
BATCH_OPS = {"fw_delete_ipmacbind", "fw_delete_batch_ipmacbind"}
IPMACBIND_RESOURCE = "/api/v1/ipmacbind"

MAC_ADDRESS_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")


def build_ipmacbind_payload(
    *,
    name: str,
    ip_address: str,
    phys_address: str,
    desc: str = "",
    unique: bool = False,
    entry_id: str = "",
    op_id: str,
) -> dict[str, Any]:
    """构建创建/编辑 payload。

    编辑（``fw_update_ipmacbind``）的 ``id`` 用 ``entry_id``（默认等于新 ``name``）——
    实测设备接受规则名作为 id，无需内部数字 id。
    """
    _validate_non_empty("name", name)
    _validate_non_empty("ip_address", ip_address)
    _validate_mac_address("phys_address", phys_address)
    val = {
        "name": name,
        "desc": desc or "",
        "ipAddress": ip_address,
        "physAddress": phys_address,
        "unique": bool(unique),
    }
    if op_id == "fw_update_ipmacbind":
        return {"id": entry_id or name, "val": val}
    return {"val": val}


def build_ipmacbind_delete_payload(*, entry_id: str) -> dict[str, Any]:
    """单条删除 → /api/v1/batch 单 item（DUT1 单条 DELETE 接口静默不删）。"""
    _validate_non_empty("id", entry_id)
    return {
        "batch": [
            {
                "method": "DELETE",
                "resource": IPMACBIND_RESOURCE,
                "body": {"id": [str(entry_id)]},
            }
        ]
    }


def build_ipmacbind_batch_delete_payload(*, entry_ids: list[str]) -> dict[str, Any]:
    if not entry_ids:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "At least one entry id is required for batch delete.",
            {"field": "entry_ids"},
        )
    for entry_id in entry_ids:
        _validate_non_empty("id", str(entry_id or ""))
    return {
        "batch": [
            {
                "method": "DELETE",
                "resource": IPMACBIND_RESOURCE,
                "body": {"id": [str(x) for x in entry_ids]},
            }
        ]
    }


def validate_ipmacbind_payload(payload: dict[str, Any], *, op_id: str) -> dict[str, Any]:
    """执行前静态校验 payload 形状（dry-run/execute 共用）。"""
    if op_id in NO_BODY_OPS:
        return payload
    if op_id in BATCH_OPS:
        return _validate_batch_payload(payload)
    val = payload.get("val")
    if not isinstance(val, dict):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "IP-MAC binding payload val object is required.",
            {"field": "val"},
        )
    _validate_non_empty("name", str(val.get("name") or ""))
    _validate_non_empty("ipAddress", str(val.get("ipAddress") or ""))
    _validate_mac_address("physAddress", str(val.get("physAddress") or ""))
    if not isinstance(val.get("unique"), bool):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "IP-MAC binding unique field must be a boolean.",
            {"field": "unique", "value": val.get("unique")},
        )
    if op_id == "fw_update_ipmacbind":
        _validate_non_empty("id", str(payload.get("id") or ""))
    return payload


def build_ipmacbind_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    page: int,
    size: int,
    is_ip6: int = 0,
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
            "url": _request_url(base_url, op_id, page=page, size=size, is_ip6=is_ip6),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None if op_id in NO_BODY_OPS else payload,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_ipmacbind(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    page: int,
    size: int,
    is_ip6: int = 0,
    verify_tls: bool,
    timeout: float,
    filter_name: str = "",
    filter_ip: str = "",
    unique_only: bool = False,
    aggregate_page_size: int | None = None,
) -> dict[str, Any]:
    method, path = _method_path(op_id)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    def _fetch_single(req_page: int, req_size: int):
        status, body, _txt = request_json(
            method,
            _request_url(base_url, op_id, page=req_page, size=req_size, is_ip6=is_ip6),
            headers=headers,
            json_payload=None if op_id in NO_BODY_OPS else payload,
            timeout=timeout,
            verify_tls=verify_tls,
        )
        if status not in (GET_SUCCESS_STATUS if method == "GET" else SUCCESS_STATUS):
            raise_if_device_session_rejected(status, body)
            raise RunnerError(
                "RUNNER_RESPONSE_INVALID" if method == "GET" else "RUNNER_CONFIG_REJECTED",
                "IP-MAC binding device request did not return a success status.",
                {
                    "op_id": op_id,
                    "status_code": status,
                    "err_code": body.get("errCode"),
                    "err_msg": body.get("errMsg") or body.get("message"),
                    "response_keys": sorted(body.keys()),
                },
            )
        return body

    if op_id in GET_OPS and aggregate_page_size is not None:
        response_payload = fetch_all_ipmacbind_pages(
            _fetch_single, page_size=int(aggregate_page_size)
        )
        status_code = 200
    else:
        status_code, response_payload, _text = request_json(
            method,
            _request_url(base_url, op_id, page=page, size=size, is_ip6=is_ip6),
            headers=headers,
            json_payload=None if op_id in NO_BODY_OPS else payload,
            timeout=timeout,
            verify_tls=verify_tls,
        )
    success_status = GET_SUCCESS_STATUS if method == "GET" else SUCCESS_STATUS
    if status_code not in success_status:
        raise_if_device_session_rejected(status_code, response_payload)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID" if method == "GET" else "RUNNER_CONFIG_REJECTED",
            "IP-MAC binding device request did not return a success status.",
            {
                "op_id": op_id,
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "response_keys": sorted(response_payload.keys()),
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
    if op_id in GET_OPS:
        binds = extract_ipmacbind_entries(response_payload)
        matched = filter_ipmacbind_entries(
            binds,
            name=filter_name,
            ip_address=filter_ip,
            unique_only=unique_only,
        )
        result.update(
            {
                "count": response_payload.get("count"),
                "binds": binds,
                "matched": matched,
                "matched_count": len(matched),
            }
        )
        # 翻页聚合发生时透出聚合元信息（pages/page_size/truncated）
        for key in ("pages", "page_size", "truncated"):
            if key in response_payload:
                result[key] = response_payload[key]
    return result


DEFAULT_MAX_PAGES = 100


def fetch_all_ipmacbind_pages(
    fetch_page,
    *,
    page_size: int,
    max_pages: int = DEFAULT_MAX_PAGES,
) -> dict[str, Any]:
    """按 ``count``/``page_size`` 翻页聚合 IP-MAC 绑定条目。

    与通用 ``pagination.fetch_all_pages`` 的区别：ipmacbind 的响应是嵌套结构
    ``{"count": N, "vals": [{"binds": [...]}]}``，通用实现按 ``len(vals)`` 判页，
    会因每页仅 1 个组而在第一页误停。本函数改用 **count（总条数）** 判终止：
    页数 = ceil(count / page_size)，逐页合并 ``vals[].binds[]``。

    返回形状与单页响应兼容（``vals``/``count``）+ ``pages``/``page_size``/``truncated``。
    """
    if page_size < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Page size for aggregated verify must be a positive integer.",
            {"field": "page_size", "value": page_size},
        )
    entries: list[dict[str, Any]] = []
    total = None
    pages = 0
    truncated = False
    for page in range(1, max_pages + 1):
        response = fetch_page(page, page_size)
        pages = page
        if not isinstance(response, dict):
            break
        if total is None and isinstance(response.get("count"), int):
            total = response["count"]
        page_entries = extract_ipmacbind_entries(response)
        entries.extend(page_entries)
        if isinstance(total, int) and len(entries) >= total:
            break
        if not page_entries:
            break
        if page == max_pages:
            truncated = True
    return {
        "vals": [{"binds": entries}],
        "count": total if isinstance(total, int) else len(entries),
        "pages": pages,
        "page_size": page_size,
        "truncated": truncated,
    }


def extract_ipmacbind_entries(response: dict[str, Any]) -> list[dict[str, Any]]:
    """解析嵌套结构 ``vals[].binds[]``（遍历全部组，兼容多组返回）。"""
    entries: list[dict[str, Any]] = []
    vals = response.get("vals") if isinstance(response, dict) else None
    for group in vals or []:
        if not isinstance(group, dict):
            continue
        for bind in group.get("binds") or []:
            if isinstance(bind, dict):
                entries.append(bind)
    return entries


def filter_ipmacbind_entries(
    entries: list[dict[str, Any]],
    *,
    name: str = "",
    ip_address: str = "",
    unique_only: bool = False,
) -> list[dict[str, Any]]:
    """本地过滤：按 name / IP 精确匹配，或只看 unique=true 的条目。"""
    out = entries
    if name:
        out = [e for e in out if str(e.get("name") or "") == name]
    if ip_address:
        out = [e for e in out if str(e.get("ipAddress") or "") == ip_address]
    if unique_only:
        out = [e for e in out if bool(e.get("unique"))]
    return out


def _request_url(base_url: str, op_id: str, *, page: int, size: int, is_ip6: int = 0) -> str:
    _method, path = _method_path(op_id)
    url = f"{normalize_base_url(base_url)}{path}"
    if op_id in GET_OPS:
        _validate_positive_int("page", page)
        _validate_positive_int("size", size)
        _validate_is_ip6(is_ip6)
        # 实测设备 query 参数为字符串 "true"/"false"（不是 Python bool）
        query = {"page": page, "size": size, "is_ip6": "true" if int(is_ip6) else "false"}
        url = f"{url}?{urlencode(query)}"
    return url


def _method_path(op_id: str) -> tuple[str, str]:
    try:
        return IPMACBIND_ENDPOINTS[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this IP-MAC binding operation.",
            {"op_id": op_id},
        ) from exc


def _validate_batch_payload(payload: dict[str, Any]) -> dict[str, Any]:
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
        if item.get("method") != "DELETE" or item.get("resource") != IPMACBIND_RESOURCE:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Batch item only supports DELETE on /api/v1/ipmacbind.",
                {"method": item.get("method"), "resource": item.get("resource")},
            )
        body = item.get("body")
        if not isinstance(body, dict):
            raise RunnerError("RUNNER_VALIDATION_FAILED", "Batch item body must be an object.", {"field": "body"})
        ids = body.get("id")
        if not isinstance(ids, list) or not ids:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Batch item body.id must be a non-empty list.",
                {"field": "body.id"},
            )
        for entry_id in ids:
            _validate_non_empty("body.id[]", str(entry_id or ""))
    return payload


def _validate_mac_address(field: str, value: str) -> str:
    _validate_non_empty(field, value)
    if not MAC_ADDRESS_RE.match(value):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "IP-MAC binding physAddress must be a valid MAC address.",
            {"field": field, "value": value},
        )
    return value


def _validate_non_empty(field: str, value: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Required IP-MAC binding field is empty.",
            {"field": field},
        )


def _validate_positive_int(field: str, value: int | str) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "IP-MAC binding integer field is invalid.",
            {"field": field, "value": value},
        ) from exc
    if parsed < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "IP-MAC binding integer field must be positive.",
            {"field": field, "value": parsed},
        )
    return parsed


def _validate_is_ip6(value: int | str) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "IP-MAC binding is_ip6 field must be 0 (IPv4) or 1 (IPv6).",
            {"field": "is_ip6", "value": value},
        ) from exc
    if parsed not in (0, 1):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "IP-MAC binding is_ip6 field must be 0 (IPv4) or 1 (IPv6).",
            {"field": "is_ip6", "value": parsed},
        )
    return parsed
