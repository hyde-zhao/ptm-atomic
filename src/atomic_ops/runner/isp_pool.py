"""NGFW ISP address-pool runner for /api/v1/ippool and /api/v1/ip6pool (type=7).

Live contract (probed 2026-11-12 on 10.113.55.102):

- Both endpoints store ISP pools with ``type: 7``; ``GET ...?type=7`` returns
  the user-created ISP pools, while ``type=ISP`` returns only the predefined
  ISP libraries (config_source=18), so verification queries ``type=7``.
- The list entry ``name`` carries the family prefix (``IPV4_ISP<name>`` /
  ``IPV6_ISP<name>``); ``PUT`` takes the raw name as top-level ``id``, while
  single ``DELETE ?id=`` and batch ``body.id`` items need the prefixed id.
- A pool must carry at least one range or one network: an empty body is
  rejected by the device with ``eRequestParam`` ("IP地址不能为空").
- Batch delete accepts all prefixed ids in one batch item; the two-id probe
  deleted both pools, so the shared helper's ``single_item`` carrier is used.
- Repeat single delete answers 400 ``eObjGetNoExist``; ``fw_delete_isp_*``
  ops are registered for idempotent RESOURCE_NOT_FOUND mapping.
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
ISP_POOL_TYPE = 7
ISP_POOL_QUERY = {"type": ISP_POOL_TYPE}

FAMILY_IPV4 = "ipv4"
FAMILY_IPV6 = "ipv6"
FAMILIES = (FAMILY_IPV4, FAMILY_IPV6)

ISP_POOL_RESOURCES = {
    FAMILY_IPV4: "/api/v1/ippool",
    FAMILY_IPV6: "/api/v1/ip6pool",
}
ISP_POOL_PREFIXES = {
    FAMILY_IPV4: "IPV4_ISP",
    FAMILY_IPV6: "IPV6_ISP",
}
ISP_POOL_ENDPOINTS = {
    "fw_config_isp_ippool": (FAMILY_IPV4, "POST", "/api/v1/ippool"),
    "fw_update_isp_ippool": (FAMILY_IPV4, "PUT", "/api/v1/ippool"),
    "fw_delete_isp_ippool": (FAMILY_IPV4, "DELETE", "/api/v1/ippool"),
    "fw_delete_batch_isp_ippool": (FAMILY_IPV4, "POST", "/api/v1/batch"),
    "fw_verify_isp_ippool": (FAMILY_IPV4, "GET", "/api/v1/ippool"),
    "fw_config_isp_ip6pool": (FAMILY_IPV6, "POST", "/api/v1/ip6pool"),
    "fw_update_isp_ip6pool": (FAMILY_IPV6, "PUT", "/api/v1/ip6pool"),
    "fw_delete_isp_ip6pool": (FAMILY_IPV6, "DELETE", "/api/v1/ip6pool"),
    "fw_delete_batch_isp_ip6pool": (FAMILY_IPV6, "POST", "/api/v1/batch"),
    "fw_verify_isp_ip6pool": (FAMILY_IPV6, "GET", "/api/v1/ip6pool"),
}
GET_OPS = {"fw_verify_isp_ippool", "fw_verify_isp_ip6pool"}
DELETE_OPS = {"fw_delete_isp_ippool", "fw_delete_isp_ip6pool"}
BATCH_OPS = {"fw_delete_batch_isp_ippool", "fw_delete_batch_isp_ip6pool"}
NO_BODY_OPS = GET_OPS | DELETE_OPS

# ===== 引用计数查询（/api/v1/refcount，2026-11-18 在 10.113.55.102 实测）=====
#   GET /api/v1/refcount?module=ippool|ip6pool&key=<prefixed name>&page=&size=
# 返回 {"data": {"current_module": "", "total": N,
#               "counts": [{"module": "<引用方模块>", "count": N}, ...],
#               "vals": [{"id": "<引用方 id>", "refence_module": "<模块>",
#                         "aliases": "", "count": N}, ...]}}
# - module 大小写敏感（IPPool/bogus 均 400 eRequestParam），只支持 ippool/ip6pool。
# - key 必须是带族前缀的池名：裸名 gouhonglin 会命中另一个非 ISP 池对象
#   （被 ipv4netpolicy 引用，total=3），因此 runner 统一补 IPV4_ISP/IPV6_ISP 前缀。
# - 池无引用或 key 不存在时仍返回 200，且 counts/vals 为 null、total=0。
# - page/size 只裁剪 vals；total/counts 始终是全局汇总。
REFCOUNT_PATH = "/api/v1/refcount"
ISP_REFCOUNT_MODULES = {FAMILY_IPV4: "ippool", FAMILY_IPV6: "ip6pool"}
ISP_REFCOUNT_OPS = {
    "fw_verify_isp_ippool_refcount": FAMILY_IPV4,
    "fw_verify_isp_ip6pool_refcount": FAMILY_IPV6,
}

_POOL_NAME_RE = re.compile(r"^[A-Za-z0-9一-鿿._\-]{1,31}$")
_RANGE_RE = re.compile(r"^[^~]+~[^~]+$")


def build_isp_pool_payload(
    *,
    family: str,
    name: str,
    desc: str = "",
    ranges: list[Any] | None = None,
    networks: list[Any] | None = None,
) -> dict[str, Any]:
    family = _validate_family(family)
    name = _validate_pool_name(name)
    normalized_ranges = _validate_ranges(family, ranges)
    normalized_networks = _validate_networks(family, networks)
    if not normalized_ranges and not normalized_networks:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address pool requires at least one range or network.",
            {"fields": ["ranges", "networks"]},
        )
    return {
        "val": {
            "name": name,
            "desc": desc,
            "type": ISP_POOL_TYPE,
            "ranges": normalized_ranges,
            "networks": normalized_networks,
        }
    }


def build_isp_pool_update_payload(
    *,
    family: str,
    entry_id: str,
    name: str | None = None,
    desc: str = "",
    ranges: list[Any] | None = None,
    networks: list[Any] | None = None,
) -> dict[str, Any]:
    family = _validate_family(family)
    raw_id = _normalize_entry_id(family, entry_id, raw=True)
    raw_name = _normalize_entry_id(family, name, raw=True) if name is not None else raw_id
    payload = build_isp_pool_payload(
        family=family,
        name=raw_name,
        desc=desc,
        ranges=ranges,
        networks=networks,
    )
    return {"id": raw_id, "val": payload["val"]}


def build_isp_pool_batch_delete_payload(
    *, family: str, entry_ids: list[str]
) -> dict[str, Any]:
    family = _validate_family(family)
    prefixed_ids = [_normalize_entry_id(family, entry_id) for entry_id in entry_ids]
    return build_batch_delete_payload(
        entry_ids=prefixed_ids,
        resource=ISP_POOL_RESOURCES[family],
        validate_entry=lambda value: _validate_prefixed_entry_id(family, value),
        carrier="single_item",
    )


def validate_isp_pool_payload(
    payload: dict[str, Any], *, op_id: str, family: str
) -> dict[str, Any]:
    if op_id not in BATCH_OPS:
        return payload
    resource = ISP_POOL_RESOURCES[family]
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
        if item.get("method") != "DELETE" or item.get("resource") != resource:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"Batch ISP address-pool delete only supports DELETE {resource} items.",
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
            _validate_prefixed_entry_id(family, entry_id)
    return payload


def build_isp_pool_dry_run(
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
    family, method, _path = _method_path(op_id)
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _request_url(
                base_url, op_id, family=family, page=page, size=size, payload=payload
            ),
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


def execute_isp_pool(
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
    family, method, path = _method_path(op_id)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    status_code, response_payload, _text = request_json(
        method,
        _request_url(base_url, op_id, family=family, page=page, size=size, payload=payload),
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
            "ISP address-pool device request did not return a success status.",
            {
                "op_id": op_id,
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "response_keys": sorted(response_payload.keys()),
            },
        )
    route_count: int | None = None
    filtered_payload = response_payload
    if op_id in GET_OPS and isinstance(response_payload, dict):
        vals = response_payload.get("vals")
        if isinstance(vals, list) and name:
            vals = [
                item
                for item in vals
                if isinstance(item, dict) and _matches_pool_name(family, item.get("name"), name)
            ]
        if isinstance(vals, list):
            filtered_payload = dict(response_payload)
            filtered_payload["vals"] = vals
            filtered_payload["count"] = len(vals)
            route_count = len(vals)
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
    if route_count is not None:
        result["count"] = route_count
    if op_id in GET_OPS and expect_substring:
        haystack = json.dumps(filtered_payload, ensure_ascii=False)
        if expect_substring not in haystack:
            raise RunnerError(
                "STATE_MISMATCH",
                "ISP address-pool query response does not contain the expected substring.",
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


def _refcount_family(op_id: str) -> str:
    family = ISP_REFCOUNT_OPS.get(op_id)
    if family is None:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unsupported ISP reference-count operation.",
            {"op_id": op_id, "supported": sorted(ISP_REFCOUNT_OPS)},
        )
    return family


def build_isp_pool_refcount_url(
    base_url: str,
    *,
    family: str,
    key: str,
    page: int | str = 1,
    size: int | str = 10,
) -> str:
    """拼接 ISP 池引用计数查询 URL（key 统一规范化为带族前缀的池名）。"""
    family = _validate_family(family)
    normalized_key = _normalize_entry_id(family, key)
    page = _validate_positive_int("page", page)
    size = _validate_positive_int("size", size)
    query = urlencode(
        {
            "module": ISP_REFCOUNT_MODULES[family],
            "key": normalized_key,
            "page": page,
            "size": size,
        }
    )
    return f"{normalize_base_url(base_url)}{REFCOUNT_PATH}?{query}"


def _parse_expect_total(expect_total: Any) -> int | None:
    if expect_total is None:
        return None
    try:
        return int(expect_total)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "expect_total must be an integer.",
            {"field": "expect_total", "value": expect_total},
        ) from exc


def build_isp_pool_refcount_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    key: str,
    page: int | str = 1,
    size: int | str = 10,
    expect_total: int | str | None = None,
    verify_tls: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    family = _refcount_family(op_id)
    expected = _parse_expect_total(expect_total)
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "GET",
            "url": build_isp_pool_refcount_url(
                base_url, family=family, key=key, page=page, size=size
            ),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None,
        },
        "module": ISP_REFCOUNT_MODULES[family],
        "key": _normalize_entry_id(family, key),
        "expect_total": expected,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_isp_pool_refcount(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    key: str,
    page: int | str = 1,
    size: int | str = 10,
    expect_total: int | str | None = None,
    verify_tls: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """查询 ISP 池引用计数，把 total/counts/referers 提到 data 顶层。

    expect_total 是真实断言：total 不等于期望值即抛 RUNNER_STATE_MISMATCH。
    """
    family = _refcount_family(op_id)
    module = ISP_REFCOUNT_MODULES[family]
    normalized_key = _normalize_entry_id(family, key)
    expected = _parse_expect_total(expect_total)
    url = build_isp_pool_refcount_url(
        base_url, family=family, key=normalized_key, page=page, size=size
    )
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    status_code, response_payload, _text = request_json(
        "GET",
        url,
        headers=headers,
        json_payload=None,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in GET_SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response_payload)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "ISP address-pool reference-count query did not return a success status.",
            {
                "op_id": op_id,
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "response_keys": sorted(response_payload.keys()),
            },
        )
    inner = response_payload.get("data")
    inner = inner if isinstance(inner, dict) else {}
    total = int(inner.get("total") or 0)
    counts = inner.get("counts") or []
    referers = inner.get("vals") or []
    if expected is not None and total != expected:
        raise RunnerError(
            "RUNNER_STATE_MISMATCH",
            f"引用计数不符：期望 {expected}，实际 {total}。",
            {"op_id": op_id, "module": module, "key": normalized_key, "expect_total": expected, "actual_total": total},
        )
    return {
        "op_id": op_id,
        "status": "success",
        "status_code": status_code,
        "request": {
            "method": "GET",
            "path": REFCOUNT_PATH,
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "response": response_payload,
        # 便捷字段（用例 success_condition 可直接断言 data.total / data.counts）
        "module": module,
        "key": normalized_key,
        "total": total,
        "counts": counts,
        "referers": referers,
    }


def _request_url(
    base_url: str,
    op_id: str,
    *,
    family: str,
    page: int,
    size: int,
    payload: dict[str, Any] | None,
) -> str:
    _family, _method, path = _method_path(op_id)
    url = f"{normalize_base_url(base_url)}{path}"
    if op_id in GET_OPS:
        _validate_positive_int("page", page)
        _validate_positive_int("size", size)
        query: dict[str, Any] = {"page": page, "size": size}
        query.update(ISP_POOL_QUERY)
        url = f"{url}?{urlencode(query, doseq=True)}"
    elif op_id in DELETE_OPS:
        entry_id = str((payload or {}).get("id") or "")
        prefixed = _normalize_entry_id(family, entry_id)
        url = f"{url}?{urlencode({'id': prefixed})}"
    return url


def _method_path(op_id: str) -> tuple[str, str, str]:
    try:
        return ISP_POOL_ENDPOINTS[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this ISP address-pool operation.",
            {"op_id": op_id},
        ) from exc


def _validate_family(family: str) -> str:
    if family not in FAMILIES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool family must be ipv4 or ipv6.",
            {"field": "family", "value": family},
        )
    return family


def _validate_pool_name(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool name is required.",
            {"field": "name"},
        )
    name = value.strip()
    if name in {".", ".."}:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool name must not be '.' or '..'.",
            {"field": "name", "value": value},
        )
    if not _POOL_NAME_RE.match(name):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool name must be 1-31 chars of letters, digits, Chinese, hyphen or dot.",
            {"field": "name", "value": value},
        )
    return name


def _normalize_entry_id(family: str, value: str, *, raw: bool = False) -> str:
    """Normalize a user-supplied ISP pool reference.

    ``PUT`` takes the raw name as top-level id; single delete and batch delete
    take the prefixed ``IPV4_ISP<name>`` / ``IPV6_ISP<name>`` id. Both the raw
    name and the prefixed id are accepted on the CLI and normalized here.
    """
    family = _validate_family(family)
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool id is required.",
            {"field": "id"},
        )
    candidate = value.strip()
    prefix = ISP_POOL_PREFIXES[family]
    if candidate.startswith(prefix) and len(candidate) > len(prefix):
        candidate = candidate[len(prefix) :]
    name = _validate_pool_name(candidate)
    return name if raw else prefix + name


def _validate_prefixed_entry_id(family: str, value: Any) -> None:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool batch id must be a non-empty string.",
            {"field": "id"},
        )
    _normalize_entry_id(family, value)


def _validate_ranges(family: str, ranges: list[Any] | None) -> list[dict[str, str]]:
    if ranges is None:
        return []
    if not isinstance(ranges, list):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool ranges must be a list.",
            {"field": "ranges"},
        )
    version = 4 if family == FAMILY_IPV4 else 6
    normalized: list[dict[str, str]] = []
    for item in ranges:
        if isinstance(item, str):
            if not _RANGE_RE.match(item):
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
        start_text = _validate_ip(family, "start", start)
        end_text = _validate_ip(family, "end", end)
        if int(ip_address(start_text)) > int(ip_address(end_text)):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ISP address-pool range start must not be greater than end.",
                {"field": "ranges", "start": start_text, "end": end_text},
            )
        normalized.append({"start": start_text, "end": end_text})
    return normalized


def _validate_networks(family: str, networks: list[Any] | None) -> list[dict[str, str]]:
    if networks is None:
        return []
    if not isinstance(networks, list):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool networks must be a list.",
            {"field": "networks"},
        )
    max_prefix = 32 if family == FAMILY_IPV4 else 128
    normalized: list[dict[str, str]] = []
    for item in networks:
        if isinstance(item, str):
            if "/" not in item:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "Each network string must use ADDRESS/MASK form.",
                    {"field": "networks", "value": item},
                )
            ipaddr, mask = item.split("/", 1)
        elif isinstance(item, dict):
            ipaddr, mask = item.get("ipaddr"), item.get("mask")
        else:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Each network entry must be an ADDRESS/MASK string or an object with ipaddr/mask.",
                {"field": "networks"},
            )
        ipaddr_text = _validate_ip(family, "ipaddr", ipaddr)
        mask_text = _normalize_mask(mask, max_prefix)
        normalized.append({"ipaddr": ipaddr_text, "mask": mask_text})
    return normalized


def _normalize_mask(value: Any, max_prefix: int) -> str:
    try:
        mask = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool network mask must be an integer prefix length.",
            {"field": "networks.mask", "value": value},
        ) from exc
    if mask < 0 or mask > max_prefix:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool network mask is out of range.",
            {"field": "networks.mask", "value": value, "max": max_prefix},
        )
    return str(mask)


def _validate_ip(family: str, field: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool address is required.",
            {"field": field},
        )
    text = value.strip()
    try:
        parsed = ip_address(text)
    except ValueError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool address is invalid.",
            {"field": field, "value": value},
        ) from exc
    expected = 4 if family == FAMILY_IPV4 else 6
    if parsed.version != expected:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool address family does not match the pool family.",
            {"field": field, "value": value, "version": parsed.version, "expected": expected},
        )
    return text


def _matches_pool_name(family: str, entry_name: Any, requested: str) -> bool:
    if not isinstance(entry_name, str):
        return False
    raw = requested.strip()
    prefix = ISP_POOL_PREFIXES[family]
    if raw.startswith(prefix) and len(raw) > len(prefix):
        raw = raw[len(prefix) :]
    return entry_name == raw or entry_name == prefix + raw


def _validate_positive_int(field: str, value: int | str) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool field must be a positive integer.",
            {"field": field},
        ) from exc
    if parsed < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool field must be a positive integer.",
            {"field": field, "value": value},
        )
    return parsed
