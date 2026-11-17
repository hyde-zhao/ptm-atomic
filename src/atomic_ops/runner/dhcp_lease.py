"""NGFW DHCP lease-monitor runner for the lease and lease-clear endpoints.

本模块覆盖三个资源：

- **IPv4 租约监视**（``GET /api/v1/dhcpd/lease``）—— 无条件全量、按接口、按 IP
  三种查询，见规格 2.1。
- **IPv6 租约监视**（``GET /api/v1/dhcpdv6/lease``）—— 与 v4 同构的三种查询，
  见规格 3.1。
- **租约清除**（``DELETE /api/v1/dhcpreleaseip?type=ipv4|ipv6``）—— 两个类型共用
  同一个端点，见规格 2.2／3.2。

字段真相全部来自 2026-11-09 在 10.113.55.102（服务端 GE0_9）与 10.113.55.110
（客户端 GE0_9）的实机探测。规格之外的实测结论逐条如下。

**查询无参数时返回全量，且设备对错误过滤条件「静默回退到全量」（本模块最重要的
约束）**
    实测 ``condition=bogus``、``condition=intf`` 但不带 ``intf``、以及完全不带任何
    query，三者都返回**同一份全量列表**。若把这种请求原样发出去，调用方会以为
    「按 GE0_9 过滤」，实际拿到的是所有租约 —— 与 v4/v6 服务端查询「参数被静默
    忽略」是同一类假成功面。故 :func:`build_lease_query` 在**本地**强制条件与参数
    的搭配：``all`` 不带 intf/ip，``intf`` 必须带 intf，``ip`` 必须带 ip，其余组合
    fail-loud，请求根本不发出。这是 flag 路径的白名单；本族 GET 不接受
    ``--payload-json``，故没有绕过面。

**分页参数被设备接受但实测无效**
    ``pageNo=2&pageSize=1`` 在只有一条租约时仍返回那一条（若分页生效，第二页应为空）。
    故不设默认分页：只有调用方显式给出 ``--page-no``／``--page-size`` 时才下发，
    避免默认 pageSize 在「分页其实生效」的固件上截断全量结果。两个参数必须成对出现。

**响应形状**
    v4：``{"vals": [{"ip", "starts", "ends", "mac", "client-hostname"}]}``。
    v6：``{"vals": [{"ip", "starts", "ends", "duid"}]}``。
    两者都没有 ``count`` 字段；本模块补一个客户端投影 ``lease_count``（列表长度），
    不改变原始 ``response``。

**清除端点极端宽松，本地白名单是唯一防线**
    实测：``type=ipv4`` 清除后 v4 列表变空；重复清除仍 200；``type=ipv6`` 200；
    **完全不带 type 也 200**；``type=bogus`` 同样 200。响应恒为
    ``{"data": "success"}``，端点从不报告清除了什么、也不报告参数错误。故：

    - 本模块按 op 固定 type（``fw_clear_dhcp_lease`` → ipv4，
      ``fw_clear_dhcpv6_lease`` → ipv6），不把 type 暴露给调用方，避免一个笔误
      清错地址族而仍拿到 success；
    - 成功只承诺「请求被接受」，不承诺「确有租约被清除」；确认真实效果必须再用
      对应的 ``fw_verify_*_lease`` 查询（见 atom 的 postconditions）。

**错误信封可能是嵌套的**
    方法错误（POST）实测答 405 ``{"error": {"code": "MethodNotAllowd", ...}}`` ——
    与 DHCPv6 服务端族相同的嵌套信封。本模块的 op 方法固定为 GET／DELETE，正常
    路径不会触发，但失败分支仍先摊平（:func:`_flatten_device_error`）再交给共享
    助手，避免会话失效判定在嵌套信封上静默落空。
"""

from __future__ import annotations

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


SUCCESS_STATUS = {200}
GET_SUCCESS_STATUS = {200}

DHCPD_LEASE_RESOURCE = "/api/v1/dhcpd/lease"
DHCPDV6_LEASE_RESOURCE = "/api/v1/dhcpdv6/lease"
# v4/v6 共用同一个清除端点，类型由 query 的 type 选择（见模块 docstring）。
DHCP_RELEASE_IP_RESOURCE = "/api/v1/dhcpreleaseip"

DHCP_LEASE_ENDPOINTS = {
    "fw_verify_dhcp_lease": ("GET", DHCPD_LEASE_RESOURCE),
    "fw_verify_dhcpv6_lease": ("GET", DHCPDV6_LEASE_RESOURCE),
    "fw_clear_dhcp_lease": ("DELETE", DHCP_RELEASE_IP_RESOURCE),
    "fw_clear_dhcpv6_lease": ("DELETE", DHCP_RELEASE_IP_RESOURCE),
}
LEASE_QUERY_OPS = {"fw_verify_dhcp_lease", "fw_verify_dhcpv6_lease"}
CLEAR_OPS = {"fw_clear_dhcp_lease", "fw_clear_dhcpv6_lease"}
# 清除 op → 该 op 在 query 里固定发送的 type。刻意不做成 CLI flag：端点对
# 缺省／乱写的 type 一律回 success（见模块 docstring），把选择权交给调用方的
# 风险远大于收益。
CLEAR_TYPE_BY_OP = {
    "fw_clear_dhcp_lease": "ipv4",
    "fw_clear_dhcpv6_lease": "ipv6",
}

# 单地址释放（补充规范 1/2）：POST /api/v1/batchv2，子请求 DELETE
# /api/v1/dhcpreleaseip。端点本身不区分地址族，族别由地址格式决定；本模块仍按
# op 强制地址族，让一个笔误在本地就失败，而不是发到设备上「删了个寂寞」。
BATCH_V2_RESOURCE = "/api/v1/batchv2"
DELETE_LEASE_OPS = frozenset({"fw_delete_dhcp_lease", "fw_delete_dhcpv6_lease"})
DELETE_LEASE_IP_VERSION = {
    "fw_delete_dhcp_lease": 4,
    "fw_delete_dhcpv6_lease": 6,
}

CONDITIONS = ("all", "intf", "ip")


def build_lease_query(
    *,
    condition: str = "all",
    intf: str | None = None,
    ip: str | None = None,
    page_no: int | None = None,
    page_size: int | None = None,
) -> dict[str, str]:
    """构造租约查询串（规格 2.1／3.1）。

    设备把不合法的组合静默当作「全量查询」，故本函数在本地把条件与参数锁死
    （见模块 docstring）。``condition=all`` 时不允许再给 ``intf``／``ip``，否则
    调用方以为过滤生效、实际拿到全量。

    分页参数 ``pageNo``／``pageSize`` 只在显式给出时下发，且必须成对、为正整数。
    """
    if not isinstance(condition, str) or condition not in CONDITIONS:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"Lease query condition must be one of: {', '.join(CONDITIONS)}.",
            {"field": "condition", "value": condition, "allowed": list(CONDITIONS)},
        )
    intf = _optional_non_empty("intf", intf)
    ip = _optional_non_empty("ip", ip)
    if condition == "intf" and intf is None:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "condition=intf requires a non-empty --intf; the device silently falls back "
            "to a full list when intf is missing.",
            {"field": "intf", "condition": condition},
        )
    if condition == "ip" and ip is None:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "condition=ip requires a non-empty --ip; the device silently falls back "
            "to a full list when ip is missing.",
            {"field": "ip", "condition": condition},
        )
    if condition == "all" and (intf is not None or ip is not None):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "condition=all must not carry --intf or --ip; use condition=intf or "
            "condition=ip so the filter is actually applied.",
            {"condition": condition, "intf": intf, "ip": ip},
        )

    query: dict[str, str] = {"condition": condition}
    if intf is not None:
        query["intf"] = intf
    if ip is not None:
        query["ip"] = ip
    if (page_no is None) != (page_size is None):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "page_no and page_size must be given together.",
            {"page_no": page_no, "page_size": page_size},
        )
    if page_no is not None and page_size is not None:
        query["pageNo"] = str(_positive_int("page_no", page_no))
        query["pageSize"] = str(_positive_int("page_size", page_size))
    return query


def build_clear_query(*, op_id: str) -> dict[str, str]:
    """构造清除请求的查询串：按 op 固定 ``type``（见模块 docstring）。"""
    try:
        return {"type": CLEAR_TYPE_BY_OP[op_id]}
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this DHCP lease operation.",
            {"op_id": op_id},
        ) from exc


def build_delete_lease_payload(*, op_id: str, ip: str) -> dict[str, Any]:
    """构造单地址释放载荷（补充规范 1/2：``POST /api/v1/batchv2``）。

    请求形态与规格示例逐字节一致：一个 batch item，``method=DELETE``，
    ``resource=/api/v1/dhcpreleaseip``，``body.id`` 为单元素地址列表。

    本地校验是必需的，不只是整洁问题：

    - 地址必须是**本 op 对应地址族**的合法地址。端点的 batch 处理不区分地址族，
      也从不报告「该地址不存在」；族别写错不会报错，只会静默答 success。
    - 空 ``id`` 列表或字符串形态的 ``id`` 会让 nginx 回 502 并重启管理服务
      （2026-11-11 在 10.113.55.102 实测），故必须在请求离开前拒绝。
    - 多个 id 放在**同一个** item 的 ``body.id`` 里时，设备只回第一个 id 的
      BatchResult、静默丢弃其余（同日实测），故这里恒定单元素；批量必须由调用方
      逐地址各发一次（``carrier="per_id_item"`` 的共享构建器语义）。
    """
    try:
        expected_version = DELETE_LEASE_IP_VERSION[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this DHCP lease delete operation.",
            {"op_id": op_id},
        ) from exc
    if not isinstance(ip, str) or not ip.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "DHCP lease delete ip is required.",
            {"field": "ip", "op_id": op_id},
        )
    try:
        parsed = ip_address(ip.strip())
    except ValueError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"DHCP lease delete ip must be a valid IPv{expected_version} address.",
            {"field": "ip", "value": ip, "expected_version": expected_version},
        ) from exc
    if parsed.version != expected_version:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"DHCP lease delete ip must be a valid IPv{expected_version} address.",
            {
                "field": "ip",
                "value": ip,
                "expected_version": expected_version,
                "actual_version": parsed.version,
            },
        )
    return build_batch_delete_payload(
        entry_ids=[str(parsed)],
        resource=DHCP_RELEASE_IP_RESOURCE,
        carrier="per_id_item",
    )


def build_dhcp_lease_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    query: dict[str, str] | None,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """构造 dry-run 信封；GET／DELETE 都不发 body。"""
    method, path = _method_path(op_id)
    query = dict(query or {})
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _request_url(base_url, op_id, query=query),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None,
            "query": query or None,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_dhcp_lease(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    query: dict[str, str] | None,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    method, path = _method_path(op_id)
    query = dict(query or {})
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    status_code, response_payload, _text = request_json(
        method,
        _request_url(base_url, op_id, query=query),
        headers=headers,
        json_payload=None,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in (GET_SUCCESS_STATUS if method == "GET" else SUCCESS_STATUS):
        _raise_request_failure(op_id, method, status_code, response_payload)

    result: dict[str, Any] = {
        "op_id": op_id,
        "status": "success",
        "status_code": status_code,
        "request": {
            "method": method,
            "path": path,
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "query": query or None,
        },
        "response": response_payload,
    }
    if op_id in LEASE_QUERY_OPS:
        vals = response_payload.get("vals") if isinstance(response_payload, dict) else None
        result["lease_count"] = len(vals) if isinstance(vals, list) else 0
    return result


def build_delete_lease_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    ip: str,
    payload: dict[str, Any],
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """构造单地址释放的 dry-run 信封（POST batchv2，含完整 batch 载荷）。"""
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "POST",
            "url": f"{normalize_base_url(base_url)}{BATCH_V2_RESOURCE}",
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": payload,
            "query": None,
        },
        "ip": ip,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_delete_dhcp_lease(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    ip: str,
    payload: dict[str, Any],
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """执行单地址释放（``POST /api/v1/batchv2``）。

    成功判据只有 HTTP 200：设备对**不存在的地址**、重复删除和合法地址回同样的
    ``{"BatchResult": [{"id": ..., "data": "success"}]}``，故本函数不把 success 当
    「确有租约被删除」的证据；调用方必须用 ``fw_verify_*_lease`` 复核（见 atom
    postconditions）。
    """
    if op_id not in DELETE_LEASE_OPS:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this DHCP lease delete operation.",
            {"op_id": op_id},
        )
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    status_code, response_payload, _text = request_json(
        "POST",
        f"{normalize_base_url(base_url)}{BATCH_V2_RESOURCE}",
        headers=headers,
        json_payload=payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        _raise_request_failure(op_id, "POST", status_code, response_payload)

    result: dict[str, Any] = {
        "op_id": op_id,
        "status": "success",
        "status_code": status_code,
        "request": {
            "method": "POST",
            "path": BATCH_V2_RESOURCE,
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "query": None,
            "payload": payload,
        },
        "response": response_payload,
        "ip": ip,
    }
    batch_result = (
        response_payload.get("BatchResult") if isinstance(response_payload, dict) else None
    )
    if isinstance(batch_result, list):
        result["batch_ids"] = [
            str(item.get("id"))
            for item in batch_result
            if isinstance(item, dict) and item.get("id") is not None
        ]
    return result


    flat = _flatten_device_error(response_payload)
    raise_if_device_session_rejected(status_code, flat)
    # 清除端点没有「不存在」错误面（任何 id／type 都回 success），此处对清除 op 是
    # 空转；保留统一调用是为了将来查询类 op 的幂等归一不遗漏。
    raise_if_resource_not_found(status_code, flat, op_id=op_id)
    raise RunnerError(
        "RUNNER_RESPONSE_INVALID" if method == "GET" else "RUNNER_CONFIG_REJECTED",
        "DHCP lease device request did not return a success status.",
        {
            "op_id": op_id,
            "status_code": status_code,
            "err_code": flat.get("errCode") if isinstance(flat, dict) else None,
            "err_msg": (flat.get("errMsg") or flat.get("message")) if isinstance(flat, dict) else None,
            "response_keys": sorted(response_payload.keys()) if isinstance(response_payload, dict) else [],
            "device_error": response_payload.get("error") if isinstance(response_payload, dict) else None,
        },
    )


def _flatten_device_error(response_payload: Any) -> Any:
    """把嵌套错误信封摊平成共享助手认识的扁平键（只做加法，不改原始载荷）。"""
    if not isinstance(response_payload, dict):
        return response_payload
    error = response_payload.get("error")
    if not isinstance(error, dict):
        return response_payload
    flat = dict(response_payload)
    if "errCode" not in flat and error.get("code") is not None:
        flat["errCode"] = error.get("code")
    if "errMsg" not in flat and error.get("message") is not None:
        flat["errMsg"] = error.get("message")
    return flat


def _request_url(base_url: str, op_id: str, *, query: dict[str, str]) -> str:
    _method, path = _method_path(op_id)
    url = f"{normalize_base_url(base_url)}{path}"
    if query:
        url = f"{url}?{urlencode(query)}"
    return url


def _method_path(op_id: str) -> tuple[str, str]:
    try:
        return DHCP_LEASE_ENDPOINTS[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this DHCP lease operation.",
            {"op_id": op_id},
        ) from exc


def _optional_non_empty(field: str, value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "DHCP lease filter field must be a non-empty string when given.",
            {"field": field},
        )
    return value


def _positive_int(field: str, value: Any) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "DHCP lease pagination parameter must be a positive integer.",
            {"field": field, "value": value},
        ) from exc
    if parsed < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "DHCP lease pagination parameter must be a positive integer.",
            {"field": field, "value": value},
        )
    return parsed
