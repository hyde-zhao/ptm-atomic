"""NGFW load-balance policy runner for /api/v1/loadbalancepolicy.

负载均衡策略（链路负载均衡）原子 op 实现。契约来自 DUT WebUI 录制
（web-capture session `dut-lb`，2026-11-16，产物
`runs/capture/2026-11-16-dut-lb/`）：

- config: POST   /api/v1/loadbalancepolicy  body ``{"val": {...}}``
- update: PUT    /api/v1/loadbalancepolicy  body ``{"id", "val": {..., "vrfId", "id"}}``
- delete: DELETE /api/v1/loadbalancepolicy?id=
- verify: GET    /api/v1/loadbalancepolicy?page=&size=

``val`` 字段：``name``、``enable``、``mode``（1=按带宽 band，2=按权重 weight）、
``overloadProtection``、``sessionHold``、``linkDetectionParameter/Interval/Pkt``、
``interfaces[]``（``name``、``bandwidth``、``weight``、``priority``、``threshold``、
``healthCheck``）。

用户约束（2026-11-16）：**负载均衡策略配置的接口必须与引用它的策略路由出口
（``forwarding_paths[].outgoing_interface``）完全相同，否则负载均衡不生效。**
config/update 支持 ``--policy-route-id`` + ``--policy-route-type`` 做一致性校验：
策略路由存在 ``outgoing_interface`` 时集合必须完全一致，不一致 → VALIDATION_FAILED；
全部为 ``next_hop_ip``（无显式出接口）时无法判定，返回 warning 放行。

overloadProtection 语义（用户口径 2026-11-16）：作用于**新流量分配**，按配置的
分担方式（band/weight）把新流分到未达阈值接口；全部接口达阈值时允许仍按分担
方式分配到超阈值接口；已有会话不迁移（验证须用新五元组）。阈值 =
interface bandwidth × threshold%。
设备实测约束（2026-11-16，DUT1 10.113.55.162 海光 FPGA）：``statistics live``
的 send_speed/recive_speed 恒为 0（累计 ip4_rx/tx 计数正常），带宽利用率不可
观测 ⇒ 过载保护不触发。详见 ptm-team 因子库
``resource/factor-libraries/ngfw-load-balance/factor-library.yaml``
（FAC-LB-OVERLOAD-PROTECTION / FAC-LB-INTERFACE-THRESHOLD）。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

SUCCESS_STATUS = {200, 201, 202}
GET_SUCCESS_STATUS = {200}
LOADBALANCE_ENDPOINTS = {
    "fw_config_loadbalancepolicy": ("POST", "/api/v1/loadbalancepolicy"),
    "fw_update_loadbalancepolicy": ("PUT", "/api/v1/loadbalancepolicy"),
    "fw_delete_loadbalancepolicy": ("DELETE", "/api/v1/loadbalancepolicy"),
    "fw_verify_loadbalancepolicy": ("GET", "/api/v1/loadbalancepolicy"),
}
GET_OPS = {"fw_verify_loadbalancepolicy"}
DELETE_OPS = {"fw_delete_loadbalancepolicy"}
NO_BODY_OPS = GET_OPS | DELETE_OPS
LOADBALANCE_RESOURCE = "/api/v1/loadbalancepolicy"
POLICY_ROUTE_RESOURCE = "/api/v1/policyroute"
# mode：1=band（按带宽）/ 2=weight（按权重）/ 4=backup（主备，用户口径 2026-11-16）
MODE_MAP = {"band": 1, "weight": 2, "backup": 4, "active-standby": 4, "master-backup": 4}
MODE_REVERSE = {1: "band", 2: "weight", 4: "backup"}


def _validate_non_empty(field: str, value: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"loadbalancepolicy {field} must be a non-empty string.",
            {"field": field},
        )
    return text


def _validate_int(field: str, value: Any, *, minimum: int = 0) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"loadbalancepolicy {field} must be an integer.",
            {"field": field, "value": value},
        ) from None
    if number < minimum:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"loadbalancepolicy {field} must be >= {minimum}.",
            {"field": field, "value": number, "minimum": minimum},
        )
    return number


def build_loadbalancepolicy_payload(
    *,
    name: str,
    enable: bool = True,
    mode: str | int = "weight",
    overload_protection: bool = False,
    session_hold: bool = False,
    link_detection_parameter: int = 1,
    link_detection_interval: int = 1,
    link_detection_pkt: int = 1,
    interfaces: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """构建 ``{"val": {...}}`` 载荷（config/update 共用）。"""
    policy_name = _validate_non_empty("name", name)
    if isinstance(mode, str):
        mode_key = mode.strip().lower()
        if mode_key not in MODE_MAP:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "loadbalancepolicy mode must be one of band|weight|backup (or 1|2|4).",
                {"field": "mode", "value": mode},
            )
        mode_value = MODE_MAP[mode_key]
    else:
        mode_value = _validate_int("mode", mode, minimum=1)
        if mode_value not in MODE_REVERSE:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "loadbalancepolicy mode integer must be 1 (band), 2 (weight) or 4 (backup).",
                {"field": "mode", "value": mode_value},
            )
    items: list[dict[str, Any]] = []
    for index, item in enumerate(interfaces or []):
        if not isinstance(item, dict):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "loadbalancepolicy interfaces entries must be objects.",
                {"field": f"interfaces[{index}]", "value": item},
            )
        entry = {
            "name": _validate_non_empty(f"interfaces[{index}].name", item.get("name", "")),
            "bandwidth": _validate_int(f"interfaces[{index}].bandwidth", item.get("bandwidth", 100)),
            "weight": _validate_int(f"interfaces[{index}].weight", item.get("weight", 1), minimum=1),
            "priority": _validate_int(f"interfaces[{index}].priority", item.get("priority", 1), minimum=1),
            "threshold": _validate_int(f"interfaces[{index}].threshold", item.get("threshold", 90)),
            "healthCheck": item.get("healthCheck"),
        }
        items.append(entry)
    if not items:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "loadbalancepolicy requires at least one interface entry.",
            {"field": "interfaces"},
        )
    return {
        "val": {
            "name": policy_name,
            "enable": bool(enable),
            "mode": mode_value,
            "overloadProtection": bool(overload_protection),
            "sessionHold": bool(session_hold),
            "linkDetectionParameter": _validate_int(
                "linkDetectionParameter", link_detection_parameter, minimum=1
            ),
            "linkDetectionInterval": _validate_int(
                "linkDetectionInterval", link_detection_interval, minimum=1
            ),
            "linkDetectionPkt": _validate_int("linkDetectionPkt", link_detection_pkt, minimum=1),
            "interfaces": items,
        }
    }


def validate_loadbalancepolicy_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """整包校验（--payload-json / --payload-file 路径）。返回原 payload。"""
    if not isinstance(payload, dict):
        raise RunnerError("RUNNER_VALIDATION_FAILED", "payload must be an object.", {})
    val = payload.get("val")
    if not isinstance(val, dict):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED", "payload.val must be an object.", {"keys": sorted(payload)}
        )
    name = _validate_non_empty("name", val.get("name", ""))
    interfaces = val.get("interfaces")
    if not isinstance(interfaces, list) or not interfaces:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "payload.val.interfaces must be a non-empty list.",
            {"field": "val.interfaces"},
        )
    seen: set[str] = set()
    for index, item in enumerate(interfaces):
        if not isinstance(item, dict):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "payload.val.interfaces entries must be objects.",
                {"field": f"val.interfaces[{index}]"},
            )
        iface = _validate_non_empty(f"val.interfaces[{index}].name", item.get("name", ""))
        if iface in seen:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "payload.val.interfaces contains duplicate interface names.",
                {"field": f"val.interfaces[{index}].name", "value": iface},
            )
        seen.add(iface)
    val["name"] = name
    return payload


def _interface_names_from_payload(payload: dict[str, Any] | None) -> list[str]:
    val = (payload or {}).get("val") if isinstance(payload, dict) else None
    items = (val or {}).get("interfaces") if isinstance(val, dict) else None
    if not isinstance(items, list):
        return []
    return [str(item.get("name") or "").strip() for item in items if isinstance(item, dict)]


def check_policy_route_interface_consistency(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    verify_tls: bool,
    timeout: float,
    policy_route_id: int | str,
    policy_route_type: str,
    loadbalance_interfaces: list[str],
) -> dict[str, Any]:
    """校验负载均衡接口与策略路由出口完全一致（用户约束 2026-11-16）。

    策略路由的出口取 ``forwarding_paths[].outgoing_interface``：
    - 存在非空出口 → 与负载均衡接口集合必须完全一致，否则 RUNNER_VALIDATION_FAILED；
    - 全部为空（仅 next_hop_ip 寻址）→ 无法判定，返回 ``checked=false`` + warning 放行。
    """
    route_type = str(policy_route_type or "ipv4").strip().lower()
    if route_type not in ("ipv4", "ipv6"):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "policy_route_type must be ipv4 or ipv6.",
            {"field": "policy_route_type", "value": policy_route_type},
        )
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    url = f"{normalize_base_url(base_url)}{POLICY_ROUTE_RESOURCE}?{urlencode({'page': 1, 'size': 200})}"
    status_code, response_payload, _text = request_json(
        "GET", url, headers=headers, json_payload=None, timeout=timeout, verify_tls=verify_tls
    )
    if status_code not in GET_SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response_payload)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Policy-route query for interface consistency check failed.",
            {"status_code": status_code, "response_keys": sorted(response_payload.keys())},
        )
    vals = response_payload.get("vals") or []
    target = next(
        (v for v in vals if str(v.get("id")) == str(policy_route_id)), None
    )
    if target is None:
        raise RunnerError(
            "RESOURCE_NOT_FOUND",
            "Policy route referenced by --policy-route-id was not found.",
            {"policy_route_id": str(policy_route_id), "policy_route_type": route_type},
        )
    route_ifaces: list[str] = []
    unresolved_paths = 0
    for path in target.get("forwarding_paths") or []:
        if not isinstance(path, dict):
            continue
        iface = str(path.get("outgoing_interface") or "").strip()
        if iface:
            route_ifaces.append(iface)
        else:
            unresolved_paths += 1
    expected = {name for name in loadbalance_interfaces if name}
    if unresolved_paths:
        # 2026-11-16：部分路径只配 next_hop_ip（网关寻址，出口由路由决定）→ 无法完整
        # 判定「与策略路由出口完全相同」。此时退化为**子集校验**：已知显式出口必须都在
        # 负载均衡接口内，然后告警放行（用户方案：策略路由一条路径用网关、一条用出接口）。
        if not set(route_ifaces) <= expected:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Loadbalance interfaces must cover all explicit policy-route outgoing interfaces.",
                {
                    "policy_route_id": str(policy_route_id),
                    "policy_route_type": route_type,
                    "loadbalance_interfaces": sorted(expected),
                    "policy_route_interfaces": sorted(set(route_ifaces)),
                    "unresolved_paths": unresolved_paths,
                },
            )
        return {
            "checked": False,
            "policy_route_id": str(policy_route_id),
            "policy_route_type": route_type,
            "explicit_interfaces": sorted(set(route_ifaces)),
            "unresolved_paths": unresolved_paths,
            "warning": (
                f"策略路由有 {unresolved_paths} 条路径仅配置 next_hop_ip（网关寻址），"
                "无法完整校验「负载均衡接口与策略路由出口完全相同」；"
                "已知显式出口均在负载均衡接口内，已放行。"
            ),
        }
    if expected != set(route_ifaces):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Loadbalance interfaces must exactly match policy-route outgoing interfaces.",
            {
                "policy_route_id": str(policy_route_id),
                "policy_route_type": route_type,
                "loadbalance_interfaces": sorted(expected),
                "policy_route_interfaces": sorted(set(route_ifaces)),
                "hint": (
                    "用户约束（2026-11-16）：负载均衡策略配置的接口必须与策略路由出口"
                    "完全相同，否则负载均衡不生效。"
                ),
            },
        )
    return {
        "checked": True,
        "policy_route_id": str(policy_route_id),
        "policy_route_type": route_type,
        "interfaces": sorted(set(route_ifaces)),
    }


def build_loadbalancepolicy_dry_run(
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
) -> dict[str, Any]:
    method, _path = _method_path(op_id)
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _request_url(base_url, op_id, payload=payload, page=page, size=size),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None if op_id in NO_BODY_OPS else payload,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def _resolve_policy_id_by_name(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    verify_tls: bool,
    timeout: float,
    name: str,
) -> str:
    """按 name 查询负载均衡策略 id（设备创建响应不返回 id，清理需按 name 反查）。"""
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    url = f"{normalize_base_url(base_url)}{LOADBALANCE_RESOURCE}?{urlencode({'page': 1, 'size': 200})}"
    status_code, response_payload, _text = request_json(
        "GET", url, headers=headers, json_payload=None, timeout=timeout, verify_tls=verify_tls
    )
    if status_code not in GET_SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response_payload)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Loadbalancepolicy query for id resolution failed.",
            {"status_code": status_code, "response_keys": sorted(response_payload.keys())},
        )
    for item in response_payload.get("vals") or []:
        if isinstance(item, dict) and str(item.get("name")) == str(name):
            return str(item.get("id"))
    raise RunnerError(
        "RESOURCE_NOT_FOUND",
        "Loadbalance policy not found by name.",
        {"name": str(name)},
    )


def execute_loadbalancepolicy(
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
) -> dict[str, Any]:
    method, path = _method_path(op_id)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    if op_id in ("fw_delete_loadbalancepolicy", "fw_update_loadbalancepolicy"):
        payload = dict(payload or {})
        val = dict(payload.get("val") or {})
        if not payload.get("id") and not val.get("id"):
            name = payload.get("name") or val.get("name")
            if name:
                # 设备创建响应不返回 id：delete/update 仅给 name 时先查询解析 id
                resolved = _resolve_policy_id_by_name(
                    base_url=base_url,
                    session_file=session_file,
                    auth_header=auth_header,
                    verify_tls=verify_tls,
                    timeout=timeout,
                    name=str(name),
                )
                if op_id == "fw_delete_loadbalancepolicy":
                    payload["id"] = resolved
                else:
                    payload["id"] = resolved
                    val["id"] = resolved
                    payload["val"] = val
        elif op_id == "fw_update_loadbalancepolicy":
            entry_id = payload.get("id") or val.get("id")
            payload["id"] = entry_id
            val.setdefault("id", entry_id)
            payload["val"] = val
    status_code, response_payload, _text = request_json(
        method,
        _request_url(base_url, op_id, payload=payload, page=page, size=size),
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
            "Loadbalancepolicy device request did not return a success status.",
            {
                "op_id": op_id,
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "response_keys": sorted(response_payload.keys()),
            },
        )
    data: dict[str, Any] = {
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
    val = (payload or {}).get("val") if isinstance(payload, dict) else None
    if isinstance(val, dict):
        data["loadbalancepolicy_name"] = str(val.get("name") or "")
    if isinstance(payload, dict) and payload.get("id") is not None:
        data["loadbalancepolicy_id"] = str(payload.get("id"))
    return data


def _request_url(
    base_url: str,
    op_id: str,
    *,
    payload: dict[str, Any] | None,
    page: int,
    size: int,
) -> str:
    _method, path = _method_path(op_id)
    url = f"{normalize_base_url(base_url)}{path}"
    if op_id in GET_OPS:
        _validate_int("page", page, minimum=1)
        _validate_int("size", size, minimum=1)
        url = f"{url}?{urlencode({'page': page, 'size': size})}"
    if op_id in DELETE_OPS:
        entry_id = str((payload or {}).get("id") or "")
        if not entry_id:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "loadbalancepolicy delete requires entry id (--id or payload.id).",
                {"field": "id"},
            )
        url = f"{url}?{urlencode({'id': entry_id})}"
    return url


def _method_path(op_id: str) -> tuple[str, str]:
    try:
        return LOADBALANCE_ENDPOINTS[op_id]
    except KeyError as exc:  # pragma: no cover - 防御：未知 op 由上层拦截
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"Unsupported loadbalancepolicy op: {op_id}",
            {"op_id": op_id},
        ) from exc


def load_payload(args: Any) -> dict[str, Any] | None:
    """从 --payload-json/--payload-file 或结构化参数构建请求载荷。"""
    payload_json = getattr(args, "payload_json", None)
    payload_file = getattr(args, "payload_file", None)
    if payload_json and payload_file:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "--payload-json and --payload-file are mutually exclusive.",
            {},
        )
    if payload_json or payload_file:
        raw = payload_json
        if payload_file:
            raw = Path(payload_file).read_text(encoding="utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "payload is not valid JSON.",
                {"error": str(exc)},
            ) from None
        return validate_loadbalancepolicy_payload(data)
    interfaces_raw = getattr(args, "interfaces_json", None)
    interfaces: list[dict[str, Any]] = []
    if interfaces_raw:
        try:
            interfaces = json.loads(interfaces_raw)
        except json.JSONDecodeError as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "--interfaces-json is not valid JSON.",
                {"error": str(exc)},
            ) from None
        if not isinstance(interfaces, list):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "--interfaces-json must be a JSON list of interface objects.",
                {"value": interfaces_raw[:200]},
            )
    enable = bool(getattr(args, "enable", True))
    return build_loadbalancepolicy_payload(
        name=getattr(args, "name", ""),
        enable=enable,
        mode=getattr(args, "mode", "weight"),
        overload_protection=bool(getattr(args, "overload_protection", False)),
        session_hold=bool(getattr(args, "session_hold", False)),
        link_detection_parameter=int(getattr(args, "link_detection_parameter", 1) or 1),
        link_detection_interval=int(getattr(args, "link_detection_interval", 1) or 1),
        link_detection_pkt=int(getattr(args, "link_detection_pkt", 1) or 1),
        interfaces=interfaces,
    )
