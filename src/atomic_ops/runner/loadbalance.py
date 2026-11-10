"""Runner for link load-balance policy atoms (链路负载分担, /api/v1/loadbalancepolicy).

设备 REST API(2026-08-27 实测):
- POST  /api/v1/loadbalancepolicy  创建:
    {"val": {"name","enable","mode","overloadProtection","sessionHold",
             "linkDetectionParameter","linkDetectionInterval","linkDetectionPkt",
             "interfaces":[{"name","bandwidth","weight","priority","threshold"}]}}
- GET   /api/v1/loadbalancepolicy  查询
- DELETE /api/v1/loadbalancepolicy?id=<数字id>  删除
mode 枚举: 1=链路带宽, 2=链路权重, 4=链路主备备份
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.http import request_json
from atomic_ops.runner.session import read_session_file

LB_URL = "/api/v1/loadbalancepolicy"
SUCCESS_STATUS = {200, 201, 202}
GET_SUCCESS_STATUS = {200}
_MODE_LABELS = {1: "链路带宽", 2: "链路权重", 4: "链路主备备份"}


_DEFAULT_IFACE = {"bandwidth": 100, "weight": 1, "priority": 1, "threshold": 90}


def _normalize_interface(entry: Any) -> dict[str, Any]:
    """把接口条目归一为 {name, bandwidth, weight, priority, threshold}。

    设备接口实测（2026-11-10）：interfaces 元素除 name 外还需 bandwidth/weight/
    priority/threshold，分别对应 mode=1/2/4 三种分担方式。
    """
    if isinstance(entry, str):
        spec: dict[str, Any] = {"name": entry}
    elif isinstance(entry, dict):
        spec = dict(entry)
    else:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"interface entry must be a name string or an object, got {type(entry).__name__}.",
            {"interface": repr(entry)},
        )
    name = str(spec.get("name") or "").strip()
    if not name:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "interface entry is missing the name field.",
            {"interface": spec},
        )
    out: dict[str, Any] = {"name": name}
    for key, default in _DEFAULT_IFACE.items():
        out[key] = int(spec.get(key, default))
    return out


def _build_payload(
    *,
    policy_id: int | None = None,
    name: str,
    enable: bool,
    mode: int,
    interfaces: list,
    session_hold: bool,
    overload_protection: bool,
    link_detection_parameter: int = 1,
    link_detection_interval: int = 1,
    link_detection_pkt: int = 1,
    payload_file: str | None,
    payload_json: str | None,
) -> dict[str, Any]:
    """构造 loadbalancepolicy 创建 payload(手动构造,不依赖 load_json_payload 以简化)。"""
    if payload_json:
        import json
        return json.loads(payload_json)
    if payload_file:
        import json
        with open(payload_file, encoding="utf-8") as f:
            return json.load(f)
    if mode not in _MODE_LABELS:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"mode must be 1/2/4 ({_MODE_LABELS}), got {mode}.",
            {"mode": mode, "allowed": _MODE_LABELS},
        )
    if not isinstance(interfaces, list) or len(interfaces) < 2:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "interfaces must be a list with at least 2 entries.",
            {"interfaces": interfaces},
        )
    val: dict[str, Any] = {
        "name": name,
        "enable": bool(enable),
        "mode": int(mode),
        "overloadProtection": bool(overload_protection),
        "sessionHold": bool(session_hold),
        "linkDetectionParameter": int(link_detection_parameter),
        "linkDetectionInterval": int(link_detection_interval),
        "linkDetectionPkt": int(link_detection_pkt),
        "interfaces": [_normalize_interface(it) for it in interfaces],
    }
    if policy_id:
        # 设备实测（接口文档 2026-11-10）：更新走 PUT /api/v1/loadbalancepolicy，
        # 请求体是 {"id": <数字id>, "val": {...同创建...}}，val 里也要带 id/vrfId。
        val["id"] = int(policy_id)
        val["vrfId"] = 0
        return {"id": int(policy_id), "val": val}
    return {"val": val}


def _auth_headers(session_file: Path, auth_header: str) -> dict[str, str]:
    session_payload = read_session_file(session_file)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    return {"Content-Type": "application/json", auth_header: header_value}


def build_link_loadbalance_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    return {
        "op_id": "fw_config_link_loadbalance",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "POST",
            "url": base_url + LB_URL,
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": payload,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_link_loadbalance(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    headers = _auth_headers(session_file, auth_header)
    status_code, response_payload, _text = request_json(
        "POST",
        base_url + LB_URL,
        headers=headers,
        json_payload=payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Link load-balance policy create request did not return a success status.",
            {
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "response_keys": sorted(response_payload.keys()),
            },
        )
    return {
        "op_id": "fw_config_link_loadbalance",
        "status": "success",
        "status_code": status_code,
        "request": {"method": "POST", "path": LB_URL, "auth": {"name": auth_header, "value": "<session-ref>"}},
        "response": response_payload,
    }


def build_update_link_loadbalance_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    return {
        "op_id": "fw_update_link_loadbalance",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "PUT",
            "url": base_url + LB_URL,
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": payload,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_update_link_loadbalance(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    headers = _auth_headers(session_file, auth_header)
    status_code, response_payload, _text = request_json(
        "PUT",
        base_url + LB_URL,
        headers=headers,
        json_payload=payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Link load-balance policy update request did not return a success status.",
            {
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
            },
        )
    return {
        "op_id": "fw_update_link_loadbalance",
        "status": "success",
        "status_code": status_code,
        "request": {"method": "PUT", "path": LB_URL},
        "response": response_payload,
    }


def build_delete_link_loadbalance_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    policy_id: int,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    return {
        "op_id": "fw_delete_link_loadbalance",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "DELETE",
            "url": f"{base_url}{LB_URL}?id={int(policy_id)}",
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_delete_link_loadbalance(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    policy_id: int,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    headers = _auth_headers(session_file, auth_header)
    url = f"{base_url}{LB_URL}?id={int(policy_id)}"
    status_code, response_payload, _text = request_json(
        "DELETE",
        url,
        headers=headers,
        json_payload=None,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Link load-balance policy delete request did not return a success status.",
            {
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
            },
        )
    return {
        "op_id": "fw_delete_link_loadbalance",
        "status": "success",
        "status_code": status_code,
        "policy_id": int(policy_id),
        "request": {"method": "DELETE", "path": LB_URL, "query": {"id": int(policy_id)}},
        "response": response_payload,
    }


def build_verify_link_loadbalance_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    name: str = "",
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    return {
        "op_id": "fw_verify_link_loadbalance",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "GET",
            "url": base_url + LB_URL,
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "filters": {"name": name} if name else {},
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_verify_link_loadbalance(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    name: str = "",
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """GET /api/v1/loadbalancepolicy（全量列表），可按策略名过滤。

    设备回显：{"count": N, "vals": [{id, name, enable, mode, interfaces[...]}]}
    """
    headers = _auth_headers(session_file, auth_header)
    status_code, payload, _text = request_json(
        "GET",
        base_url + LB_URL,
        headers=headers,
        json_payload=None,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in GET_SUCCESS_STATUS:
        raise RunnerError(
            "RUNNER_QUERY_FAILED",
            "Link load-balance policy query did not return a success status.",
            {"status_code": status_code},
        )
    policies = list(payload.get("vals") or [])
    if name:
        policies = [p for p in policies if str(p.get("name")) == name]
    return {
        "op_id": "fw_verify_link_loadbalance",
        "status": "success",
        "status_code": status_code,
        "matched": bool(policies),
        "count": len(policies),
        "policies": policies,
        "request": {"method": "GET", "path": LB_URL},
        "response": payload,
    }
