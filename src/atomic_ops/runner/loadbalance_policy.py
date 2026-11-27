"""NGFW load-balance policy runner for /api/v1/loadbalancepolicy.

2026-11-24 实测设备契约（FW 10.113.55.114/111）：
- ``POST /api/v1/loadbalancepolicy`` 是 **upsert**（按 val.name 覆盖），响应只有
  ``{"msg":"success"}``；记录回读含数值 ``id`` 与 ``vrfId``。
- ``GET /api/v1/loadbalancepolicy`` 支持 ``?id=<name>`` 过滤；返回
  ``{"count","page","size","vals":[{name,enable,mode,interfaces:[{name,bandwidth,weight,priority,threshold,healthCheck}],id,vrfId}]}``。
- ``DELETE /api/v1/loadbalancepolicy`` 的查询参数必须是**数值 id**（字符串数字）；
  传策略名会报 ``eRequestParam: 负载分担策略ID格式错误``。因此 delete 先按 name
  回读数值 id 再删除。

mode：1=链路带宽，2=链路权重，4=链路主备备份（UI 实测）。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

SUCCESS_STATUS = {200, 201, 202}
GET_SUCCESS_STATUS = {200}
PATH = "/api/v1/loadbalancepolicy"

ENDPOINTS: dict[str, tuple[str, str]] = {
    "fw_config_loadbalance_policy": ("POST", PATH),
    "fw_verify_loadbalance_policy": ("GET", PATH),
    "fw_delete_loadbalance_policy": ("DELETE", PATH),
}
GET_OPS = frozenset({"fw_verify_loadbalance_policy"})
NO_BODY_OPS = frozenset({"fw_verify_loadbalance_policy", "fw_delete_loadbalance_policy"})


def _headers(session_file: Path, auth_header: str, base_url: str) -> dict[str, str]:
    payload = read_session_file(session_file, expect_base_url=base_url)
    value = str(payload["session_value"])
    return {
        "Content-Type": "application/json",
        auth_header: f"Bearer {value}" if auth_header == "Authorization" else value,
    }


def _url(base_url: str, query: dict[str, str] | None = None) -> str:
    base = normalize_base_url(base_url)
    if not query:
        return base + PATH
    from urllib.parse import urlencode

    return base + PATH + "?" + urlencode(query)


def _require_val(val: Any) -> dict[str, Any]:
    if not isinstance(val, dict) or not str(val.get("name") or "").strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "load-balance policy val must be an object with a non-empty name.",
            {"op_id": "fw_config_loadbalance_policy"},
        )
    interfaces = val.get("interfaces")
    if not isinstance(interfaces, list) or not interfaces:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "load-balance policy val.interfaces must be a non-empty list.",
            {"op_id": "fw_config_loadbalance_policy"},
        )
    return val


def _fetch_rows(*, base_url: str, headers: dict[str, str], timeout: float,
                verify_tls: bool, name: str | None = None) -> list[dict[str, Any]]:
    query = {"id": name} if name else None
    status_code, body, _text = request_json(
        "GET", _url(base_url, query), headers=headers, json_payload=None,
        timeout=timeout, verify_tls=verify_tls,
    )
    if status_code not in GET_SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, body)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Load-balance policy query did not return a success status.",
            {"status_code": status_code},
        )
    vals = body.get("vals") if isinstance(body, dict) else None
    return [row for row in vals if isinstance(row, dict)] if isinstance(vals, list) else []


def build_loadbalance_dry_run(
    *, op_id: str, base_url: str, session_file: Path, auth_header: str,
    payload: dict[str, Any] | None, entry_id: str | None, verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    method, _path = ENDPOINTS[op_id]
    query = {"id": entry_id} if entry_id and op_id == "fw_verify_loadbalance_policy" else None
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _url(base_url, query),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "query": query,
            "payload": None if op_id in NO_BODY_OPS else payload,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_loadbalance(
    *, op_id: str, base_url: str, session_file: Path, auth_header: str,
    payload: dict[str, Any] | None, entry_id: str | None, name: str | None,
    verify_tls: bool, timeout: float,
) -> dict[str, Any]:
    method, _path = ENDPOINTS[op_id]
    headers = _headers(session_file, auth_header, base_url)

    if op_id == "fw_config_loadbalance_policy":
        val = _require_val((payload or {}).get("val"))
        status_code, body, _text = request_json(
            "POST", _url(base_url), headers=headers, json_payload={"val": val},
            timeout=timeout, verify_tls=verify_tls,
        )
        if status_code not in SUCCESS_STATUS:
            raise_if_device_session_rejected(status_code, body)
            raise RunnerError(
                "RUNNER_CONFIG_REJECTED",
                "Load-balance policy request did not return a success status.",
                {
                    "status_code": status_code,
                    "err_code": body.get("errCode") if isinstance(body, dict) else None,
                    "err_msg": (body.get("errMsg") or body.get("message")) if isinstance(body, dict) else None,
                },
            )
        rows = _fetch_rows(base_url=base_url, headers=headers, timeout=timeout,
                           verify_tls=verify_tls, name=str(val["name"]))
        _iface = rows[0].get("interfaces") if rows and isinstance(rows[0], dict) else None
        result: dict[str, Any] = {
            "op_id": op_id,
            "status": "success",
            "status_code": status_code,
            "loadbalance_policy_name": val["name"],
            "request": {"method": "POST", "path": PATH, "auth": {"name": auth_header, "value": "<session-ref>"}},
            "response": body,
            "count": len(rows),
            "vals": rows,
            "interface_count": len(_iface) if isinstance(_iface, list) else 0,
            "interface_names": [x.get("name") for x in _iface if isinstance(x, dict)]
            if isinstance(_iface, list) else [],
        }
        return result

    if op_id == "fw_verify_loadbalance_policy":
        rows = _fetch_rows(base_url=base_url, headers=headers, timeout=timeout,
                           verify_tls=verify_tls, name=entry_id)
        if name:
            rows = [row for row in rows if name in str(row.get("name") or "")]
        _iface = rows[0].get("interfaces") if rows and isinstance(rows[0], dict) else None
        result = {
            "op_id": op_id,
            "status": "success",
            "status_code": 200,
            "request": {"method": "GET", "path": PATH, "query": {"id": entry_id} if entry_id else None,
                        "auth": {"name": auth_header, "value": "<session-ref>"}},
            "count": len(rows),
            "vals": rows,
            "loadbalance_policy_names": [row.get("name") for row in rows],
            "interface_count": len(_iface) if isinstance(_iface, list) else 0,
            "interface_names": [x.get("name") for x in _iface if isinstance(x, dict)]
            if isinstance(_iface, list) else [],
        }
        return result

    # delete：查询参数必须是数值 id；接受 --id 数值或策略名，按名回读数值 id。
    selector = str(entry_id or "").strip()
    if not selector:
        raise RunnerError("RUNNER_VALIDATION_FAILED",
                          "delete-policy requires --id <name-or-numeric-id>.", {})
    numeric_id = selector if selector.isdigit() else ""
    target_name = "" if numeric_id else selector
    if not numeric_id:
        rows = _fetch_rows(base_url=base_url, headers=headers, timeout=timeout,
                           verify_tls=verify_tls, name=target_name)
        matched = [row for row in rows if str(row.get("name")) == target_name]
        if not matched:
            raise RunnerError(
                "RUNNER_CONFIG_REJECTED",
                "Load-balance policy not found by name.",
                {"name": target_name},
            )
        numeric_id = str(matched[0].get("id"))
    status_code, body, _text = request_json(
        "DELETE", _url(base_url, {"id": numeric_id}), headers=headers,
        json_payload=None, timeout=timeout, verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, body)
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Load-balance policy delete did not return a success status.",
            {
                "status_code": status_code,
                "err_code": body.get("errCode") if isinstance(body, dict) else None,
                "err_msg": (body.get("errMsg") or body.get("message")) if isinstance(body, dict) else None,
            },
        )
    return {
        "op_id": op_id,
        "status": "success",
        "status_code": status_code,
        "loadbalance_policy_name": target_name or selector,
        "loadbalance_policy_id": int(numeric_id) if numeric_id.isdigit() else numeric_id,
        "request": {"method": "DELETE", "path": PATH, "query": {"id": numeric_id},
                    "auth": {"name": auth_header, "value": "<session-ref>"}},
        "response": body,
    }
