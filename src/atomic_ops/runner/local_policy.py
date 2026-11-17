"""NGFW local control policy (localpolicy) runner.

API captured 2026-11-06 (IPv4 + IPv6):
- ``POST/PUT/DELETE/GET /api/v1/localpolicy/ip4policy``
- ``POST/PUT/DELETE/GET /api/v1/localpolicy/ip6policy``
- ``POST /api/v1/localpolicy/ip4policypri`` / ``ip6policypri``

Key captured semantics:
- body ``{"val": {...}}`` uses ``szone/sintf/saddr/dzone/dintf/daddr/service/
  action/log_enable/enable``; ``action`` is 0=deny / 1=permit.
- POST/PUT/DELETE return ``{"data":[],"msg":"success"}`` and do **not** return an id.
- list GET returns ``{"count":N,"data":[{id,hitcount,...}]}``.
- write operations use the **policy name as id** (PUT outer ``id`` / DELETE ``?id=``),
  even though list rows carry a numeric ``id``. This runner follows the captured
  write semantics; the numeric list id is returned as ``policy_numeric_id`` only.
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
POLICY_TYPES = {"ipv4", "ipv6"}

LOCAL_POLICY_PATHS = {
    "ipv4": "/api/v1/localpolicy/ip4policy",
    "ipv6": "/api/v1/localpolicy/ip6policy",
}
LOCAL_POLICY_PRIORITY_PATHS = {
    "ipv4": "/api/v1/localpolicy/ip4policypri",
    "ipv6": "/api/v1/localpolicy/ip6policypri",
}
LOCAL_POLICY_METHODS = {
    "fw_config_local_policy": "POST",
    "fw_update_local_policy": "PUT",
    "fw_delete_local_policy": "DELETE",
    "fw_verify_local_policy": "GET",
    "fw_update_local_policy_priority": "POST",
    "fw_update_batch_local_policy": "POST",
    "fw_delete_batch_local_policy": "POST",
    "fw_reset_local_policy_hitcount": "DELETE",
    "fw_config_local_policy_default": "PUT",
    "fw_verify_local_policy_default": "GET",
    "fw_verify_local_policy_hitcount": "GET",
    "fw_capture_local_policy_log": "GET",
    "fw_export_local_policy_log": "GET",
    "fw_config_local_policy_logdb": "PUT",
    "fw_verify_local_policy_logdb": "GET",
}
BATCH_PATH = "/api/v1/batchv2"
EXT_OPS = {
    "fw_update_batch_local_policy", "fw_delete_batch_local_policy",
    "fw_reset_local_policy_hitcount", "fw_config_local_policy_default",
    "fw_verify_local_policy_default",
    "fw_verify_local_policy_hitcount", "fw_capture_local_policy_log",
    "fw_export_local_policy_log", "fw_config_local_policy_logdb",
    "fw_verify_local_policy_logdb",
}
LOG_QUERY_PATH = "/api/v1/monitor/localpolicylog"
LOG_EXPORT_PATH = "/api/v1/export"
LOGGER_PATH = "/api/v1/logsetting/logger"
LOCAL_POLICY_LOGGER = "localacllog"
WRITABLE_FIELDS = (
    "enable", "name", "desc", "szone", "sintf", "saddr", "dzone", "dintf",
    "daddr", "service", "action", "log_enable",
)
LIST_FIELDS = ("sintf", "dintf", "saddr", "daddr", "service")
BOOLEAN_FIELDS = ("enable", "log_enable")
ACTION_VALUES = {0, 1}


def _validate_policy_type(policy_type: str) -> str:
    if policy_type not in POLICY_TYPES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Local-policy type must be ipv4 or ipv6.",
            {"field": "policy_type", "value": policy_type, "allowed": sorted(POLICY_TYPES)},
        )
    return policy_type


def _validate_name(value: Any, field: str = "name") -> str:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"Local-policy {field} is required and must be non-empty.",
            {"field": field},
        )
    return value.strip()


def _as_name_list(value: Any, field: str) -> list[str]:
    if value is None:
        return ["any"]
    if not isinstance(value, list):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{field} must be a JSON array of strings.",
            {"field": field, "received_type": type(value).__name__},
        )
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"{field} entries must be non-empty strings.",
                {"field": field, "value": item},
            )
        out.append(item.strip())
    return out or ["any"]


def _as_object_list(value: Any, field: str) -> list[dict[str, Any]]:
    if value is None:
        return [{"name": "any", "is_group": False}]
    if not isinstance(value, list) or not value:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{field} must be a non-empty JSON array.",
            {"field": field, "received_type": type(value).__name__},
        )
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(value):
        if isinstance(item, str):
            name, is_group = item, False
        elif isinstance(item, dict):
            name = item.get("name")
            is_group = bool(item.get("is_group", False))
        else:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"{field} entries must be strings or {{name,is_group}} objects.",
                {"field": field, "index": idx},
            )
        if not isinstance(name, str) or not name.strip():
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"{field} entry name must be non-empty.",
                {"field": field, "index": idx},
            )
        out.append({"name": name.strip(), "is_group": is_group})
    return out


def _as_bool(value: Any, field: str, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    raise RunnerError(
        "RUNNER_VALIDATION_FAILED",
        f"{field} must be a boolean.",
        {"field": field, "value": value},
    )


def _as_action(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, bool) or not isinstance(value, int) or value not in ACTION_VALUES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "action must be 0 (deny) or 1 (permit).",
            {"field": "action", "value": value},
        )
    return value


def build_local_policy_val(
    *,
    name: str,
    enable: Any = None,
    desc: Any = None,
    szone: Any = None,
    sintf: Any = None,
    saddr: Any = None,
    dzone: Any = None,
    dintf: Any = None,
    daddr: Any = None,
    service: Any = None,
    action: Any = None,
    log_enable: Any = None,
) -> dict[str, Any]:
    """Build the captured ``val`` object with defaults for config."""
    return {
        "enable": _as_bool(enable, "enable", True),
        "name": _validate_name(name),
        "desc": "" if desc is None else str(desc),
        "szone": "any" if szone is None else str(szone),
        "sintf": _as_name_list(sintf, "sintf"),
        "saddr": _as_object_list(saddr, "saddr"),
        "dzone": "any" if dzone is None else str(dzone),
        "dintf": _as_name_list(dintf, "dintf"),
        "daddr": _as_object_list(daddr, "daddr"),
        "service": _as_object_list(service, "service"),
        "action": _as_action(action),
        "log_enable": _as_bool(log_enable, "log_enable", False),
    }


def build_local_policy_config_payload(*, policy_type: str, name: str, **kwargs: Any) -> dict[str, Any]:
    _validate_policy_type(policy_type)
    return {"val": build_local_policy_val(name=name, **kwargs)}


def build_local_policy_update_payload(
    *,
    name: str,
    current: dict[str, Any],
    overrides: dict[str, Any],
) -> dict[str, Any]:
    """Merge changed fields onto the current writable val (PUT requires full val)."""
    base = {key: current.get(key) for key in WRITABLE_FIELDS if key in current}
    base["name"] = _validate_name(name)
    if "enable" in overrides:
        base["enable"] = _as_bool(overrides["enable"], "enable", True)
    if "log_enable" in overrides:
        base["log_enable"] = _as_bool(overrides["log_enable"], "log_enable", False)
    if "action" in overrides:
        base["action"] = _as_action(overrides["action"])
    if "desc" in overrides:
        base["desc"] = str(overrides["desc"] or "")
    if "szone" in overrides:
        base["szone"] = str(overrides["szone"])
    if "dzone" in overrides:
        base["dzone"] = str(overrides["dzone"])
    if "sintf" in overrides:
        base["sintf"] = _as_name_list(overrides["sintf"], "sintf")
    if "dintf" in overrides:
        base["dintf"] = _as_name_list(overrides["dintf"], "dintf")
    if "saddr" in overrides:
        base["saddr"] = _as_object_list(overrides["saddr"], "saddr")
    if "daddr" in overrides:
        base["daddr"] = _as_object_list(overrides["daddr"], "daddr")
    if "service" in overrides:
        base["service"] = _as_object_list(overrides["service"], "service")
    # Fill any missing writable field with safe defaults so the PUT val is complete.
    defaults = build_local_policy_val(name=name)
    for key, value in defaults.items():
        base.setdefault(key, value)
    return {"id": base["name"], "val": base}


def build_local_policy_delete_payload(*, name: str) -> dict[str, str]:
    return {"id": _validate_name(name)}


def build_local_policy_priority_payload(
    *, s_name: str, mode: str, d_name: str | None = None
) -> dict[str, Any]:
    if mode not in ("first", "last", "before", "after"):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Priority mode must be first, last, before or after.",
            {"field": "mode", "value": mode},
        )
    val: dict[str, Any] = {"s_name": _validate_name(s_name, "s_name"), "mode": mode}
    if mode in ("before", "after"):
        # 2026-11-06 device capture: target policy field is d_name; t_name is rejected.
        val["d_name"] = _validate_name(d_name or "", "d_name")
    elif d_name:
        val["d_name"] = str(d_name)
    return {"val": val}


def _headers(session_file: Path, base_url: str, auth_header: str) -> tuple[dict[str, str], str]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    return {"Content-Type": "application/json", auth_header: header_value}, session_value


def _base_url(base_url: str) -> str:
    return normalize_base_url(base_url)


def _extract_device_error(response_payload: Any) -> tuple[str, str]:
    if not isinstance(response_payload, dict):
        return "", ""
    error = response_payload.get("error")
    if isinstance(error, dict):
        code = error.get("code") or error.get("error_code") or response_payload.get("errCode")
        message = error.get("message") or response_payload.get("errMsg") or ""
        return str(code or ""), str(message or "")
    code = response_payload.get("errCode") or response_payload.get("error_code") or response_payload.get("code")
    message = response_payload.get("errMsg") or response_payload.get("message") or ""
    return str(code or ""), str(message or "")


def _raise_for_status(*, op_id: str, status_code: int, payload: Any, method: str) -> None:
    success = GET_SUCCESS_STATUS if method == "GET" else SUCCESS_STATUS
    if status_code in success:
        return
    raise_if_device_session_rejected(status_code, payload)
    code, message = _extract_device_error(payload)
    details = {
        "op_id": op_id,
        "status_code": status_code,
        "err_code": code,
        "err_msg": message,
        "error_type": "RESOURCE_NOT_FOUND" if code == "eObjGetNoExist" else None,
    }
    raise RunnerError(
        "RUNNER_RESPONSE_INVALID" if method == "GET" else "RUNNER_CONFIG_REJECTED",
        "Local-policy device request did not return a success status.",
        details,
    )


def _query_params(*, page: int, size: int, name: str = "") -> dict[str, Any]:
    params: dict[str, Any] = {"page": page, "size": size}
    if name:
        params["name"] = name
    return params


def _fetch_policy(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    policy_type: str,
    name: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    headers, _ = _headers(session_file, base_url, auth_header)
    url = f"{_base_url(base_url)}{LOCAL_POLICY_PATHS[_validate_policy_type(policy_type)]}"
    status, payload, _text = request_json(
        "GET",
        url,
        headers=headers,
        params=_query_params(page=1, size=200, name=name),
        timeout=timeout,
        verify_tls=verify_tls,
    )
    _raise_for_status(op_id="fw_verify_local_policy", status_code=status, payload=payload, method="GET")
    rows = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Local-policy list response has no data array.",
            {"policy_type": policy_type},
        )
    matches = [row for row in rows if isinstance(row, dict) and row.get("name") == name]
    if not matches:
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Local policy to update was not found.",
            {"policy_type": policy_type, "name": name, "error_type": "RESOURCE_NOT_FOUND"},
        )
    if len(matches) > 1:
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Local-policy name is ambiguous; exact name matched multiple rows.",
            {"policy_type": policy_type, "name": name, "error_type": "ID_AMBIGUOUS"},
        )
    return matches[0]


def _request_url(
    *,
    base_url: str,
    op_id: str,
    policy_type: str,
    page: int,
    size: int,
    name: str,
    payload: dict[str, Any] | None,
) -> tuple[str, dict[str, Any] | None]:
    base = _base_url(base_url)
    if op_id == "fw_update_local_policy_priority":
        return base + LOCAL_POLICY_PRIORITY_PATHS[_validate_policy_type(policy_type)], None
    if op_id == "fw_verify_local_policy":
        return (
            base + LOCAL_POLICY_PATHS[_validate_policy_type(policy_type)],
            _query_params(page=page, size=size, name=name),
        )
    if op_id == "fw_delete_local_policy":
        return (
            base + LOCAL_POLICY_PATHS[_validate_policy_type(policy_type)],
            {"id": (payload or {}).get("id", name)},
        )
    return base + LOCAL_POLICY_PATHS[_validate_policy_type(policy_type)], None


def _dry_run_ext(
    *, op_id: str, base_url: str, policy_type: str, name: str,
    overrides: dict[str, Any], page: int, size: int,
) -> dict[str, Any]:
    path = LOCAL_POLICY_PATHS[_validate_policy_type(policy_type)]
    base = _base_url(base_url)
    if op_id in ("fw_update_batch_local_policy", "fw_delete_batch_local_policy"):
        method = "PUT" if op_id == "fw_update_batch_local_policy" else "DELETE"
        return {
            "op_id": op_id, "status": "dry_run", "policy_type": policy_type,
            "request": {
                "method": "POST", "url": f"{base}{BATCH_PATH}",
                "plan": f"GET {path}?page={page}&size={size}&name={name} then POST batchv2 "
                        f"with method={method}, resource={path}, body.id=policy name",
                "enabled": overrides.get("enable"),
                "page": page, "size": size, "name": name,
            },
        }
    if op_id == "fw_reset_local_policy_hitcount":
        params: dict[str, Any] = {}
        if overrides.get("default"):
            params["id"] = 0
        elif overrides.get("all"):
            params = {}
        elif name:
            params["id"] = name
        return {
            "op_id": op_id, "status": "dry_run", "policy_type": policy_type,
            "request": {"method": "DELETE", "url": f"{base}{path}hitcount", "params": params},
        }
    if op_id == "fw_verify_local_policy_default":
        return {
            "op_id": op_id, "status": "dry_run", "policy_type": policy_type,
            "request": {"method": "GET", "url": f"{base}{path}", "params": {"id": "default"}},
        }
    if op_id == "fw_config_local_policy_default":
        direction = overrides.get("direction")
        target = "default-in" if direction == "in" else "default-out"
        return {
            "op_id": op_id, "status": "dry_run", "policy_type": policy_type,
            "request": {
                "method": "PUT", "url": f"{base}{path}", "id": target,
                "plan": f"GET {path}?id=default, select {target}, merge action/log_enable, PUT full val",
                "action": overrides.get("action"), "log_enable": overrides.get("log_enable"),
            },
        }
    if op_id == "fw_verify_local_policy_hitcount":
        params = {"id": "default"} if overrides.get("default") else {"page": page, "size": size, "name": name}
        return {"op_id": op_id, "status": "dry_run", "policy_type": policy_type,
                "request": {"method": "GET", "url": f"{base}{path}", "params": params}}
    if op_id == "fw_capture_local_policy_log":
        params = {"page": page, "size": size, "timetype": overrides.get("timetype", "1h")}
        policy = name or overrides.get("policy") or overrides.get("keywords") or ""
        if policy:
            params["policy"] = policy
        return {"op_id": op_id, "status": "dry_run", "request": {
            "method": "GET", "url": f"{base}{LOG_QUERY_PATH}", "params": params,
            "direction_client_filter": overrides.get("direction")}}
    if op_id == "fw_export_local_policy_log":
        params = {"id": "logexport", "logtype": overrides.get("logtype") or "localfirewalllog",
                  "type": overrides.get("type") or "csv", "timetype": overrides.get("timetype") or "1h"}
        return {"op_id": op_id, "status": "dry_run", "request": {
            "method": "GET", "url": f"{base}{LOG_EXPORT_PATH}", "params": params}}
    if op_id in ("fw_config_local_policy_logdb", "fw_verify_local_policy_logdb"):
        return {"op_id": op_id, "status": "dry_run",
                "request": {"method": "GET" if op_id.endswith("verify") else "PUT",
                            "url": f"{base}{LOGGER_PATH}", "logger": LOCAL_POLICY_LOGGER,
                            "enabled": overrides.get("enabled")}}
    raise RunnerError("RUNNER_UNSUPPORTED_OP", "Runner does not support this local-policy operation.", {"op_id": op_id})


def build_local_policy_dry_run(
    *,
    op_id: str,
    base_url: str,
    policy_type: str,
    payload: dict[str, Any] | None = None,
    name: str = "",
    overrides: dict[str, Any] | None = None,
    page: int = 1,
    size: int = 10,
) -> dict[str, Any]:
    if op_id in EXT_OPS:
        return _dry_run_ext(
            op_id=op_id, base_url=base_url, policy_type=policy_type,
            name=name, overrides=overrides or {}, page=page, size=size,
        )
    method = LOCAL_POLICY_METHODS.get(op_id)
    if method is None:
        raise RunnerError("RUNNER_UNSUPPORTED_OP", "Runner does not support this local-policy operation.", {"op_id": op_id})
    planned_payload = payload
    if op_id == "fw_update_local_policy":
        planned_payload = {
            "id": _validate_name(name),
            "val": {"_merge": "GET current by name, merge overrides, PUT full val", **(overrides or {})},
        }
    url, params = _request_url(
        base_url=base_url, op_id=op_id, policy_type=policy_type,
        page=page, size=size, name=name, payload=planned_payload,
    )
    return {
        "op_id": op_id,
        "status": "dry_run",
        "request": {
            "method": method,
            "url": url,
            "params": params,
            "payload": planned_payload,
        },
        "policy_type": _validate_policy_type(policy_type),
    }


def _query_rows(
    *, base_url: str, session_file: Path, auth_header: str, policy_type: str,
    page: int = 1, size: int = 200, name: str = "", verify_tls: bool = False,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    headers, _ = _headers(session_file, base_url, auth_header)
    url = f"{_base_url(base_url)}{LOCAL_POLICY_PATHS[_validate_policy_type(policy_type)]}"
    params: dict[str, Any] = {"page": page, "size": size}
    if name:
        params["name"] = name
    status, payload, _text = request_json(
        "GET", url, headers=headers, params=params, timeout=timeout, verify_tls=verify_tls,
    )
    _raise_for_status(op_id="fw_verify_local_policy", status_code=status, payload=payload, method="GET")
    rows = payload.get("data") if isinstance(payload, dict) else None
    return [row for row in (rows or []) if isinstance(row, dict)]


def _writable_val_from_row(row: dict[str, Any]) -> dict[str, Any]:
    val = {key: row.get(key) for key in WRITABLE_FIELDS if key in row}
    defaults = build_local_policy_val(name=str(row.get("name") or ""))
    for key, value in defaults.items():
        val.setdefault(key, value)
    return val


def _execute_ext(
    *, op_id: str, base_url: str, session_file: Path, auth_header: str,
    policy_type: str, name: str, overrides: dict[str, Any], page: int, size: int,
    verify_tls: bool, timeout: float,
) -> dict[str, Any]:
    headers, _ = _headers(session_file, base_url, auth_header)
    path = LOCAL_POLICY_PATHS[_validate_policy_type(policy_type)]
    result: dict[str, Any] = {"op_id": op_id, "status": "success", "policy_type": policy_type}
    if op_id in ("fw_update_batch_local_policy", "fw_delete_batch_local_policy"):
        rows = _query_rows(
            base_url=base_url, session_file=session_file, auth_header=auth_header,
            policy_type=policy_type, page=page, size=size, name=name,
            verify_tls=verify_tls, timeout=timeout,
        )
        items: list[dict[str, Any]] = []
        if op_id == "fw_update_batch_local_policy":
            enabled = bool(overrides.get("enable", True))
            for row in rows:
                val = _writable_val_from_row(row)
                val["enable"] = enabled
                items.append({"method": "PUT", "resource": path,
                              "body": {"id": row.get("name"), "val": val}})
        else:
            for row in rows:
                items.append({"method": "DELETE", "resource": path,
                              "body": {"id": [row.get("name")]}})
        payload = {"batch": items}
        status, response, _text = request_json(
            "POST", f"{_base_url(base_url)}{BATCH_PATH}", headers=headers,
            json_payload=payload, timeout=timeout, verify_tls=verify_tls,
        )
        _raise_for_status(op_id=op_id, status_code=status, payload=response, method="POST")
        result.update({"status_code": status, "response": response,
                       "request": {"method": "POST", "path": BATCH_PATH, "count": len(items)}})
        return result
    if op_id == "fw_reset_local_policy_hitcount":
        params: dict[str, Any] = {}
        if overrides.get("default"):
            params["id"] = 0
        elif overrides.get("all"):
            params = {}
        elif name:
            params["id"] = name
        status, response, _text = request_json(
            "DELETE", f"{_base_url(base_url)}{path}hitcount", headers=headers,
            params=params, timeout=timeout, verify_tls=verify_tls,
        )
        _raise_for_status(op_id=op_id, status_code=status, payload=response, method="DELETE")
        result.update({"status_code": status, "response": response,
                       "request": {"method": "DELETE", "path": f"{path}hitcount", "params": params}})
        return result
    if op_id == "fw_verify_local_policy_default":
        status, response, _text = request_json(
            "GET", f"{_base_url(base_url)}{path}", headers=headers,
            params={"id": "default"}, timeout=timeout, verify_tls=verify_tls,
        )
        _raise_for_status(op_id=op_id, status_code=status, payload=response, method="GET")
        rows = response.get("data") if isinstance(response, dict) else None
        result.update({"status_code": status, "response": response,
                       "request": {"method": "GET", "path": path, "params": {"id": "default"}},
                       "count": response.get("count") if isinstance(response, dict) else None,
                       "policies": rows or []})
        return result
    if op_id == "fw_config_local_policy_default":
        direction = overrides.get("direction")
        if direction not in ("in", "out"):
            raise RunnerError("RUNNER_VALIDATION_FAILED", "Default-policy direction must be in or out.", {"field": "direction"})
        target = "default-in" if direction == "in" else "default-out"
        status, response, _text = request_json(
            "GET", f"{_base_url(base_url)}{path}", headers=headers,
            params={"id": "default"}, timeout=timeout, verify_tls=verify_tls,
        )
        _raise_for_status(op_id="fw_verify_local_policy_default", status_code=status, payload=response, method="GET")
        rows = [row for row in (response.get("data") or []) if isinstance(row, dict)]
        match = next((row for row in rows if row.get("name") == target), None)
        if not match:
            raise RunnerError("RUNNER_CONFIG_REJECTED", "Default local policy was not found.", {"policy_type": policy_type, "target": target})
        val = _writable_val_from_row(match)
        if "action" in overrides and overrides["action"] is not None:
            val["action"] = _as_action(overrides["action"])
        if "log_enable" in overrides and overrides["log_enable"] is not None:
            val["log_enable"] = _as_bool(overrides["log_enable"], "log_enable", False)
        payload = {"id": target, "val": val}
        status, response, _text = request_json(
            "PUT", f"{_base_url(base_url)}{path}", headers=headers,
            json_payload=payload, timeout=timeout, verify_tls=verify_tls,
        )
        _raise_for_status(op_id=op_id, status_code=status, payload=response, method="PUT")
        result.update({"status_code": status, "response": response,
                       "request": {"method": "PUT", "path": path, "id": target}})
        return result
    if op_id == "fw_verify_local_policy_hitcount":
        if overrides.get("default"):
            status, response, _text = request_json(
                "GET", f"{_base_url(base_url)}{path}", headers=headers,
                params={"id": "default"}, timeout=timeout, verify_tls=verify_tls,
            )
            _raise_for_status(op_id=op_id, status_code=status, payload=response, method="GET")
            rows = [row for row in (response.get("data") or []) if isinstance(row, dict)]
            result.update({
                "status_code": status, "response": response,
                "request": {"method": "GET", "path": path, "params": {"id": "default"}},
                "count": len(rows),
                "hitcounts": [row.get("hitcount") for row in rows],
                "policies": rows,
            })
            return result
        rows = _query_rows(
            base_url=base_url, session_file=session_file, auth_header=auth_header,
            policy_type=policy_type, page=page, size=size, name=name,
            verify_tls=verify_tls, timeout=timeout,
        )
        result.update({
            "status_code": 200,
            "request": {"method": "GET", "path": path, "params": {"page": page, "size": size, "name": name}},
            "count": len(rows),
            "hitcounts": [row.get("hitcount") for row in rows],
            "policies": rows,
        })
        return result
    if op_id == "fw_capture_local_policy_log":
        params: dict[str, Any] = {
            "page": page, "size": size,
            "timetype": overrides.get("timetype", "1h"),
        }
        policy = name or overrides.get("policy") or overrides.get("keywords") or ""
        if policy:
            params["policy"] = policy
        status, response, _text = request_json(
            "GET", f"{_base_url(base_url)}{LOG_QUERY_PATH}", headers=headers,
            params=params, timeout=timeout, verify_tls=verify_tls,
        )
        _raise_for_status(op_id=op_id, status_code=status, payload=response, method="GET")
        direction = overrides.get("direction") or ""
        rows = response.get("data") if isinstance(response, dict) else None
        if direction in ("in", "out") and isinstance(rows, list):
            # 设备日志接口不提供 direction 参数；按 sintf/dintf 的 "-" 占位做客户端过滤：
            # 入方向日志通常 sintf="-"（目的接口有值），出方向日志通常 dintf="-"。
            if direction == "in":
                rows = [r for r in rows if isinstance(r, dict) and str(r.get("sintf") or "-") in ("-", "")]
            else:
                rows = [r for r in rows if isinstance(r, dict) and str(r.get("dintf") or "-") in ("-", "")]
            if isinstance(response, dict):
                response = dict(response)
                response["data"] = rows
                response["count"] = len(rows)
        result.update({"status_code": status, "response": response,
                       "request": {"method": "GET", "path": LOG_QUERY_PATH, "params": params,
                                   "direction_client_filter": direction or None},
                       "count": response.get("count") if isinstance(response, dict) else None,
                       "logs": response.get("data") if isinstance(response, dict) else None})
        return result
    if op_id == "fw_export_local_policy_log":
        params = {
            "id": "logexport",
            "logtype": overrides.get("logtype") or "localfirewalllog",
            "type": overrides.get("type") or "csv",
            "timetype": overrides.get("timetype") or "1h",
        }
        status, response, _text = request_json(
            "GET", f"{_base_url(base_url)}{LOG_EXPORT_PATH}", headers=headers,
            params=params, timeout=timeout, verify_tls=verify_tls,
        )
        _raise_for_status(op_id=op_id, status_code=status, payload=response, method="GET")
        result.update({"status_code": status, "response": response,
                       "request": {"method": "GET", "path": LOG_EXPORT_PATH, "params": params}})
        return result
    if op_id in ("fw_config_local_policy_logdb", "fw_verify_local_policy_logdb"):
        status, response, _text = request_json(
            "GET", f"{_base_url(base_url)}{LOGGER_PATH}", headers=headers,
            timeout=timeout, verify_tls=verify_tls,
        )
        _raise_for_status(op_id=op_id, status_code=status, payload=response, method="GET")
        loggers = []
        if isinstance(response, dict):
            vals = response.get("vals")
            if isinstance(vals, list) and vals and isinstance(vals[0], dict):
                loggers = vals[0].get("logger") or []
        current = next((item for item in loggers if isinstance(item, dict) and item.get("name") == LOCAL_POLICY_LOGGER), None)
        if current is None:
            raise RunnerError("RUNNER_CONFIG_REJECTED", "Local-policy logger was not found.", {"logger": LOCAL_POLICY_LOGGER})
        if op_id == "fw_verify_local_policy_logdb":
            result.update({"status_code": status, "response": response,
                           "request": {"method": "GET", "path": LOGGER_PATH},
                           "storage": bool(current.get("storage"))})
            return result
        enabled = bool(overrides.get("enabled", True))
        updated = [dict(item) for item in loggers]
        for item in updated:
            if item.get("name") == LOCAL_POLICY_LOGGER:
                item["storage"] = enabled
        payload = {"id": "0", "val": {"logger": updated}}
        status, response, _text = request_json(
            "PUT", f"{_base_url(base_url)}{LOGGER_PATH}", headers=headers,
            json_payload=payload, timeout=timeout, verify_tls=verify_tls,
        )
        _raise_for_status(op_id=op_id, status_code=status, payload=response, method="PUT")
        result.update({"status_code": status, "response": response,
                       "request": {"method": "PUT", "path": LOGGER_PATH, "logger": LOCAL_POLICY_LOGGER,
                                   "enabled": enabled}})
        return result
    raise RunnerError("RUNNER_UNSUPPORTED_OP", "Runner does not support this local-policy operation.", {"op_id": op_id})


def execute_local_policy(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    policy_type: str,
    payload: dict[str, Any] | None = None,
    name: str = "",
    overrides: dict[str, Any] | None = None,
    page: int = 1,
    size: int = 10,
    verify_tls: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    if op_id in EXT_OPS:
        return _execute_ext(
            op_id=op_id, base_url=base_url, session_file=session_file,
            auth_header=auth_header, policy_type=policy_type, name=name,
            overrides=overrides or {}, page=page, size=size,
            verify_tls=verify_tls, timeout=timeout,
        )
    method = LOCAL_POLICY_METHODS.get(op_id)
    if method is None:
        raise RunnerError("RUNNER_UNSUPPORTED_OP", "Runner does not support this local-policy operation.", {"op_id": op_id})
    _validate_policy_type(policy_type)
    if op_id == "fw_update_local_policy" and payload is None:
        current = _fetch_policy(
            base_url=base_url, session_file=session_file, auth_header=auth_header,
            policy_type=policy_type, name=name, verify_tls=verify_tls, timeout=timeout,
        )
        payload = build_local_policy_update_payload(name=name, current=current, overrides=overrides or {})
    url, params = _request_url(
        base_url=base_url, op_id=op_id, policy_type=policy_type,
        page=page, size=size, name=name, payload=payload,
    )
    headers, _ = _headers(session_file, base_url, auth_header)
    body = None if op_id in ("fw_delete_local_policy", "fw_verify_local_policy") else payload
    status, response_payload, _text = request_json(
        method,
        url,
        headers=headers,
        json_payload=body,
        params=params,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    _raise_for_status(op_id=op_id, status_code=status, payload=response_payload, method=method)
    result: dict[str, Any] = {
        "op_id": op_id,
        "status": "success",
        "status_code": status,
        "request": {
            "method": method,
            "path": LOCAL_POLICY_PATHS.get(policy_type) if op_id != "fw_update_local_policy_priority"
            else LOCAL_POLICY_PRIORITY_PATHS.get(policy_type),
            "policy_type": policy_type,
        },
        "response": response_payload,
    }
    if op_id == "fw_verify_local_policy" and isinstance(response_payload, dict):
        result["count"] = response_payload.get("count")
        rows = response_payload.get("data")
        if isinstance(rows, list):
            result["policy_names"] = [row.get("name") for row in rows if isinstance(row, dict)]
            result["policy_numeric_ids"] = [row.get("id") for row in rows if isinstance(row, dict)]
            result["hitcounts"] = [row.get("hitcount") for row in rows if isinstance(row, dict)]
        if name:
            exact = [row for row in (rows or []) if isinstance(row, dict) and row.get("name") == name]
            if len(exact) == 1:
                result["policy_name"] = exact[0].get("name")
                result["policy_numeric_id"] = exact[0].get("id")
    if op_id in ("fw_config_local_policy", "fw_update_local_policy"):
        result["policy_name"] = (payload or {}).get("val", {}).get("name") or name
    return result
