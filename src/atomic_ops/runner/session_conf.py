"""NGFW session configuration (GET/PUT /api/v1/system/setting/sessionconf).

2026-11-24 实测口径（用户提供 UI 抓包）：
- GET/PUT ``/api/v1/system/setting/sessionconf``，PUT 体为
  ``{"id":"sessionconf","val":{...}}``，与其他会话参数（fast_timeout/timeout_age/
  session_log）同在一份 val 中，因此写开关必须 **先 GET 再合并 PUT**，避免清掉超时等配置。
- ``first_pkg_check.tcp=true``：只有 SYN 报文能建立会话，首包非 SYN 的 TCP 报文被丢弃；
  ``false``：非 SYN 首包也能建立会话并转发。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

SESSIONCONF_PATH = "/api/v1/system/setting/sessionconf"
SUCCESS_STATUS = {200, 201, 202}
GET_STATUS = {200}


def _headers(session_file: Path, auth_header: str, base_url: str) -> dict[str, str]:
    payload = read_session_file(session_file, expect_base_url=base_url)
    value = str(payload["session_value"])
    return {
        "Content-Type": "application/json",
        auth_header: f"Bearer {value}" if auth_header == "Authorization" else value,
    }


def _fetch_val(base: str, headers: dict[str, str], *, timeout: float, verify_tls: bool) -> dict[str, Any]:
    status, body, _text = request_json(
        "GET", f"{base}{SESSIONCONF_PATH}", headers=headers, json_payload=None,
        timeout=timeout, verify_tls=verify_tls,
    )
    if status not in GET_STATUS or not isinstance(body, dict):
        raise_if_device_session_rejected(status, body)
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Cannot read sessionconf.",
                          {"status_code": status})
    vals = body.get("vals")
    row = vals[0] if isinstance(vals, list) and vals and isinstance(vals[0], dict) else {}
    val = row.get("val") if isinstance(row.get("val"), dict) else row
    return dict(val) if isinstance(val, dict) else {}


def _tcp_state(val: dict[str, Any]) -> int | None:
    fpc = val.get("first_pkg_check")
    if not isinstance(fpc, dict):
        return None
    tcp = fpc.get("tcp")
    if isinstance(tcp, bool):
        return 1 if tcp else 0
    if isinstance(tcp, (int, float)):
        return 1 if tcp else 0
    return None


def execute_first_check_verify(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    base = normalize_base_url(base_url)
    headers = _headers(session_file, auth_header, base_url)
    val = _fetch_val(base, headers, timeout=timeout, verify_tls=verify_tls)
    state = _tcp_state(val)
    return {
        "op_id": "fw_verify_tcp_first_check",
        "status": "success",
        "tcp_first_check_int": state if state is not None else -1,
        "tcp_first_check": bool(state),
        "first_pkg_check": val.get("first_pkg_check") if isinstance(val.get("first_pkg_check"), dict) else {},
        "request": {"method": "GET", "path": SESSIONCONF_PATH,
                    "auth": {"name": auth_header, "value": "<session-ref>"}},
    }


def execute_first_check_set(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    enable_int: int,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    if enable_int not in (0, 1):
        raise RunnerError("RUNNER_VALIDATION_FAILED", "enable_int must be 0 or 1.",
                          {"enable_int": enable_int})
    base = normalize_base_url(base_url)
    headers = _headers(session_file, auth_header, base_url)
    val = _fetch_val(base, headers, timeout=timeout, verify_tls=verify_tls)
    previous = _tcp_state(val)
    fpc = val.get("first_pkg_check")
    if not isinstance(fpc, dict):
        fpc = {}
    fpc["tcp"] = bool(enable_int)
    val["first_pkg_check"] = fpc
    status, body, _text = request_json(
        "PUT", f"{base}{SESSIONCONF_PATH}", headers=headers,
        json_payload={"id": "sessionconf", "val": val},
        timeout=timeout, verify_tls=verify_tls,
    )
    if status not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status, body)
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Updating sessionconf.first_pkg_check.tcp failed.",
            {"status_code": status,
             "err_code": body.get("errCode") if isinstance(body, dict) else None,
             "err_msg": (body.get("errMsg") or body.get("message")) if isinstance(body, dict) else None},
        )
    after = _fetch_val(base, headers, timeout=timeout, verify_tls=verify_tls)
    current = _tcp_state(after)
    return {
        "op_id": "fw_config_tcp_first_check",
        "status": "success",
        "status_code": status,
        "previous_tcp_first_check_int": previous if previous is not None else -1,
        "tcp_first_check_int": current if current is not None else -1,
        "tcp_first_check": bool(current),
        "first_pkg_check": after.get("first_pkg_check") if isinstance(after.get("first_pkg_check"), dict) else {},
        "request": {"method": "PUT", "path": SESSIONCONF_PATH,
                    "auth": {"name": auth_header, "value": "<session-ref>"}},
        "response": body,
    }
