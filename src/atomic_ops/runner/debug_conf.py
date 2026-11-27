"""NGFW debug-log switch (GET/PUT /api/v1/debugconf).

2026-11-17：IPsec 重传间隔用例需要 charon.log。设备只有在 debugconf 打开时
才把 charon 调试日志写到 /trace/log/charon.log；lifeCycle 控制自动关闭时间（单位：分钟，1-60）。

- 开启：PUT {"id":"0","val":{"state":true,"lifeCycle":N}}
- 关闭：PUT {"id":"0","val":{"state":false,"lifeCycle":0}}
- 查询：GET /api/v1/debugconf → vals[0].state / startAt / lifeCycle
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_json
from atomic_ops.runner.session import read_session_file

DEBUG_CONF_PATH = "/api/v1/debugconf"
DEBUG_CONF_ID = "0"
SUCCESS_STATUS = {200}


def _request_url(base_url: str) -> str:
    return base_url.rstrip("/") + DEBUG_CONF_PATH


def _headers(session_file: Path, base_url: str, auth_header: str) -> dict[str, str]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    return {"Content-Type": "application/json", auth_header: header_value}


def _first_val(response_payload: dict[str, Any], op_id: str) -> dict[str, Any]:
    vals = response_payload.get("vals")
    if not isinstance(vals, list) or not vals or not isinstance(vals[0], dict):
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "debugconf response has no vals entry.",
            {"op_id": op_id, "response_keys": sorted(response_payload.keys())},
        )
    return vals[0]


def build_debug_conf_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    verify_tls: bool,
    timeout: float,
    state: bool,
    life_cycle: int,
) -> dict[str, Any]:
    return {
        "op_id": "fw_config_debug_log",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "PUT",
            "url": _request_url(base_url),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": {"id": DEBUG_CONF_ID, "val": {"state": state, "lifeCycle": life_cycle}},
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_debug_conf(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    verify_tls: bool,
    timeout: float,
    state: bool,
    life_cycle: int,
) -> dict[str, Any]:
    payload = {"id": DEBUG_CONF_ID, "val": {"state": state, "lifeCycle": life_cycle}}
    status_code, response_payload, _text = request_json(
        "PUT",
        _request_url(base_url),
        headers=_headers(session_file, base_url, auth_header),
        json_payload=payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response_payload, op_id="fw_config_debug_log")
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "debugconf request did not return a success status.",
            {
                "op_id": "fw_config_debug_log",
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
            },
        )
    entry = _first_val(response_payload, "fw_config_debug_log")
    return {
        "op_id": "fw_config_debug_log",
        "state": bool(entry.get("state")),
        "life_cycle": int(entry.get("lifeCycle") or 0),
        "start_at": int(entry.get("startAt") or 0),
        "requested_state": state,
        "requested_life_cycle": life_cycle,
        "status_code": status_code,
    }


def build_debug_conf_verify_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    return {
        "op_id": "fw_verify_debug_log",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "GET",
            "url": _request_url(base_url),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_debug_conf_verify(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    status_code, response_payload, _text = request_json(
        "GET",
        _request_url(base_url),
        headers=_headers(session_file, base_url, auth_header),
        json_payload=None,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response_payload, op_id="fw_verify_debug_log")
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "debugconf query did not return a success status.",
            {"op_id": "fw_verify_debug_log", "status_code": status_code},
        )
    entry = _first_val(response_payload, "fw_verify_debug_log")
    return {
        "op_id": "fw_verify_debug_log",
        "state": bool(entry.get("state")),
        "life_cycle": int(entry.get("lifeCycle") or 0),
        "start_at": int(entry.get("startAt") or 0),
        "status_code": status_code,
    }
