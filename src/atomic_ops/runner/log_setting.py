"""NGFW log-setting (logger storage switch) runner for /api/v1/logsetting/logger.

2026-11-16 实测（10.113.55.132）：
- GET 返回 {"vals":[{"logger":[{name,local,locallevels,fire,firelevels,storage,...}]}]}
- 控制策略日志的 logger 名为 vpppolicypluginlog；localacllog 是本地控制策略日志。
- PUT {"id":"0","val":{"logger":[完整列表（六字段）]}} 为整体替换，保存成功后回读生效。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

SUCCESS_STATUS = {200}
LOG_SETTING_PATH = "/api/v1/logsetting/logger"
LOGGER_FIELDS = ("name", "local", "locallevels", "fire", "firelevels", "storage")


def _headers(base_url: str, session_file: Path, auth_header: str) -> dict[str, str]:
    payload = read_session_file(session_file, expect_base_url=normalize_base_url(base_url))
    value = str(payload["session_value"])
    return {"Content-Type": "application/json",
            auth_header: f"Bearer {value}" if auth_header == "Authorization" else value}


def _trim_loggers(loggers: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{key: entry.get(key) for key in LOGGER_FIELDS}
            for entry in loggers if isinstance(entry, dict)]


def _read_loggers(base_url: str, session_file: Path, auth_header: str,
                  verify_tls: bool, timeout: float) -> tuple[int, dict[str, Any]]:
    return request_json(
        "GET",
        normalize_base_url(base_url).rstrip("/") + LOG_SETTING_PATH,
        headers=_headers(base_url, session_file, auth_header),
        json_payload=None,
        timeout=timeout,
        verify_tls=verify_tls,
    )


def build_log_storage_dry_run(*, base_url: str, session_file: Path, auth_header: str,
                              logger: str, enabled: bool, verify_tls: bool,
                              timeout: float) -> dict[str, Any]:
    return {
        "op_id": "fw_config_log_storage",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "PUT",
            "url": normalize_base_url(base_url).rstrip("/") + LOG_SETTING_PATH,
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": {"id": "0", "val": {"logger": "<read-modify-write of GET /logsetting/logger>"}},
        },
        "logger": logger,
        "enabled": enabled,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_log_storage(*, base_url: str, session_file: Path, auth_header: str,
                        logger: str, enabled: bool, verify_tls: bool,
                        timeout: float) -> dict[str, Any]:
    op_id = "fw_config_log_storage"
    status, current, _text = _read_loggers(base_url, session_file, auth_header,
                                           verify_tls, timeout)
    if status not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status, current)
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Log-setting GET did not return success.",
                          {"op_id": op_id, "status_code": status, "response": current})
    vals = current.get("vals") if isinstance(current, dict) else None
    loggers = vals[0].get("logger") if isinstance(vals, list) and vals else None
    if not isinstance(loggers, list):
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Log-setting response has no logger list.",
                          {"op_id": op_id, "response_keys": sorted(current.keys()) if isinstance(current, dict) else None})
    trimmed = _trim_loggers(loggers)
    target = next((entry for entry in trimmed if entry.get("name") == logger), None)
    if target is None:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "Log-setting logger not found.",
                          {"op_id": op_id, "logger": logger,
                           "available": [entry.get("name") for entry in trimmed]})
    before = target.get("storage")
    target["storage"] = bool(enabled)
    put_status, put_response, _t = request_json(
        "PUT",
        normalize_base_url(base_url).rstrip("/") + LOG_SETTING_PATH,
        headers=_headers(base_url, session_file, auth_header),
        json_payload={"id": "0", "val": {"logger": trimmed}},
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if put_status not in SUCCESS_STATUS:
        raise_if_device_session_rejected(put_status, put_response)
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Log-setting PUT did not return success.",
                          {"op_id": op_id, "status_code": put_status, "response": put_response})
    # 回读确认
    status, after_payload, _t = _read_loggers(base_url, session_file, auth_header,
                                              verify_tls, timeout)
    after = None
    if status in SUCCESS_STATUS and isinstance(after_payload, dict):
        vals = after_payload.get("vals")
        loggers_after = vals[0].get("logger") if isinstance(vals, list) and vals else None
        if isinstance(loggers_after, list):
            after = next((entry.get("storage") for entry in loggers_after
                          if entry.get("name") == logger), None)
    return {
        "op_id": op_id,
        "status": "success",
        "logger": logger,
        "enabled": bool(enabled),
        "before": before,
        "after": after,
        "request": {"method": "PUT", "path": LOG_SETTING_PATH, "id": "0"},
        "response": put_response if isinstance(put_response, dict) else {},
        "status_code": put_status,
    }
