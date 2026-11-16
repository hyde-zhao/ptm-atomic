"""NGFW firewall (ACL application-control) log query runner for /api/v1/monitor/firewalllog.

2026-11-16 实测（10.113.55.132）：
- GET /api/v1/monitor/firewalllog?page=&size=&timetype=&policyid=&action=&sip=&dip=...
- 返回 {count, counted, vals:[{ID,UUID,policyid,action,sip,dip,sport,dport,proto,szone,dzone,application,time,...}]}
- timetype 支持 1h/24h/7d/1m/custom/all；custom 的 starttime/endtime 用 "YYYY-MM-DD HH:mm:ss"。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

SUCCESS_STATUS = {200}
FIREWALL_LOG_ENDPOINT = ("GET", "/api/v1/monitor/firewalllog")
DELETE_LOG_ENDPOINT = ("DELETE", "/api/v1/deletelog")
TIME_TYPES = {"1h", "24h", "7d", "1m", "custom", "all"}

FILTER_KEYS = ("policyid", "action", "sip", "dip", "sport", "dport", "proto",
               "szone", "dzone", "application", "keywords")


def _query_params(*, page: int, size: int, timetype: str,
                  starttime: str | None, endtime: str | None,
                  filters: dict[str, Any]) -> dict[str, Any]:
    params: dict[str, Any] = {"page": page, "size": size, "timetype": timetype}
    if timetype == "custom":
        if not starttime or not endtime:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "custom timetype requires starttime and endtime (YYYY-MM-DD HH:mm:ss).",
                {"starttime": starttime, "endtime": endtime},
            )
        params["starttime"] = starttime
        params["endtime"] = endtime
    for key in FILTER_KEYS:
        value = filters.get(key)
        if value is not None and value != "":
            params[key] = value
    return params


def _request_url(base_url: str, params: dict[str, Any]) -> str:
    return normalize_base_url(base_url).rstrip("/") + FIREWALL_LOG_ENDPOINT[1] + "?" + urlencode(params)


def build_firewall_log_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    page: int,
    size: int,
    timetype: str,
    starttime: str | None,
    endtime: str | None,
    filters: dict[str, Any],
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    params = _query_params(page=page, size=size, timetype=timetype,
                           starttime=starttime, endtime=endtime, filters=filters)
    method, _path = FIREWALL_LOG_ENDPOINT
    return {
        "op_id": "fw_capture_firewall_log",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _request_url(base_url, params),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None,
        },
        "query": params,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_firewall_log(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    page: int,
    size: int,
    timetype: str,
    starttime: str | None,
    endtime: str | None,
    filters: dict[str, Any],
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    op_id = "fw_capture_firewall_log"
    params = _query_params(page=page, size=size, timetype=timetype,
                           starttime=starttime, endtime=endtime, filters=filters)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    method, path = FIREWALL_LOG_ENDPOINT
    status_code, response_payload, _text = request_json(
        method,
        _request_url(base_url, params),
        headers=headers,
        json_payload=None,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response_payload)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Firewall-log device request did not return a success status.",
            {
                "op_id": op_id,
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "response_keys": sorted(response_payload.keys()) if isinstance(response_payload, dict) else None,
            },
        )
    entries = response_payload.get("vals") if isinstance(response_payload, dict) else None
    if not isinstance(entries, list):
        entries = []
    count = response_payload.get("count") if isinstance(response_payload, dict) else None
    return {
        "op_id": op_id,
        "status": "success",
        "status_code": status_code,
        "count": count,
        "vals": entries,
        "request": {
            "method": method,
            "path": path,
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "params": params,
        },
        "response": response_payload if isinstance(response_payload, dict) else {},
    }


def build_clear_firewall_log_dry_run(*, base_url: str, session_file: Path,
                                     auth_header: str, logtype: str, tbl_type: str,
                                     verify_tls: bool, timeout: float) -> dict[str, Any]:
    params = {"logtype": logtype, "tbl_type": tbl_type}
    return {
        "op_id": "fw_clear_firewall_log",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": DELETE_LOG_ENDPOINT[0],
            "url": normalize_base_url(base_url).rstrip("/") + DELETE_LOG_ENDPOINT[1]
                   + "?" + urlencode(params),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "payload": None,
        },
        "query": params,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_clear_firewall_log(*, base_url: str, session_file: Path, auth_header: str,
                               logtype: str, tbl_type: str, verify_tls: bool,
                               timeout: float) -> dict[str, Any]:
    op_id = "fw_clear_firewall_log"
    params = {"logtype": logtype, "tbl_type": tbl_type}
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    value = str(session_payload["session_value"])
    headers = {"Content-Type": "application/json",
               auth_header: f"Bearer {value}" if auth_header == "Authorization" else value}
    status, response, _t = request_json(
        DELETE_LOG_ENDPOINT[0],
        normalize_base_url(base_url).rstrip("/") + DELETE_LOG_ENDPOINT[1] + "?" + urlencode(params),
        headers=headers, json_payload=None, timeout=timeout, verify_tls=verify_tls,
    )
    if status not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status, response)
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Clear firewall-log did not return success.",
                          {"op_id": op_id, "status_code": status, "response": response})
    return {
        "op_id": op_id,
        "status": "success",
        "logtype": logtype,
        "tbl_type": tbl_type,
        "request": {"method": DELETE_LOG_ENDPOINT[0], "path": DELETE_LOG_ENDPOINT[1],
                    "params": params},
        "response": response if isinstance(response, dict) else {},
        "status_code": status,
    }
