"""NGFW 流量统计 runner（实时 / 历史）。

契约来源：web-capture 录制（2026-11-12，DUT1 10.113.55.162，WUI 流量监控页）：

- 实时统计：``GET /api/v1/monitor/intfspeed?starttime=&endtime=&timetype=``
  一次返回全部接口的速率时间序列，每条含
  ``name/time/send_speed/recive_speed/ip4_send_speed/ip4_recive_speed/
  ip6_send_speed/ip6_recive_speed/unknown_send_speed/unknown_recive_speed``；
  接口过滤在前端完成，请求不带接口参数（本 runner 在客户端按 name 过滤）。
- 历史统计：``POST /api/v1/statistics/traffic``，body ``{"val": {...}}``；
  参数 ``report_type``（7 个维度）、``flow_type``（统计内容）、``timetype``
  （周期）两两正交，响应 ``{"count": N, "vals": [{up,down,total,session,queryDim}]}``。

业务约束（2026-11-12 用户口径）：历史统计每 5 分钟入库一次，且需会话结束或
清除会话后才可查询 —— 调用方需自行留出时序窗口，runner 不做重试等待。
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_json
from atomic_ops.runner.session import read_session_file

SUCCESS_STATUS = {200}

LIVE_PATH = "/api/v1/monitor/intfspeed"
HISTORY_PATH = "/api/v1/statistics/traffic"

# 历史统计周期 → 秒（页面"自定义"由调用方显式给时间戳）
HISTORY_TIMETYPE_SECONDS = {
    "1h": 3600,
    "24h": 86400,
    "3d": 3 * 86400,
    "7d": 7 * 86400,
    "1m": 30 * 86400,
}
HISTORY_TIMETYPES = tuple(HISTORY_TIMETYPE_SECONDS) + ("custom",)

# 实时统计页面固定近 1h 窗口（录制中仅见 timetype=1h）；时间戳由 runner 计算。
LIVE_TIMETYPE = "1h"
LIVE_WINDOW_SECONDS = 3600

# 页面维度 → 后端 report_type。"服务"在后端叫 protoReport（页面无"协议"页签）。
REPORT_TYPE_ALIASES = {
    "sip": "sipReport",
    "sipreport": "sipReport",
    "dip": "dipReport",
    "dipreport": "dipReport",
    "intf": "intfReport",
    "intfreport": "intfReport",
    "app": "appReport",
    "appreport": "appReport",
    "user": "userReport",
    "userreport": "userReport",
    "policy": "policyReport",
    "policyreport": "policyReport",
    "service": "protoReport",
    "proto": "protoReport",
    "protoreport": "protoReport",
}
REPORT_TYPES = tuple(sorted(set(REPORT_TYPE_ALIASES.values())))

# 统计内容（页面"统计内容"下拉）：总流量 / 上行 / 下行 / 会话数。
FLOW_TYPES = ("total", "up", "down", "session")


def _now_epoch() -> int:
    return int(time.time())


def resolve_report_type(value: str) -> str:
    """把页面维度名（或后端值）归一为 report_type；未识别即报错。"""
    key = (value or "").strip().lower()
    if key not in REPORT_TYPE_ALIASES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unknown traffic history report type.",
            {"report_type": value, "allowed": list(REPORT_TYPE_ALIASES)},
        )
    return REPORT_TYPE_ALIASES[key]


def _validate_positive_int(name: str, value: int | None) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or value < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Traffic statistics pagination parameter must be a positive integer.",
            {"field": name, "value": value},
        )
    return value


def build_live_query(
    *,
    starttime: int | None = None,
    endtime: int | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """构建实时统计查询参数。

    不传时间戳时按页面默认的近 1h 窗口计算（确定性：同一调用方给出相同 now 即得相同窗口）。
    """
    end_value = endtime if endtime is not None else (now if now is not None else _now_epoch())
    start_value = starttime if starttime is not None else end_value - LIVE_WINDOW_SECONDS
    if start_value >= end_value:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Traffic statistics start time must be earlier than end time.",
            {"starttime": start_value, "endtime": end_value},
        )
    return {
        "starttime": str(start_value),
        "endtime": str(end_value),
        "timetype": LIVE_TIMETYPE,
    }


def filter_live_rows(
    payload: dict[str, Any], interface_names: list[str] | None
) -> dict[str, Any]:
    """按接口名过滤实时统计行（设备返回全量，页面也是客户端过滤）。"""
    rows = payload.get("vals")
    if not isinstance(rows, list):
        return payload
    if not interface_names:
        return payload
    wanted = {name.strip() for name in interface_names if name.strip()}
    filtered = [row for row in rows if isinstance(row, dict) and row.get("name") in wanted]
    if not filtered:
        available = sorted(
            {str(row.get("name")) for row in rows if isinstance(row, dict) and row.get("name")}
        )
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "No traffic statistics rows match the requested interfaces.",
            {"requested": sorted(wanted), "available_sample": available[:20]},
        )
    return {**payload, "vals": filtered, "count": len(filtered)}


def execute_live(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    query: dict[str, Any],
    interface_names: list[str] | None,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """执行实时统计查询（GET /api/v1/monitor/intfspeed）。"""
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    header_value = _auth_value(session_payload, auth_header)
    status_code, payload, _text = request_json(
        "GET",
        base_url.rstrip("/") + LIVE_PATH,
        headers={"Content-Type": "application/json", auth_header: header_value},
        params=query,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, payload)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Traffic statistics device request did not return a success status.",
            {
                "op_id": "fw_verify_traffic_statistics",
                "status_code": status_code,
                "response_keys": sorted(payload.keys()),
            },
        )
    observed = filter_live_rows(payload, interface_names)
    return {
        "op_id": "fw_verify_traffic_statistics",
        "status": "success",
        "status_code": status_code,
        "request": {"method": "GET", "path": LIVE_PATH, "query": dict(query)},
        "data": {
            "count": int(observed.get("count", len(observed.get("vals", [])))),
            "vals": observed.get("vals", []),
        },
    }


def build_history_payload(
    *,
    report_type: str,
    flow_type: str,
    timetype: str,
    time_begin: int | None = None,
    time_end: int | None = None,
    page: int = 1,
    size: int = 10,
    filter_value: str = "",
    now: int | None = None,
) -> dict[str, Any]:
    """构建历史统计请求 body（``{"val": {...}}``）。"""
    normalized_report = resolve_report_type(report_type)
    if flow_type not in FLOW_TYPES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unknown traffic statistics flow type.",
            {"flow_type": flow_type, "allowed": list(FLOW_TYPES)},
        )
    if timetype not in HISTORY_TIMETYPES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unknown traffic statistics time type.",
            {"timetype": timetype, "allowed": list(HISTORY_TIMETYPES)},
        )
    _validate_positive_int("page", page)
    _validate_positive_int("size", size)

    end_value = time_end if time_end is not None else (now if now is not None else _now_epoch())
    if timetype == "custom":
        if time_begin is None:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "A custom traffic statistics window requires an explicit start time.",
                {"timetype": timetype, "time_begin": None},
            )
        start_value = time_begin
    else:
        start_value = (
            time_begin if time_begin is not None else end_value - HISTORY_TIMETYPE_SECONDS[timetype]
        )
    if start_value >= end_value:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Traffic statistics start time must be earlier than end time.",
            {"time_begin": start_value, "time_end": end_value},
        )
    return {
        "val": {
            "page": page,
            "size": size,
            "language": "",
            "report_type": normalized_report,
            "flow_type": flow_type,
            "time_begin": start_value,
            "time_end": end_value,
            "timetype": timetype,
            "filter": filter_value,
        }
    }


def execute_history(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any],
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """执行历史统计查询（POST /api/v1/statistics/traffic，只读语义）。"""
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    header_value = _auth_value(session_payload, auth_header)
    status_code, response, _text = request_json(
        "POST",
        base_url.rstrip("/") + HISTORY_PATH,
        headers={"Content-Type": "application/json", auth_header: header_value},
        json_payload=payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Traffic history device request did not return a success status.",
            {
                "op_id": "fw_verify_traffic_history",
                "status_code": status_code,
                "response_keys": sorted(response.keys()),
            },
        )
    vals = response.get("vals")
    if not isinstance(vals, list):
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Traffic history response has no vals list.",
            {"response_keys": sorted(response.keys())},
        )
    return {
        "op_id": "fw_verify_traffic_history",
        "status": "success",
        "status_code": status_code,
        "request": {"method": "POST", "path": HISTORY_PATH, "payload": dict(payload)},
        "data": {
            "count": int(response.get("count", len(vals))),
            "vals": vals,
        },
    }


def _auth_value(session_payload: dict[str, Any], auth_header: str) -> str:
    session_value = str(session_payload["session_value"])
    return f"Bearer {session_value}" if auth_header == "Authorization" else session_value
