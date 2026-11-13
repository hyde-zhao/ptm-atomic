"""NGFW 流量统计 runner（实时 / 历史 / 接口计数）。

契约来源：web-capture 录制 + 2026-11-13 总览页接口实测（DUT1 10.113.55.162）：

- 实时统计（窗口态）：``GET /api/v1/monitor/intfspeed?starttime=&endtime=&timetype=``
  一次返回全部接口的速率时间序列，每条含
  ``name/time/send_speed/recive_speed/ip4_send_speed/ip4_recive_speed/
  ip6_send_speed/ip6_recive_speed/unknown_send_speed/unknown_recive_speed``；
  接口过滤在前端完成，请求不带接口参数（本 runner 在客户端按 name 过滤）。
  **采样点为 5 分钟粒度**（每接口约 12 点）——打流不跨采样边界时速率必为 0。
- 实时统计（秒级）：``GET /api/v1/monitor/intfspeed?id=<N>[&name=<IF>]``——
  **id 为采样间隔秒**（实测 1/5/17/34/60/300 均按该值取样，窗口约 60 点），
  name 由服务端按接口过滤（返回行的 name 字段为空，runner 回填请求名）。
  总览页实时曲线走此形态，可秒级观测（窗口态做不到）。
- 接口累计计数：``GET /api/v1/intf/stat``——每接口返回
  ``if_index/is_admin_state_up/is_link_state_up/link_speed/l2_address`` 与
  **累计收发计数** ``rx_packets/rx_bytes/tx_packets/tx_bytes`` +
  ``ip4_* / ip6_* / unknown_*`` 分类计数。这是 REST 通道的精确对账口径
  （等价 vppctl 的 ip4-rx/ip4-tx 计数，不含 CRC）。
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
INTERFACE_STAT_PATH = "/api/v1/intf/stat"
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
    sample_interval: int | None = None,
    interface_name: str | None = None,
) -> dict[str, Any]:
    """构建实时统计查询参数。

    两种形态（2026-11-13 实测）：

    - **窗口态**（默认）：``starttime/endtime/timetype``，返回每接口 5 分钟采样点；
    - **秒级**（给 ``sample_interval``）：``id=<N>`` 表示采样间隔秒，可选
      ``name=<IF>`` 由服务端按接口过滤（窗口约 60 点）。

    不传时间戳时按页面默认的近 1h 窗口计算（确定性：同一调用方给出相同 now 即得相同窗口）。
    """
    if sample_interval is not None:
        if sample_interval < 1:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "sample_interval must be >= 1 (seconds).",
                {"field": "sample_interval", "actual": sample_interval},
            )
        query: dict[str, Any] = {"id": str(sample_interval)}
        if interface_name:
            query["name"] = str(interface_name)
        return query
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
    """执行实时统计查询（GET /api/v1/monitor/intfspeed，窗口态或秒级）。"""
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
    # 秒级形态（id=N&name=IF）：服务端已过滤，但返回行的 name 为空——
    # 回填请求的接口名，下游断言（dim_match）才能命中。
    if "id" in query and query.get("name"):
        for row in payload.get("vals") or []:
            if isinstance(row, dict) and not row.get("name"):
                row["name"] = str(query["name"])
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


def execute_interface_stat(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    interface_names: list[str] | None,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """查询接口状态与累计计数（GET /api/v1/intf/stat，2026-11-13 实测契约）。

    每接口返回 ``if_index``、``is_admin_state_up``/``is_link_state_up``、
    ``link_speed``、``l2_address`` 与累计计数（``rx_/tx_packets|bytes`` 及
    ``ip4_* / ip6_* / unknown_*`` 分类）。计数为设备累计值，不含 CRC——
    适合与仪表 ``tx_bytes`` 做精确对账（差值仅 FCS 4B/包）。
    """
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    header_value = _auth_value(session_payload, auth_header)
    status_code, payload, _text = request_json(
        "GET",
        base_url.rstrip("/") + INTERFACE_STAT_PATH,
        headers={"Content-Type": "application/json", auth_header: header_value},
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, payload)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Interface stat device request did not return a success status.",
            {
                "op_id": "fw_verify_interface_stat",
                "status_code": status_code,
                "response_keys": sorted(payload.keys()),
            },
        )
    vals = payload.get("vals")
    if not isinstance(vals, list):
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Interface stat response has no vals list.",
            {"response_keys": sorted(payload.keys())},
        )
    wanted = {name.strip() for name in (interface_names or []) if name.strip()}
    if wanted:
        vals = [row for row in vals if isinstance(row, dict) and row.get("name") in wanted]
        if not vals:
            raise RunnerError(
                "RUNNER_RESPONSE_INVALID",
                "No interface stat rows match the requested interfaces.",
                {"requested": sorted(wanted)},
            )
    return {
        "op_id": "fw_verify_interface_stat",
        "status": "success",
        "status_code": status_code,
        "request": {"method": "GET", "path": INTERFACE_STAT_PATH},
        "data": {"count": len(vals), "vals": vals},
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
