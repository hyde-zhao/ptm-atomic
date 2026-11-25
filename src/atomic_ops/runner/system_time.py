"""NGFW system-time reader/writer for /api/v1/systime.

The reader issues GET /api/v1/systime?id=systime and exposes name/enable/date/time/ntp
plus optional exact-match flags for ``expected_date`` and ``expected_time``.

The writer issues PUT /api/v1/systime with the recorded payload shape
(``{"id":"systime","val":{...},"crypto_method":0}``) to set the device clock.
The clock change is global and irreversible from the device's perspective, so
callers must restore it explicitly (``offset_seconds=0`` resolves the runner-side
UTC+8 wall clock, i.e. Beijing time).
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

# 北京时间固定 UTC+8（恢复时间时不受 runner 主机时区影响）。
BEIJING_TZ = timezone(timedelta(hours=8))
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TIME_PATTERN = re.compile(r"^\d{2}:\d{2}:\d{2}$")
DEFAULT_NTP_MAIN_SERVER = "0.centos.pool.ntp.org"
DEFAULT_NTP_INTERVAL = 10


SYSTEM_TIME_PATH = "/api/v1/systime"
SYSTEM_TIME_ID = "systime"
SUCCESS_STATUS = {200}
SYSTEM_TIME_FIELDS = ("name", "enable", "date", "time", "ntp")


def _weekday_fields(date_value: Any) -> tuple[int | None, int | None]:
    """Return (ISO weekday 1-7, next ISO weekday) for a YYYY-MM-DD date string."""
    try:
        parsed = datetime.strptime(str(date_value), "%Y-%m-%d")
    except (TypeError, ValueError):
        return None, None
    weekday = parsed.isoweekday()
    return weekday, (weekday % 7) + 1



def build_system_time_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    verify_tls: bool,
    timeout: float,
    expected_date: str | None = None,
    expected_time: str | None = None,
) -> dict[str, Any]:
    date_expectation, time_expectation = _validate_expectations(expected_date, expected_time)
    host_weekday, host_next_weekday = _weekday_fields(datetime.now(BEIJING_TZ).strftime("%Y-%m-%d"))
    return {
        "op_id": "fw_verify_system_time",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "GET",
            "url": _request_url(base_url),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None,
        },
        "expected_date": date_expectation,
        "expected_time": time_expectation,
        "weekday": host_weekday,
        "next_weekday": host_next_weekday,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_system_time(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    verify_tls: bool,
    timeout: float,
    expected_date: str | None = None,
    expected_time: str | None = None,
) -> dict[str, Any]:
    date_expectation, time_expectation = _validate_expectations(expected_date, expected_time)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}

    status_code, response_payload, _text = request_json(
        "GET",
        _request_url(base_url),
        headers=headers,
        json_payload=None,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response_payload, op_id="fw_verify_system_time")
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "System-time device request did not return a success status.",
            {
                "op_id": "fw_verify_system_time",
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "response_keys": sorted(response_payload.keys()),
            },
        )

    vals = response_payload.get("vals")
    if not isinstance(vals, list) or not vals:
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "System-time response has no vals entry.",
            {
                "op_id": "fw_verify_system_time",
                "response_keys": sorted(response_payload.keys()),
                "vals_type": type(vals).__name__,
            },
        )
    entry = vals[0]
    if not isinstance(entry, dict):
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "System-time vals[0] must be an object.",
            {"op_id": "fw_verify_system_time", "type": type(entry).__name__},
        )

    observed = {field: entry.get(field) for field in SYSTEM_TIME_FIELDS}
    weekday, next_weekday = _weekday_fields(observed.get("date"))
    matches_date = date_expectation is None or str(observed["date"]) == date_expectation
    matches_time = time_expectation is None or str(observed["time"]) == time_expectation
    return {
        "op_id": "fw_verify_system_time",
        "status": "success",
        "status_code": status_code,
        "request": {
            "method": "GET",
            "path": SYSTEM_TIME_PATH,
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "query": {"id": SYSTEM_TIME_ID},
        },
        **observed,
        "weekday": weekday,
        "next_weekday": next_weekday,
        "expected_date": date_expectation,
        "expected_time": time_expectation,
        "matches_expected_date": matches_date,
        "matches_expected_time": matches_time,
        "matches_expected": matches_date and matches_time,
        "response": response_payload,
    }


def build_system_time_set_payload(
    *,
    date: str | None = None,
    time: str | None = None,
    offset_seconds: int | None = None,
    enable_ntp: bool = False,
    ntp_main_server: str = DEFAULT_NTP_MAIN_SERVER,
    ntp_interval: int = DEFAULT_NTP_INTERVAL,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build the PUT /api/v1/systime payload and a normalized intent summary.

    ``offset_seconds`` resolves date/time from the runner-side UTC+8 clock plus
    the offset; it is mutually exclusive with explicit ``date``/``time``.
    """
    resolved_date, resolved_time = _resolve_target_datetime(
        date=date, time=time, offset_seconds=offset_seconds
    )
    if enable_ntp and (date or time or offset_seconds is not None):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "enabling NTP cannot be combined with a manual date/time.",
            {"field": "enable_ntp"},
        )
    if not enable_ntp:
        _require_manual_datetime(resolved_date, resolved_time)
    interval = _validate_non_negative_int("ntp_interval", ntp_interval)
    server = str(ntp_main_server or "").strip()
    payload = {
        "id": SYSTEM_TIME_ID,
        "val": {
            "name": SYSTEM_TIME_ID,
            "enable": bool(enable_ntp),
            "date": resolved_date or "",
            "time": resolved_time or "",
            "ntp": {"mainserver": server, "interval": interval},
        },
        "crypto_method": 0,
    }
    intent = {
        "enable": bool(enable_ntp),
        "date": resolved_date,
        "time": resolved_time,
        "offset_seconds": offset_seconds,
        "ntp_main_server": server,
        "ntp_interval": interval,
    }
    return payload, intent


def build_system_time_set_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any],
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    return {
        "op_id": "fw_config_system_time",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "PUT",
            "url": _request_url(base_url).split("?")[0],
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": payload,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_system_time_set(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any],
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}

    url = f"{normalize_base_url(base_url)}{SYSTEM_TIME_PATH}"
    status_code, response_payload, _text = request_json(
        "PUT",
        url,
        headers=headers,
        json_payload=payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response_payload, op_id="fw_config_system_time")
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "System-time update did not return a success status.",
            {
                "op_id": "fw_config_system_time",
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "payload_date": (payload.get("val") or {}).get("date"),
                "payload_time": (payload.get("val") or {}).get("time"),
            },
        )
    val = payload.get("val") if isinstance(payload.get("val"), dict) else {}
    return {
        "op_id": "fw_config_system_time",
        "status": "success",
        "status_code": status_code,
        "request": {
            "method": "PUT",
            "path": SYSTEM_TIME_PATH,
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "requested_date": val.get("date"),
        "requested_time": val.get("time"),
        "requested_enable": val.get("enable"),
        "response": response_payload,
    }


def _resolve_target_datetime(
    *,
    date: str | None,
    time: str | None,
    offset_seconds: int | None,
) -> tuple[str | None, str | None]:
    if offset_seconds is not None:
        if date is not None or time is not None:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "offset_seconds cannot be combined with date/time.",
                {"fields": ["offset_seconds", "date", "time"]},
            )
        if isinstance(offset_seconds, bool) or not isinstance(offset_seconds, int):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "offset_seconds must be an integer.",
                {"field": "offset_seconds", "value": offset_seconds},
            )
        target = datetime.now(BEIJING_TZ) + timedelta(seconds=offset_seconds)
        return target.strftime("%Y-%m-%d"), target.strftime("%H:%M:%S")
    resolved_date = _normalize_expectation("date", date)
    resolved_time = _normalize_expectation("time", time)
    if resolved_date is not None and not DATE_PATTERN.match(resolved_date):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "date must be YYYY-MM-DD.",
            {"field": "date", "value": resolved_date},
        )
    if resolved_time is not None and not TIME_PATTERN.match(resolved_time):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "time must be HH:MM:SS.",
            {"field": "time", "value": resolved_time},
        )
    if resolved_date is not None:
        try:
            datetime.strptime(resolved_date, "%Y-%m-%d")
        except ValueError as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "date is not a valid calendar date.",
                {"field": "date", "value": resolved_date, "error": str(exc)},
            ) from exc
    if resolved_time is not None:
        try:
            datetime.strptime(resolved_time, "%H:%M:%S")
        except ValueError as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "time is not a valid clock time.",
                {"field": "time", "value": resolved_time, "error": str(exc)},
            ) from exc
    return resolved_date, resolved_time


def _require_manual_datetime(date: str | None, time: str | None) -> None:
    missing = [name for name, value in (("date", date), ("time", time)) if not value]
    if missing:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Manual system-time mode requires both date and time (or offset_seconds).",
            {"missing": missing},
        )


def _validate_non_negative_int(field: str, value: Any) -> int:
    if isinstance(value, bool):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED", f"{field} must be a non-negative integer.", {"field": field, "value": value}
        )
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED", f"{field} must be a non-negative integer.", {"field": field, "value": value}
        ) from exc
    if number < 0:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED", f"{field} must be a non-negative integer.", {"field": field, "value": value}
        )
    return number


def _validate_expectations(
    expected_date: str | None,
    expected_time: str | None,
) -> tuple[str | None, str | None]:
    date_expectation = _normalize_expectation("expected_date", expected_date)
    time_expectation = _normalize_expectation("expected_time", expected_time)
    return date_expectation, time_expectation


def _normalize_expectation(field: str, value: str | None) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "System-time expectation must not be empty when supplied.",
            {"field": field},
        )
    return text


def _request_url(base_url: str) -> str:
    return f"{normalize_base_url(base_url)}{SYSTEM_TIME_PATH}?id={SYSTEM_TIME_ID}"
