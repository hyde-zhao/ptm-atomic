"""NGFW system-log query runner for /api/v1/monitor/systemlog.

Live contract (probed 2026-11-12 on 10.113.55.102): page/size paginate and
timetype presets filter the log, but the device silently accepts unknown
timetype values and incomplete custom windows as the unfiltered list, so all
validation is local. The substring assertions evaluate the returned page only.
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
SYSTEM_LOG_ENDPOINT = ("GET", "/api/v1/monitor/systemlog")
TIME_TYPES = {"1h", "24h", "7d", "1m", "custom"}


def build_system_log_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    page: int,
    size: int,
    timetype: str,
    starttime: int | str | None,
    endtime: int | str | None,
    verify_tls: bool,
    timeout: float,
    expect_substring: str | None = None,
    expect_absent_substring: str | None = None,
) -> dict[str, Any]:
    method, _path = SYSTEM_LOG_ENDPOINT
    return {
        "op_id": "fw_query_system_log",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _request_url(
                base_url,
                page=page,
                size=size,
                timetype=timetype,
                starttime=starttime,
                endtime=endtime,
            ),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None,
        },
        "expect_substring": expect_substring,
        "expect_absent_substring": expect_absent_substring,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_system_log(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    page: int,
    size: int,
    timetype: str,
    starttime: int | str | None,
    endtime: int | str | None,
    verify_tls: bool,
    timeout: float,
    expect_substring: str | None = None,
    expect_absent_substring: str | None = None,
) -> dict[str, Any]:
    method, path = SYSTEM_LOG_ENDPOINT
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    status_code, response_payload, _text = request_json(
        method,
        _request_url(
            base_url,
            page=page,
            size=size,
            timetype=timetype,
            starttime=starttime,
            endtime=endtime,
        ),
        headers=headers,
        json_payload=None,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response_payload)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "System-log device request did not return a success status.",
            {
                "op_id": "fw_query_system_log",
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "response_keys": sorted(response_payload.keys()),
            },
        )
    entries = response_payload.get("vals") if isinstance(response_payload, dict) else None
    if not isinstance(entries, list):
        entries = []
    matched = None
    if expect_substring:
        matched = [
            entry
            for entry in entries
            if isinstance(entry, dict) and expect_substring in str(entry.get("message", ""))
        ]
        if not matched:
            raise RunnerError(
                "STATE_MISMATCH",
                "System-log query did not contain the expected substring.",
                {
                    "op_id": "fw_query_system_log",
                    "expect_substring": expect_substring,
                    "entries": len(entries),
                },
            )
    if expect_absent_substring:
        present = [
            entry
            for entry in entries
            if isinstance(entry, dict)
            and expect_absent_substring in str(entry.get("message", ""))
        ]
        if present:
            raise RunnerError(
                "STATE_MISMATCH",
                "System-log query unexpectedly contained the forbidden substring.",
                {
                    "op_id": "fw_query_system_log",
                    "expect_absent_substring": expect_absent_substring,
                    "matched_count": len(present),
                },
            )
    return {
        "op_id": "fw_query_system_log",
        "status": "success",
        "status_code": status_code,
        "request": {
            "method": method,
            "path": path,
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "response": response_payload,
        "entry_count": len(entries),
        "expect_substring": expect_substring,
        "expect_absent_substring": expect_absent_substring,
        "matched_count": len(matched) if matched is not None else None,
    }


def _request_url(
    base_url: str,
    *,
    page: int,
    size: int,
    timetype: str,
    starttime: int | str | None,
    endtime: int | str | None,
) -> str:
    _validate_positive_int("page", page)
    _validate_positive_int("size", size)
    if timetype not in TIME_TYPES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "System-log timetype is unsupported.",
            {"field": "timetype", "timetype": timetype, "allowed": sorted(TIME_TYPES)},
        )
    query: dict[str, Any] = {"page": page, "size": size, "timetype": timetype}
    if timetype == "custom":
        if starttime is None or endtime is None:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Custom timetype requires both starttime and endtime.",
                {"fields": ["starttime", "endtime"]},
            )
        parsed_start = _validate_timestamp("starttime", starttime)
        parsed_end = _validate_timestamp("endtime", endtime)
        if parsed_start > parsed_end:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Custom timetype requires starttime <= endtime.",
                {"field": "starttime", "starttime": parsed_start, "endtime": parsed_end},
            )
        query["starttime"] = parsed_start
        query["endtime"] = parsed_end
    return f"{normalize_base_url(base_url)}/api/v1/monitor/systemlog?{urlencode(query)}"


def _validate_timestamp(field: str, value: int | str | None) -> int:
    """Validate a custom-window Unix-second timestamp.

    The device treats 0 as "unset": a custom window sent as 0/0 returns the
    whole unfiltered log instead of an empty 1970 window, so 0 is rejected
    locally rather than being forwarded as a silent no-op.
    """

    parsed = _validate_non_negative_int(field, value)
    if parsed == 0:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "System-log custom timestamp must be positive.",
            {"field": field, "value": parsed},
        )
    return parsed


def _validate_non_negative_int(field: str, value: int | str | None) -> int:
    try:
        parsed = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "System-log integer field is invalid.",
            {"field": field, "value": value},
        ) from exc
    if parsed < 0:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "System-log integer field must be non-negative.",
            {"field": field, "value": parsed},
        )
    return parsed


def _validate_positive_int(field: str, value: int | str) -> int:
    parsed = _validate_non_negative_int(field, value)
    if parsed <= 0:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "System-log integer field must be positive.",
            {"field": field, "value": parsed},
        )
    return parsed
