"""NGFW policy-analysis runner for /api/v1/policy_analysis/*.

2026-11-10 实测 API：
- PUT  /api/v1/policy_analysis/manual  {"id":"manual","val":{"module_name":<module>}}
- GET  /api/v1/policy_analysis/result?module_name=<module>
- GET  /api/v1/policy_analysis/filter?module_name=<module>&filter=<category>&page=&size=
- POST /api/v1/policy_analysis/filter  {"val":{"id":[<group-id>...]}}   忽略
- DELETE /api/v1/policy_analysis/filter {"val":{"id":[<group-id>...]}} 取消忽略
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
MODULES = (
    "ip4policy", "ip6policy", "ip4policyroute", "ip6policyroute",
    "ip4ahqos", "ip6ahqos", "ip4snat", "ip6snat", "ip4lvuser", "ip6lvuser",
)
CATEGORIES = ("conflict", "merge", "redundancy", "hide", "expiration", "disable", "missed", "ignore")
COUNT_FIELDS = {
    "redundancy_count": "redundancy",
    "hide_count": "hide",
    "merge_count": "merge",
    "expiration_count": "expiration",
    "ignore_count": "ignore",
    "disable_count": "disable",
    "missed_count": "missed",
    "conflict_count": "conflict",
}


def _validate_module(module_name: str) -> str:
    if module_name not in MODULES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unsupported policy-analysis module_name.",
            {"module_name": module_name, "allowed": list(MODULES)},
        )
    return module_name


def _validate_category(category: str) -> str:
    if category not in CATEGORIES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unsupported policy-analysis filter category.",
            {"filter": category, "allowed": list(CATEGORIES)},
        )
    return category


def _headers(base_url: str, session_file: Path, auth_header: str) -> dict[str, str]:
    session_payload = read_session_file(session_file, expect_base_url=normalize_base_url(base_url))
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    return {"Content-Type": "application/json", auth_header: header_value}


def _raise_error(status_code: int, payload: dict[str, Any], op_id: str, what: str) -> None:
    raise_if_device_session_rejected(status_code, payload)
    raise RunnerError(
        "RUNNER_RESPONSE_INVALID",
        f"Policy-analysis {what} request did not return a success status.",
        {
            "op_id": op_id,
            "status_code": status_code,
            "err_code": payload.get("errCode"),
            "err_msg": payload.get("errMsg") or payload.get("message"),
        },
    )


def build_dry_run(*, op_id: str, base_url: str, session_file: Path, auth_header: str,
                  method: str, path: str, params: dict[str, Any] | None,
                  payload: dict[str, Any] | None, verify_tls: bool, timeout: float) -> dict[str, Any]:
    url = normalize_base_url(base_url).rstrip("/") + path
    if params:
        url += "?" + urlencode(params, doseq=True)
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": url,
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": payload,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def _execute(*, op_id: str, base_url: str, session_file: Path, auth_header: str,
             method: str, path: str, params: dict[str, Any] | None,
             payload: dict[str, Any] | None, verify_tls: bool, timeout: float) -> tuple[int, dict[str, Any]]:
    base = normalize_base_url(base_url).rstrip("/")
    status_code, response, _text = request_json(
        method,
        base + path,
        headers=_headers(base_url, session_file, auth_header),
        json_payload=payload,
        params=params,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    return status_code, response


# ── 1. 手工触发分析 ───────────────────────────────────────
def execute_run(*, base_url: str, session_file: Path, auth_header: str,
                module_name: str, verify_tls: bool, timeout: float) -> dict[str, Any]:
    module = _validate_module(module_name)
    op_id = "fw_run_policy_analysis"
    body = {"id": "manual", "val": {"module_name": module}}
    status, response = _execute(
        op_id=op_id, base_url=base_url, session_file=session_file, auth_header=auth_header,
        method="PUT", path="/api/v1/policy_analysis/manual", params=None, payload=body,
        verify_tls=verify_tls, timeout=timeout,
    )
    if status not in SUCCESS_STATUS:
        _raise_error(status, response, op_id, "manual")
    return {
        "op_id": op_id,
        "status": "success",
        "module_name": module,
        "request": {"method": "PUT", "path": "/api/v1/policy_analysis/manual"},
        "response": response,
        "status_code": status,
    }


# ── 2. 分析结果汇总 ───────────────────────────────────────
def execute_result(*, base_url: str, session_file: Path, auth_header: str,
                   module_name: str, expected: dict[str, int | None],
                   verify_tls: bool, timeout: float) -> dict[str, Any]:
    module = _validate_module(module_name)
    op_id = "fw_verify_policy_analysis_result"
    status, response = _execute(
        op_id=op_id, base_url=base_url, session_file=session_file, auth_header=auth_header,
        method="GET", path="/api/v1/policy_analysis/result",
        params={"module_name": module}, payload=None, verify_tls=verify_tls, timeout=timeout,
    )
    if status not in SUCCESS_STATUS:
        _raise_error(status, response, op_id, "result")
    vals = response.get("vals") if isinstance(response, dict) else None
    module_list = vals.get("module_list") if isinstance(vals, dict) else None
    if not isinstance(module_list, list):
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Policy-analysis result has no module_list.",
                          {"op_id": op_id, "response_keys": sorted(response.keys())})
    entry = next((x for x in module_list if isinstance(x, dict) and x.get("module_name") == module), None)
    if entry is None:
        raise RunnerError("STATE_MISMATCH", "Policy-analysis result has no entry for the requested module.",
                          {"op_id": op_id, "module_name": module, "module_list": module_list})
    mismatches = []
    for field, expected_value in expected.items():
        if expected_value is None:
            continue
        actual_value = entry.get(field)
        if actual_value != expected_value:
            mismatches.append({"field": field, "expected": expected_value, "actual": actual_value})
    if mismatches:
        raise RunnerError("STATE_MISMATCH", "Policy-analysis counts do not match.",
                          {"op_id": op_id, "module_name": module, "mismatches": mismatches,
                           "actual_counts": {k: entry.get(k) for k in COUNT_FIELDS}})
    return {
        "op_id": op_id,
        "status": "success",
        "module_name": module,
        "counts": {k: entry.get(k) for k in COUNT_FIELDS},
        "matched": True,
        "request": {"method": "GET", "path": "/api/v1/policy_analysis/result"},
        "response": {"vals": {"module_list": [entry]}},
        "status_code": status,
    }


# ── 3. 分类明细列表 ───────────────────────────────────────
def execute_filter(*, base_url: str, session_file: Path, auth_header: str,
                   module_name: str, category: str, page: int, size: int,
                   expect_group_count: int | None, expect_policy_ids: list[int] | None,
                   expect_excluded_policy_ids: list[int] | None,
                   verify_tls: bool, timeout: float) -> dict[str, Any]:
    module = _validate_module(module_name)
    cat = _validate_category(category)
    op_id = "fw_capture_policy_analysis_filter"
    status, response = _execute(
        op_id=op_id, base_url=base_url, session_file=session_file, auth_header=auth_header,
        method="GET", path="/api/v1/policy_analysis/filter",
        params={"module_name": module, "filter": cat, "page": page, "size": size},
        payload=None, verify_tls=verify_tls, timeout=timeout,
    )
    if status not in SUCCESS_STATUS:
        _raise_error(status, response, op_id, "filter")
    groups = response.get("vals") if isinstance(response, dict) else None
    if not isinstance(groups, list):
        groups = []
    count = response.get("count") if isinstance(response, dict) else None
    if expect_group_count is not None and count != expect_group_count:
        raise RunnerError("STATE_MISMATCH", "Policy-analysis filter group count does not match.",
                          {"op_id": op_id, "module_name": module, "filter": cat,
                           "expected_count": expect_group_count, "actual_count": count, "vals": groups})
    if expect_policy_ids:
        present = {g.get("id") for g in groups if isinstance(g, dict) and g.get("id") is not None}
        present.update(pid for g in groups if isinstance(g, dict) for pid in (g.get("filter_list") or []))
        missing = [pid for pid in expect_policy_ids if pid not in present]
        if missing:
            raise RunnerError("STATE_MISMATCH", "Policy-analysis filter is missing expected policy IDs.",
                              {"op_id": op_id, "module_name": module, "filter": cat,
                               "missing_policy_ids": missing, "actual": sorted(present), "vals": groups})
    if expect_excluded_policy_ids:
        still_present = [pid for pid in expect_excluded_policy_ids if pid in present]
        if still_present:
            raise RunnerError("STATE_MISMATCH", "Policy-analysis filter still contains excluded policy IDs.",
                              {"op_id": op_id, "module_name": module, "filter": cat,
                               "excluded_policy_ids_still_present": still_present,
                               "actual": sorted(present), "vals": groups})
    group_ids = [g.get("id") for g in groups if isinstance(g, dict) and g.get("id") is not None]
    return {
        "op_id": op_id,
        "status": "success",
        "module_name": module,
        "filter": cat,
        "count": count,
        "id": (group_ids[0] if group_ids else None),
        "group_id": (group_ids[0] if group_ids else None),
        "group_ids": group_ids,
        "matched": True,
        "request": {"method": "GET", "path": "/api/v1/policy_analysis/filter"},
        "response": {"count": count, "vals": groups},
        "status_code": status,
    }


# ── 4/5. 忽略 / 取消忽略 ──────────────────────────────────
def execute_ignore(*, base_url: str, session_file: Path, auth_header: str,
                   module_name: str, ids: list[int], add: bool,
                   verify_tls: bool, timeout: float) -> dict[str, Any]:
    module = _validate_module(module_name)
    if not ids:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "Policy-analysis ignore requires at least one id.",
                          {"ids": ids})
    op_id = "fw_config_policy_analysis_ignore" if add else "fw_delete_policy_analysis_ignore"
    session_payload = read_session_file(session_file, expect_base_url=normalize_base_url(base_url))
    username = str(session_payload.get("username") or "admin")
    if add:
        method = "PUT"
        params = None
        payload = {"id": username, "val": {"name": module, "id": ids}}
    else:
        method = "DELETE"
        params = {"name": module, "id": ids}
        payload = None
    status, response = _execute(
        op_id=op_id, base_url=base_url, session_file=session_file, auth_header=auth_header,
        method=method, path="/api/v1/policy_analysis/filter", params=params, payload=payload,
        verify_tls=verify_tls, timeout=timeout,
    )
    if status not in SUCCESS_STATUS:
        _raise_error(status, response, op_id, "ignore")
    return {
        "op_id": op_id,
        "status": "success",
        "module_name": module,
        "ids": ids,
        "request": {"method": method, "path": "/api/v1/policy_analysis/filter"},
        "response": response,
        "status_code": status,
    }


# ── 6/7. 自动分析配置（读写） ──────────────────────────────
AUTOCONFIG_PATH = "/api/v1/policy_analysis/autoconfig"
AUTOCONFIG_ID = "autoconfig"


def execute_config(*, base_url: str, session_file: Path, auth_header: str,
                   val: dict[str, Any], config_id: str,
                   verify_tls: bool, timeout: float) -> dict[str, Any]:
    """PUT /api/v1/policy_analysis/autoconfig {"id":"autoconfig","val":{...}}.

    2026-11-16 实测：缺失的字段会被**整体替换掉**（不是部分更新），
    例如不带 timeObj 的 val 会把分析时间清空并返回 200。因此调用方必须传完整 val。
    """
    op_id = "fw_config_policy_analysis_autoconfig"
    if not isinstance(val, dict):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Policy-analysis autoconfig val must be a JSON object.",
            {"val_type": type(val).__name__},
        )
    body = {"id": config_id or AUTOCONFIG_ID, "val": val}
    status, response = _execute(
        op_id=op_id, base_url=base_url, session_file=session_file, auth_header=auth_header,
        method="PUT", path=AUTOCONFIG_PATH, params=None, payload=body,
        verify_tls=verify_tls, timeout=timeout,
    )
    if status not in SUCCESS_STATUS:
        _raise_error(status, response, op_id, "autoconfig")
    return {
        "op_id": op_id,
        "status": "success",
        "config_id": body["id"],
        "val": val,
        "request": {"method": "PUT", "path": AUTOCONFIG_PATH},
        "response": response,
        "status_code": status,
    }


def execute_config_get(*, base_url: str, session_file: Path, auth_header: str,
                       verify_tls: bool, timeout: float) -> dict[str, Any]:
    """GET /api/v1/policy_analysis/autoconfig.

    响应 ``vals[0]`` 含 timeObj/enable/limited_cpu/limited_mem/module_list；
    用例以 retry.success_condition 断言 ``response.vals.0.*``。
    """
    op_id = "fw_verify_policy_analysis_autoconfig"
    status, response = _execute(
        op_id=op_id, base_url=base_url, session_file=session_file, auth_header=auth_header,
        method="GET", path=AUTOCONFIG_PATH, params=None, payload=None,
        verify_tls=verify_tls, timeout=timeout,
    )
    if status not in SUCCESS_STATUS:
        _raise_error(status, response, op_id, "autoconfig-query")
    vals = response.get("vals") if isinstance(response, dict) else None
    if not isinstance(vals, list) or not vals:
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Policy-analysis autoconfig query returned no vals[0].",
            {"op_id": op_id, "response_keys": sorted(response.keys()) if isinstance(response, dict) else None},
        )
    return {
        "op_id": op_id,
        "status": "success",
        "vals": vals,
        "config": vals[0],
        "request": {"method": "GET", "path": AUTOCONFIG_PATH},
        "response": response,
        "status_code": status,
    }
