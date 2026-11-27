"""Concurrent IPsec policy write probe for CFG-LIFE-018.

线上行为（2026-11-23 实测，TGFW-V6R01C00SPC500）：两个 session 同时对同一策略
id 发 PUT，两个请求都可能返回成功；设备按「后写覆盖」落盘，最终配置完整等于
其中一份请求，**不会出现字段级混合**。本 op 把「并发下发 + 读回判定」折叠成
一次原子操作，供用例直接断言 `partial_write_int == 0`。

流程：
  1. GET /api/v1/ipsec 判断策略是否存在；不存在用 POST 建基线 A，存在用 PUT 写基线 A；
  2. `threading.Barrier(2)` 保证两个 PUT（A / B）尽量同时发出；
  3. 等待后 GET 读回，按关键字段生成签名，判定最终配置 == A / B / mixed / none；
  4. 至少一个请求成功且最终只剩 1 条策略，否则报错；`partial_write_int` 暴露给用例。
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ipsec import (
    SUCCESS_STATUS,
    _request_url,
    validate_ipsec_payload,
)
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file


def _signature(val: dict[str, Any]) -> str:
    """把策略 val 归一化成可比较的关键字段签名。"""
    ike = val.get("ike") or {}
    auth = ike.get("auth") or {}
    adike = val.get("adike") or {}
    adipsec = val.get("adipsec") or {}
    selectors = sorted(
        (
            str(s.get("local_ts") or ""),
            str(s.get("remote_ts") or ""),
            str(s.get("protocol") or ""),
        )
        for s in (val.get("ipsec") or [])
        if isinstance(s, dict)
    )
    return json.dumps(
        {
            "local_addr": str(ike.get("local_addr") or ""),
            "remote_addr": str(ike.get("remote_addr") or ""),
            "auth_method": str(auth.get("auth_method") or ""),
            "local_id": str(ike.get("local_id") or ""),
            "remote_id": str(ike.get("remote_id") or ""),
            "dpd_delay": adike.get("dpd_delay"),
            "dpd_timeout": adike.get("dpd_timeout"),
            "ike_rekey": adike.get("rekey_time"),
            "ipsec_mode": str(adipsec.get("ipsec_mode") or ""),
            "sec_protocol": str(adipsec.get("sec_protocol") or ""),
            "esp_rekey": adipsec.get("rekey_time"),
            "selectors": selectors,
        },
        ensure_ascii=False,
        sort_keys=True,
    )


def _headers(session_file: Path, base_url: str, auth_header: str) -> dict[str, str]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    return {"Content-Type": "application/json", auth_header: header_value}


def _fetch_policy_row(
    *, base_url: str, headers: dict[str, str], policy_id: str,
    timeout: float, verify_tls: bool,
) -> tuple[list[Any], dict[str, Any] | None]:
    url = _request_url(base_url, "fw_verify_ipsec_policy")
    status_code, payload, _text = request_json(
        "GET", url, headers=headers, json_payload=None,
        timeout=timeout, verify_tls=verify_tls,
    )
    if status_code != 200:
        raise_if_device_session_rejected(status_code, payload)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "IPsec policy readback did not return 200.",
            {"status_code": status_code, "err_msg": payload.get("errMsg") if isinstance(payload, dict) else None},
        )
    vals = payload.get("vals") if isinstance(payload, dict) else payload
    rows = vals if isinstance(vals, list) else []
    match = next(
        (r for r in rows if isinstance(r, dict) and str(r.get("name")) == policy_id),
        None,
    )
    return rows, match


def _write_once(
    *, base_url: str, headers: dict[str, str], policy_id: str,
    val: dict[str, Any], method: str, timeout: float, verify_tls: bool,
) -> dict[str, Any]:
    body = {"val": val} if method == "POST" else {"id": policy_id, "val": val}
    try:
        status_code, payload, _text = request_json(
            method,
            _request_url(base_url, "fw_config_ipsec_policy"),
            headers=headers,
            json_payload=body,
            timeout=timeout,
            verify_tls=verify_tls,
        )
    except Exception as exc:  # noqa: BLE001 - 并发写可能断连，作为请求结果返回
        return {"status_code": None, "success": False, "error": str(exc)}
    return {
        "status_code": status_code,
        "success": status_code in SUCCESS_STATUS,
        "err_code": payload.get("errCode") if isinstance(payload, dict) else None,
        "err_msg": (
            payload.get("errMsg") or payload.get("message")
            if isinstance(payload, dict) else None
        ),
    }


def build_concurrent_ipsec_policy_dry_run(
    *,
    base_url: str,
    session_file: Path,
    policy_id: str,
    val_a: dict[str, Any],
    val_b: dict[str, Any],
    timeout: float,
) -> dict[str, Any]:
    for label, val in (("A", val_a), ("B", val_b)):
        validate_ipsec_payload(
            {"id": policy_id, "val": val}, op_id="fw_config_ipsec_policy"
        )
    return {
        "op_id": "fw_concurrent_ipsec_policy_write",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "policy_id": policy_id,
            "concurrent_writes": 2,
            "method": "POST baseline (if absent) then 2x concurrent PUT /api/v1/ipsec",
            "base_url": normalize_base_url(base_url),
            "auth": {"name": "Authorization", "value": "<session-ref>"},
            "val_a_signature": _signature(val_a),
            "val_b_signature": _signature(val_b),
        },
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_concurrent_ipsec_policy_write(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    policy_id: str,
    val_a: dict[str, Any],
    val_b: dict[str, Any],
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    if not policy_id:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED", "policy_id is required.", {"field": "policy_id"}
        )
    for label, val in (("A", val_a), ("B", val_b)):
        validate_ipsec_payload(
            {"id": policy_id, "val": val}, op_id="fw_config_ipsec_policy"
        )

    headers = _headers(session_file, base_url, auth_header)
    base = normalize_base_url(base_url)
    sig_a, sig_b = _signature(val_a), _signature(val_b)

    rows, _match = _fetch_policy_row(
        base_url=base, headers=headers, policy_id=policy_id,
        timeout=timeout, verify_tls=verify_tls,
    )
    baseline_method = "PUT" if any(
        isinstance(r, dict) and str(r.get("name")) == policy_id for r in rows
    ) else "POST"
    baseline = _write_once(
        base_url=base, headers=headers, policy_id=policy_id,
        val=val_a, method=baseline_method, timeout=timeout, verify_tls=verify_tls,
    )
    if not baseline["success"]:
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Baseline policy write failed before concurrent phase.",
            {"baseline": baseline},
        )

    barrier = threading.Barrier(2)
    results: list[dict[str, Any]] = [dict(), dict()]

    def _worker(idx: int, val: dict[str, Any]) -> None:
        barrier.wait(timeout=10)
        results[idx] = _write_once(
            base_url=base, headers=headers, policy_id=policy_id,
            val=val, method="PUT", timeout=timeout, verify_tls=verify_tls,
        )

    threads = [
        threading.Thread(target=_worker, args=(0, val_a), daemon=True),
        threading.Thread(target=_worker, args=(1, val_b), daemon=True),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout + 10)

    time.sleep(2)
    rows, match = _fetch_policy_row(
        base_url=base, headers=headers, policy_id=policy_id,
        timeout=timeout, verify_tls=verify_tls,
    )
    final_sig = _signature(match) if isinstance(match, dict) else ""
    if not match:
        consistent = "none"
    elif final_sig == sig_a and final_sig == sig_b:
        consistent = "A"  # A/B 签名相同，无法区分，但仍是完整配置
    elif final_sig == sig_a:
        consistent = "A"
    elif final_sig == sig_b:
        consistent = "B"
    else:
        consistent = "mixed"

    success_count = sum(1 for r in results if r.get("success"))
    rejected_count = sum(1 for r in results if not r.get("success"))
    final_row_count = sum(
        1 for r in rows if isinstance(r, dict) and str(r.get("name")) == policy_id
    )
    result: dict[str, Any] = {
        "op_id": "fw_concurrent_ipsec_policy_write",
        "status": "success",
        "policy_id": policy_id,
        "baseline_method": baseline_method,
        "response_a": results[0],
        "response_b": results[1],
        "success_count": success_count,
        "rejected_count": rejected_count,
        "final_row_count": final_row_count,
        "consistent_with": consistent,
        "partial_write_int": 0 if consistent in ("A", "B") else 1,
        "max_success_int": 1 if success_count >= 1 else 0,
        "final_signature": final_sig[:400],
        "request": {
            "policy_id": policy_id,
            "concurrent_writes": 2,
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
    }
    if success_count < 1:
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Both concurrent policy writes were rejected.",
            {"response_a": results[0], "response_b": results[1]},
        )
    if final_row_count != 1:
        raise RunnerError(
            "STATE_MISMATCH",
            "Concurrent write did not leave exactly one policy row.",
            {"final_row_count": final_row_count},
        )
    return result
