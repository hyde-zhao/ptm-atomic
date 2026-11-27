"""IPsec capacity probe helpers (policy/selector/proposal spec limits).

2026-11-20 规格测试口径（用户确认）：
- 1024 是**共享的 SA/选择器预算**：1 条策略配满 1024 个选择器后就无法再建第二条策略；
  1024 条策略各带 1 个选择器也能达到 1024。
- 提议数规格同样以「1024 条策略 × 1 条提议」度量；同一策略内提议不可完全相同，
  不同策略之间可以重复。
- 本模块按上述口径做容量探测：批量创建 → 尝试超限 → 记录设备行为 → 分块清理。
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ipsec import build_ipsec_batch_delete_payload
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

IPSEC_PATH = "/api/v1/ipsec"
SA_PATH = "/api/v1/ipsec/ipsecsa"
BATCH_PATH = "/api/v1/batch"
SUCCESS_STATUS = {200, 201, 202}
GET_STATUS = {200}
CAPACITY_KINDS = ("selectors", "policies")


def _headers(session_file: Path, auth_header: str, base_url: str) -> dict[str, str]:
    payload = read_session_file(session_file, expect_base_url=base_url)
    value = str(payload["session_value"])
    return {"Content-Type": "application/json", auth_header: f"Bearer {value}" if auth_header == "Authorization" else value}


def _proposal(version: int) -> dict[str, Any]:
    if version == 2:
        return {
            "encry_alg": "ENCRY_AES256",
            "auth_alg": "AUTH_SHA256",
            "integ_alg": "INTEG_SHA256",
            "prf_alg": "PRF_SHA256",
            "dh_group": "DHG_MODP2048",
        }
    return {"encry_alg": "ENCRY_AES256", "auth_alg": "AUTH_SHA256", "dh_group": "DHG_MODP2048"}


def _selector(local_ts: str, remote_ts: str) -> dict[str, Any]:
    return {
        "local_ts_type": "IP",
        "local_ts": local_ts,
        "remote_ts_type": "IP",
        "remote_ts": remote_ts,
        "protocol": "",
        "src_port": 0,
        "dst_port": 0,
        "encrypt": False,
        "enable_reverse_route": True,
        "enable_null_route": False,
    }


def _policy_val(name: str, local_intf: str, local_addr: str, remote_addr: str,
                selectors: list[dict[str, Any]], ike_version: int) -> dict[str, Any]:
    return {
        "scene": "PTP",
        "name": name,
        "enable": True,
        "ike": {
            "local_intf": local_intf,
            "local_addr": local_addr,
            "remote_addr": remote_addr,
            "auth": {
                "auth_method": "PSK", "psk": "Ipsec@123", "ca_type": "",
                "local_cert": "", "local_enc_cert": "", "remote_cert": "",
                "remote_enc_cert": "", "ca_cert": "",
            },
            "local_id_type": "IP", "local_id": local_addr,
            "remote_id_type": "IP", "remote_id": remote_addr,
        },
        "adike": {
            "version": ike_version, "ike_mode": "MAIN",
            "proposals": [_proposal(ike_version)],
            "rekey_time": 86400, "dpd_delay": 0, "dpd_timeout": 30,
        },
        "adipsec": {
            "ipsec_mode": "TUNNEL", "sec_protocol": "ESP",
            "esp_proposals": [{"esp_encry_alg": "ENCRY_AES256", "esp_auth_alg": "AUTH_SHA256"}],
            "ah_proposals": [], "pfs": "DHG_NONE", "rekey_time": 3600, "rekey_bytes": 0,
        },
        "ipsec": selectors,
    }


def execute_capacity_probe(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    kind: str,
    limit: int,
    local_intf: str,
    local_addr: str,
    remote_addr: str,
    ike_version: int,
    name_prefix: str,
    cleanup: bool,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    if kind not in CAPACITY_KINDS:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "kind must be selectors or policies.", {"kind": kind})
    if limit < 1:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "limit must be positive.", {"limit": limit})
    base = normalize_base_url(base_url)
    headers = _headers(session_file, auth_header, base_url)
    started = time.time()

    def _existing_names() -> set[str]:
        status, body, _text = request_json(
            "GET", f"{base}{IPSEC_PATH}", headers=headers, json_payload=None,
            timeout=timeout, verify_tls=verify_tls,
        )
        if status not in GET_STATUS or not isinstance(body, dict):
            raise RunnerError("RUNNER_RESPONSE_INVALID", "Cannot read existing IPsec policies.",
                              {"status_code": status})
        names = set()
        for item in body.get("vals") or []:
            name = item.get("name") or (item.get("val") or {}).get("name")
            if name:
                names.add(str(name))
        return names

    existing = _existing_names()

    def create(name: str, selectors: list[dict[str, Any]]) -> tuple[bool, dict[str, Any]]:
        val = _policy_val(name, local_intf, local_addr, remote_addr, selectors, ike_version)
        if name in existing:
            payload: dict[str, Any] = {"id": name, "val": val}
            method = "PUT"
        else:
            payload = {"val": val}
            method = "POST"
        status, body, _text = request_json(
            method, f"{base}{IPSEC_PATH}", headers=headers, json_payload=payload,
            timeout=timeout, verify_tls=verify_tls,
        )
        return status in SUCCESS_STATUS, body

    def batch_create(names: list[str], selectors: list[dict[str, Any]]) -> tuple[bool, dict[str, Any]]:
        """POST /api/v1/batch 批量创建（实测单请求 5 条秒级；32 条会导致设备 502，故按 8 条/批 + 重试）。"""
        items = [
            {
                "method": "POST",
                "resource": IPSEC_PATH,
                "body": {"val": _policy_val(n, local_intf, local_addr, remote_addr, selectors, ike_version)},
            }
            for n in names
        ]
        last_body: dict[str, Any] = {}
        for attempt in range(3):
            try:
                status, body, _text = request_json(
                    "POST", f"{base}{BATCH_PATH}", headers=headers, json_payload={"batch": items},
                    timeout=max(timeout, 90.0), verify_tls=verify_tls,
                )
            except Exception as exc:  # 502/超时：退避重试
                last_body = {"error": type(exc).__name__}
                time.sleep(2 + attempt * 3)
                continue
            last_body = body if isinstance(body, dict) else {}
            if status in SUCCESS_STATUS:
                results = last_body.get("BatchResult") or []
                ok = len(results) == len(items) and all(
                    (r or {}).get("msg") == "success" or (r or {}).get("errCode") in (None, "") for r in results
                )
                if ok:
                    return True, last_body
            time.sleep(2 + attempt * 3)
        return False, last_body

    created: list[str] = []
    extra: dict[str, Any] = {}
    error_code = None
    error_msg = None
    try:
        if kind == "selectors":
            selectors = [
                _selector(f"10.{(i >> 8) & 0xFF}.{i & 0xFF}.1/32", f"20.{(i >> 8) & 0xFF}.{i & 0xFF}.1/32")
                for i in range(limit)
            ]
            main_name = f"{name_prefix}-sel"
            ok, body = create(main_name, selectors)
            created.append(main_name)
            if not ok:
                raise RunnerError("RUNNER_CONFIG_REJECTED", "Creating the bulk-selector policy failed.",
                                  {"err_code": body.get("errCode"), "err_msg": body.get("errMsg")})
            extra_name = f"{name_prefix}-extra"
            ok_extra, body_extra = create(extra_name, [_selector("30.0.0.1/32", "40.0.0.1/32")])
            if ok_extra:
                created.append(extra_name)
            extra = {
                "accepted": ok_extra,
                "err_code": None if ok_extra else body_extra.get("errCode"),
                "err_msg": None if ok_extra else (body_extra.get("errMsg") or body_extra.get("message")),
            }
        else:  # policies
            selector = [_selector("198.18.0.1/32", "198.18.1.1/32")]
            chunk_size = 8
            index = 0
            while index < limit:
                batch_names = [f"{name_prefix}-{i:04d}" for i in range(index, min(index + chunk_size, limit))]
                ok, body = batch_create(batch_names, selector)
                if not ok:
                    error_code = (body or {}).get("errCode")
                    error_msg = (body or {}).get("errMsg") or (body or {}).get("message")
                    raise RunnerError(
                        "RUNNER_CONFIG_REJECTED",
                        "Batch-creating capacity policies failed before reaching the limit.",
                        {"index": index, "err_code": error_code, "err_msg": error_msg,
                         "batch_result": (body or {}).get("BatchResult")},
                    )
                created.extend(batch_names)
                existing.update(batch_names)
                index += len(batch_names)
            extra_name = f"{name_prefix}-extra"
            ok_extra, body_extra = create(extra_name, selector)
            if ok_extra:
                created.append(extra_name)
            extra = {
                "accepted": ok_extra,
                "err_code": None if ok_extra else body_extra.get("errCode"),
                "err_msg": None if ok_extra else (body_extra.get("errMsg") or body_extra.get("message")),
            }
    finally:
        cleaned = 0
        if cleanup and created:
            # 批量删除实测：100 条/批会超时，20 条/批稳定；删除为异步生效，必要时再轮询一遍。
            for _round in range(3):
                if not created:
                    break
                pending: list[str] = []
                for i in range(0, len(created), 10):
                    chunk = created[i:i + 10]
                    batch = build_ipsec_batch_delete_payload(policy_names=chunk)
                    try:
                        status, _body, _text = request_json(
                            "POST", f"{base}{BATCH_PATH}", headers=headers, json_payload=batch,
                            timeout=max(timeout, 120.0), verify_tls=verify_tls,
                        )
                        if status in SUCCESS_STATUS:
                            cleaned += len(chunk)
                        else:
                            pending.extend(chunk)
                    except Exception:
                        pending.extend(chunk)
                created = pending
                if created:
                    time.sleep(3)

    limit_hit = (not bool(extra.get("accepted"))) and extra.get("err_code") == "ModConfOutOfLimit"
    clean_ok = cleaned >= len(created)
    return {
        "op_id": "fw_probe_ipsec_capacity",
        "status": "success",
        "kind": kind,
        "limit": limit,
        "ike_version": ike_version,
        "created_count": len(created),
        "extra": extra,
        "extra_accepted": bool(extra.get("accepted")),
        "limit_hit_int": 1 if limit_hit else 0,
        "clean_ok_int": 1 if clean_ok else 0,
        "spec_ok_int": 1 if (limit_hit and clean_ok) else 0,
        "cleaned_count": cleaned,
        "elapsed_ms": int((time.time() - started) * 1000),
        "request": {"method": "PUT", "path": IPSEC_PATH, "auth": {"name": auth_header, "value": "<session-ref>"}},
    }


def _sa_headers(session_file: Path, auth_header: str, base_url: str) -> dict[str, str]:
    return _headers(session_file, auth_header, base_url)


def _sa_count(base: str, headers: dict[str, str], size: int, timeout: float,
              verify_tls: bool) -> tuple[int, int]:
    """Return (count, rows_returned) from GET /api/v1/ipsec/ipsecsa."""
    status, body, _text = request_json(
        "GET", f"{base}{SA_PATH}?page=1&size={size}", headers=headers, json_payload=None,
        timeout=timeout, verify_tls=verify_tls,
    )
    if status not in GET_STATUS or not isinstance(body, dict):
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Cannot query IPsec child SAs.",
                          {"status_code": status})
    vals = body.get("vals")
    rows = [item for item in vals if isinstance(item, dict)] if isinstance(vals, list) else []
    count = body.get("count")
    if not isinstance(count, int):
        count = len(rows)
    return count, len(rows)


def execute_sa_query_perf(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    selectors: int,
    sizes: list[int],
    samples: int,
    local_intf: str,
    local_addr: str,
    remote_addr: str,
    ike_version: int,
    name_prefix: str,
    latency_limit_ms: int,
    cleanup: bool,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """Create a policy with N selectors (N SA records), then time SA list queries.

    No peer and no traffic are required: the device materialises one SA record per
    selector immediately after the policy is written, which is enough to exercise
    /api/v1/ipsec/ipsecsa at scale.
    """
    if selectors < 1:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "selectors must be positive.", {"selectors": selectors})
    if samples < 1:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "samples must be positive.", {"samples": samples})
    sizes = [int(s) for s in sizes if int(s) > 0] or [10, 100, 1000]
    base = normalize_base_url(base_url)
    headers = _sa_headers(session_file, auth_header, base_url)
    started = time.time()
    name = f"{name_prefix}-q"
    max_size = max(max(sizes), selectors)

    def _existing() -> set[str]:
        status, body, _text = request_json(
            "GET", f"{base}{IPSEC_PATH}", headers=headers, json_payload=None,
            timeout=timeout, verify_tls=verify_tls,
        )
        if status not in GET_STATUS or not isinstance(body, dict):
            raise RunnerError("RUNNER_RESPONSE_INVALID", "Cannot read existing IPsec policies.",
                              {"status_code": status})
        return {str(item.get("name") or (item.get("val") or {}).get("name"))
                for item in (body.get("vals") or []) if isinstance(item, dict)}

    created = False
    count = 0
    rows_by_size: dict[str, int] = {}
    elapsed_by_size: dict[str, dict[str, float]] = {}
    clean_ok = False
    try:
        selectors_val = [
            _selector(f"10.{(i >> 8) & 0xFF}.{i & 0xFF}.1/32", f"20.{(i >> 8) & 0xFF}.{i & 0xFF}.1/32")
            for i in range(selectors)
        ]
        exists = name in _existing()
        payload: dict[str, Any] = {"id": name, "val": _policy_val(
            name, local_intf, local_addr, remote_addr, selectors_val, ike_version)} if exists else {
            "val": _policy_val(name, local_intf, local_addr, remote_addr, selectors_val, ike_version)}
        status, body, _text = request_json(
            "PUT" if exists else "POST", f"{base}{IPSEC_PATH}", headers=headers,
            json_payload=payload, timeout=max(timeout, 120.0), verify_tls=verify_tls,
        )
        if status not in SUCCESS_STATUS:
            raise RunnerError("RUNNER_CONFIG_REJECTED", "Creating the query-perf policy failed.",
                              {"err_code": (body or {}).get("errCode"),
                               "err_msg": (body or {}).get("errMsg") or (body or {}).get("message")})
        created = True

        deadline = time.time() + min(max(timeout, 30.0), 90.0)
        while time.time() < deadline:
            count, _rows = _sa_count(base, headers, max_size, timeout, verify_tls)
            if count >= selectors:
                break
            time.sleep(2)

        for size in sizes:
            timings: list[float] = []
            rows = 0
            for _ in range(samples):
                t0 = time.time()
                _count, rows = _sa_count(base, headers, size, timeout, verify_tls)
                timings.append((time.time() - t0) * 1000.0)
            key = str(size)
            rows_by_size[key] = rows
            elapsed_by_size[key] = {
                "avg_ms": round(sum(timings) / len(timings), 1),
                "min_ms": round(min(timings), 1),
                "max_ms": round(max(timings), 1),
            }
    finally:
        if cleanup and created:
            for _round in range(3):
                try:
                    batch = build_ipsec_batch_delete_payload(policy_names=[name])
                    status, _body, _text = request_json(
                        "POST", f"{base}{BATCH_PATH}", headers=headers, json_payload=batch,
                        timeout=max(timeout, 60.0), verify_tls=verify_tls,
                    )
                    if status in SUCCESS_STATUS:
                        break
                except Exception:
                    pass
                time.sleep(3)
            deadline = time.time() + 20.0
            while time.time() < deadline:
                try:
                    remaining, _rows = _sa_count(base, headers, max_size, timeout, verify_tls)
                except Exception:
                    remaining = -1
                if remaining == 0:
                    clean_ok = True
                    break
                time.sleep(2)

    max_size_key = str(max(sizes))
    max_avg_ms = elapsed_by_size.get(max_size_key, {}).get("avg_ms", float("inf"))
    count_ok = count >= selectors
    latency_ok = max_avg_ms <= latency_limit_ms
    return {
        "op_id": "fw_probe_ipsec_sa_query_perf",
        "status": "success",
        "selectors": selectors,
        "sizes": sizes,
        "samples": samples,
        "count": count,
        "rows_by_size": rows_by_size,
        "elapsed_ms_by_size": elapsed_by_size,
        "max_size": max(sizes),
        "max_size_avg_ms": max_avg_ms,
        "latency_limit_ms": latency_limit_ms,
        "count_ok_int": 1 if count_ok else 0,
        "latency_ok_int": 1 if latency_ok else 0,
        "clean_ok_int": 1 if clean_ok else 0,
        "spec_ok_int": 1 if (count_ok and latency_ok and clean_ok) else 0,
        "elapsed_ms": int((time.time() - started) * 1000),
        "request": {"method": "GET", "path": SA_PATH, "auth": {"name": auth_header, "value": "<session-ref>"}},
    }
