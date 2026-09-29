"""NGFW dynamic DNS cache maintenance runner (fw_config_dns_cache).

The dynamic cache is cleared by terminating the dnsmasq process over SSH; the
device supervisor restarts it within a few seconds and the restarted process
serves from an empty cache. The runner verifies the restart by re-reading the
process id, then confirms the cache count through
``GET /api/v1/dns/cache?type=dynamic``.

Per-entry deletion is intentionally not implemented: the device REST API has
no per-entry delete for the dynamic cache (``DELETE /api/v1/dns/cache?id=<key>``
answers 400 ``Couldn't found <key> from DB`` because runtime cache entries are
not stored in the config DB), so ``operation=delete`` fails closed instead of
silently clearing nothing.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file
from atomic_ops.runner.ssh import (
    PROCESS_COMMANDS,
    _default_port,
    _read_credential_env,
    _resolve_host,
    _run_shell_command,
    _username_from_session,
    _username_preview,
    render_command,
)

SUPPORTED_CACHE_OPERATIONS = ("clear",)
CACHE_CLEAR_PROCESS = "dnsmasq"
CACHE_CLEAR_KILL_TEMPLATE = "kill {{pid}}"
CACHE_CLEAR_KILL_SUCCESS_PATTERN = r"\A\Z"
CACHE_CLEAR_POLL_INTERVAL_SECONDS = 1.0
CACHE_CLEAR_MAX_WAIT_SECONDS = 120
CACHE_DYNAMIC_PATH = "/api/v1/dns/cache"
CACHE_DYNAMIC_PAGE_SIZE = 100
CACHE_VERIFY_SUCCESS_STATUS = 200


# ── input validation ──────────────────────────────────────


def validate_cache_clear_inputs(
    *,
    operation: str,
    domain: str | None = None,
    wait_seconds: int,
) -> None:
    if operation == "delete":
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "operation=delete is not supported: the device API exposes no per-entry dynamic cache delete, only the full cache clear is implemented.",
            {"operation": operation, "supported": list(SUPPORTED_CACHE_OPERATIONS), "domain": domain},
        )
    if operation not in SUPPORTED_CACHE_OPERATIONS:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unsupported DNS cache operation.",
            {"operation": operation, "supported": list(SUPPORTED_CACHE_OPERATIONS)},
        )
    if domain:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "--domain is only meaningful for per-entry delete, which is not supported; the runner only clears the whole dynamic cache.",
            {"domain": domain, "supported": list(SUPPORTED_CACHE_OPERATIONS)},
        )
    if not isinstance(wait_seconds, int) or isinstance(wait_seconds, bool) or not 1 <= wait_seconds <= CACHE_CLEAR_MAX_WAIT_SECONDS:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"wait_seconds must be an integer between 1 and {CACHE_CLEAR_MAX_WAIT_SECONDS}.",
            {"wait_seconds": wait_seconds},
        )


# ── dry-run + execute ─────────────────────────────────────


def build_cache_clear_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    operation: str,
    domain: str | None = None,
    wait_seconds: int,
    timeout: float,
) -> dict[str, Any]:
    validate_cache_clear_inputs(operation=operation, domain=domain, wait_seconds=wait_seconds)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    username = _username_preview(session_file)
    return {
        "op_id": "fw_config_dns_cache",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": PROCESS_COMMANDS[CACHE_CLEAR_PROCESS],
            "kill_command": CACHE_CLEAR_KILL_TEMPLATE,
            "host": target_host,
            "port": target_port,
            "username": username,
            "cache_url": _cache_url(base_url),
        },
        "operation": operation,
        "wait_seconds": wait_seconds,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_cache_clear(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    operation: str,
    domain: str | None = None,
    wait_seconds: int,
    auth_header: str = "Authorization",
    verify_tls: bool = False,
    timeout: float,
) -> dict[str, Any]:
    validate_cache_clear_inputs(operation=operation, domain=domain, wait_seconds=wait_seconds)
    session_payload = read_session_file(session_file)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    username = _username_from_session(session_payload)
    credential = _read_credential_env(credential_env)
    pgrep_command = PROCESS_COMMANDS[CACHE_CLEAR_PROCESS]

    before = _run_shell_command(
        transport=transport, host=target_host, port=target_port,
        username=username, credential=credential,
        command=pgrep_command, timeout=timeout,
    )
    pids_before = _parse_pids(before.stdout)
    if before.exit_code != 0 or not pids_before:
        raise RunnerError(
            "STATE_MISMATCH",
            "dnsmasq is not running, so the dynamic DNS cache cannot be cleared.",
            {
                "op_id": "fw_config_dns_cache",
                "exit_code": before.exit_code,
                "stdout_preview": (before.stdout[:200] if before.stdout else ""),
                "stderr_preview": (before.stderr[:200] if before.stderr else ""),
            },
        )

    for pid in pids_before:
        kill_command = render_command(CACHE_CLEAR_KILL_TEMPLATE, {"pid": pid})
        killed = _run_shell_command(
            transport=transport, host=target_host, port=target_port,
            username=username, credential=credential,
            command=kill_command, timeout=timeout,
        )
        if killed.exit_code != 0:
            raise RunnerError(
                "STATE_MISMATCH",
                "kill did not terminate the dnsmasq process.",
                {
                    "op_id": "fw_config_dns_cache",
                    "pid": pid,
                    "exit_code": killed.exit_code,
                    "stderr_preview": (killed.stderr[:200] if killed.stderr else ""),
                },
            )

    killed_at = time.monotonic()
    pids_after: list[str] = []
    while time.monotonic() - killed_at < wait_seconds:
        time.sleep(CACHE_CLEAR_POLL_INTERVAL_SECONDS)
        poll = _run_shell_command(
            transport=transport, host=target_host, port=target_port,
            username=username, credential=credential,
            command=pgrep_command, timeout=timeout,
        )
        pids_after = [pid for pid in _parse_pids(poll.stdout) if pid not in pids_before]
        if pids_after:
            break

    data: dict[str, Any] = {
        "operation": operation,
        "pid_before": ",".join(pids_before),
        "pid_after": ",".join(pids_after) if pids_after else None,
        "restart_seconds": round(time.monotonic() - killed_at, 3) if pids_after else None,
        "cache_count_after": None,
    }
    if not pids_after:
        data.update(
            verdict="DNSMASQ_RESTART_TIMEOUT",
            matched=False,
            reason=f"dnsmasq did not restart within {wait_seconds}s after the kill.",
        )
        return _cache_clear_result(
            transport=transport, data=data, pgrep_command=pgrep_command,
            target_host=target_host, target_port=target_port, username=username,
        )

    cache_payload = _fetch_dynamic_cache(
        base_url=base_url, session_file=session_file, auth_header=auth_header,
        verify_tls=verify_tls, timeout=timeout,
    )
    cache_count = _cache_count(cache_payload)
    data["cache_count_after"] = cache_count
    if cache_count == 0:
        data.update(
            verdict="CACHE_CLEARED",
            matched=True,
            reason="dnsmasq restarted with an empty dynamic DNS cache.",
        )
    else:
        data.update(
            verdict="CACHE_CLEAR_UNCONFIRMED",
            matched=False,
            reason=f"the dynamic DNS cache still holds {cache_count} entries after the dnsmasq restart.",
        )
    return _cache_clear_result(
        transport=transport, data=data, pgrep_command=pgrep_command,
        target_host=target_host, target_port=target_port, username=username,
    )


# ── helpers ────────────────────────────────────────────────


def _cache_clear_result(
    *,
    transport: str,
    data: dict[str, Any],
    pgrep_command: str,
    target_host: str,
    target_port: int,
    username: str,
) -> dict[str, Any]:
    return {
        "op_id": "fw_config_dns_cache",
        "status": "success",
        "transport": transport,
        "data": data,
        "request": {
            "command": pgrep_command,
            "kill_command": CACHE_CLEAR_KILL_TEMPLATE,
            "host": target_host,
            "port": target_port,
            "username": username,
        },
        "response": {
            "exit_code": 0,
            "stdout_ref": "<cache-clear-result-ref>",
            "stderr_ref": "<diag-snapshot-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


def _parse_pids(stdout: str) -> list[str]:
    return re.findall(r"\d+", stdout or "")


def _cache_url(base_url: str) -> str:
    query = urlencode({"page": 1, "size": CACHE_DYNAMIC_PAGE_SIZE, "type": "dynamic"})
    return f"{normalize_base_url(base_url)}{CACHE_DYNAMIC_PATH}?{query}"


def _fetch_dynamic_cache(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    session_payload = read_session_file(session_file)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    status_code, payload, _text = request_json(
        "GET",
        _cache_url(base_url),
        headers=headers,
        json_payload=None,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in {CACHE_VERIFY_SUCCESS_STATUS}:
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Dynamic DNS cache query did not return a success status.",
            {"op_id": "fw_config_dns_cache", "status_code": status_code},
        )
    return payload


def _cache_count(payload: dict[str, Any]) -> int:
    count = payload.get("count")
    if isinstance(count, int) and not isinstance(count, bool):
        return count
    vals = payload.get("vals")
    if isinstance(vals, list):
        return len(vals)
    raise RunnerError(
        "RUNNER_RESPONSE_INVALID",
        "Dynamic DNS cache response carries neither count nor vals.",
        {"op_id": "fw_config_dns_cache", "response_keys": sorted(payload.keys())},
    )
