"""NGFW health verification runner (fw_verify_ngfw_health).

Verifies that the firewall stays healthy while upstream DNS is disturbed: the
vpp and agent processes are checked over SSH with pgrep and the web management
plane is probed with ``GET /api/v1/intf`` over the authenticated session.

``install_status_ref`` is an opaque non-sensitive reference produced by the
installation stage; the runner only requires it to be a non-empty string and
echoes it back as part of the result (it doubles as the idempotency key).

Component failures are reported in ``data.component_results`` with
``data.verification_status`` set to failed; the operation itself stays
successful so the caller can distinguish an unhealthy device from an execution
error.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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
)

HEALTH_PROCESS_COMPONENTS = ("vpp", "agent")
HTTPS_PROBE_PATH = "/api/v1/intf"
HTTPS_PROBE_SUCCESS_STATUS = 200
COMPONENT_UNHEALTHY_CODES = {
    "vpp": "VPP_UNHEALTHY",
    "agent": "AGENT_UNHEALTHY",
    "https": "HTTPS_UNHEALTHY",
}
COMPONENT_CONNECT_FAILURES = frozenset({"RUNNER_SHELL_CONNECT_FAILED", "RUNNER_SHELL_COMMAND_TIMEOUT"})


def validate_ngfw_health_inputs(*, install_status_ref: str) -> None:
    if not isinstance(install_status_ref, str) or not install_status_ref.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "install_status_ref must be a non-empty string.",
            {"field": "install_status_ref"},
        )


# ── dry-run + execute ─────────────────────────────────────


def build_verify_ngfw_health_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    install_status_ref: str,
    username: str | None = None,
    timeout: float,
) -> dict[str, Any]:
    validate_ngfw_health_inputs(install_status_ref=install_status_ref)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or _username_preview(session_file)
    return {
        "op_id": "fw_verify_ngfw_health",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "checks": [
                {"component": component, "command": PROCESS_COMMANDS[component]}
                for component in HEALTH_PROCESS_COMPONENTS
            ] + [
                {"component": "https", "method": "GET", "url": f"{normalize_base_url(base_url)}{HTTPS_PROBE_PATH}"},
            ],
            "host": target_host,
            "port": target_port,
            "username": effective_username,
        },
        "install_status_ref": install_status_ref,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_ngfw_health(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    install_status_ref: str,
    username: str | None = None,
    auth_header: str = "Authorization",
    verify_tls: bool = False,
    timeout: float,
) -> dict[str, Any]:
    validate_ngfw_health_inputs(install_status_ref=install_status_ref)
    session_payload = read_session_file(session_file)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    # ``username`` overrides the session-file username (process checks run in the
    # Linux shell); None falls back to the session file.
    effective_username = username or _username_from_session(session_payload)
    credential = _read_credential_env(credential_env)

    component_results = [
        _check_process_component(
            component=component, transport=transport, host=target_host, port=target_port,
            username=effective_username, credential=credential, timeout=timeout,
        )
        for component in HEALTH_PROCESS_COMPONENTS
    ]
    component_results.append(
        _check_https_component(
            base_url=base_url, session_payload=session_payload, auth_header=auth_header,
            verify_tls=verify_tls, timeout=timeout,
        )
    )

    passed = all(entry["status"] == "passed" for entry in component_results)
    return {
        "op_id": "fw_verify_ngfw_health",
        "status": "success",
        "transport": transport,
        "data": {
            "install_status_ref": install_status_ref,
            "verification_status": "passed" if passed else "failed",
            "matched": passed,
            "component_results": component_results,
            "verification_summary_ref": _summary_ref(),
            "manual_action_required": not passed,
        },
        "request": {
            "host": target_host,
            "port": target_port,
            "username": effective_username,
        },
        "response": {
            "component_count": len(component_results),
            "result_ref": "<ngfw-health-result-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


# ── helpers ────────────────────────────────────────────────


def _check_process_component(
    *,
    component: str,
    transport: str,
    host: str,
    port: int,
    username: str,
    credential: str,
    timeout: float,
) -> dict[str, Any]:
    command = PROCESS_COMMANDS[component]
    try:
        result = _run_shell_command(
            transport=transport, host=host, port=port, username=username,
            credential=credential, command=command, timeout=timeout,
        )
    except RunnerError as exc:
        if exc.error_code not in COMPONENT_CONNECT_FAILURES:
            raise
        return {
            "component": component,
            "status": "failed",
            "error_type": COMPONENT_UNHEALTHY_CODES[component],
            "detail": exc.error_code,
            "evidence_ref": f"<{component}-process-ref>",
        }
    pids = re.findall(r"\d+", result.stdout or "")
    entry: dict[str, Any] = {
        "component": component,
        "status": "passed" if result.exit_code == 0 and pids else "failed",
        "pid": ",".join(pids) if pids else None,
        "evidence_ref": f"<{component}-process-ref>",
    }
    if entry["status"] == "failed":
        entry["error_type"] = COMPONENT_UNHEALTHY_CODES[component]
    return entry


def _check_https_component(
    *,
    base_url: str,
    session_payload: dict[str, Any],
    auth_header: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    url = f"{normalize_base_url(base_url)}{HTTPS_PROBE_PATH}"
    try:
        status_code, _payload, _text = request_json(
            "GET", url, headers=headers, json_payload=None,
            timeout=timeout, verify_tls=verify_tls,
        )
    except RunnerError as exc:
        if exc.error_code != "RUNNER_DEVICE_UNREACHABLE":
            raise
        return {
            "component": "https",
            "status": "failed",
            "error_type": COMPONENT_UNHEALTHY_CODES["https"],
            "detail": exc.error_code,
            "evidence_ref": "<https-probe-ref>",
        }
    entry: dict[str, Any] = {
        "component": "https",
        "status": "passed" if status_code == HTTPS_PROBE_SUCCESS_STATUS else "failed",
        "status_code": status_code,
        "evidence_ref": "<https-probe-ref>",
    }
    if entry["status"] == "failed":
        entry["error_type"] = COMPONENT_UNHEALTHY_CODES["https"]
    return entry


def _summary_ref() -> str:
    return f"ngfw-health-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
