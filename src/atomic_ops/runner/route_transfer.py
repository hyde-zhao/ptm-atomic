"""IPv4 路由（staticRouteV4）数据导入导出。

与 ``config_transfer.py`` 的**配置包**导入导出是两套不同接口：

- 配置包：``downloadfilehandle`` + ``downloadfile`` / ``uploadfile`` + ``uploadfilehandle``
  + ``importfile``，产物是 tgz 配置包。
- 路由数据：``dataexport`` + ``downloadfile`` / ``dataimport``，产物是 **xlsx 模板**，
  导入只吃「设备上已存在的文件路径」。

2026-11-11 真机实测（10.113.55.122）：

- ``GET /api/v1/dataexport?type=staticRouteV4``
  → ``{"data": {"filename": "exportDir/ip4route_20261111_165817.xlsx"}}``
- ``GET /api/v1/downloadfile?id=exportDir%2Fip4route_...xlsx`` → 文件字节
- ``POST /api/v1/dataimport``
  body ``{"val": {"file_name": "/userdata/userfile/policyfile/staticRouteV4/xxx.xlsx",
                  "module_type": "staticRouteV4", "is_skip_dup": true}}``
  → ``{"data": "导入任务启动成功"}``（异步，导入结果由用例回查路由表确认）

上传到设备目录没有对应 HTTP 接口（需求侧接口文档未提供），文件需预先落在
``/userdata/userfile/policyfile/<module_type>/``，由环境准备阶段用 SSH 投放。
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_bytes, request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

SUCCESS_STATUS = {200, 201, 202}
GET_SUCCESS_STATUS = {200}

DATAEXPORT_PATH = "/api/v1/dataexport"
DOWNLOAD_FILE_PATH = "/api/v1/downloadfile"
DATAIMPORT_PATH = "/api/v1/dataimport"

DEVICE_UPLOAD_DIR = "/userdata/userfile/policyfile"
"""设备侧导入文件存放根目录；实际路径 = <root>/<module_type>/<文件名>。"""


def _auth_headers(session_file: Path, auth_header: str, *, base_url: str) -> dict[str, str]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    return {"Content-Type": "application/json", auth_header: header_value}


def _module_type(moduletype: str) -> str:
    value = str(moduletype or "").strip()
    if not value:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "moduletype is required for route data export/import.",
            {"field": "moduletype"},
        )
    return value


# ── 导出 ───────────────────────────────────────────────────


def build_export_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    moduletype: str,
    output_path: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    moduletype = _module_type(moduletype)
    root = normalize_base_url(base_url)
    return {
        "op_id": "fw_config_export_route",
        "status": "dry_run",
        "execute_required": True,
        "export_request": {
            "method": "GET",
            "url": f"{root}{DATAEXPORT_PATH}?type={quote(moduletype, safe='')}",
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "download_request": {
            "method": "GET",
            "url": f"{root}{DOWNLOAD_FILE_PATH}?id=<filename-from-export-response>",
        },
        "moduletype": moduletype,
        "output_path": str(output_path),
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_export(
    *,
    op_id: str = "fw_config_export_route",
    base_url: str,
    session_file: Path,
    auth_header: str,
    moduletype: str,
    output_path: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    moduletype = _module_type(moduletype)
    root = normalize_base_url(base_url)
    headers = _auth_headers(session_file, auth_header, base_url=base_url)

    export_url = f"{root}{DATAEXPORT_PATH}?type={quote(moduletype, safe='')}"
    status_code, response, _text = request_json(
        "GET", export_url, headers=headers, json_payload=None, timeout=timeout, verify_tls=verify_tls,
    )
    if status_code not in GET_SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Route data export request did not return a success status.",
            {"status_code": status_code, "url": DATAEXPORT_PATH, "moduletype": moduletype},
        )

    data = response.get("data") if isinstance(response, dict) else None
    filename = str((data or {}).get("filename") or "").strip() if isinstance(data, dict) else ""
    if not filename:
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Route data export did not return a filename.",
            {"moduletype": moduletype, "response_keys": sorted(response.keys()) if isinstance(response, dict) else []},
        )

    download_url = f"{root}{DOWNLOAD_FILE_PATH}?id={quote(filename, safe='')}"
    dl_status, content = request_bytes(
        "GET", download_url, headers=headers, timeout=timeout, verify_tls=verify_tls,
    )
    if dl_status != 200:
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Route data export download failed.",
            {"status_code": dl_status, "filename": filename},
        )

    out = Path(output_path).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(content)

    return {
        "op_id": op_id,
        "status": "success",
        "moduletype": moduletype,
        "device_filename": filename,
        "file_ref": str(out),
        "file_size": len(content),
    }


# ── 导入 ───────────────────────────────────────────────────


def _normalize_device_path(file_name: str, moduletype: str) -> str:
    """把调用方给的路径规整成设备上的绝对路径。

    允许三种写法：
    - 绝对路径（``/userdata/...``）原样返回；
    - 纯文件名（``ip4route_x.xlsx``）补成 ``<root>/<moduletype>/<文件名>``；
    - 相对 ``exportDir/...`` 之类不处理（交由设备判错，避免猜测目录）。
    """
    name = str(file_name or "").strip()
    if not name:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "file_name is required for route data import.",
            {"field": "file_name"},
        )
    if name.startswith("/"):
        return name
    if "/" in name:
        return name
    return f"{DEVICE_UPLOAD_DIR}/{moduletype}/{name}"


def build_import_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    moduletype: str,
    file_name: str,
    is_skip_dup: bool,
    payload_json: str | None,
    verify_tls: bool,
    timeout: float,
    local_path: str | None = None,
) -> dict[str, Any]:
    moduletype = _module_type(moduletype)
    device_path = _normalize_device_path(file_name, moduletype)
    body = {
        "val": {
            "file_name": device_path,
            "module_type": moduletype,
            "is_skip_dup": bool(is_skip_dup),
        }
    }
    staged = None
    if local_path:
        staged = {"method": "SFTP", "local_path": local_path, "remote_path": device_path,
                  "note": "设备不固定：fixture 随用例库分发，执行期上传"}
    return {
        "op_id": "fw_config_import_route",
        "status": "dry_run",
        "execute_required": True,
        "stage_upload": staged,
        "request": {
            "method": "POST",
            "url": f"{normalize_base_url(base_url)}{DATAIMPORT_PATH}",
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "payload": body,
        },
        "moduletype": moduletype,
        "device_file": device_path,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def _device_host(base_url: str) -> str:
    parsed = urlparse(normalize_base_url(base_url) if "://" not in base_url else base_url)
    return parsed.hostname or base_url


def _stage_file_to_device(
    *,
    base_url: str,
    local_path: str,
    remote_path: str,
    credential_env: str,
    ssh_username: str,
    ssh_port: int,
    timeout: float,
) -> dict[str, Any]:
    """把本地 fixture 上传到设备（设备不固定，不能依赖预置文件）。"""
    from atomic_ops.runner.ssh import upload_file_over_ssh

    src = Path(local_path).expanduser()
    if not src.is_file():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "local_path does not exist or is not a file.",
            {"field": "local_path", "value": str(src)},
        )
    credential = os.environ.get(credential_env, "")
    return upload_file_over_ssh(
        host=_device_host(base_url),
        port=ssh_port,
        username=ssh_username,
        credential=credential,
        local_path=src,
        remote_path=remote_path,
        timeout=timeout,
    )


def execute_import(
    *,
    op_id: str = "fw_config_import_route",
    base_url: str,
    session_file: Path,
    auth_header: str,
    moduletype: str,
    file_name: str,
    is_skip_dup: bool,
    verify_tls: bool,
    timeout: float,
    local_path: str | None = None,
    credential_env: str = "FW_SSH_PASSWORD",
    ssh_username: str = "root",
    ssh_port: int = 22,
) -> dict[str, Any]:
    moduletype = _module_type(moduletype)
    device_path = _normalize_device_path(file_name, moduletype)
    root = normalize_base_url(base_url)
    headers = _auth_headers(session_file, auth_header, base_url=base_url)
    staged = None
    if local_path:
        staged = _stage_file_to_device(
            base_url=base_url, local_path=local_path, remote_path=device_path,
            credential_env=credential_env, ssh_username=ssh_username,
            ssh_port=ssh_port, timeout=timeout,
        )
    payload = {"val": {"file_name": device_path, "module_type": moduletype, "is_skip_dup": bool(is_skip_dup)}}

    status_code, response, _text = request_json(
        "POST",
        f"{root}{DATAIMPORT_PATH}",
        headers=headers,
        json_payload=payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response)
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Route data import request did not return a success status.",
            {
                "status_code": status_code,
                "url": DATAIMPORT_PATH,
                "moduletype": moduletype,
                "device_file": device_path,
                "err_code": response.get("errCode") if isinstance(response, dict) else None,
                "err_msg": response.get("errMsg") if isinstance(response, dict) else None,
            },
        )

    return {
        "op_id": op_id,
        "status": "success",
        "moduletype": moduletype,
        "device_file": device_path,
        "is_skip_dup": bool(is_skip_dup),
        "staged_upload": staged,
        "response": response,
    }
