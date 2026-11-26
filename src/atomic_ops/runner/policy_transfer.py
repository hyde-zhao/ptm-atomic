"""NGFW IPv4 policy transfer (export/import) runner.

2026-11-16 实测（10.113.55.132）：
- 导出：GET /api/v1/dataexport?type=ip4policy → data.filename；轮询
  /api/v1/dataexport/status?type=ip4policy（exported/exportFailed）；
  GET /api/v1/downloadfile?id=<filename> 下载 xlsx。
- 导入：POST /api/v1/upload（multipart file + module=ip4policy）→ msg=文件路径；
  POST /api/v1/dataimport {"val":{"file_name","module_type","is_skip_dup"}}；
  轮询 /api/v1/dataimport/status?type=ip4policy（verifying/importing/completed/
  checkfailed/failed），data 内含 totalCount/successCount/failedCount/duplicateCount。
"""

from __future__ import annotations

import io
import re
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

import requests

from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

EXPORT_PATH = "/api/v1/dataexport"
EXPORT_STATUS_PATH = "/api/v1/dataexport/status"
DOWNLOAD_PATH = "/api/v1/downloadfile"
UPLOAD_PATH = "/api/v1/upload"
IMPORT_PATH = "/api/v1/dataimport"
IMPORT_STATUS_PATH = "/api/v1/dataimport/status"
ERROR_FILE_PATH = "/api/v1/ip4policy/uploadpolicy"
ERROR_FILL_RGB = "FFFDECEC"


def _headers(base_url: str, session_file: Path, auth_header: str) -> dict[str, str]:
    payload = read_session_file(session_file, expect_base_url=normalize_base_url(base_url))
    value = str(payload["session_value"])
    return {auth_header: f"Bearer {value}" if auth_header == "Authorization" else value}


def _json_headers(base_url: str, session_file: Path, auth_header: str) -> dict[str, str]:
    h = _headers(base_url, session_file, auth_header)
    h["Content-Type"] = "application/json"
    return h


def execute_export_ip4policy(*, base_url: str, session_file: Path, auth_header: str,
                             module: str, output_path: str,
                             verify_tls: bool, timeout: float) -> dict[str, Any]:
    op_id = "fw_export_ip4policy"
    base = normalize_base_url(base_url).rstrip("/")
    headers = _headers(base_url, session_file, auth_header)
    try:
        r = requests.get(base + EXPORT_PATH, params={"type": module}, headers=headers,
                         verify=verify_tls, timeout=timeout)
    except requests.RequestException as exc:
        raise RunnerError("DEVICE_UNREACHABLE", "Policy export request failed.", {"error": str(exc)}) from exc
    if r.status_code != 200:
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Policy export did not return success.",
                          {"op_id": op_id, "status_code": r.status_code, "body": r.text[:500]})
    try:
        filename = r.json()["data"]["filename"]
    except (ValueError, KeyError, TypeError) as exc:
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Policy export response has no filename.",
                          {"op_id": op_id, "body": r.text[:500]}) from exc
    status = None
    deadline = time.time() + max(timeout, 60)
    while time.time() < deadline:
        s = requests.get(base + EXPORT_STATUS_PATH, params={"type": module}, headers=headers,
                         verify=verify_tls, timeout=timeout)
        if s.status_code == 200:
            try:
                status = s.json()["data"]["status"]
            except (ValueError, KeyError, TypeError):
                status = None
        if status in ("exported", "exportFailed"):
            break
        time.sleep(1)
    if status != "exported":
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Policy export did not finish.",
                          {"op_id": op_id, "status": status, "filename": filename})
    d = requests.get(base + DOWNLOAD_PATH, params={"id": filename}, headers=headers,
                     verify=verify_tls, timeout=max(timeout, 120))
    if d.status_code != 200 or not d.content:
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Policy export download failed.",
                          {"op_id": op_id, "status_code": d.status_code, "filename": filename})
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(d.content)
    return {
        "op_id": op_id,
        "status": "success",
        "filename": filename,
        "basename": Path(filename).name,
        "path": str(out),
        "size": len(d.content),
        "module": module,
        "request": {"method": "GET", "path": EXPORT_PATH, "type": module},
    }


def execute_import_ip4policy(*, base_url: str, session_file: Path, auth_header: str,
                             module: str, file_path: str, skip_dup: bool,
                             verify_tls: bool, timeout: float,
                             wait: bool = True) -> dict[str, Any]:
    op_id = "fw_import_ip4policy"
    base = normalize_base_url(base_url).rstrip("/")
    headers = _headers(base_url, session_file, auth_header)
    path = Path(file_path)
    if not path.is_file():
        raise RunnerError("RUNNER_VALIDATION_FAILED", "Import file does not exist.",
                          {"op_id": op_id, "file_path": file_path})
    with path.open("rb") as fh:
        files = {"file": (path.name, fh, "application/octet-stream")}
        up = requests.post(base + UPLOAD_PATH, headers=headers, files=files,
                           data={"module": module}, verify=verify_tls, timeout=max(timeout, 120))
    if up.status_code != 200:
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Policy import upload failed.",
                          {"op_id": op_id, "status_code": up.status_code, "body": up.text[:500]})
    try:
        file_name = up.json()["msg"]
    except (ValueError, KeyError, TypeError) as exc:
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Policy import upload has no file path.",
                          {"op_id": op_id, "body": up.text[:500]}) from exc
    imp = requests.post(base + IMPORT_PATH, headers=_json_headers(base_url, session_file, auth_header),
                        json={"val": {"file_name": file_name, "module_type": module,
                                      "is_skip_dup": bool(skip_dup)}},
                        verify=verify_tls, timeout=max(timeout, 120))
    if imp.status_code != 200:
        raise RunnerError("RUNNER_CONFIG_REJECTED", "Policy import request was rejected.",
                          {"op_id": op_id, "status_code": imp.status_code, "body": imp.text[:500]})
    if not wait:
        return {
            "op_id": op_id,
            "status": "success",
            "file_name": file_name,
            "import_status": "started",
            "module": module,
            "skip_dup": bool(skip_dup),
            "wait": False,
            "request": {"method": "POST", "path": IMPORT_PATH},
        }
    data: dict[str, Any] = {}
    status = None
    deadline = time.time() + max(timeout, 120)
    while time.time() < deadline:
        s = requests.get(base + IMPORT_STATUS_PATH, params={"type": module}, headers=headers,
                         verify=verify_tls, timeout=timeout)
        if s.status_code == 200:
            try:
                data = s.json().get("data") or {}
            except (ValueError, TypeError):
                data = {}
            status = data.get("status")
        if status in ("completed", "checkfailed", "failed"):
            break
        time.sleep(1)
    result = {
        "op_id": op_id,
        "status": "success",
        "file_name": file_name,
        "import_status": status,
        "total_count": data.get("totalCount"),
        "success_count": data.get("successCount"),
        "failed_count": data.get("failedCount"),
        "duplicate_count": data.get("duplicateCount"),
        "checked_count": data.get("checkedCount"),
        "imported_count": data.get("importedCount"),
        "module": module,
        "skip_dup": bool(skip_dup),
        "request": {"method": "POST", "path": IMPORT_PATH},
    }
    if status == "completed":
        return result
    raise RunnerError(
        "STATE_MISMATCH",
        "Policy import did not complete successfully.",
        {**result, "data": data},
    )


NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def _cell_column(ref: str) -> int:
    m = re.match(r"([A-Z]+)", ref or "")
    if not m:
        return 0
    value = 0
    for ch in m.group(1):
        value = value * 26 + (ord(ch) - 64)
    return value


def _cell_value(cell, shared: list[str]) -> str:
    cell_type = cell.get("t")
    raw = cell.find(NS + "v")
    inline = cell.find(NS + "is")
    if cell_type == "s" and raw is not None:
        try:
            return shared[int(raw.text)]
        except (ValueError, IndexError):
            return ""
    if cell_type == "inlineStr" and inline is not None:
        return "".join(node.text or "" for node in inline.iter(NS + "t"))
    return raw.text if raw is not None else ""


def parse_import_error_xlsx(content: bytes) -> list[dict[str, Any]]:
    """Parse the device import error xlsx: data starts at row 6; column AM is the reason."""
    archive = zipfile.ZipFile(io.BytesIO(content))
    shared: list[str] = []
    if "xl/sharedStrings.xml" in archive.namelist():
        root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
        for si in root.findall(NS + "si"):
            shared.append("".join(t.text or "" for t in si.iter(NS + "t")))

    style_fill: list[str] = []
    if "xl/styles.xml" in archive.namelist():
        styles = ET.fromstring(archive.read("xl/styles.xml"))
        fill_colors: list[str] = []
        fills = styles.find(NS + "fills")
        if fills is not None:
            for fill in fills.findall(NS + "fill"):
                pattern = fill.find(NS + "patternFill")
                color = ""
                if pattern is not None:
                    fg = pattern.find(NS + "fgColor")
                    if fg is not None:
                        color = (fg.get("rgb") or "").upper()
                fill_colors.append(color)
        xfs = styles.find(NS + "cellXfs")
        if xfs is not None:
            for xf in xfs.findall(NS + "xf"):
                try:
                    fill_id = int(xf.get("fillId") or 0)
                except ValueError:
                    fill_id = 0
                style_fill.append(fill_colors[fill_id] if 0 <= fill_id < len(fill_colors) else "")

    root = ET.fromstring(archive.read("xl/worksheets/sheet1.xml"))
    rows: list[dict[str, Any]] = []
    for row in root.iter(NS + "row"):
        try:
            row_number = int(row.get("r") or 0)
        except ValueError:
            row_number = 0
        if row_number < 6:
            continue
        values: dict[int, str] = {}
        highlighted = False
        for cell in row.findall(NS + "c"):
            column = _cell_column(cell.get("r") or "")
            values[column] = _cell_value(cell, shared)
            style = cell.get("s")
            if style is not None and style_fill:
                try:
                    if style_fill[int(style)].upper() == ERROR_FILL_RGB:
                        highlighted = True
                except (ValueError, IndexError):
                    pass
        reason = values.get(39, "").strip()
        if not reason:
            continue
        rows.append({
            "row": row_number,
            "name": values.get(1, "").strip(),
            "reason": reason,
            "highlighted": highlighted,
        })
    return rows


def execute_download_import_error_file(*, base_url: str, session_file: Path, auth_header: str,
                                       module: str, output_path: str,
                                       verify_tls: bool, timeout: float) -> dict[str, Any]:
    """Download the last failed import error file and parse its error rows."""
    op_id = "fw_download_import_error_file"
    base = normalize_base_url(base_url).rstrip("/")
    headers = _headers(base_url, session_file, auth_header)
    try:
        response = requests.post(
            base + ERROR_FILE_PATH,
            headers=_json_headers(base_url, session_file, auth_header),
            json={"id": "0", "val": {"uploadType": module}},
            verify=verify_tls,
            timeout=timeout,
        )
    except requests.RequestException as exc:
        raise RunnerError("DEVICE_UNREACHABLE", "Import error file request failed.", {"error": str(exc)}) from exc
    if response.status_code != 200:
        raise RunnerError("RUNNER_CONFIG_REJECTED", "Import error file request was rejected.",
                          {"op_id": op_id, "status_code": response.status_code, "body": response.text[:500]})
    try:
        payload = response.json()
    except ValueError as exc:
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Import error file response is not JSON.",
                          {"op_id": op_id, "body": response.text[:500]}) from exc
    filename = payload.get("filename")
    if not filename and isinstance(payload.get("data"), dict):
        filename = payload["data"].get("filename")
    if not filename:
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Import error file has no filename.",
                          {"op_id": op_id, "body": response.text[:500]})
    try:
        download = requests.get(base + DOWNLOAD_PATH, params={"id": filename}, headers=headers,
                                verify=verify_tls, timeout=max(timeout, 120))
    except requests.RequestException as exc:
        raise RunnerError("DEVICE_UNREACHABLE", "Import error file download failed.", {"error": str(exc)}) from exc
    if download.status_code != 200 or not download.content:
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Import error file download failed.",
                          {"op_id": op_id, "status_code": download.status_code, "filename": filename})
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(download.content)
    try:
        rows = parse_import_error_xlsx(download.content)
    except Exception as exc:  # noqa: BLE001 - surface a clean runner error instead of a traceback
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Import error file could not be parsed.",
                          {"op_id": op_id, "filename": filename, "error": str(exc)}) from exc
    return {
        "op_id": op_id,
        "status": "success",
        "filename": filename,
        "path": str(output),
        "size": len(download.content),
        "module": module,
        "error_rows": rows,
        "error_row_count": len(rows),
        "highlighted_row_count": sum(1 for item in rows if item.get("highlighted")),
        "request": {"method": "POST", "path": ERROR_FILE_PATH, "uploadType": module},
    }


def execute_verify_import_status(*, base_url: str, session_file: Path, auth_header: str,
                                 module: str, verify_tls: bool, timeout: float) -> dict[str, Any]:
    """Read the current import status once (caller polls with retry)."""
    op_id = "fw_verify_import_status"
    base = normalize_base_url(base_url).rstrip("/")
    headers = _headers(base_url, session_file, auth_header)
    try:
        response = requests.get(base + IMPORT_STATUS_PATH, params={"type": module},
                                headers=headers, verify=verify_tls, timeout=timeout)
    except requests.RequestException as exc:
        raise RunnerError("DEVICE_UNREACHABLE", "Import status request failed.", {"error": str(exc)}) from exc
    if response.status_code != 200:
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Import status request failed.",
                          {"op_id": op_id, "status_code": response.status_code, "body": response.text[:500]})
    try:
        data = response.json().get("data") or {}
    except (ValueError, TypeError) as exc:
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Import status response is not JSON.",
                          {"op_id": op_id, "body": response.text[:500]}) from exc
    return {
        "op_id": op_id,
        "status": "success",
        "import_status": data.get("status"),
        "total_count": data.get("totalCount"),
        "success_count": data.get("successCount"),
        "failed_count": data.get("failedCount"),
        "duplicate_count": data.get("duplicateCount"),
        "checked_count": data.get("checkedCount"),
        "imported_count": data.get("importedCount"),
        "module": module,
        "request": {"method": "GET", "path": IMPORT_STATUS_PATH},
    }
