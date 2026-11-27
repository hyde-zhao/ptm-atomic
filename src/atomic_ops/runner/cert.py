"""NGFW certificate runner for /api/v1/cert/localcert and /api/v1/cert/localcacert."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from atomic_ops.runner.errors import (
    RunnerError,
    raise_if_device_session_rejected,
    raise_if_resource_not_found,
)
from atomic_ops.runner.http import request_bytes, request_json, request_multipart
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.object_transfer import _download_and_store, _validate_output_path
from atomic_ops.runner.session import read_session_file


SUCCESS_STATUS = {200, 201, 202}
GET_SUCCESS_STATUS = {200}

CERT_ENDPOINTS = {
    "fw_config_localcert": ("POST", "/api/v1/cert/localcert"),
    "fw_update_localcert": ("PUT", "/api/v1/cert/localcert"),
    "fw_delete_localcert": ("DELETE", "/api/v1/cert/localcert"),
    "fw_delete_batch_localcert": ("POST", "/api/v1/batch"),
    "fw_verify_localcert": ("GET", "/api/v1/cert/localcert"),
    "fw_config_localcacert": ("POST", "/api/v1/cert/localcacert"),
    "fw_verify_localcacert": ("GET", "/api/v1/cert/localcacert"),
    "fw_delete_batch_localcacert": ("POST", "/api/v1/batch"),
    "fw_verify_cacert": ("GET", "/api/v1/cert/cacert"),
    "fw_delete_batch_cacert": ("POST", "/api/v1/batch"),
}
GET_OPS = {"fw_verify_localcert", "fw_verify_localcacert", "fw_verify_cacert"}
DELETE_OPS = {"fw_delete_localcert"}
BATCH_OPS = {"fw_delete_batch_localcert", "fw_delete_batch_localcacert", "fw_delete_batch_cacert"}
NO_BODY_OPS = GET_OPS | DELETE_OPS
PAGINATED_OPS = GET_OPS
LOCALCERT_RESOURCE = "/api/v1/cert/localcert"
LOCALCACERT_RESOURCE = "/api/v1/cert/localcacert"
CACERT_RESOURCE = "/api/v1/cert/cacert"
# CA 导入模式 -> 暂存 module（POST /api/v1/upload）
# 2026-11-23 实测：本地 CA 必须用 module=localcacert，受信任 CA 用 module=cacert；
# 用 module=localcert 暂存再按 funcType=localCA 注册会报
# "本地CA证书密钥类型与上传CA证书类型不匹配"。
CA_IMPORT_MODULES = {
    "localCA": "localcacert",
    "CAcert": "cacert",
}
CA_IMPORT_FUNC_TYPES = tuple(CA_IMPORT_MODULES)
CA_RESOURCES = {
    "localCA": LOCALCACERT_RESOURCE,
    "CAcert": CACERT_RESOURCE,
}
BATCH_RESOURCES = {
    "fw_delete_batch_localcert": LOCALCERT_RESOURCE,
    "fw_delete_batch_localcacert": LOCALCACERT_RESOURCE,
    "fw_delete_batch_cacert": CACERT_RESOURCE,
}
SUBJECT_FIELDS = ("country", "state", "location", "organization", "organUnit")
KEY_TYPES = ("RSA", "SM2")


def build_localcert_payload(
    *,
    name: str,
    subject: dict[str, Any] | None = None,
    key_type: str = "RSA",
    key_length: int = 2048,
) -> dict[str, Any]:
    _validate_non_empty("name", name)
    key_type = _validate_key_type(key_type)
    option: dict[str, Any] = {"type": key_type}
    if key_type != "SM2":
        option["keyLenth"] = _validate_positive_int("keyLenth", key_length)
    val: dict[str, Any] = {
        "name": name,
        "subject": _validate_subject(subject),
        "option": option,
    }
    return {"val": val}


def build_localcert_update_payload(
    *,
    entry_id: str,
    name: str,
    subject: dict[str, Any] | None = None,
    key_type: str = "RSA",
    key_length: int = 2048,
) -> dict[str, Any]:
    _validate_non_empty("id", entry_id)
    config_payload = build_localcert_payload(
        name=name, subject=subject, key_type=key_type, key_length=key_length
    )
    return {"id": entry_id, "val": config_payload["val"]}


def build_localcert_issue_payload(
    *,
    entry_id: str,
    cacert: str = "defaultLocalCA.crt",
    option: str = "1",
    time_length: int = 30,
) -> dict[str, Any]:
    _validate_non_empty("id", entry_id)
    _validate_non_empty("cacert", cacert)
    val: dict[str, Any] = {
        "option": option,
        "cacert": cacert,
        "timeLenth": _validate_positive_int("timeLenth", time_length),
    }
    return {"id": entry_id, "val": val}


def build_localcacert_payload(
    *,
    name: str,
    subject: dict[str, Any] | None = None,
    key_type: str = "RSA",
    time_length: int = 30,
) -> dict[str, Any]:
    _validate_non_empty("name", name)
    val: dict[str, Any] = {
        "name": name,
        "subject": _validate_subject(subject),
        "type": _validate_key_type(key_type),
        "timeLenth": _validate_positive_int("timeLenth", time_length),
    }
    return {"val": val}


def build_cert_batch_delete_payload(*, entry_ids: list[str], resource: str = LOCALCERT_RESOURCE) -> dict[str, Any]:
    if not entry_ids:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "At least one id is required for batch delete.",
            {"field": "id"},
        )
    batch: list[dict[str, Any]] = []
    for entry_id in entry_ids:
        _validate_non_empty("id", entry_id)
        batch.append({"method": "DELETE", "resource": resource, "body": {"id": [str(entry_id)]}})
    return {"batch": batch}


def validate_cert_payload(payload: dict[str, Any], *, op_id: str) -> dict[str, Any]:
    if op_id in BATCH_OPS:
        return _validate_batch_payload(payload, op_id)
    return payload


def _validate_batch_payload(payload: dict[str, Any], op_id: str) -> dict[str, Any]:
    resource = BATCH_RESOURCES[op_id]
    batch = payload.get("batch")
    if not isinstance(batch, list) or not batch:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Batch delete payload must contain a non-empty batch list.",
            {"field": "batch"},
        )
    for item in batch:
        if not isinstance(item, dict):
            raise RunnerError("RUNNER_VALIDATION_FAILED", "Batch item must be an object.", {"field": "batch"})
        if item.get("method") != "DELETE" or item.get("resource") != resource:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"Batch delete only supports DELETE {resource} items.",
                {"method": item.get("method"), "resource": item.get("resource")},
            )
        body = item.get("body")
        ids = body.get("id") if isinstance(body, dict) else None
        if not isinstance(ids, list) or not ids:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Batch delete item body.id must be a non-empty list.",
                {"field": "batch"},
            )
    return payload


def build_cert_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    page: int,
    size: int,
    keywords: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    method, _path = _method_path(op_id)
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _request_url(
                base_url, op_id, page=page, size=size, keywords=keywords, payload=payload
            ),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None if op_id in NO_BODY_OPS else payload,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


UPLOAD_PATH = "/api/v1/upload"
CERT_UPLOAD_PATH = "/api/v1/cert/upload"
IMPORT_CERT_TYPES = ("pem", "pfx")


def build_import_localcert_payload(
    *,
    cert_name: str,
    key_name: str = "",
    cert_type: str = "pem",
    pfx_passwd: str = "",
    key_passwd: str = "",
    upload_type: str = "local",
    url_name: str = "",
    key_type: str = "RSA",
    local_cert_opt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """构造本地证书导入注册载荷（PUT /api/v1/cert/upload，funcType=localcert）。

    2026-11-20 实机探测（TGFW-V6R01C00SPC500）：
    - 暂存 `POST /api/v1/upload` 的 module 必须是 `localcert`；
    - 注册 funcType 只接受 `localcert`（cacert/localcacert/ca 均报“上传证书模式无效”）；
    - certType 只接受 `pem`/`pfx`；
    - pem 必须同时提供 keyName（私钥单独暂存），pfx 用 pfxPasswd。

    2026-11-23 国密双证书导入（CERT-008，用户提供 UI 抓包）：
    - keyType=SM2 时必须带 `localCertOpt`，其中 `gmName` 是“需要填写名称”里缺的名称；
    - 分离上传：certType=pem，certName/keyName 为签名证书/密钥，localCertOpt 里
      `encCertName`/`encKeyName` 指向加密证书/密钥（两者都必须先暂存）；
    - 单文件上传：certType=pfx，`encCertName` 指向加密 pfx，`encPfxPasswd` 为其口令。
    """
    _validate_non_empty("cert_name", cert_name)
    if cert_type not in IMPORT_CERT_TYPES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "cert_type must be pem or pfx.",
            {"field": "cert_type", "value": cert_type, "supported": list(IMPORT_CERT_TYPES)},
        )
    if cert_type == "pem" and upload_type == "local" and not key_name:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "PEM import requires key_name (stage the private key separately).",
            {"field": "key_name"},
        )
    if upload_type == "http" and not url_name:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "upload_type=http requires url_name.",
            {"field": "url_name"},
        )
    val: dict[str, Any] = {
        "funcType": "localcert",
        "certType": cert_type,
        "certName": cert_name,
        "keyName": key_name,
        "pfxPasswd": pfx_passwd,
        "keyPasswd": key_passwd,
        "uploadType": upload_type,
        "urlName": url_name,
        "crlAutoUpTime": "",
        "keyType": key_type,
    }
    if local_cert_opt:
        val["localCertOpt"] = dict(local_cert_opt)
    return {"id": "0", "val": val}


def execute_import_localcert(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any],
    upload_file: str,
    upload_key_file: str,
    verify_tls: bool,
    timeout: float,
    upload_enc_file: str = "",
    upload_enc_key_file: str = "",
) -> dict[str, Any]:
    """折叠驱动：暂存证书（+可选私钥/加密证书/加密密钥）→ 注册 → 反查数值 id。"""
    val = payload.get("val") or {}
    upload_type = str(val.get("uploadType") or "local")
    opt = val.get("localCertOpt") if isinstance(val.get("localCertOpt"), dict) else None
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    base = normalize_base_url(base_url)

    staged: list[dict[str, Any]] = []
    if upload_type == "local":
        cert_path = Path(upload_file)
        if not cert_path.is_file():
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Certificate file not found.",
                {"file": upload_file},
            )
        if str(val.get("certName")) != cert_path.name:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "certName must equal the staged certificate basename.",
                {"cert_name": str(val.get("certName")), "file_name": cert_path.name},
            )
        key_path = Path(upload_key_file) if upload_key_file else None
        if key_path is not None:
            if not key_path.is_file():
                raise RunnerError("RUNNER_VALIDATION_FAILED", "Key file not found.", {"key_file": upload_key_file})
            if str(val.get("keyName")) != key_path.name:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "keyName must equal the staged key basename.",
                    {"key_name": str(val.get("keyName")), "file_name": key_path.name},
                )
        enc_path = Path(upload_enc_file) if upload_enc_file else None
        enc_key_path = Path(upload_enc_key_file) if upload_enc_key_file else None
        if enc_path is not None:
            if not enc_path.is_file():
                raise RunnerError("RUNNER_VALIDATION_FAILED", "Encryption certificate file not found.",
                                  {"file": upload_enc_file})
            if opt is None or str(opt.get("encCertName")) != enc_path.name:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "localCertOpt.encCertName must equal the staged encryption certificate basename.",
                    {"enc_cert_name": (opt or {}).get("encCertName"), "file_name": enc_path.name},
                )
        if enc_key_path is not None:
            if not enc_key_path.is_file():
                raise RunnerError("RUNNER_VALIDATION_FAILED", "Encryption key file not found.",
                                  {"file": upload_enc_key_file})
            if opt is None or str(opt.get("encKeyName")) != enc_key_path.name:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "localCertOpt.encKeyName must equal the staged encryption key basename.",
                    {"enc_key_name": (opt or {}).get("encKeyName"), "file_name": enc_key_path.name},
                )
        upload_paths = [cert_path] + ([key_path] if key_path else []) + (
            [enc_path] if enc_path else []
        ) + ([enc_key_path] if enc_key_path else [])
        for path in upload_paths:
            upload_headers = dict(headers)
            upload_headers.pop("Content-Type", None)
            status_code, response_payload, _text = request_multipart(
                f"{base}{UPLOAD_PATH}",
                fields={"module": "localcert"},
                files={"file": (path.name, path.read_bytes(), "application/octet-stream")},
                headers=upload_headers,
                timeout=timeout,
                verify_tls=verify_tls,
            )
            if status_code not in SUCCESS_STATUS:
                raise RunnerError(
                    "RUNNER_CONFIG_REJECTED",
                    "Certificate file staging did not return a success status.",
                    {
                        "step": "upload",
                        "file_name": path.name,
                        "status_code": status_code,
                        "err_code": response_payload.get("errCode"),
                        "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                    },
                )
            staged.append({"module": "localcert", "file_name": path.name, "file_size": path.stat().st_size})

    status_code, response_payload, _text = request_json(
        "PUT",
        f"{base}{CERT_UPLOAD_PATH}",
        headers=headers,
        json_payload=payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Local certificate registration did not return a success status.",
            {
                "step": "register",
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
            },
        )

    # 反查数值 id（注册接口不回 id；后续 delete 只认数值 id）。
    # 2026-11-20 实测：pfx/p12 导入后设备把名称规范成 <stem>.crt，按原文件名查不到 id，
    # 故先按原名查，失败再按 <stem>.crt 查。
    cert_id = None
    registered_name = str(val.get("certName") or "")
    candidate_names = [registered_name]
    if registered_name:
        stem = Path(registered_name).stem
        candidate_names += [f"{stem}.crt", f"{stem}.pem"]
    # 2026-11-23 SM2 双证书：设备按 gmName 重命名成 <gmName>_sig.crt / <gmName>_enc.crt
    gm_name = str((opt or {}).get("gmName") or "")
    if gm_name:
        candidate_names = [f"{gm_name}_sig.crt", f"{gm_name}_enc.crt", gm_name] + candidate_names
    try:
        for cand in candidate_names:
            q_status, q_payload, _qt = request_json(
                "GET",
                f"{base}{LOCALCERT_RESOURCE}?{urlencode({'page': 1, 'size': 50, 'keywords': Path(cand).stem})}",
                headers=headers,
                json_payload=None,
                timeout=timeout,
                verify_tls=verify_tls,
            )
            if q_status in GET_SUCCESS_STATUS and isinstance(q_payload, dict):
                for item in q_payload.get("vals") or []:
                    if item.get("name") in (cand, registered_name) or (
                        Path(str(item.get("name") or "")).stem == Path(cand).stem
                    ):
                        cert_id = item.get("id")
                        registered_name = item.get("name") or registered_name
                        break
            if cert_id is not None:
                break
    except Exception:  # 反查失败不影响导入本身
        cert_id = None

    return {
        "op_id": "fw_import_localcert",
        "status": "success",
        "status_code": status_code,
        "staged": staged,
        "cert_name": val.get("certName"),
        "key_name": val.get("keyName"),
        "cert_type": val.get("certType"),
        "cert_id": cert_id,
        "registered_name": registered_name,
        "request": {
            "method": "PUT",
            "path": CERT_UPLOAD_PATH,
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "response": response_payload,
    }


def build_import_localca_payload(
    *,
    cert_name: str,
    key_name: str = "",
    func_type: str = "localCA",
    key_type: str = "RSA",
    upload_type: str = "local",
    url_name: str = "",
) -> dict[str, Any]:
    """构造 CA 导入注册载荷（PUT /api/v1/cert/upload）。

    2026-11-23 实测（用户验证）：
    - 本地 CA：暂存 ``POST /api/v1/upload`` 的 module 必须是 ``localcacert``，
      注册 funcType=``localCA``；用 ``localcert`` 暂存会报
      “本地CA证书密钥类型与上传CA证书类型不匹配”。
    - 受信任 CA：暂存 module=``cacert``，注册 funcType=``CAcert``。
    - CA 导入沿用 PEM 形态；本地 CA 需要私钥时由 key_name 单独暂存。
    """
    _validate_non_empty("cert_name", cert_name)
    if func_type not in CA_IMPORT_MODULES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "func_type must be localCA or CAcert.",
            {"field": "func_type", "value": func_type, "supported": list(CA_IMPORT_FUNC_TYPES)},
        )
    if upload_type == "http" and not url_name:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "upload_type=http requires url_name.",
            {"field": "url_name"},
        )
    return {
        "id": "0",
        "val": {
            "funcType": func_type,
            "certType": "pem",
            "certName": cert_name,
            "keyName": key_name,
            "uploadType": upload_type,
            "urlName": url_name,
            "keyType": key_type,
        },
    }


def execute_import_localca(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any],
    upload_file: str,
    upload_key_file: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """折叠驱动：按 CA 模式暂存证书（+可选私钥）→ 注册 → 反查数值 id。"""
    val = payload.get("val") or {}
    func_type = str(val.get("funcType") or "localCA")
    if func_type not in CA_IMPORT_MODULES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "func_type must be localCA or CAcert.",
            {"field": "funcType", "value": func_type},
        )
    module = CA_IMPORT_MODULES[func_type]
    upload_type = str(val.get("uploadType") or "local")
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    base = normalize_base_url(base_url)

    staged: list[dict[str, Any]] = []
    if upload_type == "local":
        cert_path = Path(upload_file)
        if not cert_path.is_file():
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "CA certificate file not found.",
                {"file": upload_file},
            )
        if str(val.get("certName")) != cert_path.name:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "certName must equal the staged CA certificate basename.",
                {"cert_name": str(val.get("certName")), "file_name": cert_path.name},
            )
        key_path = Path(upload_key_file) if upload_key_file else None
        if key_path is not None:
            if not key_path.is_file():
                raise RunnerError("RUNNER_VALIDATION_FAILED", "Key file not found.", {"key_file": upload_key_file})
            if str(val.get("keyName")) != key_path.name:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "keyName must equal the staged key basename.",
                    {"key_name": str(val.get("keyName")), "file_name": key_path.name},
                )
        for path in [cert_path] + ([key_path] if key_path else []):
            upload_headers = dict(headers)
            upload_headers.pop("Content-Type", None)
            status_code, response_payload, _text = request_multipart(
                f"{base}{UPLOAD_PATH}",
                fields={"module": module},
                files={"file": (path.name, path.read_bytes(), "application/octet-stream")},
                headers=upload_headers,
                timeout=timeout,
                verify_tls=verify_tls,
            )
            if status_code not in SUCCESS_STATUS:
                raise RunnerError(
                    "RUNNER_CONFIG_REJECTED",
                    "CA file staging did not return a success status.",
                    {
                        "step": "upload",
                        "module": module,
                        "file_name": path.name,
                        "status_code": status_code,
                        "err_code": response_payload.get("errCode"),
                        "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                    },
                )
            staged.append({"module": module, "file_name": path.name, "file_size": path.stat().st_size})

    status_code, response_payload, _text = request_json(
        "PUT",
        f"{base}{CERT_UPLOAD_PATH}",
        headers=headers,
        json_payload=payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "CA registration did not return a success status.",
            {
                "step": "register",
                "funcType": func_type,
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
            },
        )

    # 反查数值 id（注册接口不回 id；后续删除只认数值 id）。CAcert 端点无删除 op，
    # 反查同样尽力而为，不阻塞导入。
    ca_id = None
    registered_name = str(val.get("certName") or "")
    candidate_names = [registered_name]
    if registered_name:
        stem = Path(registered_name).stem
        candidate_names += [f"{stem}.crt", f"{stem}.pem"]
    resource = CA_RESOURCES[func_type]
    try:
        for cand in candidate_names:
            q_status, q_payload, _qt = request_json(
                "GET",
                f"{base}{resource}?{urlencode({'page': 1, 'size': 50, 'keywords': Path(cand).stem})}",
                headers=headers,
                json_payload=None,
                timeout=timeout,
                verify_tls=verify_tls,
            )
            if q_status in GET_SUCCESS_STATUS and isinstance(q_payload, dict):
                for item in q_payload.get("vals") or []:
                    if item.get("name") in (cand, registered_name) or (
                        Path(str(item.get("name") or "")).stem == Path(cand).stem
                    ):
                        ca_id = item.get("id")
                        registered_name = item.get("name") or registered_name
                        break
            if ca_id is not None:
                break
    except Exception:  # 反查失败不影响导入本身
        ca_id = None

    return {
        "op_id": "fw_import_localca",
        "status": "success",
        "status_code": status_code,
        "func_type": func_type,
        "staged": staged,
        "ca_name": val.get("certName"),
        "key_name": val.get("keyName"),
        "ca_id": ca_id,
        "registered_name": registered_name,
        "request": {
            "method": "PUT",
            "path": CERT_UPLOAD_PATH,
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "response": response_payload,
    }

CERT_DOWNLOAD_PATH = "/api/v1/cert/download"
TMPCERT_PREFIX = "tmpcert"
CERT_DOWNLOAD_FUNC_TYPES = ("localcert", "localCA", "CAcert", "certcrl")
CERT_DOWNLOAD_FILE_TYPES = ("cert", "key", "pfx", "crl")


def build_cert_download_payload(
    *,
    cert_name: str,
    func_type: str = "localcert",
    file_type: str = "pfx",
    pfx_passwd: str = "",
) -> dict[str, Any]:
    """构造证书/CA 导出触发载荷（PUT /api/v1/cert/download）。

    2026-11-21 实测（TGFW-V6R01C03SPC100B005）：
    - funcType 仅接受 localcert / localCA / CAcert / certcrl；
    - localcert + fileType=pfx 导出本地证书（含私钥，需 pfxPasswd）；
    - localCA + fileType=cert/key 分别导出本地 CA 的证书与私钥；
    - 响应为纯文本 `tmpcert/<file>`，需再用 /api/v1/downloadfile 取字节。
    """
    _validate_non_empty("cert_name", cert_name)
    if func_type not in CERT_DOWNLOAD_FUNC_TYPES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "func_type must be one of localcert/localCA/CAcert/certcrl.",
            {"field": "func_type", "value": func_type, "supported": list(CERT_DOWNLOAD_FUNC_TYPES)},
        )
    if file_type not in CERT_DOWNLOAD_FILE_TYPES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "file_type must be cert/key/pfx/crl.",
            {"field": "file_type", "value": file_type, "supported": list(CERT_DOWNLOAD_FILE_TYPES)},
        )
    return {
        "id": "0",
        "val": {
            "funcType": func_type,
            "certName": cert_name,
            "fileType": file_type,
            "pfxPasswd": pfx_passwd,
        },
    }


def execute_cert_download(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any],
    output_path: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """折叠驱动：触发导出（纯文本 tmpcert 路径）→ GET downloadfile 落盘。"""
    destination = _validate_output_path(output_path)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    base = normalize_base_url(base_url)
    status_code, content = request_bytes(
        "PUT", f"{base}{CERT_DOWNLOAD_PATH}", headers=headers, json_payload=payload,
        timeout=timeout, verify_tls=verify_tls,
    )
    text = content.decode("utf-8", "replace").strip()
    if status_code != 200 or not text.startswith(TMPCERT_PREFIX):
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Certificate download trigger did not return a temporary file path.",
            {"status_code": status_code, "body_excerpt": text[:300], "expected_prefix": TMPCERT_PREFIX},
        )
    result = _download_and_store(
        text, destination, base_url=base,
        headers=headers, timeout=timeout,
        verify_tls=verify_tls, auth_header=auth_header,
    )
    result["op_id"] = "fw_download_cert"
    result["status"] = "success"
    result["tmpcert_path"] = text
    result["cert_name"] = (payload.get("val") or {}).get("certName")
    result["func_type"] = (payload.get("val") or {}).get("funcType")
    result["file_type"] = (payload.get("val") or {}).get("fileType")
    return result


def execute_cert(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    page: int,
    size: int,
    keywords: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    method, path = _method_path(op_id)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    status_code, response_payload, _text = request_json(
        method,
        _request_url(base_url, op_id, page=page, size=size, keywords=keywords, payload=payload),
        headers=headers,
        json_payload=None if op_id in NO_BODY_OPS else payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    success_status = GET_SUCCESS_STATUS if method == "GET" else SUCCESS_STATUS
    if status_code not in success_status:
        raise_if_device_session_rejected(status_code, response_payload)
        # 目标资源不存在 == 目标状态已达成（幂等删除契约，权威门见 errors.py 登记表）
        raise_if_resource_not_found(status_code, response_payload, op_id=op_id)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID" if method == "GET" else "RUNNER_CONFIG_REJECTED",
            "Certificate device request did not return a success status.",
            {
                "op_id": op_id,
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "response_keys": sorted(response_payload.keys()),
            },
        )
    result: dict[str, Any] = {
        "op_id": op_id,
        "status": "success",
        "status_code": status_code,
        "request": {
            "method": method,
            "path": path,
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "response": response_payload,
    }
    # 2026-11-20（证书导入 TE 化）：verify 结果拍平 count/vals/cert_id/cert_name，
    # 用例可写 success_condition: count >= 1，并用 ${STEP-N.cert_id} 逆删。
    if op_id in GET_OPS and isinstance(response_payload, dict):
        result["count"] = response_payload.get("count")
        vals = response_payload.get("vals")
        result["vals"] = vals if isinstance(vals, list) else []
        first = result["vals"][0] if result["vals"] and isinstance(result["vals"][0], dict) else {}
        result["cert_id"] = first.get("id")
        result["cert_name"] = first.get("name")
    return result


def _request_url(
    base_url: str,
    op_id: str,
    *,
    page: int,
    size: int,
    keywords: str,
    payload: dict[str, Any] | None,
) -> str:
    _method, path = _method_path(op_id)
    url = f"{normalize_base_url(base_url)}{path}"
    if op_id in PAGINATED_OPS:
        _validate_pagination(page, size)
        query: dict[str, Any] = {"page": page, "size": size}
        if keywords:
            query["keywords"] = keywords
        url = f"{url}?{urlencode(query, doseq=True)}"
    elif op_id in DELETE_OPS:
        entry_id = str((payload or {}).get("id") or "")
        _validate_non_empty("id", entry_id)
        url = f"{url}?{urlencode({'id': entry_id})}"
    return url


def _method_path(op_id: str) -> tuple[str, str]:
    try:
        return CERT_ENDPOINTS[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this certificate operation.",
            {"op_id": op_id},
        ) from exc


def _validate_subject(subject: dict[str, Any] | None) -> dict[str, str]:
    if subject is None:
        return {field: "" for field in SUBJECT_FIELDS}
    if not isinstance(subject, dict):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "subject must be an object with country/state/location/organization/organUnit fields.",
            {"field": "subject"},
        )
    return {field: str(subject.get(field, "")) for field in SUBJECT_FIELDS}


def _validate_key_type(key_type: str) -> str:
    if not isinstance(key_type, str) or key_type not in KEY_TYPES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "key_type must be one of RSA or SM2.",
            {"field": "key_type", "value": key_type},
        )
    return key_type


def _validate_pagination(page: int, size: int) -> None:
    _validate_positive_int("page", page)
    _validate_positive_int("size", size)


def _validate_non_empty(field: str, value: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Certificate field is required and must be non-empty.",
            {"field": field},
        )


def _validate_positive_int(field: str, value: int | str) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Certificate field must be a positive integer.",
            {"field": field},
        ) from exc
    if parsed < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Certificate field must be a positive integer.",
            {"field": field, "value": value},
        )
    return parsed
