"""NGFW black/white/domain list runner.

Covers the list APIs verified on 10.113.55.122:

- GET/POST/PUT/DELETE /api/v1/blacklist
- GET/POST/PUT/DELETE /api/v1/whitelist
- GET/POST/PUT/DELETE /api/v1/domainBlackList
- GET/PUT /api/v1/domainBlackListGlobal
- POST /api/v1/batchblist
- POST/DELETE /api/v1/domainBlackListBatchAPI
- POST /api/v1/batch（通用批量代理：白名单批量删除）
- GET /api/v1/monitor/blistrecord
- GET /api/v1/monitor/domainBlackListRecord
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, quote

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

SUCCESS_STATUS = {200, 201, 202}
GET_SUCCESS_STATUS = {200}
LIST_TYPES = {"black", "white", "domain"}
FAMILIES = {"ipv4", "ipv6", "mac", "domain", "all"}
VIEWS = {"config", "record", "global"}
MODES = {"at_least", "exact", "zero", "delta"}
CONFIG_PATHS = {
    "black": "/api/v1/blacklist",
    "white": "/api/v1/whitelist",
    "domain": "/api/v1/domainBlackList",
}
# 2026-11-05 用户提供：白名单批量删除走通用批量代理 /api/v1/batch；
# DNS 黑名单“全部删除”走 domainBlackListBatchAPI（DELETE，无 body）；
BATCH_PROXY_PATH = "/api/v1/batch"
DOMAIN_CLEAR_PATH = "/api/v1/domainBlackListBatchAPI"
# 单次批量请求的条目上限（2026-11-05 实机验证：白名单 1000 条会导致设备无响应并部分写入）。
# 白名单上限 100、黑名单上限 500（用户确认）；DNS 未单独验证，保守取 500。
BATCH_LIMITS = {"white": 100, "black": 500, "domain": 500}
RECORD_PATHS = {
    "ipv4": "/api/v1/monitor/blistrecord",
    "ipv6": "/api/v1/monitor/blistrecord",
    "mac": "/api/v1/monitor/blistrecord",
    "domain": "/api/v1/monitor/domainBlackListRecord",
}
# 2026-11-05 用户提供：黑名单/白名单命中日志同一个接口，用响应字段 type 区分；
# 实测 type=0 白名单、type=1 黑名单（2026-11-04 15:25 白名单实验 → 15:27 type=0 日志）。
LOG_PATHS = {
    "black": "/api/v1/monitor/wblistlog",
    "white": "/api/v1/monitor/wblistlog",
    "domain": "/api/v1/monitor/domainBlackListLog",
}
LOG_TYPES = {"black": 1, "white": 0}


def load_json_payload(*, payload_file: str | None, payload_json: str | None) -> dict[str, Any] | None:
    if payload_file and payload_json:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "--payload-file and --payload-json cannot be used together.", {})
    if not payload_file and not payload_json:
        return None
    try:
        raw = Path(payload_file).read_text(encoding="utf-8") if payload_file else str(payload_json)
        payload = json.loads(raw)
    except OSError as exc:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "Blacklist payload file cannot be read.",
                          {"path": payload_file, "reason": exc.__class__.__name__}) from exc
    except json.JSONDecodeError as exc:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "Blacklist payload must be valid JSON.",
                          {"reason": exc.msg}) from exc
    if not isinstance(payload, dict):
        raise RunnerError("RUNNER_VALIDATION_FAILED", "Blacklist payload JSON root must be an object.", {})
    return payload


def _list_type(params: dict[str, Any]) -> str:
    value = str(params.get("list_type") or "black").lower()
    if value not in LIST_TYPES:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "list_type must be black, white, or domain.",
                          {"field": "list_type", "value": value})
    return value


def _family(params: dict[str, Any], *, default: str = "all") -> str:
    value = str(params.get("family") or default).lower()
    if value not in FAMILIES:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "family must be ipv4, ipv6, mac, domain, or all.",
                          {"field": "family", "value": value})
    return value


def _is_ip6(value: Any) -> bool:
    return str(value).lower() in {"1", "true", "yes"}


def _build_family_params(family: str) -> dict[str, str]:
    if family == "ipv4":
        return {"is_ip6": "false"}
    if family == "ipv6":
        return {"is_ip6": "true"}
    if family == "mac":
        return {"is_mac": "true"}
    return {}


def _val_for_list(params: dict[str, Any], list_type: str) -> dict[str, Any]:
    val: dict[str, Any] = {}
    family = _family(params)
    if list_type == "domain":
        val["domain_name"] = params.get("domain_name", "")
        val["action"] = int(params.get("domain_action", 2))
        val["des"] = params.get("des", params.get("desc", ""))
        val["lifespan"] = int(params.get("lifespan", 0))
        val["id"] = int(params.get("entry_id", 0) or 0)
        val["enable"] = bool(params.get("enable", True))
        if params.get("lifestart") is not None:
            val["lifestart"] = params["lifestart"]
        return {k: v for k, v in val.items() if v is not None}
    if list_type == "white":
        if not params.get("name"):
            raise RunnerError("RUNNER_VALIDATION_FAILED", "whitelist operations require name.", {"field": "name"})
        val.update({
            "enable": bool(params.get("enable", True)),
            "name": params.get("name", ""),
            "desc": params.get("desc", params.get("des", "")),
            "s_addrs": list(params.get("s_addrs") or ([params["src_addr"]] if params.get("src_addr") else [])),
            "d_addrs": list(params.get("d_addrs") or ([params["dst_addr"]] if params.get("dst_addr") else [])),
            "is_ip6": family == "ipv6",
            "is_choose_service": bool(params.get("is_choose_service", False)),
        })
        if params.get("proto") is not None:
            val["proto"] = int(params["proto"])
        if params.get("port") is not None:
            val["port"] = params["port"]
        return val
    val.update({
        "enable": bool(params.get("enable", True)),
        "lifespan": int(params.get("lifespan", 0)),
        "is_ip6": family == "ipv6",
        "s_is_domain": bool(params.get("s_is_domain", False)),
        "d_is_domain": bool(params.get("d_is_domain", False)),
        "s_addr": params.get("src_addr", ""),
        "d_addr": params.get("dst_addr", ""),
        "is_choose_service": bool(params.get("is_choose_service", False)),
        "s_is_mac": family == "mac" or bool(params.get("s_is_mac", False)),
        "d_is_mac": family == "mac" or bool(params.get("d_is_mac", False)),
        "config_source": int(params.get("config_source", 0)),
    })
    if params.get("desc", params.get("des")) is not None:
        val["desc"] = params.get("desc", params.get("des", ""))
    if params.get("proto") is not None:
        val["proto"] = int(params["proto"])
    if params.get("port") is not None:
        val["port"] = params["port"]
    if params.get("vrf_id") is not None:
        val["vrf_id"] = int(params["vrf_id"])
    if params.get("onlyproto") is not None:
        val["onlyproto"] = bool(params["onlyproto"])
    return val


def _clear_names(params: dict[str, Any]) -> list[str]:
    """clear 动作的目标条目名（白名单按 name 删除）。"""
    names = params.get("names")
    if isinstance(names, str):
        names = [names]
    if names:
        return [str(item) for item in names if item]
    name = params.get("name") or params.get("entry_id")
    return [str(name)] if name else []


def build_whitelist_batch_delete_body(names: list[str]) -> dict[str, Any]:
    """构造 /api/v1/batch 白名单批量删除载荷（2026-11-05 用户样例）。

    样例形态：每条一个 batch 元素，body.id 是名称数组。
    """
    return {
        "batch": [
            {"method": "DELETE", "resource": "/api/v1/whitelist", "body": {"id": [name]}}
            for name in names
        ]
    }


def build_clear_request(params: dict[str, Any]) -> tuple[str, str, dict[str, Any] | None, dict[str, str]]:
    """清空/全部删除请求。

    - domain：DELETE /api/v1/domainBlackListBatchAPI（无 body，删除全部 DNS 黑名单）
    - white：POST /api/v1/batch（按名称批量删除；未指定 names 时由执行层先查询全部）
    - black：POST /api/v1/batch（按 ID 批处理删除；**不用** DELETE /api/v1/batchblist
      全部删除 —— 2026-11-05 实测该动作会破坏设备配置库，后续导入报 eConfigWrite）
    """
    list_type = _list_type(params)
    if list_type == "black":
        return "POST", BATCH_PROXY_PATH, None, {}
    if list_type == "domain":
        return "DELETE", DOMAIN_CLEAR_PATH, None, {}
    names = _clear_names(params)
    body = build_whitelist_batch_delete_body(names) if names else None
    return "POST", BATCH_PROXY_PATH, body, {}


def build_config_request(params: dict[str, Any]) -> tuple[str, str, dict[str, Any] | None, dict[str, str]]:
    action = str(params.get("action") or "create").lower()
    list_type = _list_type(params)
    family = _family(params)
    if action == "clear":
        return build_clear_request(params)
    if action == "global":
        if list_type != "domain":
            raise RunnerError("RUNNER_VALIDATION_FAILED", "action=global is only valid for list_type=domain.", {})
        path = "/api/v1/domainBlackListGlobal"
        return "PUT", path, {"id": {}, "val": {"enable": bool(params.get("enable", True))}}, {}
    if action not in {"create", "update", "delete", "enable", "disable"}:
        raise RunnerError("RUNNER_VALIDATION_FAILED",
                          "action must be create, update, delete, enable, disable, clear, or global.",
                          {"field": "action", "value": action})
    path = CONFIG_PATHS[list_type]
    if action == "delete":
        if list_type == "white":
            name = params.get("name") or params.get("entry_id")
            if not name:
                raise RunnerError("RUNNER_VALIDATION_FAILED", "white delete requires name/entry_id.",
                                  {"field": "name"})
            return "DELETE", path, None, {"id": str(name), "is_ip6": "true" if family == "ipv6" else "false"}
        entry_id = params.get("entry_id")
        if entry_id is None:
            raise RunnerError("RUNNER_VALIDATION_FAILED", "delete requires entry_id.", {"field": "entry_id"})
        return "DELETE", path, None, {"id": str(entry_id)}
    if action in {"enable", "disable"}:
        params = dict(params)
        params["enable"] = action == "enable"
        action = "update"
    val = _val_for_list(params, list_type)
    if not val:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "config payload is empty.", {})
    if action == "create":
        body = {"id": 1 if list_type != "domain" else 0, "val": val}
        return "POST", path, body, {}
    entry_id = params.get("entry_id")
    if entry_id is None and list_type == "white":
        # 白名单以 name 为主键（DELETE 也按 name 下发，见上面 delete 分支）。
        # 2026-11-06 真机：update/enable/disable 只给 name 时 id 传 None，
        # 设备返回 400 eRequestBody；用 name 作为 id 才能定位到条目。
        entry_id = params.get("name")
    if entry_id is None and list_type != "white":
        raise RunnerError("RUNNER_VALIDATION_FAILED", "update requires entry_id.", {"field": "entry_id"})
    body = {"id": int(entry_id) if str(entry_id).isdigit() else entry_id, "val": val}
    return "PUT", path, body, {}


def build_batch_request(params: dict[str, Any]) -> tuple[str, str, dict[str, Any] | None, dict[str, str]]:
    list_type = _list_type(params)
    ranges = list(params.get("ranges") or [])
    if not ranges:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "batch requires non-empty ranges.", {"field": "ranges"})
    limit = BATCH_LIMITS.get(list_type)
    if limit is not None and len(ranges) > limit:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{list_type} batch supports at most {limit} entries per request; split into batches.",
            {"field": "ranges", "limit": limit, "actual": len(ranges)},
        )
    if list_type == "white":
        # 2026-11-05：白名单批量新增走通用批量代理 POST /api/v1/batch
        # （与批量删除同一通道，method/resource/body 各自独立）。
        is_ip6 = _family(params) == "ipv6"
        prefix = str(params.get("name_prefix") or "WL")
        batch = []
        for index, item in enumerate(ranges, 1):
            if isinstance(item, dict):
                name = str(item.get("name") or f"{prefix}-{index}")
                s_addrs = list(item.get("s_addrs") or ([item["src_addr"]] if item.get("src_addr") else []))
                d_addrs = list(item.get("d_addrs") or ([item["dst_addr"]] if item.get("dst_addr") else []))
                desc = item.get("desc", params.get("desc", params.get("des", "")))
            else:
                name = f"{prefix}-{index}"
                s_addrs = [str(item)]
                d_addrs = []
                desc = params.get("desc", params.get("des", ""))
            batch.append({
                "method": "POST",
                "resource": "/api/v1/whitelist",
                "body": {"id": 1, "val": {
                    "enable": True, "name": name, "desc": desc,
                    "s_addrs": s_addrs, "d_addrs": d_addrs,
                    "is_ip6": is_ip6, "is_choose_service": False,
                }},
            })
        return "POST", BATCH_PROXY_PATH, {"batch": batch}, {}
    if list_type == "domain":
        values = []
        for item in ranges:
            if isinstance(item, str):
                values.append({"domain_name": item, "des": ""})
            else:
                values.append({"domain_name": item.get("domain_name") or item.get("url"), "des": item.get("des", "")})
        body = {"val": {"id": 1, "val": {"ranges": values, "action": int(params.get("domain_action", 2)),
                                         "lifespan": int(params.get("lifespan", 0)),
                                         "des": params.get("des", params.get("desc", ""))}}}
        return "POST", "/api/v1/domainBlackListBatchAPI", body, {}
    operation = params.get("operation") or ("IPv6" if _family(params) == "ipv6" else "IPv4")
    values = []
    for item in ranges:
        if isinstance(item, str):
            values.append({"url": item, "desc": ""})
        else:
            values.append({"url": item.get("url") or item.get("addr"), "desc": item.get("desc", "")})
    body = {"id": 1, "val": {"ranges": values, "operation": operation,
                             "desc": params.get("des", params.get("desc", ""))}}
    return "POST", "/api/v1/batchblist", body, {}


def _query_url(params: dict[str, Any]) -> tuple[str, dict[str, str]]:
    list_type = _list_type(params)
    view = str(params.get("view") or "config").lower()
    if view not in VIEWS:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "view must be config, record, or global.",
                          {"field": "view"})
    family = _family(params)
    query: dict[str, str] = {"page": str(int(params.get("page", 1))), "size": str(int(params.get("size", 100)))}
    if view == "global":
        if list_type != "domain":
            raise RunnerError("RUNNER_VALIDATION_FAILED",
                              "global view is only valid for list_type=domain.",
                              {"field": "view", "list_type": list_type})
        return "/api/v1/domainBlackListGlobal", {}
    if view == "config":
        path = CONFIG_PATHS[list_type]
        if list_type != "domain":
            query.update(_build_family_params(family))
        return path, query
    if list_type == "white":
        raise RunnerError("RUNNER_UNSUPPORTED_OP", "whitelist has no record view.", {})
    record_family = family if family != "all" else "ipv4"
    path = RECORD_PATHS.get(record_family)
    if not path:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "unsupported record family.", {"family": family})
    if record_family != "domain":
        query.update(_build_family_params(record_family))
    return path, query


def _entries_from_response(payload: dict[str, Any], list_type: str) -> tuple[int, list[dict[str, Any]]]:
    vals = payload.get("vals")
    if vals is None:
        vals = payload.get("data")
    if not isinstance(vals, list):
        vals = []
    count = payload.get("count", len(vals))
    entries = []
    for item in vals:
        if not isinstance(item, dict):
            continue
        entry = dict(item)
        entry.setdefault("_list_type", list_type)
        entries.append(entry)
    return int(count or 0), entries


def _query_all(*, base_url: str, session_file: Path, auth_header: str, params: dict[str, Any],
               verify_tls: bool, timeout: float) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    path, query = _query_url(params)
    list_type = _list_type(params)
    family = _family(params)
    fetch_all = bool(params.get("fetch_all", True))
    pages: list[dict[str, Any]] = []
    all_entries: list[dict[str, Any]] = []
    total = 0
    max_pages = int(params.get("max_pages", 100))
    for page_no in range(1, max_pages + 1):
        q = dict(query)
        q["page"] = str(page_no)
        url = f"{normalize_base_url(base_url)}{path}?{urlencode(q)}"
        headers = {"Accept": "application/json"}
        if auth_header == "Authorization":
            headers["Authorization"] = f"Bearer {_session_value(session_file, base_url)}"
        else:
            headers[auth_header] = _session_value(session_file, base_url)
        status, payload, _text = request_json("GET", url, headers=headers, timeout=timeout, verify_tls=verify_tls)
        if status not in GET_SUCCESS_STATUS:
            raise_if_device_session_rejected(status, payload)
            raise RunnerError("RUNNER_RESPONSE_INVALID", "Blacklist query failed.",
                              {"status_code": status, "path": path,
                               "err_code": payload.get("errCode") or payload.get("error", {}).get("code")})
        count, entries = _entries_from_response(payload, list_type)
        total = count
        pages.append(payload)
        all_entries.extend(entries)
        if not fetch_all or len(all_entries) >= total or not entries:
            break
        size = int(q.get("size", 100))
        if size <= 0:
            break
    if family in {"all", "domain"} and str(params.get("view") or "config") == "record":
        # Record API defaults to IPv4; query each family explicitly and merge.
        if list_type != "domain":
            merged: list[dict[str, Any]] = []
            seen = set()
            for fam in ("ipv4", "ipv6", "mac"):
                p = dict(params)
                p["family"] = fam
                p["view"] = "record"
                p["fetch_all"] = True
                c, rows, _pages = _query_all(base_url=base_url, session_file=session_file,
                                             auth_header=auth_header, params=p,
                                             verify_tls=verify_tls, timeout=timeout)
                for row in rows:
                    key = json.dumps(row, ensure_ascii=False, sort_keys=True)
                    if key not in seen:
                        seen.add(key)
                        merged.append(row)
            return len(merged), merged, pages
    return total, all_entries, pages


def _session_value(session_file: Path, base_url: str) -> str:
    payload = read_session_file(session_file, expect_base_url=normalize_base_url(base_url))
    return str(payload["session_value"])


def _matches(entry: dict[str, Any], params: dict[str, Any]) -> bool:
    def text(*keys: str) -> str:
        for key in keys:
            value = entry.get(key)
            if value is not None:
                if isinstance(value, list):
                    return ",".join(str(x) for x in value)
                return str(value)
        return ""
    if params.get("entry_id") is not None and str(entry.get("id") or entry.get("ID")) != str(params["entry_id"]):
        return False
    if params.get("entry_name") and str(entry.get("name", "")) != str(params["entry_name"]):
        return False
    src = params.get("src_addr")
    if src and src not in text("s_addr", "s_addrs"):
        return False
    dst = params.get("dst_addr")
    if dst and dst not in text("d_addr", "d_addrs"):
        return False
    domain = params.get("domain_name")
    if domain and str(entry.get("domain_name", "")) != str(domain):
        return False
    proto = params.get("proto")
    if proto is not None:
        raw_proto = entry.get("proto", entry.get("Eproto"))
        if raw_proto is not None and str(raw_proto) != str(proto):
            return False
    desc = params.get("desc")
    if desc and str(entry.get("desc", entry.get("des", ""))) != str(desc):
        return False
    if params.get("enable") is not None and bool(entry.get("enable")) != bool(params["enable"]):
        return False
    if params.get("record_uuid") and str(entry.get("UUID", "")) != str(params["record_uuid"]):
        return False
    if params.get("record_id") is not None and str(entry.get("ID")) != str(params["record_id"]):
        return False
    return True


LIST_CSV_MODULES = {
    "black": ("blackRule", ["black", "IPv4"]),
    "white": ("whiteRule", ["white", "IPv4"]),
}
LIST_EXPORT_DOWNLOAD_PATH = "/api/v1/downloadfilehandle"
LIST_EXPORT_FILE_PATH = "/api/v1/downloadfile"
LIST_UPLOAD_PATH = "/api/v1/uploadfile"
LIST_UPLOAD_HANDLE_PATH = "/api/v1/uploadfilehandle"


def execute_list_export(*, op_id: str, base_url: str, session_file: Path, auth_header: str,
                        params: dict[str, Any], verify_tls: bool, timeout: float) -> dict[str, Any]:
    """导出黑/白名单 CSV。

    流程：POST downloadfilehandle -> 轮询 -> GET downloadfile -> 写本地文件。
    设备侧较慢，默认轮询上限 120s（由 poll_timeout_ms 控制）。
    """
    from atomic_ops.runner.config_transfer import validate_output_path
    from atomic_ops.runner.polling import poll_until
    from atomic_ops.runner.http import request_bytes

    list_type = _list_type(params)
    if list_type not in LIST_CSV_MODULES:
        raise RunnerError("RUNNER_UNSUPPORTED_OP",
                          "CSV export supports black/white lists only.",
                          {"list_type": list_type})
    moduletype, data_id = LIST_CSV_MODULES[list_type]
    output_path = validate_output_path(str(params.get("output_path") or ""))
    authored = _auth_headers(session_file, auth_header, base_url)
    root = normalize_base_url(base_url)

    payload = {"val": {"dataId": data_id, "moduletype": moduletype, "filetype": "csv"}}
    status, response, _text = request_json("POST", f"{root}{LIST_EXPORT_DOWNLOAD_PATH}",
                                           headers={**authored, "Content-Type": "application/json"},
                                           json_payload=payload, timeout=timeout, verify_tls=verify_tls)
    if status not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status, response)
        raise RunnerError("RUNNER_CONFIG_REJECTED", "List export task was rejected.",
                          {"status_code": status, "list_type": list_type})
    task_id = _first_val(response, "downloadtaskid")
    poll_url = f"{root}{LIST_EXPORT_DOWNLOAD_PATH}?id={task_id}"

    def _poll() -> dict[str, Any]:
        st, body, _t = request_json("GET", poll_url, headers=authored,
                                    timeout=timeout, verify_tls=verify_tls)
        if st not in GET_SUCCESS_STATUS:
            raise RunnerError("RUNNER_RESPONSE_INVALID", "List export poll failed.",
                              {"status_code": st, "task_id": task_id})
        return body

    final = poll_until(_poll, timeout_ms=int(params.get("poll_timeout_ms", 5000)),
                       interval_ms=int(params.get("poll_interval_ms", 2000)),
                       is_done=lambda body: bool(_first_val(body, "filename", required=False)))
    filename = _first_val(final, "filename")
    download_url = f"{root}{LIST_EXPORT_FILE_PATH}?id={quote(filename, safe='')}"
    dl_status, content = request_bytes("GET", download_url, headers=authored,
                                       timeout=timeout, verify_tls=verify_tls)
    if dl_status != 200:
        raise RunnerError("RUNNER_RESPONSE_INVALID", "List export download failed.",
                          {"status_code": dl_status, "filename": filename})
    output_path.write_bytes(content)
    return {"op_id": op_id, "status": "success", "list_type": list_type,
            "moduletype": moduletype, "file_ref": str(output_path),
            "file_size": len(content), "download_task_id": task_id,
            "request": {"method": "POST", "path": LIST_EXPORT_DOWNLOAD_PATH},
            "response": {"filename": filename}}


def execute_list_import(*, op_id: str, base_url: str, session_file: Path, auth_header: str,
                        params: dict[str, Any], verify_tls: bool, timeout: float) -> dict[str, Any]:
    """导入黑/白名单 CSV。

    流程（2026-11-05 实机验证）：
      1. POST uploadfile（multipart：filename/file_name/chunkornot/filetype）
      2. POST uploadfilehandle -> uploadtaskid
      3. GET uploadfilehandle?id=<tid> 轮询 -> msg=success / batchResult
    设备侧较慢，默认轮询上限 120s。
    """
    from atomic_ops.runner.config_transfer import validate_input_path
    from atomic_ops.runner.polling import poll_until
    from atomic_ops.runner.http import request_multipart

    list_type = _list_type(params)
    if list_type not in LIST_CSV_MODULES:
        raise RunnerError("RUNNER_UNSUPPORTED_OP",
                          "CSV import supports black/white lists only.",
                          {"list_type": list_type})
    moduletype, _data_id = LIST_CSV_MODULES[list_type]
    input_path = validate_input_path(str(params.get("input_path") or ""))
    authored = _auth_headers(session_file, auth_header, base_url)
    root = normalize_base_url(base_url)
    content = input_path.read_bytes()

    status, response, _text = request_multipart(
        f"{root}{LIST_UPLOAD_PATH}",
        fields={"file_name": input_path.name, "chunkornot": "no", "filetype": "csv"},
        files={"filename": (input_path.name, content, "text/csv")},
        headers=authored, timeout=timeout, verify_tls=verify_tls)
    if status not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status, response)
        raise RunnerError("RUNNER_CONFIG_REJECTED", "List import upload was rejected.",
                          {"status_code": status, "list_type": list_type})

    handle_payload = {"val": {"chunkornot": False, "moduletype": moduletype,
                              "filetype": "csv", "operationtype": "import"}}
    status, response, _text = request_json(
        "POST", f"{root}{LIST_UPLOAD_HANDLE_PATH}",
        headers={**authored, "Content-Type": "application/json"},
        json_payload=handle_payload, timeout=timeout, verify_tls=verify_tls)
    if status not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status, response)
        raise RunnerError("RUNNER_CONFIG_REJECTED", "List import handle was rejected.",
                          {"status_code": status, "list_type": list_type})
    task_id = _first_val(response, "uploadtaskid")
    poll_url = f"{root}{LIST_UPLOAD_HANDLE_PATH}?id={task_id}"

    def _poll() -> dict[str, Any]:
        st, body, _t = request_json("GET", poll_url, headers=authored,
                                    timeout=timeout, verify_tls=verify_tls)
        if st not in GET_SUCCESS_STATUS:
            # 设备在任务失败时返回 400 + errCode/errMsg（如 eConfigWrite）。
            if isinstance(body, dict) and (body.get("errCode") or body.get("err_msg")):
                raise RunnerError("RUNNER_CONFIG_REJECTED", "List import failed on device.",
                                  {"status_code": st, "task_id": task_id,
                                   "err_code": body.get("errCode"),
                                   "err_msg": body.get("errMsg") or body.get("message")})
            raise RunnerError("RUNNER_RESPONSE_INVALID", "List import poll failed.",
                              {"status_code": st, "task_id": task_id})
        return body

    final = poll_until(_poll, timeout_ms=int(params.get("poll_timeout_ms", 5000)),
                       interval_ms=int(params.get("poll_interval_ms", 2000)),
                       is_done=lambda body: "batchResult" in body or body.get("msg") == "success")
    failures = final.get("batchResult") or []
    if failures:
        first = failures[0] if isinstance(failures[0], dict) else {}
        raise RunnerError("RUNNER_CONFIG_REJECTED", "List CSV import reported row errors.",
                          {"list_type": list_type, "failed_rows": len(failures),
                           "err_code": first.get("errCode"), "err_msg": first.get("errMsg"),
                           "err_line": first.get("errLine"), "failures": failures[:20]})
    return {"op_id": op_id, "status": "success", "list_type": list_type,
            "moduletype": moduletype, "input_file": str(input_path),
            "file_size": len(content), "upload_task_id": task_id,
            "request": {"method": "POST", "path": LIST_UPLOAD_PATH},
            "response": final}


def _auth_headers(session_file: Path, auth_header: str, base_url: str) -> dict[str, str]:
    value = _session_value(session_file, base_url)
    return {"Accept": "application/json",
            auth_header: f"Bearer {value}" if auth_header == "Authorization" else value}


def _first_val(response: dict[str, Any], key: str, *, required: bool = True) -> Any:
    vals = response.get("vals")
    if isinstance(vals, list) and vals and isinstance(vals[0], dict):
        value = vals[0].get(key)
        if value not in (None, ""):
            return value
    if required:
        raise RunnerError("RUNNER_RESPONSE_INVALID", f"Response did not include {key}.",
                          {"response_keys": sorted(response.keys())})
    return None


def execute_config(*, op_id: str, base_url: str, session_file: Path, auth_header: str,
                   params: dict[str, Any], verify_tls: bool, timeout: float) -> dict[str, Any]:
    if str(params.get("action") or "").lower() == "clear":
        return execute_clear(op_id=op_id, base_url=base_url, session_file=session_file,
                             auth_header=auth_header, params=params,
                             verify_tls=verify_tls, timeout=timeout)
    method, path, body, query = build_config_request(params)
    url = f"{normalize_base_url(base_url)}{path}"
    if query:
        url += "?" + urlencode(query)
    headers = {"Content-Type": "application/json", auth_header: (
        f"Bearer {_session_value(session_file, base_url)}" if auth_header == "Authorization"
        else _session_value(session_file, base_url))}
    status, payload, _text = request_json(method, url, headers=headers, json_payload=body,
                                          timeout=timeout, verify_tls=verify_tls)
    if status not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status, payload)
        raise RunnerError("RUNNER_CONFIG_REJECTED", "Blacklist configuration was rejected.",
                          {"status_code": status, "path": path,
                           "err_code": payload.get("errCode") or payload.get("error", {}).get("code")})
    entry_id = ((payload.get("val") or {}).get("id") if isinstance(payload.get("val"), dict) else None)
    if entry_id is None:
        entry_id = ((payload.get("data") or {}).get("id") if isinstance(payload.get("data"), dict) else None)
    return {"op_id": op_id, "status": "success", "status_code": status,
            # entry_id / entry_name 同时放顶层与 data 内：
            #   - 顶层供 op_mapper.resolve_id（atom rollback_strategy.id_source=response,
            #     id_field=entry_id）解析 ${STEP-N.id}；它只读 envelope.data.<id_field>，
            #     嵌套在 data.data 下取不到 -> 用例后续步引用报"未解析"。
            #   - data 内保留给既有消费方与人工排查。
            "entry_id": entry_id, "entry_name": params.get("name"),
            "request": {"method": method, "path": path, "query": query},
            "data": {"entry_id": entry_id, "entry_name": params.get("name"),
                     "response": payload}}


def _collect_whitelist_names(*, base_url: str, session_file: Path, auth_header: str,
                             verify_tls: bool, timeout: float) -> list[str]:
    """清空白名单前查询全部条目名（IPv4 + IPv6 分开查，去重）。"""
    names: list[str] = []
    for family in ("ipv4", "ipv6"):
        _, entries, _ = _query_all(
            base_url=base_url, session_file=session_file, auth_header=auth_header,
            params={"list_type": "white", "view": "config", "family": family, "fetch_all": True},
            verify_tls=verify_tls, timeout=timeout,
        )
        for entry in entries:
            name = entry.get("name")
            if name and str(name) not in names:
                names.append(str(name))
    return names


def _collect_black_ids(*, base_url: str, session_file: Path, auth_header: str,
                       verify_tls: bool, timeout: float) -> list[Any]:
    """清空黑名单前查询全部条目 ID（IPv4/IPv6/MAC 分别查询后合并）。"""
    ids: list[Any] = []
    for family in ("ipv4", "ipv6", "mac"):
        _, entries, _ = _query_all(
            base_url=base_url, session_file=session_file, auth_header=auth_header,
            params={"list_type": "black", "view": "config", "family": family, "fetch_all": True},
            verify_tls=verify_tls, timeout=timeout,
        )
        for entry in entries:
            value = entry.get("id", entry.get("ID"))
            if value is not None and value not in ids:
                ids.append(value)
    return ids


def execute_clear(*, op_id: str, base_url: str, session_file: Path, auth_header: str,
                  params: dict[str, Any], verify_tls: bool, timeout: float) -> dict[str, Any]:
    list_type = _list_type(params)
    method, path, body, query = build_clear_request(params)
    url = f"{normalize_base_url(base_url)}{path}"
    if query:
        url += "?" + urlencode(query)
    headers = {"Content-Type": "application/json", auth_header: (
        f"Bearer {_session_value(session_file, base_url)}" if auth_header == "Authorization"
        else _session_value(session_file, base_url))}

    if list_type == "white":
        names = _clear_names(params) or _collect_whitelist_names(
            base_url=base_url, session_file=session_file, auth_header=auth_header,
            verify_tls=verify_tls, timeout=timeout)
        if not names:
            return {"op_id": op_id, "status": "success",
                    "request": {"method": method, "path": path, "payload": None},
                    "data": {"list_type": list_type, "cleared": 0, "entries": []}}
        chunk_size = BATCH_LIMITS["white"]
        cleared: list[str] = []
        last_payload: dict[str, Any] = {}
        for index in range(0, len(names), chunk_size):
            chunk = names[index:index + chunk_size]
            status, payload, _text = request_json(
                method, url, headers=headers,
                json_payload=build_whitelist_batch_delete_body(chunk),
                timeout=timeout, verify_tls=verify_tls)
            if status not in SUCCESS_STATUS:
                raise_if_device_session_rejected(status, payload)
                raise RunnerError("RUNNER_CONFIG_REJECTED", "Whitelist batch delete was rejected.",
                                  {"status_code": status, "path": path, "chunk": len(chunk),
                                   "err_code": payload.get("errCode") or payload.get("error", {}).get("code")})
            cleared.extend(chunk)
            last_payload = payload
        return {"op_id": op_id, "status": "success",
                "request": {"method": method, "path": path,
                            "batches": (len(names) + chunk_size - 1) // chunk_size},
                "data": {"list_type": list_type, "cleared": cleared, "response": last_payload}}

    if list_type == "black":
        # 2026-11-05：全部删除（DELETE /api/v1/batchblist）会破坏设备配置库，
        # 后续导入报 eConfigWrite。改为先查全部 ID，再走 /api/v1/batch 批处理删除。
        ids = _collect_black_ids(base_url=base_url, session_file=session_file,
                                 auth_header=auth_header,
                                 verify_tls=verify_tls, timeout=timeout)
        if not ids:
            return {"op_id": op_id, "status": "success",
                    "request": {"method": method, "path": path, "payload": None},
                    "data": {"list_type": list_type, "cleared": 0, "entries": []}}
        chunk_size = BATCH_LIMITS["black"]
        cleared: list[Any] = []
        last_payload: dict[str, Any] = {}
        for index in range(0, len(ids), chunk_size):
            chunk = ids[index:index + chunk_size]
            chunk_body = {"batch": [
                # 设备要求 id 为字符串数组（数字数组报 eParamIllegal）
                {"method": "DELETE", "resource": CONFIG_PATHS["black"],
                 "body": {"id": [str(value)]}}
                for value in chunk
            ]}
            status, payload, _text = request_json(
                method, url, headers=headers, json_payload=chunk_body,
                timeout=timeout, verify_tls=verify_tls)
            if status not in SUCCESS_STATUS:
                raise_if_device_session_rejected(status, payload)
                raise RunnerError("RUNNER_CONFIG_REJECTED", "Blacklist batch delete was rejected.",
                                  {"status_code": status, "path": path, "chunk": len(chunk)})
            cleared.extend(chunk)
            last_payload = payload
        return {"op_id": op_id, "status": "success",
                "request": {"method": method, "path": path,
                            "batches": (len(ids) + chunk_size - 1) // chunk_size},
                "data": {"list_type": list_type, "cleared": cleared, "response": last_payload}}

    status, payload, _text = request_json(method, url, headers=headers, json_payload=body,
                                          timeout=timeout, verify_tls=verify_tls)
    if status not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status, payload)
        raise RunnerError("RUNNER_CONFIG_REJECTED", "Blacklist clear was rejected.",
                          {"status_code": status, "path": path,
                           "err_code": payload.get("errCode") or payload.get("error", {}).get("code")})
    return {"op_id": op_id, "status": "success", "status_code": status,
            "request": {"method": method, "path": path, "payload": body},
            "data": {"list_type": list_type, "cleared": "all", "response": payload}}


def execute_global_query(*, op_id: str, base_url: str, session_file: Path, auth_header: str,
                         params: dict[str, Any], verify_tls: bool, timeout: float) -> dict[str, Any]:
    """查询 DNS 黑名单全局开关（GET /api/v1/domainBlackListGlobal）。"""
    path, _query = _query_url(params)
    url = f"{normalize_base_url(base_url)}{path}"
    headers = {"Accept": "application/json", "Authorization": (
        f"Bearer {_session_value(session_file, base_url)}" if auth_header == "Authorization"
        else _session_value(session_file, base_url))}
    status, payload, _text = request_json("GET", url, headers=headers,
                                          timeout=timeout, verify_tls=verify_tls)
    if status not in GET_SUCCESS_STATUS:
        raise_if_device_session_rejected(status, payload)
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Global switch query failed.",
                          {"status_code": status, "path": path})
    enabled = bool(payload.get("enable"))
    mismatches: list[dict[str, Any]] = []
    expected = params.get("expected_enable")
    if expected is not None and enabled != bool(expected):
        mismatches.append({"field": "enable", "expected": bool(expected), "actual": enabled})
    return {"op_id": op_id, "status": "success",
            "data": {"global_enable": enabled, "passed": not mismatches,
                     "verification_status": "passed" if not mismatches else "failed",
                     "mismatches": mismatches}}


def execute_query(*, op_id: str, base_url: str, session_file: Path, auth_header: str,
                  params: dict[str, Any], verify_tls: bool, timeout: float) -> dict[str, Any]:
    if str(params.get("view") or "config").lower() == "global":
        return execute_global_query(op_id=op_id, base_url=base_url, session_file=session_file,
                                    auth_header=auth_header, params=params,
                                    verify_tls=verify_tls, timeout=timeout)
    total, entries, pages = _query_all(base_url=base_url, session_file=session_file,
                                       auth_header=auth_header, params=params,
                                       verify_tls=verify_tls, timeout=timeout)
    matched = [e for e in entries if _matches(e, params)]
    if params.get("fail_on_empty") and not matched:
        raise RunnerError("RUNNER_NOT_FOUND", "No blacklist entry matched the query.",
                          {"matched": 0, "total": total})
    mismatches: list[dict[str, Any]] = []
    expected_count = params.get("expected_count")
    if expected_count is not None and len(matched) != int(expected_count):
        mismatches.append({"field": "expected_count", "expected": int(expected_count),
                          "actual": len(matched)})
    expected_fields = params.get("expected_fields")
    if isinstance(expected_fields, dict):
        for index, entry in enumerate(matched):
            for key, expected in expected_fields.items():
                actual = entry.get(key)
                ok = (str(expected) in str(actual)) if params.get("match_mode") == "contains" else (str(actual) == str(expected))
                if not ok:
                    mismatches.append({"entry_index": index, "field": key,
                                      "expected": expected, "actual": actual})
    expected_entries = params.get("expected_entries")
    if isinstance(expected_entries, list):
        for index, expected in enumerate(expected_entries):
            if not isinstance(expected, dict) or index >= len(matched):
                mismatches.append({"entry_index": index, "field": "expected_entries", "actual": None})
                continue
            for key, value in expected.items():
                if str(matched[index].get(key)) != str(value):
                    mismatches.append({"entry_index": index, "field": key,
                                      "expected": value, "actual": matched[index].get(key)})
    return {"op_id": op_id, "status": "success",
            "data": {"count": total, "matched_count": len(matched),
                     "entries": matched if params.get("only_matches", True) else entries,
                     "pages": len(pages), "passed": not mismatches,
                     "verification_status": "passed" if not mismatches else "failed",
                     "mismatches": mismatches}}


def execute_hitcount(*, op_id: str, base_url: str, session_file: Path, auth_header: str,
                     params: dict[str, Any], verify_tls: bool, timeout: float) -> dict[str, Any]:
    total, entries, _pages = _query_all(base_url=base_url, session_file=session_file,
                                        auth_header=auth_header, params=params,
                                        verify_tls=verify_tls, timeout=timeout)
    matched = [e for e in entries if _matches(e, params)]
    if not matched:
        raise RunnerError("RUNNER_NOT_FOUND", "No blacklist entry matched the hitcount query.",
                          {"total": total})
    if len(matched) > 1 and bool(params.get("fail_on_multiple", True)):
        raise RunnerError("RUNNER_MULTIPLE_MATCHES", "Multiple entries matched the hitcount query.",
                          {"matched": len(matched)})
    hitcount = sum(int(e.get("hitcount", 0) or 0) for e in matched)
    mode = str(params.get("mode") or "at_least")
    if mode not in MODES:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "mode must be at_least, exact, zero, or delta.", {})
    if mode == "at_least":
        expected = int(params.get("min_count", params.get("expected_count", 1)))
        passed = hitcount >= expected
    elif mode == "exact":
        expected = int(params.get("expected_count", 0))
        passed = hitcount == expected
    elif mode == "zero":
        expected = 0
        passed = hitcount == 0
    else:
        expected = int(params.get("expected_delta", 1))
        baseline = int(params.get("baseline_hitcount", 0))
        passed = hitcount - baseline == expected
    return {"op_id": op_id, "status": "success",
            "data": {"matched_count": len(matched), "hitcount": hitcount,
                     "mode": mode, "passed": passed, "entries": matched}}


def build_log_query(params: dict[str, Any]) -> tuple[str, dict[str, str]]:
    """构造名单日志查询 URL。

    black/white 共用 /api/v1/monitor/wblistlog，用 type 区分（0=白名单，1=黑名单）；
    domain 走 /api/v1/monitor/domainBlackListLog，需要 gid。
    """
    list_type = _list_type(params)
    path = LOG_PATHS[list_type]
    query: dict[str, str] = {
        "page": str(int(params.get("page", 1))),
        "size": str(int(params.get("size", 50))),
        "timetype": str(params.get("timetype") or "24h"),
    }
    if list_type == "domain":
        query["gid"] = str(int(params.get("gid", 1)))
    else:
        log_type = params.get("log_type")
        query["type"] = str(int(log_type) if log_type is not None else LOG_TYPES[list_type])
    return path, query


def _log_matches(entry: dict[str, Any], params: dict[str, Any], list_type: str) -> bool:
    def text(key: str) -> str:
        value = entry.get(key)
        if isinstance(value, list):
            return ",".join(str(item) for item in value)
        return "" if value is None else str(value)

    if params.get("entry_id") is not None and str(entry.get("ID")) != str(params["entry_id"]):
        return False
    if params.get("log_type") is not None and str(entry.get("type")) != str(params["log_type"]):
        return False
    src = params.get("src_addr")
    if src and src not in text("s_addr") and str(entry.get("sip", "")) != str(src):
        return False
    dst = params.get("dst_addr")
    if dst and dst not in text("d_addr") and str(entry.get("dip", "")) != str(dst):
        return False
    domain = params.get("domain_name")
    if domain and str(entry.get("domain", "")) != str(domain):
        return False
    return True


def execute_log_query(*, op_id: str, base_url: str, session_file: Path, auth_header: str,
                      params: dict[str, Any], verify_tls: bool, timeout: float) -> dict[str, Any]:
    list_type = _list_type(params)
    path, query = build_log_query(params)
    url = f"{normalize_base_url(base_url)}{path}?{urlencode(query)}"
    headers = {"Accept": "application/json", "Authorization": (
        f"Bearer {_session_value(session_file, base_url)}" if auth_header == "Authorization"
        else _session_value(session_file, base_url))}
    status, payload, _text = request_json("GET", url, headers=headers,
                                          timeout=timeout, verify_tls=verify_tls)
    if status not in GET_SUCCESS_STATUS:
        raise_if_device_session_rejected(status, payload)
        raise RunnerError("RUNNER_RESPONSE_INVALID", "Blacklist log query failed.",
                          {"status_code": status, "path": path,
                           "err_code": payload.get("errCode") or payload.get("error", {}).get("code")})
    entries = [item for item in (payload.get("vals") or []) if isinstance(item, dict)]
    matched = [entry for entry in entries if _log_matches(entry, params, list_type)]
    mismatches: list[dict[str, Any]] = []
    expected_count = params.get("expected_count")
    if expected_count is not None and len(matched) != int(expected_count):
        mismatches.append({"field": "expected_count", "expected": int(expected_count),
                           "actual": len(matched)})
    min_count = params.get("min_count")
    if min_count is not None and len(matched) < int(min_count):
        mismatches.append({"field": "min_count", "expected": int(min_count),
                           "actual": len(matched)})
    if params.get("fail_on_empty") and not matched:
        raise RunnerError("RUNNER_NOT_FOUND", "No blacklist log entry matched the query.",
                          {"list_type": list_type, "total": int(payload.get("count") or 0)})
    return {"op_id": op_id, "status": "success",
            "data": {"list_type": list_type, "type": query.get("type"),
                     "count": int(payload.get("count") or 0), "matched_count": len(matched),
                     "entries": matched, "passed": not mismatches,
                     "verification_status": "passed" if not mismatches else "failed",
                     "mismatches": mismatches}}


def execute_batch(*, op_id: str, base_url: str, session_file: Path, auth_header: str,
                  params: dict[str, Any], verify_tls: bool, timeout: float) -> dict[str, Any]:
    method, path, body, query = build_batch_request(params)
    url = f"{normalize_base_url(base_url)}{path}"
    if query:
        url += "?" + urlencode(query)
    headers = {"Content-Type": "application/json", auth_header: (
        f"Bearer {_session_value(session_file, base_url)}" if auth_header == "Authorization"
        else _session_value(session_file, base_url))}
    status, payload, _text = request_json(method, url, headers=headers, json_payload=body,
                                          timeout=timeout, verify_tls=verify_tls)
    if status not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status, payload)
        raise RunnerError("RUNNER_CONFIG_REJECTED", "Blacklist batch request was rejected.",
                          {"status_code": status, "path": path,
                           "err_code": payload.get("errCode") or payload.get("error", {}).get("code")})
    return {"op_id": op_id, "status": "success", "status_code": status,
            "request": {"method": method, "path": path},
            "data": {"response": payload}}
