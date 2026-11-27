"""NGFW control-policy (acl_policy) runner.

控制策略覆盖 IPv4 与 IPv6 两个地址族，二者仅请求路径不同
（/api/v1/ip4policy/fwaclconf 与 /api/v1/ip6policy/fwaclconf），val body 完全一致。
policy_type 在运行时选择路径前缀，不在 body 中携带地址族标记，这与 policy-route
在 body 中携带 is_ip6/type 的做法不同。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from atomic_ops.runner.errors import RunnerError, raise_if_device_session_rejected
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file


SUCCESS_STATUS = {200, 201, 202}
GET_SUCCESS_STATUS = {200}

# policy_type -> fwaclconf 请求路径
ACL_POLICY_BASE_PATHS = {
    "ipv4": "/api/v1/ip4policy/fwaclconf",
    "ipv6": "/api/v1/ip6policy/fwaclconf",
}
ACL_POLICY_BATCH_PATH = "/api/v1/batch"
# 2026-11-13：命中计数清零路径（policy_type 选择地址族）
ACL_POLICY_HITCOUNT_PATHS = {
    "ipv4": "/api/v1/ip4policy/fwaclpolicyhitcount",
    "ipv6": "/api/v1/ip6policy/fwaclpolicyhitcount",
}
# 默认 policy_group 过滤值（中文"全部"），由 urlencode 自动转义
DEFAULT_POLICY_GROUP = "全部"

ACL_POLICY_METHODS = {
    "fw_config_acl_policy": "POST",
    "fw_update_acl_policy": "PUT",
    "fw_delete_acl_policy": "DELETE",
    "fw_reset_acl_policy_hitcount": "DELETE",
    "fw_verify_acl_policy": "GET",
}
GET_OPS = {"fw_verify_acl_policy"}
DELETE_OPS = {"fw_delete_acl_policy", "fw_reset_acl_policy_hitcount"}
BATCH_OPS = {"fw_delete_batch_acl_policy"}
NO_BODY_OPS = GET_OPS | DELETE_OPS
POLICY_TYPES = {"ipv4", "ipv6"}


def build_acl_policy_payload(
    *,
    policy_type: str = "ipv4",
    name: str,
    enable: bool = True,
    action: int = 1,
    log: bool = False,
    szone: str = "any",
    dzone: str = "any",
    policy_group: str = DEFAULT_POLICY_GROUP,
    desc: str = "",
    src_addr: str = "any",
    src_addr_is_group: bool = False,
    dst_addr: str = "any",
    dst_addr_is_group: bool = False,
    service: str = "any",
    service_is_group: bool = False,
    src_dns: str | None = None,
    dst_dns: str | None = None,
    entry_id: int | str | None = 0,
    sec_obj_data: list[dict[str, Any]] | None = None,
    ips_enabled: bool | None = None,
    ips_profile_id: int | str | None = None,
    ips_profile_name: str | None = None,
    full_val: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """构造控制策略 config/update 的请求 body。

    entry_id 为 0 时返回 config 的 {val: {...}}（POST 不带顶层 id）；
    entry_id>0 时返回 update 的 {id, val}（PUT 顶层带 id，val 不含 id）。

    src_dns/dst_dns 为域名对象名（domainpool 对象的 name），引用后策略按
    解析流量匹配；缺省 any 表示不按域名匹配。

    full_val（2026-10-26，restore_snapshot 回滚通道）：提供时**整体替换** val，
    不再由散字段构造（上游 atom 的 rollback_apply.input_from=pre_snapshot.full_config）。
    此时 name 可省略，其余结构化 flag 被忽略。

    IPS 集成（ips-api.md 抓包，/api/v1/ip4policy/fwaclconf 与
    /api/v1/ip6policy/fwaclconf 的 POST body）：
    - sec_obj_data 是设备原始安全配置引用列表，IPS 条目形如
      {profile_id: 1003, profile_name: "所有1", model_name: "ips"}；
    - ips_enabled/ips_profile_id/ips_profile_name 是编排便捷字段：
      ips_enabled=true 时必须同时给出 profile id 与 name，runner 生成同形
      的单条 IPS sec_obj_data；false 表示不引用 IPS；
    - 四者全空时保持历史行为，发送空列表 []（向后兼容）。
    """
    if full_val is not None:
        if not isinstance(full_val, dict) or not full_val:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "full_val must be a non-empty object.",
                {"field": "val"},
            )
        val: dict[str, Any] = dict(full_val)
        if entry_id is not None:
            entry_id = _validate_non_negative_int("id", entry_id)
            return {"id": entry_id, "val": val}
        return {"val": val}
    _validate_non_empty("name", name)
    _validate_policy_type(policy_type)
    resolved_sec_obj_data = _resolve_sec_obj_data(
        sec_obj_data=sec_obj_data,
        ips_enabled=ips_enabled,
        ips_profile_id=ips_profile_id,
        ips_profile_name=ips_profile_name,
    )
    val: dict[str, Any] = {
        "enable": enable,
        # do_reset：设备固件（DAS-TGFW-G3300-HU，2026-10-12 实测）以
        # `unknown field "do_reset" in ligato.ip4policyproto.ip4_policy_conf` 拒绝该字段
        # （exit=48 RUNNER_CONFIG_REJECTED）⇒ 不发送；历史 2026-09-23 该字段曾被接受，
        # 属固件口径变更。若后续机型需要，改由 adapter 模板按型号条件注入。
        "session_switch": False,
        "action": action,
        "session_time": 0,
        "policy_group": policy_group,
        "desc": desc,
        "szone": szone,
        "dzone": dzone,
        "src_mac": [{"addr_name": "any"}],
        "src_dns": [{"dns_name": src_dns or "any"}],
        "dst_mac": [{"addr_name": "any"}],
        "dst_dns": [{"dns_name": dst_dns or "any"}],
        "src_geo": [],
        "dst_geo": [],
        "name": name,
        "log": log,
        "src_addr": [{"addr_name": src_addr, "is_group": src_addr_is_group}],
        "dst_addr": [{"addr_name": dst_addr, "is_group": dst_addr_is_group}],
        "service": [{"service_name": service, "is_group": service_is_group}],
        "applist": [],
        "userlist": [],
        "app_tag_name": [],
        "sec_obj_data": resolved_sec_obj_data,
    }
    if entry_id is not None:
        entry_id = _validate_non_negative_int("id", entry_id)
        return {"id": entry_id, "val": val}
    return {"val": val}


def _resolve_sec_obj_data(
    *,
    sec_obj_data: list[dict[str, Any]] | None,
    ips_enabled: bool | None,
    ips_profile_id: int | str | None,
    ips_profile_name: str | None,
) -> list[dict[str, Any]]:
    """解析安全配置引用列表，兼容原始列表与 IPS 便捷字段。"""
    has_ips_convenience = (
        ips_enabled is not None or ips_profile_id is not None or ips_profile_name is not None
    )
    if sec_obj_data is not None and has_ips_convenience:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "sec_obj_data and the IPS convenience fields cannot be used together.",
            {"fields": ["sec_obj_data", "ips_enabled", "ips_profile_id", "ips_profile_name"]},
        )
    if sec_obj_data is not None:
        return _validate_sec_obj_data(sec_obj_data)
    if not has_ips_convenience:
        # 历史行为：不引用任何安全配置模板。
        return []
    if ips_enabled is False:
        if ips_profile_id is not None or ips_profile_name is not None:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ips_enabled=false cannot be combined with an IPS profile reference.",
                {"fields": ["ips_enabled", "ips_profile_id", "ips_profile_name"]},
            )
        return []
    if ips_profile_id is None or ips_profile_name is None:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Enabling IPS requires both ips_profile_id and ips_profile_name.",
            {"fields": ["ips_profile_id", "ips_profile_name"]},
        )
    profile_id = _validate_ips_profile_id(ips_profile_id)
    profile_name = str(ips_profile_name).strip()
    if not profile_name:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ips_profile_name must be non-empty.",
            {"field": "ips_profile_name"},
        )
    return [{"profile_id": profile_id, "profile_name": profile_name, "model_name": "ips"}]


def _validate_sec_obj_data(sec_obj_data: Any) -> list[dict[str, Any]]:
    if not isinstance(sec_obj_data, list):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "sec_obj_data must be a list of security-profile reference objects.",
            {"field": "sec_obj_data", "received_type": type(sec_obj_data).__name__},
        )
    validated: list[dict[str, Any]] = []
    for index, item in enumerate(sec_obj_data):
        if not isinstance(item, dict):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Each sec_obj_data entry must be an object.",
                {"field": "sec_obj_data", "index": index},
            )
        missing = [
            key
            for key in ("profile_id", "profile_name", "model_name")
            if key not in item
        ]
        if missing:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Each sec_obj_data entry requires profile_id, profile_name and model_name.",
                {"field": "sec_obj_data", "index": index, "missing": missing},
            )
        profile_name = str(item.get("profile_name")).strip()
        model_name = str(item.get("model_name")).strip()
        if not profile_name or not model_name:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "sec_obj_data profile_name and model_name must be non-empty.",
                {"field": "sec_obj_data", "index": index},
            )
        validated.append(
            {
                "profile_id": _validate_ips_profile_id(item.get("profile_id")),
                "profile_name": profile_name,
                "model_name": model_name,
            }
        )
    return validated


def _validate_ips_profile_id(value: Any) -> int:
    if isinstance(value, bool):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ips profile_id must be a positive integer.",
            {"field": "profile_id", "value": value},
        )
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ips profile_id must be a positive integer.",
            {"field": "profile_id", "value": value},
        ) from exc
    if parsed < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ips profile_id must be positive.",
            {"field": "profile_id", "value": value},
        )
    return parsed


def build_acl_policy_delete_payload(*, entry_id: int | str) -> dict[str, int]:
    return {"id": _validate_positive_int("id", entry_id)}


def build_acl_policy_hitcount_reset_payload(*, entry_id: int | str) -> dict[str, int]:
    # 默认策略 id=0 也允许清零；故用非负校验，与 delete 的正数校验区分。
    return {"id": _validate_non_negative_int("id", entry_id)}


def build_acl_policy_batch_delete_payload(
    *,
    entry_ids: list[str],
    policy_type: str = "ipv4",
) -> dict[str, Any]:
    """构造批量删除 payload。resource 由 policy_type 决定，body.id 为字符串列表，无 is_ip6。"""
    resource = _policy_resource(policy_type)
    if not entry_ids:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "At least one id is required for batch delete.",
            {"field": "id"},
        )
    batch: list[dict[str, Any]] = []
    for entry_id in entry_ids:
        _validate_non_empty("id", entry_id)
        batch.append(
            {
                "method": "DELETE",
                "resource": resource,
                "body": {"id": [str(entry_id)]},
            }
        )
    return {"batch": batch}


def validate_acl_policy_payload(payload: dict[str, Any], *, op_id: str) -> dict[str, Any]:
    if op_id in BATCH_OPS:
        return _validate_acl_policy_batch_payload(payload, policy_type_hint=None)
    return payload


def _validate_acl_policy_batch_payload(
    payload: dict[str, Any], *, policy_type_hint: str | None
) -> dict[str, Any]:
    batch = payload.get("batch")
    if not isinstance(batch, list) or not batch:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Batch delete payload must contain a non-empty batch list.",
            {"field": "batch"},
        )
    resources: set[str] = set()
    for item in batch:
        if not isinstance(item, dict):
            raise RunnerError("RUNNER_VALIDATION_FAILED", "Batch item must be an object.", {"field": "batch"})
        if item.get("method") != "DELETE":
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Batch acl-policy delete only supports DELETE items.",
                {"method": item.get("method")},
            )
        resource = item.get("resource")
        if resource not in ACL_POLICY_BASE_PATHS.values():
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Batch acl-policy delete resource must be /api/v1/ip4policy/fwaclconf or /api/v1/ip6policy/fwaclconf.",
                {"resource": resource},
            )
        resources.add(str(resource))
        body = item.get("body")
        ids = body.get("id") if isinstance(body, dict) else None
        if not isinstance(ids, list) or not ids:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Batch delete item body.id must be a non-empty list.",
                {"field": "batch"},
            )
    # 整批必须同一地址族（同 resource path），不允许 ip4/ip6 混用
    if len(resources) > 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Batch acl-policy delete must target a single address family; ip4 and ip6 resources cannot mix.",
            {"resources": sorted(resources)},
        )
    return payload


def build_acl_policy_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    policy_type: str,
    page: int,
    size: int,
    policy_id: int | None = None,
    content: str = "",
    policy_name: str = "",
    source: str = "",
    destination: str = "",
    service: str = "",
    policy_group: str = DEFAULT_POLICY_GROUP,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    method = _method(op_id)
    request_payload = None if op_id in NO_BODY_OPS else payload
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _request_url(
                base_url,
                op_id,
                policy_type=policy_type,
                page=page,
                size=size,
                policy_id=policy_id,
                payload=payload,
                content=content,
                policy_name=policy_name,
                source=source,
                destination=destination,
                service=service,
                policy_group=policy_group,
            ),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": request_payload,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_acl_policy(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    policy_type: str,
    page: int,
    size: int,
    policy_id: int | None = None,
    content: str = "",
    policy_name: str = "",
    source: str = "",
    destination: str = "",
    service: str = "",
    policy_group: str = DEFAULT_POLICY_GROUP,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    method = _method(op_id)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}
    url = _request_url(
        base_url,
        op_id,
        policy_type=policy_type,
        page=page,
        size=size,
        policy_id=policy_id,
        payload=payload,
        content=content,
        policy_name=policy_name,
        source=source,
        destination=destination,
        service=service,
        policy_group=policy_group,
    )
    status_code, response_payload, _text = request_json(
        method,
        url,
        headers=headers,
        json_payload=None if op_id in NO_BODY_OPS else payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    success_status = GET_SUCCESS_STATUS if method == "GET" else SUCCESS_STATUS
    if status_code not in success_status:
        raise_if_device_session_rejected(status_code, response_payload)
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID" if method == "GET" else "RUNNER_CONFIG_REJECTED",
            "Control-policy device request did not return a success status.",
            {
                "op_id": op_id,
                "status_code": status_code,
                "err_code": response_payload.get("errCode") if isinstance(response_payload, dict) else None,
                "err_msg": (response_payload.get("errMsg") or response_payload.get("message")) if isinstance(response_payload, dict) else None,
                "response_keys": sorted(response_payload.keys()) if isinstance(response_payload, dict) else [],
            },
        )
    result: dict[str, Any] = {
        "op_id": op_id,
        "status": "success",
        "status_code": status_code,
        "request": {
            "method": method,
            "path": _path(op_id, policy_type),
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "response": response_payload,
    }
    result.update(_extract_acl_policy_summary(op_id, response_payload))
    # 2026-10-22：设备 config/update 响应仅 {"msg":"success"}，不含策略 id。
    # 创建/更新成功后按 name 回查一次，把 acl_policy_id 兑现在 data 里——用例
    # ${STEP-N.acl_policy_id} 引用依赖该字段，缺失会让后续 update/delete 步
    # 在命令下发前就被 VALIDATION_FAILED 拦下。
    if op_id in ("fw_config_acl_policy", "fw_update_acl_policy") and "acl_policy_id" not in result:
        effective_name = _extract_policy_name(payload, policy_name)
        if effective_name:
            try:
                resolved_id = _query_acl_policy_id(
                    base_url=base_url,
                    policy_type=policy_type,
                    policy_name=effective_name,
                    headers=headers,
                    verify_tls=verify_tls,
                    timeout=timeout,
                )
            except Exception:  # noqa: BLE001 - 回查失败不得把创建成功改判为失败
                resolved_id = None
            if resolved_id is not None:
                result["acl_policy_id"] = resolved_id
                result["acl_policy_name"] = effective_name
    return result


def _extract_policy_name(payload: Any, fallback: str = "") -> str:
    """从创建/更新载荷里取策略名（val.name / payload.name / 顶层 name）。"""
    if fallback:
        return fallback
    if not isinstance(payload, dict):
        return ""
    for container in ("val", "payload", "body", "data"):
        inner = payload.get(container)
        if isinstance(inner, dict) and isinstance(inner.get("name"), str) and inner["name"]:
            return inner["name"]
    name = payload.get("name")
    return name if isinstance(name, str) else ""


def _query_acl_policy_id(
    *,
    base_url: str,
    policy_type: str,
    policy_name: str,
    headers: dict[str, str],
    verify_tls: bool,
    timeout: float,
) -> Any:
    """按 name 回查策略 id（config/update 响应不含 id 时的兜底）。"""
    url = f"{normalize_base_url(base_url)}{_policy_resource(policy_type)}?" + urlencode(
        {"page": 1, "size": 50, "policy_name": policy_name}
    )
    status_code, response_payload, _text = request_json(
        "GET", url, headers=headers, json_payload=None, timeout=timeout, verify_tls=verify_tls
    )
    if status_code not in GET_SUCCESS_STATUS or not isinstance(response_payload, dict):
        return None
    vals = response_payload.get("vals")
    if not isinstance(vals, list):
        return None
    for item in vals:
        if isinstance(item, dict) and item.get("name") == policy_name and item.get("id") is not None:
            return item["id"]
    return vals[0].get("id") if vals and isinstance(vals[0], dict) else None


def _extract_acl_policy_summary(op_id: str, response_payload: Any) -> dict[str, Any]:
    """兑现 atom returns.data 契约。

    verify 返回 acl_policy_ids 列表与 count；config/update 响应仅 {"msg":"success"}，
    不含策略 id，故不提取（acl_policy_id 保持占位，需后续 verify 按 name 解析）。
    """
    summary: dict[str, Any] = {}
    if op_id == "fw_verify_acl_policy" and isinstance(response_payload, dict):
        vals = response_payload.get("vals")
        if isinstance(vals, list):
            summary["acl_policy_ids"] = [
                item.get("id") for item in vals if isinstance(item, dict)
            ]
            # 2026-11-17：命中计数聚合（IPsec C 类用例断言「策略是否命中」）。
            # 设备每行带 stat.count（会话命中数），数组内字段无法被
            # case_runner 的 success_condition 点号路径取到，故提升到 envelope 顶层；
            # 与 fw_verify_policy_route_hitcount 的 hitcount 提升同模式。
            counts = [
                (item.get("stat") or {}).get("count")
                for item in vals
                if isinstance(item, dict)
            ]
            nums = [c for c in counts if isinstance(c, int) and not isinstance(c, bool)]
            if nums:
                summary["acl_stat_total"] = sum(nums)
                summary["acl_rows_with_hits"] = sum(1 for c in nums if c > 0)
                summary["acl_stat_max"] = max(nums)
        summary["count"] = response_payload.get("count")
    return summary


def _request_url(
    base_url: str,
    op_id: str,
    *,
    policy_type: str,
    page: int,
    size: int,
    policy_id: int | None = None,
    payload: dict[str, Any] | None = None,
    content: str = "",
    policy_name: str = "",
    source: str = "",
    destination: str = "",
    service: str = "",
    policy_group: str = DEFAULT_POLICY_GROUP,
) -> str:
    _validate_positive_int("page", page)
    _validate_positive_int("size", size)
    url = f"{normalize_base_url(base_url)}{_path(op_id, policy_type)}"
    if op_id in GET_OPS:
        if policy_id is not None:
            # 单查模式：?id=N（id=0 查默认策略）
            url = f"{url}?{urlencode({'id': policy_id})}"
        else:
            # 分页过滤模式：所有过滤字段都带上，policy_group 默认"全部"并 URL 编码
            query = {
                "page": page,
                "size": size,
                "content": content,
                "policy_id": "",
                "policy_name": policy_name,
                "source": source,
                "destination": destination,
                "service": service,
                "policy_group": policy_group,
            }
            url = f"{url}?{urlencode(query)}"
    elif op_id in DELETE_OPS:
        entry = (payload or {}).get("id")
        entry_id = "" if entry is None else str(entry)
        _validate_non_empty("id", entry_id)
        url = f"{url}?{urlencode({'id': entry_id})}"
    return url


def _method(op_id: str) -> str:
    if op_id == "fw_delete_batch_acl_policy":
        return "POST"
    try:
        return ACL_POLICY_METHODS[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this acl-policy operation.",
            {"op_id": op_id},
        ) from exc


def _path(op_id: str, policy_type: str) -> str:
    if op_id == "fw_delete_batch_acl_policy":
        return ACL_POLICY_BATCH_PATH
    if op_id == "fw_reset_acl_policy_hitcount":
        policy_type = _validate_policy_type(policy_type)
        return ACL_POLICY_HITCOUNT_PATHS[policy_type]
    return _policy_resource(policy_type)


def _policy_resource(policy_type: str) -> str:
    policy_type = _validate_policy_type(policy_type)
    return ACL_POLICY_BASE_PATHS[policy_type]


def _validate_policy_type(policy_type: str) -> str:
    if policy_type not in POLICY_TYPES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Policy type must be ipv4 or ipv6.",
            {"field": "policy_type", "policy_type": policy_type, "allowed": sorted(POLICY_TYPES)},
        )
    return policy_type


def _validate_positive_int(field: str, value: int | str) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Control-policy integer field is invalid.",
            {"field": field, "value": value},
        ) from exc
    if parsed < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Control-policy integer field must be positive.",
            {"field": field, "value": parsed},
        )
    return parsed


def _validate_non_negative_int(field: str, value: int | str) -> int:
    # 允许 0（默认安全策略 id=0 需通过 update 修改其 action）
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Control-policy integer field is invalid.",
            {"field": field, "value": value},
        ) from exc
    if parsed < 0:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Control-policy integer field must be non-negative.",
            {"field": field, "value": parsed},
        )
    return parsed


def _validate_non_empty(field: str, value: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Required control-policy field is empty.",
            {"field": field},
        )


# ── ACL 策略优先级移动（2026-11-16 实测） ─────────────────────
ACL_PRIORITY_IPV4 = "/api/v1/idpriority/fwaclidpriorityconf"
ACL_PRIORITY_IPV6 = "/api/v1/id6priority/fwaclidpriorityconf"
PRIORITY_TARGETS = ("first", "last", "before", "after")


def _priority_path(policy_type: str) -> str:
    return ACL_PRIORITY_IPV6 if policy_type == "ipv6" else ACL_PRIORITY_IPV4


def build_acl_policy_move_payload(*, entry_id: int | str, targetsite: str,
                                  targetid: int | str | None = None) -> dict[str, Any]:
    moved = _validate_non_negative_int("id", entry_id)
    site = str(targetsite or "").strip()
    if site not in PRIORITY_TARGETS:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "targetsite must be first/last/before/after.",
                          {"targetsite": targetsite, "allowed": list(PRIORITY_TARGETS)})
    tgt: int | None = None
    if site in ("before", "after"):
        if targetid is None or str(targetid).strip() == "":
            raise RunnerError("RUNNER_VALIDATION_FAILED", "targetid is required for before/after.",
                              {"targetsite": site})
        tgt = _validate_non_negative_int("targetid", targetid)
    elif targetid is not None and str(targetid).strip() != "":
        tgt = _validate_non_negative_int("targetid", targetid)
    val: dict[str, Any] = {"id": moved, "moveid": moved, "targetsite": site}
    if tgt is not None:
        val["targetid"] = tgt
    return {"val": val}


def build_acl_policy_move_dry_run(*, base_url: str, session_file: Path, auth_header: str,
                                  policy_type: str, payload: dict[str, Any],
                                  verify_tls: bool, timeout: float) -> dict[str, Any]:
    path = _priority_path(policy_type)
    return {
        "op_id": "fw_update_acl_policy_priority",
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "POST",
            "url": normalize_base_url(base_url).rstrip("/") + path,
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": payload,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_acl_policy_move(*, base_url: str, session_file: Path, auth_header: str,
                            policy_type: str, payload: dict[str, Any],
                            verify_tls: bool, timeout: float) -> dict[str, Any]:
    op_id = "fw_update_acl_policy_priority"
    path = _priority_path(policy_type)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    value = str(session_payload["session_value"])
    headers = {"Content-Type": "application/json",
               auth_header: f"Bearer {value}" if auth_header == "Authorization" else value}
    status_code, response_payload, _text = request_json(
        "POST", normalize_base_url(base_url).rstrip("/") + path,
        headers=headers, json_payload=payload, timeout=timeout, verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise_if_device_session_rejected(status_code, response_payload)
        raise RunnerError(
            "RUNNER_CONFIG_REJECTED",
            "Control-policy priority move did not return a success status.",
            {"op_id": op_id, "status_code": status_code,
             "err_code": response_payload.get("errCode") if isinstance(response_payload, dict) else None,
             "err_msg": (response_payload.get("errMsg") or response_payload.get("message")) if isinstance(response_payload, dict) else None},
        )
    return {
        "op_id": op_id,
        "status": "success",
        "policy_type": policy_type,
        "request": {"method": "POST", "path": path},
        "response": response_payload if isinstance(response_payload, dict) else {},
        "status_code": status_code,
    }


# ── 按名称删除 ACL 策略（导入用例清理，2026-11-16） ─────────
def execute_delete_acl_policy_by_name(*, base_url: str, session_file: Path, auth_header: str,
                                      policy_type: str, name: str,
                                      verify_tls: bool, timeout: float) -> dict[str, Any]:
    op_id = "fw_delete_acl_policy_by_name"
    path = _policy_resource(policy_type)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    value = str(session_payload["session_value"])
    headers = {"Content-Type": "application/json",
               auth_header: f"Bearer {value}" if auth_header == "Authorization" else value}
    url = normalize_base_url(base_url).rstrip("/") + path + "?page=1&size=200&policy_name=" + str(name)
    status, payload, _t = request_json("GET", url, headers=headers, json_payload=None,
                                       timeout=timeout, verify_tls=verify_tls)
    if status not in GET_SUCCESS_STATUS:
        raise_if_device_session_rejected(status, payload)
        raise RunnerError("RUNNER_RESPONSE_INVALID", "ACL policy query by name failed.",
                          {"op_id": op_id, "status_code": status})
    vals = payload.get("vals") if isinstance(payload, dict) else []
    targets = [p for p in (vals or []) if isinstance(p, dict) and p.get("name") == name]
    if not targets:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "ACL policy name not found.",
                          {"op_id": op_id, "name": name})
    deleted = []
    for entry in targets:
        pid = entry.get("id")
        s2, r2, _t = request_json("DELETE", normalize_base_url(base_url).rstrip("/") + path + "?id=" + str(pid),
                                  headers=headers, json_payload=None, timeout=timeout, verify_tls=verify_tls)
        if s2 not in SUCCESS_STATUS:
            raise RunnerError("RUNNER_CONFIG_REJECTED", "ACL policy delete by name failed.",
                              {"op_id": op_id, "name": name, "id": pid, "status_code": s2})
        deleted.append(pid)
    return {"op_id": op_id, "status": "success", "name": name, "deleted_ids": deleted}
