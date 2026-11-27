"""NGFW interface runner for /api/v1/intf."""

from __future__ import annotations

import copy
import os
import re
import time
from ipaddress import AddressValueError, IPv4Address, IPv6Address, IPv6Network, NetmaskValueError, ip_address, ip_interface
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from atomic_ops.runner._payload import load_json_payload
from atomic_ops.runner.batch import build_batch_delete_payload
from atomic_ops.runner.errors import (
    RunnerError,
    credential_missing_error,
    raise_if_device_session_rejected,
    raise_if_resource_not_found,
)
from atomic_ops.runner.http import request_json, request_json_with_retries
from atomic_ops.runner.ngfw_login import _encrypt_password, normalize_base_url
from atomic_ops.runner.pagination import fetch_all_pages, response_payload_or_raise
from atomic_ops.runner.session import read_session_file


SUCCESS_STATUS = {200, 201, 202}
GET_SUCCESS_STATUS = {200}
# P2 delete 未就绪缺口：允许内部重试的删除类 op（DUT 未就绪时 delete 直达 exit 46，
# 无 backoff/重试循环会让清理步直接失败）。batch delete 不在内——POST /api/v1/batch
# 部分成功语义复杂，不自动重试。
RETRYABLE_DELETE_OPS = {"fw_delete_interface"}
# PPPoE 拨号密码占位符：与 runner/pppoe.py 同值（pppoe-config 快捷命令与
# interface create/update --interface-kind pppoe 是同一设备端点的两套表达，
# execute 时统一由密码环境变量经 RSA(PKCS1v15) 加密后替换占位符）。
PPPOE_PASSWORD_PLACEHOLDER = "<encrypted-at-execute>"
INTERFACE_ENDPOINTS = {
    "fw_config_interface": ("POST", "/api/v1/intf"),
    "fw_update_interface": ("PUT", "/api/v1/intf"),
    "fw_verify_interface": ("GET", "/api/v1/intf"),
    "fw_verify_interface_status": ("GET", "/api/v1/intf"),
    "fw_disable_interface": ("PUT", "/api/v1/intf"),
    "fw_enable_interface": ("PUT", "/api/v1/intf"),
    "fw_delete_interface": ("DELETE", "/api/v1/intf"),
    "fw_delete_batch_interface": ("POST", "/api/v1/batch"),
}
NO_BODY_OPS = {"fw_verify_interface", "fw_verify_interface_status", "fw_delete_interface"}
# 聚合口成员流量分担（物理口统计口径，2026-11-24 真机验证）
#
# 判定「哪个成员口扛了多少」不用 TG 抓包：成员口物理计数本就是更权威的来源。
# GET /api/v1/intf?intfStats=true 的每个物理口条目带 stat.rx_packets /
# stat.tx_packets，成员口计数彼此独立，打流前后做差即得该成员本轮承载包数。
# 实测（2026-11-24，bond1 = GE5_3 + GE5_4，5000 包）：出口 GE5_3/GE5_4 各 +2500，
# 接收侧 GE0_3/GE0_4 各 +2500，聚合口 bond 条目自身只报总量。
INTERFACE_ENDPOINTS["fw_verify_bond_traffic_split"] = ("GET", "/api/v1/intf")
NO_BODY_OPS.add("fw_verify_bond_traffic_split")
# 启停（规格 2.1/2.2）：两种 op 共用「读回整条 -> 翻转 enabled -> 原样 PUT」的两步流。
# 目标 enabled 值由 op 固定，绝不暴露成 flag —— 误传反而会静默做反向操作。
INTERFACE_POWER_OPS = {"fw_disable_interface": False, "fw_enable_interface": True}
# GET /api/v1/intf 返回的条目是扁平的（name 即标识，没有 id/val 包装），其中 stat 是
# 运行统计与客户端租约，属于只读块，回灌 PUT 前必须剔除（2026-11-09 实机验证）。
INTERFACE_READ_ONLY_KEYS = {"stat", "id"}
INTERFACE_KINDS = {"bvi", "sub", "physical", "bond", "tunnel", "pppoe"}
INTERFACE_MODES = {"Route", "Switch", "Pair", "Monitor"}
ROUTE_ONLY_KINDS = {"bvi", "sub", "tunnel", "pppoe"}
# ip6_nd / ip6_racfg 的合法接口类型：bvi/sub 为历史范围；physical 于 2026-11-09
# 依据 dhcp补充opAPI规范文档 §1.2 + 10.113.55.110 实机 readback 放宽。
IP6_ND_RACFG_KINDS = {"bvi", "sub", "physical"}
# 地址获取方式（val.ipv[46]_address_mode_config.address_mode）：
# 0 = 静态地址，1 = DHCP 客户端，2 = PPPoE（仅 ipv4，由 _apply_pppoe 固定写入）。
ADDRESS_MODE_STATIC = 0
ADDRESS_MODE_DHCP = 1
ADDRESS_MODE_PPPOE = 2
ADDRESS_MODE_CHOICES = (ADDRESS_MODE_STATIC, ADDRESS_MODE_DHCP)
# ---------------------------------------------------------------------------
# 接口 ID 识别正则（仅用于从 id 中提取构造 val 所需的字段，NOT 格式强校验）。
#
# 按决策点3：接口 id 透传，不因格式不符而拒绝（配置用例需要把无效值发给 DUT，
# 由 DUT 校验并返回错误）。这些正则只作为"提取工具"：能匹配就提取出 instance/
# parent/sub_id/bond_id 供 val 构造；匹配不上则回退到显式参数或 0，绝不 raise。
#
# 有效值结构（供用例编写参考，DUT 型号相关）：
#   - 物理口:    GE<slot>_<port>，如 GE0_0 / GE0_1；不同型号前缀不同（TE0_9 / TTE0_1 / GE0_5）
#   - 子接口:    <父接口>.<子ID>，如 GE0_0.100 / TE0_1.100
#   - BVI:       bvi<编号>，如 bvi1 / bvi2
#   - 聚合口:    bond<编号>，如 bond1
#   - 隧道口:    tunnel<名称>，如 tunnel0 / tunnel-ipip1
# ---------------------------------------------------------------------------
PHYSICAL_ID_RE = re.compile(r"^GE\d+_\d+$")
SUB_ID_RE = re.compile(r"^(?P<parent>[^.]+)\.(?P<sub_id>\d+)$")
BVI_ID_RE = re.compile(r"^bvi(?P<instance>\d+)$")
BOND_ID_RE = re.compile(r"^bond(?P<bond_id>\d+)$")
TUNNEL_ID_RE = re.compile(r"^tunnel[\w-]*$")
TUNNEL_TYPE_CODES = {"4over6": 15, "6over4": 16, "gre": 11}
TUNNEL_TYPE_BY_CODE = {15: "4over6", 16: "6over4", 11: "gre"}
TUNNEL_TYPE_CODES_SET = set(TUNNEL_TYPE_CODES.values())


def infer_interface_kind(entry_id: str) -> str:
    """按接口标识推断 interface_kind（update 未显式给出时兜底）。

    设备实测（2026-11-10）：`fw_update_interface` 只要带了 interface_kind，
    设备就按「修改接口类型」处理并返回 400「不允许修改接口类型」；因此 update
    必须能不传 kind。kind 只影响 payload 形状，从 id 即可判定。
    """
    eid = str(entry_id or "").strip()
    if BVI_ID_RE.match(eid):
        return "bvi"
    if SUB_ID_RE.match(eid):
        return "sub"
    if BOND_ID_RE.match(eid):
        return "bond"
    if TUNNEL_ID_RE.match(eid):
        return "tunnel"
    if eid.lower().startswith("pppoe"):
        return "pppoe"
    return "physical"


def build_interface_payload(
    *,
    interface_kind: str = "",
    entry_id: str,
    mode: str = "Route",
    ip_addresses: list[str] | None = None,
    name: str | None = None,
    desc: str = "",
    enabled: bool = True,
    level: int = 100,
    parent_name: str | None = None,
    sub_id: int | None = None,
    bvi_instance: int | None = None,
    bond_id: int | None = None,
    bond_members: list[str] | None = None,
    bond_mode: int = 5,
    bond_lb: int = 0,
    pppoe_username: str | None = None,
    link_type: int | None = None,
    pvid: int = 1,
    allow_pass: str | None = None,
    tunnel_type: str | None = None,
    src_addr: str | None = None,
    dst_addr: str | None = None,
    gre_tunnel_type: int = 1,
    gre_key: int | None = None,
    gre_check_sum: bool | None = None,
    gre_keepalive_enable: bool | None = None,
    ip6_nd_prefixes: list[str] | None = None,
    ip6_racfg_suppress: int | None = None,
    ipv4_gateway: str | None = None,
    ipv4_reverse_path: bool = False,
    garp_timed_send: bool | None = None,
    garp_send_interval: int | str | None = None,
    ipv4_address_mode: int | None = None,
    ipv6_address_mode: int | None = None,
    ipv6_install_default_route: bool | None = None,
    op_id: str | None = None,
    mtu: int | None = None,
) -> dict[str, Any]:
    if not str(interface_kind or "").strip():
        interface_kind = infer_interface_kind(entry_id)
    interface_kind = _validate_interface_kind(interface_kind)
    mode = _validate_mode(interface_kind, mode)
    _validate_non_empty("id", entry_id)
    name = name or entry_id
    if name != entry_id:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Interface id and val.name must match.",
            {"id": entry_id, "name": name},
        )
    addresses = _validate_ip_addresses(ip_addresses or [])
    _validate_non_negative_int("level", level)

    val = _base_val(
        name=name,
        desc=desc,
        enabled=enabled,
        level=level,
        mode=mode,
        ip_addresses=addresses,
        link_type=link_type,
        ipv4_gateway=ipv4_gateway,
        ipv4_reverse_path=ipv4_reverse_path,
        mtu=mtu,
    )
    if interface_kind == "bvi":
        _apply_bvi(val, entry_id, bvi_instance, parent_name)
    elif interface_kind == "sub":
        _apply_sub(val, entry_id, parent_name, sub_id)
    elif interface_kind == "physical":
        _apply_physical(val, entry_id)
    elif interface_kind == "bond":
        _apply_bond(val, entry_id, bond_id, bond_members or [], bond_mode, bond_lb)
    elif interface_kind == "pppoe":
        # 2026-11-11（问题修复）：fw_update_interface 的回滚场景（env release 把
        # PPPoE 口转回普通物理口）不要求拨号账号；create（fw_config_interface）
        # 仍强制 username+password。
        _apply_pppoe(
            val, entry_id, pppoe_username,
            require_username=(op_id != "fw_update_interface"),
        )
    elif interface_kind == "tunnel":
        _apply_tunnel(
            val, entry_id, tunnel_type, src_addr, dst_addr,
            gre_tunnel_type=gre_tunnel_type, gre_key=gre_key,
            gre_check_sum=gre_check_sum, gre_keepalive_enable=gre_keepalive_enable,
        )

    # ip6_nd / ip6_racfg：可选参数，未指定时不下发（bvi/sub 专用）。
    _apply_ip6_nd_racfg(
        val,
        interface_kind=interface_kind,
        ip6_nd_prefixes=ip6_nd_prefixes,
        ip6_racfg_suppress=ip6_racfg_suppress,
    )

    _apply_mode_fields(val, interface_kind, mode, pvid=pvid, allow_pass=allow_pass, link_type=link_type)
    _apply_garp(val, garp_timed_send, garp_send_interval)
    _apply_address_modes(
        val,
        interface_kind=interface_kind,
        ipv4_address_mode=ipv4_address_mode,
        ipv6_address_mode=ipv6_address_mode,
        ipv6_install_default_route=ipv6_install_default_route,
    )
    payload = {"id": entry_id, "val": val}
    validate_interface_payload(payload, op_id="fw_update_interface")
    return payload


def build_interface_batch_delete_payload(*, entry_ids: list[str]) -> dict[str, Any]:
    # #batch-id-list（STORY-REM-02-04）：id 承载收敛到共享 helper（1 item × N id）。
    # 本族保留 _validate_deletable_interface_id（id 透传语义）；接口不是 v4/v6 二元，
    # 故 is_ip6_values=None（不生成该键，也不补空列表）。
    if not entry_ids:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "At least one interface id is required for batch delete.",
            {"field": "id"},
        )
    return build_batch_delete_payload(
        entry_ids=entry_ids,
        resource="/api/v1/intf",
        validate_entry=_validate_deletable_interface_id,
    )


def validate_interface_payload(payload: dict[str, Any], *, op_id: str) -> dict[str, Any]:
    if op_id == "fw_delete_batch_interface":
        return _validate_batch_payload(payload)
    if op_id in NO_BODY_OPS:
        return payload
    entry_id = payload.get("id")
    val = payload.get("val")
    if not isinstance(entry_id, str) or not entry_id.strip():
        raise RunnerError("RUNNER_VALIDATION_FAILED", "Interface payload id is required.", {"field": "id"})
    if not isinstance(val, dict):
        raise RunnerError("RUNNER_VALIDATION_FAILED", "Interface payload val object is required.", {"field": "val"})
    name = val.get("name")
    if name != entry_id:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Interface payload id and val.name must match.",
            {"id": entry_id, "name": name},
        )

    kind = _kind_from_payload(entry_id, val)
    mode = _validate_mode(kind, str(val.get("mode") or ""))
    if kind == "tunnel":
        _validate_tunnel_val(val)
    elif kind == "pppoe":
        _validate_pppoe_val(val)
    elif kind != "unknown":
        expected_type = {"bvi": 14, "sub": 1, "physical": 3, "bond": 10}[kind]
        if val.get("type") != expected_type:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Interface payload type does not match the interface id style.",
                {"field": "type", "interface_kind": kind, "expected": expected_type, "actual": val.get("type")},
            )
    _validate_ip6_nd_racfg_payload(val, kind)
    _validate_ip_addresses(list(val.get("ip_addresses") or []))
    if op_id == "fw_config_interface" and kind in {"physical", "tunnel"}:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Physical and tunnel interfaces support PUT and GET only.",
            {"interface_kind": kind, "op_id": op_id},
        )
    if mode != "Route" and kind in ROUTE_ONLY_KINDS:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "This interface kind supports Route mode only.",
            {"interface_kind": kind, "mode": mode},
        )
    return payload


def build_interface_status_query(*, page: int | None = None, size: int | None = None) -> dict[str, Any]:
    """构建接口状态/统计/客户端租约查询的 query（补充规范 1.1）。

    ``intfStats`` 是本 op 的固定语义（规范写明固定为 true），不暴露为参数：
    不带它时 GET /api/v1/intf 只返回配置，整个 ``stat`` 块（含 dhcp_lease /
    dhcpv6_lease）都不会出现。分页参数可选，但必须为正整数。
    """
    query: dict[str, Any] = {"intfStats": "true"}
    for name, value in (("page", page), ("size", size)):
        if value is None:
            continue
        if value < 1:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Interface pagination parameter must be a positive integer.",
                {"field": name, "value": value},
            )
        query[name] = value
    return query


def _validate_counter_delta_args(entry_id: str, seconds: float) -> tuple[str, float]:
    entry = str(entry_id or "").strip()
    if not entry:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Interface id is required for counter delta sampling.",
            {"field": "id"},
        )
    try:
        window = float(seconds)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Counter sampling window must be numeric.",
            {"field": "seconds", "value": seconds},
        ) from exc
    if not 1 <= window <= 60:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Counter sampling window must be between 1 and 60 seconds.",
            {"field": "seconds", "value": seconds},
        )
    return entry, window


def build_interface_counter_delta_dry_run(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    entry_id: str,
    seconds: float,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """采样接口计数器增量的 dry-run 计划（不访问设备）。"""
    entry, window = _validate_counter_delta_args(entry_id, seconds)
    return {
        "op_id": "fw_verify_interface_counter_delta",
        "status": "dry_run",
        "execute_required": True,
        "id": entry,
        "seconds": window,
        "request": {
            "method": "GET",
            "path": "/api/v1/intf",
            "query": {"intfStats": "true"},
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "session_file": str(session_file),
        "timeout": timeout,
    }


def _extract_interface_stat(payload: dict[str, Any], entry_id: str) -> dict[str, Any]:
    vals = payload.get("vals") if isinstance(payload, dict) else None
    rows = vals if isinstance(vals, list) else []
    for row in rows:
        if not isinstance(row, dict):
            continue
        val = row.get("val") if isinstance(row.get("val"), dict) else row
        name = val.get("name") or row.get("name") or row.get("id")
        if str(name or "") != entry_id:
            continue
        stat = val.get("stat") if isinstance(val.get("stat"), dict) else row.get("stat")
        if isinstance(stat, dict):
            return stat
        return {}
    raise RunnerError(
        "RUNNER_VALIDATION_FAILED",
        "Interface id not found in device status response.",
        {"entry_id": entry_id, "interface_count": len(rows)},
    )


def _counter_int(value: Any, field: str, entry_id: str) -> int:
    try:
        return int(str(value))
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Interface counter is missing or not an integer.",
            {"entry_id": entry_id, "field": field, "value": value},
        ) from exc


def execute_interface_counter_delta(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    entry_id: str,
    seconds: float,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """两次采样接口 rx/tx 计数，返回窗口内的增量。

    用途：源进源出类用例需要断言「回程从哪个接口出」，只能看接口计数；
    success_condition 不支持跨步骤比较，故把两次采样与差值收敛到一个 op 内。
    """
    entry, window = _validate_counter_delta_args(entry_id, seconds)

    def _sample() -> dict[str, Any]:
        result = execute_interface(
            op_id="fw_verify_interface_status",
            base_url=base_url,
            session_file=session_file,
            auth_header=auth_header,
            payload=None,
            verify_tls=verify_tls,
            timeout=timeout,
            query={"intfStats": "true"},
        )
        response = result.get("response")
        return _extract_interface_stat(response if isinstance(response, dict) else {}, entry)

    first = _sample()
    time.sleep(window)
    second = _sample()

    rx1 = _counter_int(first.get("rx_packets"), "rx_packets", entry)
    rx2 = _counter_int(second.get("rx_packets"), "rx_packets", entry)
    tx1 = _counter_int(first.get("tx_packets"), "tx_packets", entry)
    tx2 = _counter_int(second.get("tx_packets"), "tx_packets", entry)
    return {
        "op_id": "fw_verify_interface_counter_delta",
        "status": "success",
        "status_code": 200,
        "id": entry,
        "seconds": window,
        "rx_packets_start": rx1,
        "rx_packets_end": rx2,
        "delta_rx": rx2 - rx1,
        "tx_packets_start": tx1,
        "tx_packets_end": tx2,
        "delta_tx": tx2 - tx1,
        "request": {
            "method": "GET",
            "path": "/api/v1/intf",
            "query": {"intfStats": "true"},
            "auth": {"name": auth_header, "value": "<session-ref>"},
        },
        "samples": 2,
    }


def fetch_interface_ip_addresses(
    *,
    base_url: str,
    session_file: Path,
    auth_header: str,
    entry_id: str,
    verify_tls: bool,
    timeout: float,
) -> list[str]:
    """P2-42：查询设备上指定接口的现值 ip_addresses（供 ``--keep-ip`` 回填）。

    背景（现场故障 PC-STRATEGYROUTE-MNG-DFX-05-03 STEP-014）：``fw_update_interface``
    是覆盖式 PUT（payload 全量替换），只传 ``--interface-enabled`` 不带
    ``--ip-address`` 时设备上的 IP 会被清空。本函数在 execute 前先 GET 一次
    现值，把 ip_addresses 回填进 payload，使「只改开关」不再丢 IP。

    兼容两种设备返回形状：``vals[i] = {"id":..., "val": {...}}`` 与扁平
    ``vals[i] = {"id":..., "ip_addresses": [...]}``。

    fail fast 原则：目标 id 在返回中不存在时抛 RUNNER_VALIDATION_FAILED，
    绝不静默返回空列表继续 PUT——那会把「清空 IP」的现场故障原样复现。
    """
    result = execute_interface(
        op_id="fw_verify_interface",
        base_url=base_url,
        session_file=session_file,
        auth_header=auth_header,
        payload=None,
        verify_tls=verify_tls,
        timeout=timeout,
    )
    response = result.get("response")
    vals = response.get("vals") if isinstance(response, dict) else None
    if not isinstance(vals, list):
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Interface keep-ip lookup failed: device response has no vals list.",
            {"op_id": "fw_verify_interface", "entry_id": entry_id},
            suggestion="Re-run without --keep-ip and pass --ip-address explicitly.",
        )
    for item in vals:
        if not isinstance(item, dict):
            continue
        # 设备 GET /api/v1/intf 返回扁平条目（标识在 name，没有 id/val 包装），
        # 早期只按 id 匹配会让 --keep-ip 恒报 "entry id not found"
        # （2026-11-24 实测：所有聚合口 update 带 --keep-ip 全部失败）。
        _val = item.get("val") if isinstance(item.get("val"), dict) else item
        _ident = item.get("id") or _val.get("name")
        if str(_ident or "") != entry_id:
            continue
        val = _val
        addresses = val.get("ip_addresses")
        # id 匹配即成功；接口本身没有 IP 时返回空列表（回填空 == 保持无 IP 的现值）。
        return [str(address) for address in addresses] if isinstance(addresses, list) else []
    raise RunnerError(
        "RUNNER_VALIDATION_FAILED",
        "Interface keep-ip lookup failed: entry id not found in device response.",
        {"entry_id": entry_id, "vals_count": len(vals)},
        suggestion=(
            "The interface id does not exist on the device (or the response is "
            "paginated). Pass --ip-address explicitly instead of --keep-ip."
        ),
    )


def find_interface_entry(
    response_payload: dict[str, Any] | None, entry_id: str
) -> dict[str, Any]:
    """在 GET /api/v1/intf 的返回中按接口名定位条目（扁平与 id/val 两种形状）。

    2026-11-09 实机（10.113.55.102 / 10.113.55.110）：GET 返回 ``vals`` 为扁平
    条目，``name`` 即接口标识；不存在 ``id`` 或 ``val`` 包装。这里同时兼容历史
    的 ``{"id": ..., "val": {...}}`` 形状，避免设备版本差异再次踩坑。
    """
    vals = response_payload.get("vals") if isinstance(response_payload, dict) else None
    if not isinstance(vals, list):
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "Interface lookup failed: device response has no vals list.",
            {"entry_id": entry_id},
        )
    for item in vals:
        if not isinstance(item, dict):
            continue
        nested = item.get("val") if isinstance(item.get("val"), dict) else None
        name = item.get("name")
        if name is None and nested is not None:
            name = nested.get("name") or item.get("id")
        if name is None:
            name = item.get("id")
        if str(name or "") == entry_id:
            return item
    raise RunnerError(
        "RUNNER_VALIDATION_FAILED",
        "Interface enable/disable lookup failed: entry id not found in device response.",
        {"entry_id": entry_id, "vals_count": len(vals)},
        suggestion="The interface id does not exist on the device; run 'interface verify' to list them.",
    )


def build_interface_toggle_body(
    entry: dict[str, Any], *, entry_id: str, enabled: bool
) -> dict[str, Any]:
    """把一条接口读回项转成 PUT /api/v1/intf 的完整 body（规范 2.1/2.2）。

    只读块 ``stat``（运行统计与客户端租约）必须剔除；其余字段原样回灌，因为
    PUT 是覆盖式替换，少一个字段设备上就少一份配置。``enabled`` 由 op 固定。
    """
    nested = entry.get("val") if isinstance(entry.get("val"), dict) else None
    source = nested if nested is not None else entry
    val = {
        key: copy.deepcopy(value)
        for key, value in source.items()
        if key not in INTERFACE_READ_ONLY_KEYS
    }
    val["name"] = str(val.get("name") or entry_id)
    val["enabled"] = bool(enabled)
    return {"id": entry_id, "val": val}


def build_interface_toggle_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    entry_id: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """启停 op 的 dry-run：PUT 的 val 只能在 execute 时由读回生成。"""
    if not entry_id:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Interface id is required.",
            {"field": "id", "op_id": op_id},
        )
    enabled = INTERFACE_POWER_OPS[op_id]
    method, _path = _method_path(op_id)
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _request_url(base_url, op_id),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": "<built at execute from the live readback of GET /api/v1/intf>",
            "query": None,
        },
        "read_plan": {
            "method": "GET",
            "url": f"{normalize_base_url(base_url)}/api/v1/intf",
            "note": (
                "Execute first reads all interfaces, locates entry_id by name, strips "
                "the read-only stat block, sets enabled, then replays the entry as "
                "{'id': entry_id, 'val': {...}} through PUT /api/v1/intf."
            ),
        },
        "entry_id": entry_id,
        "enabled": enabled,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_interface_toggle(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    entry_id: str,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """禁用/启用物理接口（读回 -> 翻转 enabled -> 原样 PUT）。

    补充规范 2.1/2.2：``enabled=false`` 会释放该接口通过 DHCP/DHCPv6 获取的
    客户端地址；``enabled=true`` 会重新申请。实机（2026-11-09，10.113.55.110
    GE0_9）验证：重放 GET 条目（剔除 stat）后 PUT 均答 200；禁用 3 秒内
    stat.is_admin_state_up=false 且 dhcp_lease/dhcpv6_lease 变空；启用后链路约
    6 秒 up、IPv4 租约约 15 秒、IPv6 租约约 18 秒陆续恢复。因此本 op 的成功只
    代表 PUT 被接受，地址是否重新获取须用 fw_verify_interface_status 复核。
    """
    try:
        enabled = INTERFACE_POWER_OPS[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this interface power operation.",
            {"op_id": op_id},
        ) from exc
    if not entry_id:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Interface id is required.",
            {"field": "id", "op_id": op_id},
        )

    readback = execute_interface(
        op_id="fw_verify_interface",
        base_url=base_url,
        session_file=session_file,
        auth_header=auth_header,
        payload=None,
        verify_tls=verify_tls,
        timeout=timeout,
    )
    entry = find_interface_entry(readback.get("response"), entry_id)
    nested = entry.get("val") if isinstance(entry.get("val"), dict) else entry
    previous_enabled = nested.get("enabled") if isinstance(nested, dict) else None
    body = build_interface_toggle_body(entry, entry_id=entry_id, enabled=enabled)

    result = execute_interface(
        op_id=op_id,
        base_url=base_url,
        session_file=session_file,
        auth_header=auth_header,
        payload=body,
        verify_tls=verify_tls,
        timeout=timeout,
    )
    result["enabled"] = enabled
    result["pre_read"] = {
        "method": "GET",
        "path": "/api/v1/intf",
        "previous_enabled": previous_enabled,
        "previous_stat_present": isinstance(entry.get("stat"), dict),
    }
    result["readback_val_keys"] = sorted(body["val"])
    return result


def validate_delete_payload(payload: dict[str, Any]) -> dict[str, str]:
    entry_id = str(payload.get("id") or "")
    _validate_deletable_interface_id(entry_id)
    return {"id": entry_id}


def _merge_update_with_current(
    payload: dict[str, Any],
    *,
    base_url: str,
    headers: dict[str, str],
    timeout: float,
    verify_tls: bool,
    clear_ip: bool = False,
) -> dict[str, Any]:
    """把 update 的目标字段合并到设备上接口的**现有对象**上。

    设备实测（2026-11-10 接口文档 + 真机）：`PUT /api/v1/intf` 的 val 必须是完整
    接口对象，`type` / `vltype` / `mode` / `mtus` 等字段若与现状不符，设备直接回
    400「不允许修改接口类型」。因此更新必须先 GET 现状再合并，只覆盖调用方显式
    给出的字段，其余原样带回去。
    """
    entry_id = str((payload or {}).get("id") or "").strip()
    desired = (payload or {}).get("val") or {}
    if not entry_id or not isinstance(desired, dict) or not desired:
        return payload

    try:
        status_code, data, _text = request_json(
            "GET",
            f"{base_url}/api/v1/intf?page=1&size=1000",
            headers=headers,
            json_payload=None,
            timeout=timeout,
            verify_tls=verify_tls,
        )
    except Exception:  # noqa: BLE001 — 读不到现状就按原 payload 下发，保持旧行为
        return payload
    if status_code != 200 or not isinstance(data, dict):
        return payload

    current = None
    for item in data.get("vals") or []:
        if isinstance(item, dict) and str(item.get("name")) == entry_id:
            current = item
            break
    if current is None:
        return payload

    merged = dict(current)
    for _k, _v in desired.items():
        # 2026-11-10：CLI 在没给 --ip-address 时会把 ip_addresses 置成 []，
        # 直接 merged.update 会用空列表覆盖设备现值 -> 只改开关（如
        # --no-ipv4-reverse-path / --disable）就把接口 IP 清空，业务链路直接断
        # （真机实测 GE5_2 的 10.1.1.1/24 被抹掉，整批打流 100% 丢包）。
        # 未显式指定地址时保留现值；确实要清地址用 --clear-ip（聚合成员口入 bond
        # 前必须先清 IP，否则设备回 eIntfBondUnexpectedPort2）或 --payload-json。
        if _k == "ip_addresses" and not _v and current.get(_k) and not clear_ip:
            continue
        merged[_k] = _v
    merged["name"] = entry_id
    return {"id": entry_id, "val": merged}


def build_interface_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    verify_tls: bool,
    timeout: float,
    query: dict[str, Any] | None = None,
    keep_ip: bool = False,
    clear_ip: bool = False,
) -> dict[str, Any]:
    method, _path = _method_path(op_id)
    result = {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _request_url(base_url, op_id, payload=payload, query=query),
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None if op_id in NO_BODY_OPS else payload,
            "query": dict(query) if query else None,
        },
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }
    # P2-42：dry-run 不发查询请求，无法回填现值 IP；此处只标注 --keep-ip 意图，
    # 提醒调用方 execute 时会先 GET 现值回填 ip_addresses 再 PUT。
    if keep_ip:
        result["keep_ip"] = True
        result["keep_ip_note"] = (
            "On --execute the runner looks up the current device ip_addresses for "
            "this id and fills them into the PUT payload before sending, so that "
            "omitted --ip-address does not wipe existing IPs (full-replacement PUT)."
        )
    # 2026-11-11：--clear-ip 明确要求清空接口地址（聚合成员口入 bond 前必须清 IP）。
    # 与 --keep-ip 互斥，同时给由 CLI 侧拒绝。
    if clear_ip:
        result["clear_ip"] = True
        result["clear_ip_note"] = (
            "On --execute the runner sends an empty ip_addresses for this id, "
            "removing all IPv4/IPv6 addresses from the interface."
        )
    return result


def _inject_pppoe_secret(
    payload: dict[str, Any] | None,
    *,
    base_url: str,
    pppoe_password_env: str | None,
    timeout: float,
    verify_tls: bool,
) -> bool:
    """execute 前把 pppoe 块中的占位符替换为 RSA 密文（方案 A，对齐 pppoe.py）。

    仅处理构建路径产生的占位符（PPPOE_PASSWORD_PLACEHOLDER）；通过
    --payload-json/--payload-file 显式直传的完整 payload 若 password 不是占位符
    则原样放行（调用方自带密文或自担风险），不在此加密也不回写明文。
    """
    if payload is None:
        return False
    val = payload.get("val")
    pppoe = val.get("pppoe") if isinstance(val, dict) else None
    if not isinstance(pppoe, dict) or pppoe.get("password") != PPPOE_PASSWORD_PLACEHOLDER:
        return False
    if not pppoe_password_env:
        raise RunnerError(
            "RUNNER_CREDENTIAL_MISSING",
            "PPPoE dial password environment variable name is required when "
            "using --execute with a PPPoE interface.",
            {"missing": "pppoe_password_env"},
            suggestion="Pass --pppoe-password-env <ENV> holding the dial password; "
            "the runner reads it at execute time and never prints it.",
        )
    dial_secret = os.environ.get(pppoe_password_env)
    if dial_secret is None or not dial_secret:
        raise credential_missing_error(pppoe_password_env)
    encrypted_secret = _encrypt_password(
        base_url, dial_secret, timeout=timeout, verify_tls=verify_tls
    )
    pppoe["password"] = encrypted_secret
    return True


def execute_interface(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    payload: dict[str, Any] | None,
    verify_tls: bool,
    timeout: float,
    pppoe_password_env: str | None = None,
    query: dict[str, Any] | None = None,
    retries: int = 0,
    retry_backoff_seconds: float = 1.0,
    aggregate_page_size: int | None = None,
    clear_ip: bool = False,
) -> dict[str, Any]:
    method, path = _method_path(op_id)
    password_encrypted = False
    if op_id not in NO_BODY_OPS and payload is not None:
        password_encrypted = _inject_pppoe_secret(
            payload,
            base_url=base_url,
            pppoe_password_env=pppoe_password_env,
            timeout=timeout,
            verify_tls=verify_tls,
        )
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    session_value = str(session_payload["session_value"])
    header_value = f"Bearer {session_value}" if auth_header == "Authorization" else session_value
    headers = {"Content-Type": "application/json", auth_header: header_value}

    # 2026-11-10：update 需要「读现状 → 合并 → 回写」，否则 type/vltype 与现状不一致
    # 会被设备判成「修改接口类型」直接 400。
    if op_id == "fw_update_interface" and isinstance(payload, dict):
        payload = _merge_update_with_current(
            payload, base_url=base_url, headers=headers,
            timeout=timeout, verify_tls=verify_tls,
            clear_ip=clear_ip,
        )

    def _fetch_single(page_number: int | None, page_size: int | None) -> tuple[int, dict[str, Any], str]:
        # 聚合模式下按内部翻页参数拼 query；非聚合路径（page_number=None）保持既有
        # query 透传行为不变（verify 带 page/size 时分页、不带时全量）。
        page_query = dict(query) if query else None
        if op_id == "fw_verify_interface" and page_number is not None:
            page_query = {"page": page_number, "size": page_size}
        return request_json(
            method,
            _request_url(base_url, op_id, payload=payload, query=page_query),
            headers=headers,
            json_payload=None if op_id in NO_BODY_OPS else payload,
            timeout=timeout,
            verify_tls=verify_tls,
        )

    # P2 大批量 verify 缺口：--page-size 开启内部翻页聚合（默认 None 行为不变），
    # 避免 --size 5000 之类的单次超大查询让 DUT 长时间无响应直至连接中断。
    if aggregate_page_size is not None and method == "GET":
        response_payload = fetch_all_pages(
            lambda page_number, page_size: response_payload_or_raise(
                op_id, method, _fetch_single(page_number, page_size)
            ),
            page_size=aggregate_page_size,
        )
        status_code = 200
    else:
        # P2 delete 未就绪缺口：删除类 op 支持可选内部重试（默认 retries=0 行为不变）。
        status_code, response_payload, _text = request_json_with_retries(
            lambda: _fetch_single(None, None),
            retries=retries if op_id in RETRYABLE_DELETE_OPS else 0,
            backoff_seconds=retry_backoff_seconds,
        )
    success_status = GET_SUCCESS_STATUS if method == "GET" else SUCCESS_STATUS
    if status_code not in success_status:
        raise_if_device_session_rejected(status_code, response_payload)
        # 幂等「目标状态已达成」归一（2026-09-21 补齐，与 nat / policy_route / timeobject 同款）：
        # 删除的创建步回滚与用例清理步会重复删除同一接口，第二次设备答
        # 400 eIntfGetTypeByName「unknow interface GE0_3.100」——语义上「接口不存在 ==
        # 目标状态已达成」，不构成残留。此前本函数未接入归一，致 fw_delete_interface 的
        # 回滚恒报 CLEANUP_FAILED 假阳性（策略配置 run-20260921-190022 实测 3 条；
        # 历史 run 同类 14 条，errMsg 全为 unknow interface {bond1,GE0_3.100,bvi1}）。
        # 登记表 IDEMPOTENT_ERROR_TYPES 是唯一门：未登记的 op（创建 / 查询 / 未登记更新）
        # 天然免疫，非删除类失败行为零变化 —— 故 eIntfGetTypeByName 见于
        # fw_config_interface 的「配置不存在接口」负例时仍按原 CONFIG_REJECTED 判定。
        # 反例（**不得**归一）：eIntfisRefed「该接口已被引用」—— 删除确实未完成，是真失败。
        # extra_details 保留本函数旧分支的诊断键（response_keys），幂等命中时既有键集合
        # 仍为「追加而非替换」。
        try:
            raise_if_resource_not_found(
                status_code,
                response_payload,
                op_id=op_id,
                extra_details={"response_keys": sorted(response_payload.keys())},
            )
        except RunnerError as _idem:
            # 2026-11-24：登记表命中的删除类 op，设备答「对象不存在」时应按**成功**返回。
            # 语义就是 raise_if_resource_not_found 自己的文案：「目标状态已达成」。
            # 此前它抛 RESOURCE_NOT_FOUND，CLI 以非零退出，case_runner 把用例首步
            # 「前置清理：删除可能残留的聚合口」判 FAIL —— 142 条聚合接口用例一条都
            # 跑不起来（run-20261124-112751 实测 STEP-000 FAIL）。
            # 门控仍是登记表 + is_resource_not_found 双条件，非幂等 op 与真失败
            # （如 eIntfisRefed「接口被引用」）行为逐字不变。
            _det = getattr(_idem, "details", None) or {}
            # 判据是 details 里的设备原始类型 + 幂等键（error_code 仍是
            # RUNNER_CONFIG_REJECTED/exit 48，与调用点既有分支逐字一致）
            if not (_det.get("idempotent") is True and _det.get("error_type") == "RESOURCE_NOT_FOUND"):
                raise
            return {
                "op_id": op_id,
                "status": "success",
                "status_code": status_code,
                "idempotent": True,
                "request": {
                    "method": method,
                    "path": path,
                    "auth": {"name": auth_header, "value": "<session-ref>"},
                    "query": dict(query) if query else None,
                },
                "response": {
                    **(response_payload if isinstance(response_payload, dict) else {}),
                    "msg": "resource already absent; goal state reached",
                    "idempotent": True,
                },
            }
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID" if method == "GET" else "RUNNER_CONFIG_REJECTED",
            "Interface device request did not return a success status.",
            {
                "op_id": op_id,
                "status_code": status_code,
                "err_code": response_payload.get("errCode"),
                "err_msg": response_payload.get("errMsg") or response_payload.get("message"),
                "response_keys": sorted(response_payload.keys()),
            },
            suggestion=_interface_error_suggestion(payload, response_payload),
        )
    result: dict[str, Any] = {
        "op_id": op_id,
        "status": "success",
        "status_code": status_code,
        "request": {
            "method": method,
            "path": path,
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "query": dict(query) if query else None,
        },
        "response": response_payload,
    }
    if password_encrypted:
        result["password_encrypted"] = True
    # ── #batch-result（区域 #batch-result；STORY-REM-02-03 R1 接线，2026-09-17）──
    # CT-REM-ATOM-RESULT v1.0（**追加式**）：delete-batch 的输出体并入五键
    # count / success_count / failed_count / failed[] / per_item_result；既有键
    # （op_id / status / status_code / request / response / password_encrypted）
    # **不改名、不移动、不删除**。五键语义与保守口径由 runner/batch.py#batch-result
    # 承担（STORY-REM-02-03 定稿，本处只读消费，不复制、不修改）：
    #   per_item_result=True  设备逐条结果与请求条目数一一对应且每条可判定 -> 可采信；
    #   per_item_result=False 能力边界 -> 计数 None（**None != 0**）、failed == []，
    #                         消费方**不得**解读为「无失败」，须触发回查（02-02）。
    # requested_count 取请求侧事实（payload 内 body.id 总数，不由设备推断）；载荷非
    # 批量形态时计数 < 1 -> helper 既有 fail-loud 契约（RUNNER_VALIDATION_FAILED），
    # 不产出 count: 0 的非法契约体、也不静默省略五键。摘要入口就地导入：本 Story 不
    # 触碰 02-04 已定稿的 import 行（区域所有权 ADR-REM-06）。
    if op_id in BATCH_OPS:
        from atomic_ops.runner.batch import summarize_batch_result

        result.update(
            summarize_batch_result(
                response_payload,
                requested_count=_batch_delete_requested_count(payload),
            )
        )
    # 2026-11-13 BIZ-IF-012：接口查询输出接口名→MTU 映射，供 MTU 配置用例断言
    # （success_condition 只支持字典点号路径，不支持列表下标）。
    if op_id == "fw_verify_interface":
        vals = response_payload.get("vals") if isinstance(response_payload, dict) else None
        rows = vals if isinstance(vals, list) else []
        interfaces: list[dict[str, Any]] = []
        interface_mtus: dict[str, Any] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            val = row.get("val") if isinstance(row.get("val"), dict) else row
            name = val.get("name") or row.get("id")
            mtus = val.get("mtus")
            first_mtu = mtus[0] if isinstance(mtus, list) and mtus else None
            interfaces.append(
                {
                    "id": row.get("id"),
                    "name": name,
                    "mtus": mtus,
                    "mtu": first_mtu,
                    "enabled": val.get("enabled"),
                    "ip_addresses": val.get("ip_addresses"),
                }
            )
            if name:
                interface_mtus[str(name)] = first_mtu
        result["interfaces"] = interfaces
        result["interface_mtus"] = interface_mtus
        result["interface_count"] = len(interfaces)
    # 状态/租约查询（补充规范 1.1）：附加两个汇总键，原始 vals/stat 仍原样保留。
    # client_lease_count 统计「持有至少一条 v4 或 v6 客户端动态租约」的接口数。
    if op_id == "fw_verify_interface_status":
        vals = response_payload.get("vals") if isinstance(response_payload, dict) else None
        rows = vals if isinstance(vals, list) else []
        result["interface_count"] = len(rows)
        result["client_lease_count"] = sum(
            1
            for row in rows
            if isinstance(row, dict)
            and isinstance(row.get("stat"), dict)
            and (row["stat"].get("dhcp_lease") or row["stat"].get("dhcpv6_lease"))
        )
    return result


# ── #batch-result（区域 #batch-result；STORY-REM-02-03 R1 接线，2026-09-17）──
# 本区域只新增两样东西，供 execute_interface 的返回构造处接线（见上）：
# ① 批量删除 op 集合（与 policy_route.py 既有 BATCH_OPS 同型；两族各自持有）；
# ② `_batch_delete_requested_count()`（请求侧条目总数推导）。
# 五键契约本体（判定 / 保守降级 / 只读语义）在 runner/batch.py#batch-result
# （STORY-REM-02-03 定稿），本区域**只读消费、不复制、不修改**。
BATCH_OPS = {"fw_delete_batch_interface"}


def _batch_delete_requested_count(payload: dict[str, Any] | None) -> int:
    """推导批量删除请求的条目总数（= batch 内各 item ``body.id`` 长度之和）。

    与 ``policy_route.py`` 的同名 helper 为**同构副本**（两族模块各自持有；共享落点
    runner/batch.py#batch-result 已定稿、按派单禁改，故不做二次编辑）。

    承载形态由 ``#batch-id-list``（STORY-REM-02-04）保证：``single_item`` 为 1 item ×
    N id、``per_id_item`` 为 N item × 1 id，两种形态 id 总数一致（= 请求条目数 N）。
    形状不符（非批量载荷）时返回 0 —— 由 ``summarize_batch_result`` 的既有 fail-loud
    契约显式失败（不产出非法 ``count``，也不静默省略五键）。
    """
    batch = payload.get("batch") if isinstance(payload, dict) else None
    if not isinstance(batch, list):
        return 0
    total = 0
    for item in batch:
        body = item.get("body") if isinstance(item, dict) else None
        ids = body.get("id") if isinstance(body, dict) else None
        if isinstance(ids, list):
            total += len(ids)
    return total


def _interface_error_suggestion(
    payload: dict[str, Any] | None,
    response_payload: dict[str, Any],
) -> str | None:
    # 设备实测（2026-09-11，10.113.55.61）：bridge.interfaces 带成员创建/更新 BVI 被
    # eRequestParam（"添加Vlan接口失败"/"创建Vlan接口失败"）拒绝的唯一原因是成员口状态
    # 不满足：成员口必须是 Switch 模式、pvid 等于 BVI instance、linkType 为 1（access）。
    # linkType 为 2（trunk）或 pvid 不匹配都会被拒；省略 --link-type 时设备默认为 2。
    val = (payload or {}).get("val")
    bvi = val.get("bvi") if isinstance(val, dict) else None
    bridge = bvi.get("bridge") if isinstance(bvi, dict) else None
    has_member = isinstance(bridge, dict) and bool(bridge.get("interfaces"))
    if has_member and response_payload.get("errCode") == "eRequestParam":
        return (
            "BVI bridge member ports must be Switch mode with pvid equal to the BVI "
            "instance and linkType 1 (access) before the BVI is created. Prepare the "
            "member port with fw_update_interface (--mode Switch --pvid <bvi-instance> "
            "--link-type 1) first, then retry this operation."
        )
    return None


def _request_url(
    base_url: str,
    op_id: str,
    *,
    payload: dict[str, Any] | None = None,
    query: dict[str, Any] | None = None,
) -> str:
    _method, path = _method_path(op_id)
    url = f"{normalize_base_url(base_url)}{path}"
    if op_id == "fw_delete_interface":
        entry_id = str((payload or {}).get("id") or "")
        _validate_deletable_interface_id(entry_id)
        url = f"{url}?{urlencode({'id': entry_id})}"
    elif op_id in {"fw_verify_interface", "fw_verify_interface_status"} and query:
        # 设备实测（2026-09-10）：GET /api/v1/intf?page=N&size=M 返回分页 vals，count 保持总数
        # 2026-11-09：状态查询另带 intfStats=true（固定），stat 块随之返回。
        url = f"{url}?{urlencode(query)}"
    return url


def _method_path(op_id: str) -> tuple[str, str]:
    try:
        return INTERFACE_ENDPOINTS[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this interface operation.",
            {"op_id": op_id},
        ) from exc


def _base_val(
    *,
    name: str,
    desc: str,
    enabled: bool,
    level: int,
    mode: str,
    ip_addresses: list[str],
    link_type: int | None,
    ipv4_gateway: str | None = None,
    ipv4_reverse_path: bool = False,
    mtu: int | None = None,
) -> dict[str, Any]:
    # ipv4_gateway / ipv4_reverse_path 是「源进源出」的落点（CFG-OUTINTF-018）：
    # 缺省值保持既有行为（空串 / False），只有显式传参才改变下发内容。
    # 2026-11-13 BIZ-IF-012：--mtu 只改 mtus[0]（MTU），其余 3 个槽位保持 0。
    if mtu is not None and (int(mtu) < 68 or int(mtu) > 9216):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Interface MTU must be between 68 and 9216.",
            {"field": "mtu", "value": mtu},
        )
    mtus = [int(mtu), 0, 0, 0] if mtu is not None else [1500, 0, 0, 0]
    val: dict[str, Any] = {
        "vltype": "VPP",
        "name": name,
        "desc": desc,
        "enabled": enabled,
        "level": level,
        "ipv4_gateway": ipv4_gateway or "",
        "ipv4_reverse_path": bool(ipv4_reverse_path),
        "ipv6_reverse_path": False,
        "ipv6_gateway": "",
        "mtus": mtus,
        "ipv4_address_mode_config": {"address_mode": 0},
        "ipv6_address_mode_config": {
            "dhcp_client_setting": {},
            "address_mode": 0,
        },
        "ip_addresses": ip_addresses,
        "service": {"https": False, "ssh": False, "ping": False},
        "sip": [],
        "smac": [],
        "mode": mode,
    }
    if link_type is not None:
        val["linkType"] = _validate_non_negative_int("link_type", link_type)
    return val


def _apply_bvi(
    val: dict[str, Any],
    entry_id: str,
    bvi_instance: int | None,
    parent_name: str | None = None,
) -> None:
    # 透传：id 格式不做强校验（DUT 校验无效值），正则仅用于提取 instance。
    # 提取不到且未显式传 bvi_instance 时回退 0，不拒绝。
    match = BVI_ID_RE.match(entry_id)
    if match is not None and bvi_instance is None:
        instance = int(match.group("instance"))
    elif bvi_instance is not None:
        instance = _validate_non_negative_int("bvi_instance", bvi_instance)
    else:
        digits = re.search(r"(\d+)", entry_id)
        instance = int(digits.group(1)) if digits else 0
    # bridge.interfaces 成员结构（真相源：Web UI 手工添加成员的真实下发报文，2026-09-10）：
    # [{"name": "GE0_2", "bridged_virtual_interface": false, "split_horizon_group": 0}]
    # --parent-name 提供可选成员接口名；未提供时为空（无成员 BVI）。
    interfaces: list[dict[str, Any]] = []
    if parent_name:
        interfaces = [
            {"name": parent_name, "bridged_virtual_interface": False, "split_horizon_group": 0}
        ]
    val.update(
        {
            "linkType": val.get("linkType", 0),
            "type": 14,
            "bvi": {
                "instance": instance,
                "bridge": {
                    "name": entry_id,
                    "interfaces": interfaces,
                    "flood": True,
                    "unknown_unicast_flood": True,
                    "forward": True,
                    "learn": True,
                    "arp_termination": False,
                    "arp_termination_table": [],
                },
            },
        }
    )


def _apply_sub(val: dict[str, Any], entry_id: str, parent_name: str | None, sub_id: int | None) -> None:
    # 透传：id 格式不做强校验（DUT 校验无效值），正则仅用于提取 parent/sub_id。
    # 提取不到时从 id 按 '.' 拆分，仍拆分不出则回退参数或 0，不拒绝。
    match = SUB_ID_RE.match(entry_id)
    if match is not None:
        parent = parent_name or match.group("parent")
        parsed_sub_id = int(sub_id) if sub_id is not None else int(match.group("sub_id"))
    elif "." in entry_id:
        parent_part, _, sub_part = entry_id.rpartition(".")
        parent = parent_name or parent_part or entry_id
        parsed_sub_id = int(sub_id) if sub_id is not None else (int(sub_part) if sub_part.isdigit() else 0)
    else:
        parent = parent_name or entry_id
        parsed_sub_id = int(sub_id) if sub_id is not None else 0
    val.update(
        {
            "linkType": val.get("linkType", 0),
            "type": 1,
            "sub": {"parent_name": parent, "sub_id": parsed_sub_id},
        }
    )


def _apply_ip6_nd_racfg(
    val: dict[str, Any],
    *,
    interface_kind: str,
    ip6_nd_prefixes: list[str] | None,
    ip6_racfg_suppress: int | None,
) -> None:
    # ip6_nd / ip6_racfg 支持 bvi/sub/physical（physical 于 2026-11-09 由
    # dhcp补充opAPI规范文档 §1.2 的静态地址示例 + 10.113.55.110 实机 readback 证实：
    # GE0_9 静态配置下设备确实回读这两个键）；均为可选，未指定时不下发对应字段。
    if interface_kind not in IP6_ND_RACFG_KINDS:
        if ip6_nd_prefixes or ip6_racfg_suppress is not None:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ip6_nd and ip6_racfg parameters support bvi, sub and physical interfaces only.",
                {"interface_kind": interface_kind, "field": "ip6_nd/ip6_racfg"},
            )
        return
    if ip6_nd_prefixes:
        val["ip6_nd"] = {"ip_prefix": _validate_ip6_nd_prefixes(ip6_nd_prefixes)}
    if ip6_racfg_suppress is not None:
        val["ip6_racfg"] = {"suppress": _validate_ip6_racfg_suppress(ip6_racfg_suppress)}


def _validate_ip6_nd_racfg_payload(val: dict[str, Any], kind: str) -> None:
    # 透传完整 payload（--payload-json/--payload-file）时校验 ip6_nd/ip6_racfg 字段。
    has_nd = "ip6_nd" in val
    has_racfg = "ip6_racfg" in val
    if not (has_nd or has_racfg):
        return
    if kind not in IP6_ND_RACFG_KINDS:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ip6_nd and ip6_racfg parameters support bvi, sub and physical interfaces only.",
            {"interface_kind": kind, "field": "ip6_nd/ip6_racfg"},
        )
    if has_nd:
        ip6_nd = val["ip6_nd"]
        if not isinstance(ip6_nd, dict) or not isinstance(ip6_nd.get("ip_prefix"), list):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ip6_nd must be an object like {ip_prefix: [<ipv6-cidr>, ...]}.",
                {"field": "ip6_nd"},
            )
        _validate_ip6_nd_prefixes(list(ip6_nd["ip_prefix"]))
    if has_racfg:
        ip6_racfg = val["ip6_racfg"]
        if not isinstance(ip6_racfg, dict) or "suppress" not in ip6_racfg:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ip6_racfg must be an object like {suppress: 0|1}.",
                {"field": "ip6_racfg"},
            )
        _validate_ip6_racfg_suppress(ip6_racfg["suppress"])


def _validate_ip6_nd_prefixes(prefixes: list[str]) -> list[str]:
    validated: list[str] = []
    for item in prefixes:
        if not isinstance(item, str) or "/" not in item:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ip6_nd prefix must be an IPv6 CIDR string.",
                {"field": "ip6_nd.ip_prefix", "value": item},
            )
        try:
            IPv6Network(item, strict=False)
        except (AddressValueError, NetmaskValueError, ValueError) as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ip6_nd prefix must be a valid IPv6 CIDR network.",
                {"field": "ip6_nd.ip_prefix", "value": item},
            ) from exc
        validated.append(item)
    return validated


def _validate_ip6_racfg_suppress(value: int) -> int:
    parsed = _validate_non_negative_int("ip6_racfg.suppress", value)
    if parsed not in (0, 1):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ip6_racfg.suppress must be 0 or 1.",
            {"field": "ip6_racfg.suppress", "value": parsed},
        )
    return parsed


def _apply_physical(val: dict[str, Any], entry_id: str) -> None:
    # 接口 ID 不做格式校验，直接透传；ID 不存在时由防火墙返回错误。
    # 不同型号防火墙物理口命名不同（如 GE0_5 / TE0_9 / TTE0_1），不能在此限定前缀。
    val["type"] = 3


def _apply_pppoe(
    val: dict[str, Any],
    entry_id: str,
    pppoe_username: str | None,
    *,
    require_username: bool = True,
) -> None:
    # PPPoE 叠加在物理接口上（type=3），另设 pppoe 子对象（username/password）
    # 并将 IPv4 地址模式置为 2（PPPoE 动态获取，对齐 DUT2 TE0_8 已调通配置）。
    # 接口 ID 沿用物理口命名（如 TE0_8），不做格式校验，直接透传。
    # 2026-09 起 password 不再接受明文（原 --pppoe-password / pppoe_password 参数已
    # 删除，见 run_interface.py 的 --pppoe-password-env）：构建期只放占位符，
    # execute 时由 execute_interface 读取密码环境变量并 RSA 加密后替换，
    # 明文从不进入 payload 构造/输出（对齐 pppoe-config 安全口径）。
    #
    # 2026-11-11（问题修复）：fw_update_interface 的**回滚**场景（env release 把
    # PPPoE 口转回普通物理口，args 只含 {interface_kind: pppoe, mode, ip_address}）
    # 不需要拨号账号。require_username=False 且 username 为空时：不写 pppoe 子对象、
    # 不设 type=3、不设 address_mode=2——payload 即普通物理口覆盖式 update，
    # 设备侧按普通口清除拨号配置与 IP。create（fw_config_interface）仍强制账号。
    if not require_username and not pppoe_username:
        # 设备实测（2026-11-11）：update 不带 type 时回 eRequestParam
        # "接口类型不属于sub、bond、bvi"——普通物理口 update 必须显式带 type=3。
        val["type"] = 3
        return
    _validate_non_empty("pppoe_username", pppoe_username or "")
    val["type"] = 3
    val["pppoe"] = {"username": pppoe_username, "password": PPPOE_PASSWORD_PLACEHOLDER}
    val["ipv4_address_mode_config"]["address_mode"] = 2


def _apply_bond(
    val: dict[str, Any],
    entry_id: str,
    bond_id: int | None,
    bond_members: list[str],
    bond_mode: int,
    bond_lb: int,
) -> None:
    match = BOND_ID_RE.match(entry_id)
    # 透传：id 格式不做强校验（DUT 校验无效值），正则仅用于提取 bond_id。
    # 提取不到时回退显式参数或 id 内数字，再回退 0。
    if match is not None and bond_id is None:
        parsed_bond_id = int(match.group("bond_id"))
    elif bond_id is not None:
        parsed_bond_id = _validate_non_negative_int("bond_id", bond_id)
    else:
        digits = re.search(r"(\d+)", entry_id)
        parsed_bond_id = int(digits.group(1)) if digits else 0
    if not bond_members:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "At least one bond member is required.",
            {"field": "bond_member"},
        )
    # bond 成员名透传不校验格式（不同型号物理口命名不同，GE0_5 / TE0_9 / TTE0_1）。
    bonded_interfaces = [
        {"name": member, "is_passive": False, "is_long_timeout": False} for member in bond_members
    ]
    val.update(
        {
            "type": 10,
            "bond": {
                "id": parsed_bond_id,
                "mode": _validate_non_negative_int("bond_mode", bond_mode),
                "lb": _validate_non_negative_int("bond_lb", bond_lb),
                "bonded_interfaces": bonded_interfaces,
            },
        }
    )


def _apply_tunnel(
    val: dict[str, Any],
    entry_id: str,
    tunnel_type: str | None,
    src_addr: str | None,
    dst_addr: str | None,
    *,
    gre_tunnel_type: int,
    gre_key: int | None,
    gre_check_sum: bool | None,
    gre_keepalive_enable: bool | None,
) -> None:
    # 透传：tunnel id 格式不做强校验（DUT 校验无效值），仅保留业务约束。
    if tunnel_type not in TUNNEL_TYPE_CODES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "IP tunnel type is unsupported.",
            {"tunnel_type": tunnel_type, "allowed": sorted(TUNNEL_TYPE_CODES)},
        )
    _validate_tunnel_endpoints(tunnel_type, src_addr or "", dst_addr or "")
    val["type"] = TUNNEL_TYPE_CODES[tunnel_type]
    if tunnel_type == "gre":
        # 2026-10-12：同 iptun runner —— key/check_sum/keepalive_enable 为可选字段，
        # 部分设备型号的 GreLink 模型不含，缺省不携带（仅在显式请求时下发）。
        gre_val: dict[str, Any] = {
            "tunnel_type": _validate_non_negative_int("gre_tunnel_type", gre_tunnel_type),
            "src_addr": src_addr,
            "dst_addr": dst_addr,
        }
        if gre_key is not None:
            gre_val["key"] = _validate_non_negative_int("gre_key", gre_key)
        # 2026-11-13：显式 False 也要下发（False ≠ 未传；True/False 均来自用例意图）
        if gre_check_sum is not None:
            gre_val["check_sum"] = bool(gre_check_sum)
        if gre_keepalive_enable is not None:
            gre_val["keepalive_enable"] = bool(gre_keepalive_enable)
        val["gre"] = gre_val
    else:
        val["ipip"] = {"src_addr": src_addr, "dst_addr": dst_addr}


def _validate_pppoe_val(val: dict[str, Any]) -> None:
    if val.get("type") != 3:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "PPPoE interface must use physical type (3).",
            {"field": "type", "actual": val.get("type")},
        )
    pppoe = val.get("pppoe")
    # 2026-09-09：enabled=false（断开/下接口）免凭据——断开不重配凭据，且设备重启
    # 密钥轮换后旧密文不可解密（现场 eIntfPppoeDecryptError 实证）；type/address_mode
    # 校验保留。enable/配置路径仍强制 pppoe 块（username+password）。
    if val.get("enabled") is not False and (
        not isinstance(pppoe, dict) or not pppoe.get("username") or not pppoe.get("password")
    ):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "PPPoE interface requires a pppoe object with username and password.",
            {"field": "pppoe"},
        )
    address_mode = (val.get("ipv4_address_mode_config") or {}).get("address_mode")
    if address_mode != 2:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "PPPoE interface requires ipv4 address_mode=2.",
            {"field": "ipv4_address_mode_config.address_mode", "actual": address_mode},
        )


def _validate_tunnel_val(val: dict[str, Any]) -> None:
    type_code = val.get("type")
    if type_code not in TUNNEL_TYPE_CODES_SET:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Tunnel interface val.type must be 15 (4over6), 16 (6over4), or 11 (gre).",
            {"field": "type", "actual": type_code},
        )
    ipip = val.get("ipip")
    gre = val.get("gre")
    if type_code == 11:
        if not isinstance(gre, dict) or ipip is not None:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "GRE tunnel interface (type 11) requires a gre subobject and must not carry ipip.",
                {"field": "gre"},
            )
        _validate_tunnel_endpoints("gre", str(gre.get("src_addr") or ""), str(gre.get("dst_addr") or ""))
    else:
        if not isinstance(ipip, dict) or gre is not None:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "IP-in-IP tunnel interface (type 15/16) requires an ipip subobject and must not carry gre.",
                {"field": "ipip"},
            )
        tunnel_type = TUNNEL_TYPE_BY_CODE[type_code]
        _validate_tunnel_endpoints(tunnel_type, str(ipip.get("src_addr") or ""), str(ipip.get("dst_addr") or ""))


def _validate_tunnel_endpoints(tunnel_type: str, src_addr: str, dst_addr: str) -> None:
    _validate_non_empty("src_addr", src_addr)
    _validate_non_empty("dst_addr", dst_addr)
    try:
        src_ip = ip_address(src_addr)
        dst_ip = ip_address(dst_addr)
    except AddressValueError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Tunnel endpoint address is invalid.",
            {"src_addr": src_addr, "dst_addr": dst_addr},
        ) from exc
    if tunnel_type == "4over6":
        if not (isinstance(src_ip, IPv6Address) and isinstance(dst_ip, IPv6Address)):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "4over6 tunnel endpoints must be IPv6 addresses.",
                {"src_addr": src_addr, "dst_addr": dst_addr},
            )
    elif tunnel_type == "6over4":
        if not (isinstance(src_ip, IPv4Address) and isinstance(dst_ip, IPv4Address)):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "6over4 tunnel endpoints must be IPv4 addresses.",
                {"src_addr": src_addr, "dst_addr": dst_addr},
            )
    # gre 不限制 IP 版本，仅校验地址合法。


def _apply_mode_fields(
    val: dict[str, Any],
    interface_kind: str,
    mode: str,
    *,
    pvid: int,
    allow_pass: str | None,
    link_type: int | None,
) -> None:
    if mode == "Route":
        return
    val["tag_rw_option"] = 0
    val["pvid"] = _validate_positive_int("pvid", pvid)
    if "linkType" not in val:
        val["linkType"] = 1 if interface_kind == "bond" else 2
    if link_type is not None:
        val["linkType"] = _validate_non_negative_int("link_type", link_type)
    if mode == "Monitor":
        val["allowPass"] = allow_pass if allow_pass is not None else "1-4094"
    elif mode in {"Switch", "Pair"}:
        val["allowPass"] = allow_pass if allow_pass is not None else ""


def _apply_garp(
    val: dict[str, Any],
    enable: bool | None,
    interval: int | str | None,
) -> None:
    """免费 ARP 定时发送（接口级，PUT /api/v1/intf 的 val 字段）。

    设备契约（2026-09-12 实测确立，非推断）：
      - 端点/范围：与接口配置**同一个请求** `PUT /api/v1/intf`，**接口级**
        （证据：设备前端 `EditIntf` 弹窗把两字段摊进接口对象全量后保存）
      - `enable_garp_timed_send`: bool，对应 UI 开关「定时发送免费arp」
      - `garp_send_interval`: 秒，UI 标注 1-3600；**仅启用时下发**
        （关闭时 UI 发 `undefined` → JSON 丢弃该字段，故关闭态 GET 看不到它）
      - 实测往返：写 true/30 → `GET /api/v1/intf` 回读 true/30；置回 false 还原

    设计取舍：
      - 两参都未传 -> 不触碰该配置（新建时走设备默认）
      - 只给 interval 不给 enable -> **隐含启用**；否则设备会把 interval 当无效配置丢弃，
        造成「配了但没生效」的静默空转，比隐式启用更糟
      - **不校验 1-3600 范围**：非法值（0 / 超上限 / 非数字）原样透传由 DUT 校验报错
        （CR-039 同口径：runner 侧不拦非法值，负例才测得到设备真实行为）
    """
    if enable is None and interval is None:
        return
    if interval is not None and enable is None:
        enable = True
    val["enable_garp_timed_send"] = bool(enable)
    if enable and interval is not None:
        # 数字串（CLI 传入的 "30"）归一为 int；非数字原样透传，交给 DUT 报错
        if isinstance(interval, str):
            stripped = interval.strip()
            interval = int(stripped) if stripped.lstrip("-").isdigit() else interval
        val["garp_send_interval"] = interval


def _apply_address_modes(
    val: dict[str, Any],
    *,
    interface_kind: str,
    ipv4_address_mode: int | None,
    ipv6_address_mode: int | None,
    ipv6_install_default_route: bool | None,
) -> None:
    """地址获取方式（DHCP 客户端 ↔ 静态地址），PUT /api/v1/intf 的 val 字段。

    设备契约（2026-11-09 依据 dhcp补充opAPI规范文档 §1.1-§1.3，并在
    10.113.55.110 GE0_9 上实机往返）：

      - 静态：``ipv4_address_mode_config={"address_mode": 0}``、
        ``ipv6_address_mode_config={"dhcp_client_setting": {},
        "address_mode": 0, "install_default_route": false}``，地址写在
        ``ip_addresses``。
      - IPv4 DHCP：``ipv4_address_mode_config={"dhcp_client_setting": {},
        "address_mode": 1}``，``ip_addresses=[]``。
      - IPv6 DHCP：``ipv6_address_mode_config={"dhcp_client_setting": {},
        "address_mode": 1, ...}``，``ip_addresses=[]``。

    设计取舍：
      - 三个参数都未传 -> 不触碰（保持 ``_base_val`` 的静态缺省，既有行为不变）。
      - 切换只负责「获取方式」这一个字段；``ip_addresses`` 是否清空由调用方
        决定（CLI 侧显式给 ``--ip-address``）。设备对「DHCP 模式 + 带静态地址」
        的最终裁决权仍在 DUT。
      - pppoe 的 ipv4 address_mode 恒为 2（``_apply_pppoe`` 写入），故 pppoe
        类型与这三个参数互斥，显式报错而不是让两个写入互相覆盖。
    """
    if ipv4_address_mode is None and ipv6_address_mode is None and ipv6_install_default_route is None:
        return
    if interface_kind == "pppoe":
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Address-mode parameters are not supported for pppoe interfaces "
            "(ipv4 address_mode is fixed at 2 by the PPPoE dial configuration).",
            {
                "interface_kind": interface_kind,
                "field": "ipv4_address_mode/ipv6_address_mode/ipv6_install_default_route",
            },
        )
    if ipv4_address_mode is not None:
        mode = _validate_address_mode("ipv4_address_mode", ipv4_address_mode)
        config = val.setdefault("ipv4_address_mode_config", {})
        if mode == ADDRESS_MODE_DHCP:
            # 规格 §1.1：DHCP 模式带出 dhcp_client_setting 空对象；静态模式不带。
            config["dhcp_client_setting"] = {}
        else:
            config.pop("dhcp_client_setting", None)
        config["address_mode"] = mode
    if ipv6_address_mode is not None:
        config = val.setdefault("ipv6_address_mode_config", {})
        config["dhcp_client_setting"] = {}
        config["address_mode"] = _validate_address_mode("ipv6_address_mode", ipv6_address_mode)
    if ipv6_install_default_route is not None:
        if not isinstance(ipv6_install_default_route, bool):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ipv6_install_default_route must be a boolean.",
                {"field": "ipv6_install_default_route", "value": ipv6_install_default_route},
            )
        config = val.setdefault("ipv6_address_mode_config", {})
        config["install_default_route"] = ipv6_install_default_route


def _validate_address_mode(field: str, value: Any) -> int:
    # bool 是 int 的子类，True/False 会被误当成 1/0，故显式排除。
    if isinstance(value, bool) or not isinstance(value, int) or value not in ADDRESS_MODE_CHOICES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Address mode must be 0 (static) or 1 (DHCP client).",
            {"field": field, "value": value, "allowed": list(ADDRESS_MODE_CHOICES)},
        )
    return value


def _validate_batch_payload(payload: dict[str, Any]) -> dict[str, Any]:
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
        if item.get("method") != "DELETE" or item.get("resource") != "/api/v1/intf":
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Batch interface delete only supports DELETE /api/v1/intf items.",
                {"method": item.get("method"), "resource": item.get("resource")},
            )
        body = item.get("body")
        ids = body.get("id") if isinstance(body, dict) else None
        if not isinstance(ids, list) or not ids:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Batch interface delete item body.id must be a non-empty list.",
                {"field": "body.id"},
            )
        for entry_id in ids:
            _validate_deletable_interface_id(str(entry_id))
    return payload


def _kind_from_payload(entry_id: str, val: dict[str, Any]) -> str:
    type_code = val.get("type")
    if type_code in TUNNEL_TYPE_CODES_SET:
        return "tunnel"
    if BVI_ID_RE.match(entry_id) and "bvi" in val:
        return "bvi"
    if SUB_ID_RE.match(entry_id) and "sub" in val:
        return "sub"
    if "pppoe" in val:
        # PPPoE 叠加在物理口上（type=3），先于 physical 判定
        return "pppoe"
    if type_code == 3:
        # 物理口按 type 代码判定，不校验 ID 前缀（不同型号防火墙命名不同：GE0_5 / TE0_9 / TTE0_1）
        return "physical"
    if BOND_ID_RE.match(entry_id) and "bond" in val:
        return "bond"
    # 透传兜底：id 风格识别不出时不拒绝，返回 unknown，由调用方跳过 type 强校验、
    # 把 payload 原样发给 DUT（配置用例需验证无效值）。
    return "unknown"


def _validate_deletable_interface_id(entry_id: str) -> None:
    # 透传：delete 的 id 不做格式/类别强校验（DUT 校验无效 id），仅要求非空。
    # 物理口/tunnel 是否可删由 DUT 决定，runner 不再拦截。
    _validate_non_empty("id", entry_id)


def _validate_interface_kind(interface_kind: str) -> str:
    if interface_kind not in INTERFACE_KINDS:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Interface kind is unsupported.",
            {"interface_kind": interface_kind, "allowed": sorted(INTERFACE_KINDS)},
        )
    return interface_kind


def _validate_mode(interface_kind: str, mode: str) -> str:
    if mode not in INTERFACE_MODES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Interface mode is unsupported.",
            {"mode": mode, "allowed": sorted(INTERFACE_MODES)},
        )
    if interface_kind in ROUTE_ONLY_KINDS and mode != "Route":
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "This interface kind supports Route mode only.",
            {"interface_kind": interface_kind, "mode": mode},
        )
    return mode


def _validate_ip_addresses(ip_addresses: list[str]) -> list[str]:
    validated: list[str] = []
    for item in ip_addresses:
        if not isinstance(item, str) or "/" not in item:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Interface IP address must be a CIDR string.",
                {"field": "ip_addresses", "value": item},
            )
        try:
            ip_interface(item)
        except ValueError as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Interface IP address must be a valid CIDR address.",
                {"field": "ip_addresses", "value": item},
            ) from exc
        validated.append(item)
    return validated


def _validate_positive_int(field: str, value: int | str) -> int:
    parsed = _validate_non_negative_int(field, value)
    if parsed < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Interface integer field must be positive.",
            {"field": field, "value": parsed},
        )
    return parsed


def _validate_non_negative_int(field: str, value: int | str) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Interface integer field is invalid.",
            {"field": field, "value": value},
        ) from exc
    if parsed < 0:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Interface integer field must be non-negative.",
            {"field": field, "value": parsed},
        )
    return parsed


def _validate_non_empty(field: str, value: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Required interface field is empty.",
            {"field": field},
        )

