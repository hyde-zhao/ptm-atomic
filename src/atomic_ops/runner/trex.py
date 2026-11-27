"""TRex traffic generator runner for the trex-api HTTP service.

The trex-api service exposes a single dispatch endpoint
``POST /api/v1/ops/{op_id}`` for all six ``tg`` operations. Requests carry a
flat JSON payload (no ``{id, val}`` wrapping) and the response is an
``OperationEnvelope`` whose ``status`` / ``error_type`` fields decide success --
the HTTP status code stays 200 even when an operation fails. The service is
unauthenticated, so the runner sends no credential header and does not touch
the NGFW session file.
"""

from __future__ import annotations

import json
import math
import re
import time
from ipaddress import AddressValueError, ip_address
from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import (
    IDEMPOTENT_ERROR_TYPES,  # noqa: F401 - 再导出（既有导入面兼容）
    RunnerError,
    idempotent_error_details,
    validate_idempotent_registry,  # noqa: F401 - 再导出（既有导入面兼容）
)
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url


SUCCESS_STATUS = {200}
TEMPLATE_RE = re.compile(r"^[a-z0-9_-]+$")
RATE_RE = re.compile(r"^[1-9][0-9]*(pps|kbps|mbps|gbps)$", re.IGNORECASE)

TREX_STATEFUL_OPS = {
    "tg_config_stateful_interface",
    "tg_apply_stateful_template",
    "tg_start_stateful_stream",
    "tg_verify_stateful_metrics",
    "tg_stop_stateful_stream",
    "tg_delete_stateful_template",
    "tg_config_stateful_virtual_interfaces",
    "tg_delete_stateful_virtual_interfaces",
    "tg_verify_stateful_virtual_interfaces",
    "tg_resolve_stateful_gateway",
}

# 组合 op：一次 CLI 调用内先 apply 模板、成功后再 start 流；两者本身仍是
# trex-api 的独立 op，组合逻辑只存在于本 runner（不改 TG 服务）。
# 2026-10-30 增 tg_switch_stateful_profile：任意模板的「切换」组合——stop ->
# 等待引擎把旧 profile 卸干净（settle_ms）-> apply -> start。换模板时若旧流仍在
# Transmitting，apply 会报 Invalid state（见 _execute_composite_stateful 注释）。
COMPOSITE_STATEFUL_OPS = {
    "tg_start_custom_l7_stream",
    "tg_start_pcap_stream",
    "tg_switch_stateful_profile",
}
# 自定义 L7 只开放攻击载体模板：http-attack（HTTP 注入/爆破/下载）
# 与 ftp-auth（FTP 认证爆破）。
CUSTOM_L7_TEMPLATES = ("http-attack", "ftp-auth")
P2P_REPLAY_TEMPLATE = "p2p-replay"
# 切换组合 op 的 drain 等待（毫秒）：stop 后等 ASTF 引擎把旧 profile 完全卸下。
# 2026-10-30 实测 stop 后立刻 apply 仍偶发 Transmitting；1.5s 足够（引擎 stop 是
# 阻塞调用，返回后多数场景已可立即 apply，留余量给异步清理）。
DEFAULT_SWITCH_SETTLE_MS = 1500
MAX_SETTLE_MS = 10000
# pcap 只允许 basename（防止 ../ 路径穿越读取 TG 主机任意文件）。
PCAP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

TREX_OPS: dict[str, tuple[str, str]] = {
    op_id: ("POST", f"/api/v1/ops/{op_id}")
    for op_id in (
        "tg_acquire_ports",
        "tg_config_interface",
        "tg_apply_traffic_template",
        "tg_start_traffic_stream",
        "tg_verify_traffic_loss",
        "tg_stop_traffic_stream",
        "tg_delete_traffic_template",
        "tg_release_ports",
        "tg_query_port_status",
        # 2026-09-12：抓包（start/stop capture）
        "tg_start_capture",
        "tg_stop_capture",
        "tg_send_arp",
    )
}
# ownership 走独立 GET 端点，非 /api/v1/ops/{op_id} 调度
TREX_OPS["tg_verify_ownership"] = ("GET", "/api/v1/ownership")
# 2026-10-30：主动健康快照（ASTF 实例 RPC 探测 + 端口 link + 运行中的流 +
# 持久化恢复摘要）。同样走 GET 裸端点，语义判定在本地做（require_ok）。
TREX_OPS["tg_verify_health"] = ("GET", "/api/v1/health/detail")
# Stateful (ASTF) operations
TREX_OPS.update({
    op_id: ("POST", f"/api/v1/ops/{op_id}")
    for op_id in TREX_STATEFUL_OPS
})

# user_id 命名规范：default（兼容旧流程）或 dev<ip末段>-<序号>（如 dev172-1）
USER_ID_RE = re.compile(r"^(default|dev\d{1,3}-\d+)$")

# 这 6 个 op 在多用户占用模式下接受可选 user_id 并转发到 trex-api；
# acquire/release 的 user_id 是必填参数，由各自的 build/validate 分支单独处理
_USER_ID_FORWARD_OPS = {
    "tg_config_interface",
    "tg_apply_traffic_template",
    "tg_start_traffic_stream",
    "tg_verify_traffic_loss",
    "tg_stop_traffic_stream",
    "tg_delete_traffic_template",
    "tg_query_port_status",
    "tg_start_capture",
    "tg_stop_capture",
    "tg_send_arp",
}
# Stateful (ASTF) ops also forward user_id
_USER_ID_FORWARD_OPS.update(TREX_STATEFUL_OPS)
# 组合 op 的 user_id 会同时下发给 apply 与 start 两个底层请求
_USER_ID_FORWARD_OPS.update(COMPOSITE_STATEFUL_OPS)

# trex-api OperationEnvelope.error_type -> (CLI runner error_code, retryable)
ERROR_TYPE_MAP: dict[str, tuple[str, bool]] = {
    "INVALID_PARAM": ("RUNNER_VALIDATION_FAILED", False),
    "RESOURCE_NOT_FOUND": ("RUNNER_VALIDATION_FAILED", False),
    "STATE_MISMATCH": ("RUNNER_VALIDATION_FAILED", False),
    "RESOURCE_CONFLICT": ("RUNNER_CONFIG_REJECTED", False),
    "INTERNAL_ERROR": ("RUNNER_RESPONSE_INVALID", False),
    "DEVICE_UNREACHABLE": ("RUNNER_DEVICE_UNREACHABLE", True),
    "TIMEOUT": ("RUNNER_DEVICE_UNREACHABLE", True),
}


# ── 幂等停流契约（CT-REM-ATOM-STOP v1.1；区域 #stop-stream-contract）──────────
# 2026-09-20：机制主体已迁至 ``runner/errors.py``（FW 删除族共用同一契约，登记表
# 见其 ``IDEMPOTENT_ERROR_TYPES`` 段）。本模块仅**再导出**，维持既有导入面
# （``tests/test_runner.py`` 从本模块导入 ``IDEMPOTENT_ERROR_TYPES`` /
# ``idempotent_error_details`` / ``validate_idempotent_registry``）零改动。
# 技术边界不变：不改 ``ERROR_TYPE_MAP``、不改 ``EXIT_CODES``、不新增 atom 顶层字段。
# 本模块 :615 的 ``details.update(idempotent_error_details(...))`` 调用点不变。

def load_trex_json_payload(*, payload_file: str | None, payload_json: str | None) -> dict[str, Any] | None:
    """Load an optional complete JSON payload supplied by the caller."""
    if payload_file and payload_json:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "--payload-file and --payload-json cannot be used together.",
            {"fields": ["payload_file", "payload_json"]},
        )
    if not payload_file and not payload_json:
        return None
    try:
        raw = Path(payload_file).read_text(encoding="utf-8") if payload_file else str(payload_json)
        payload = json.loads(raw)
    except OSError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "TRex payload file cannot be read.",
            {"path": payload_file, "reason": exc.__class__.__name__},
        ) from exc
    except json.JSONDecodeError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "TRex payload must be valid JSON.",
            {"reason": exc.msg},
        ) from exc
    if not isinstance(payload, dict):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "TRex payload JSON root must be an object.",
            {"type": type(payload).__name__},
        )
    return payload


def build_trex_payload(op_id: str, params: dict[str, Any]) -> dict[str, Any]:
    """Build the flat trex-api request payload for ``op_id`` from CLI params."""
    if op_id == "tg_acquire_ports":
        ports = params.get("ports")
        if not isinstance(ports, list) or not ports:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ports must be a non-empty list.",
                {"field": "ports"},
            )
        payload: dict[str, Any] = {"user_id": params.get("user_id"), "ports": ports}
    elif op_id == "tg_release_ports":
        payload = {"user_id": params.get("user_id")}
        ports = params.get("ports")
        if ports:
            payload["ports"] = ports
    elif op_id == "tg_config_interface":
        interfaces = params.get("interfaces")
        if not isinstance(interfaces, list) or not interfaces:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "interfaces must be a non-empty list.",
                {"field": "interfaces"},
            )
        payload: dict[str, Any] = {"interfaces": interfaces}
    elif op_id == "tg_apply_traffic_template":
        # 2026-09-23：这 6 个字段原先靠 argparse required=True 保证；但用例直传
        # --payload-json/--payload-file 时 `_run_trex` 走 payload 分支、根本不到这里，
        # 而 argparse 仍强制要求它们 -> 逃生口不可用（真机 exit=2 usage）。现改为
        # CLI 侧 required=False，**无 payload 路径**由本函数校验，与
        # `fw_update_timeobject` 的 "Required unless --payload-json/--payload-file
        # is given" 语义一致。
        for required_field in ("template", "tx_port", "rx_port", "l4_protocol", "traffic_mode", "rate"):
            if params.get(required_field) in (None, ""):
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    f"{required_field} is required unless --payload-json/--payload-file is given.",
                    {"field": required_field},
                )
        payload = {
            "template": params.get("template"),
            "tx_port": params.get("tx_port"),
            "rx_port": params.get("rx_port"),
            "ip_version": params.get("ip_version") or "ipv4",
            "l4_protocol": params.get("l4_protocol"),
            "l4_sport": params.get("l4_sport"),
            "l4_dport": params.get("l4_dport"),
            "traffic_mode": params.get("traffic_mode"),
            "rate": params.get("rate"),
        }
        for optional in ("count", "stream_count", "frame_size", "vlan", "src_ip", "dst_ip", "src_mac", "dst_mac", "pcap"):
            value = params.get(optional)
            if value is not None:
                payload[optional] = value
    elif op_id in {"tg_start_traffic_stream", "tg_stop_traffic_stream", "tg_verify_traffic_loss"}:
        payload = {
            "ports": params.get("ports"),
            "txport": params.get("txport"),
            "rxport": params.get("rxport"),
            "name": params.get("name"),
        }
        if op_id == "tg_start_traffic_stream":
            payload["template"] = params.get("template")
        if op_id == "tg_verify_traffic_loss":
            payload["max_loss"] = params.get("max_loss")
            for optional in ("expect_ports", "tolerance", "stats_source"):
                value = params.get(optional)
                if value is not None:
                    payload[optional] = value
    elif op_id == "tg_delete_traffic_template":
        payload = {"template": params.get("template")}
    elif op_id == "tg_apply_stateful_template":
        payload = {
            "template": params.get("template"),
        }
        tunables = params.get("tunables")
        if tunables is not None:
            payload["tunables"] = tunables
        if params.get("scenario") is not None:
            payload["scenario"] = params["scenario"]
    elif op_id == "tg_config_stateful_interface":
        interfaces = params.get("interfaces")
        if not isinstance(interfaces, list) or not interfaces:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "interfaces must be a non-empty list.",
                {"field": "interfaces"},
            )
        payload: dict[str, Any] = {"interfaces": interfaces}
    elif op_id in {
        "tg_config_stateful_virtual_interfaces",
        "tg_delete_stateful_virtual_interfaces",
        "tg_verify_stateful_virtual_interfaces",
        "tg_resolve_stateful_gateway",
    }:
        payload = {"user_id": params.get("user_id", "default")}
        if op_id in {"tg_config_stateful_virtual_interfaces", "tg_delete_stateful_virtual_interfaces"}:
            payload["interfaces"] = params.get("interfaces")
        elif op_id == "tg_verify_stateful_virtual_interfaces":
            if params.get("ports") is not None:
                payload["ports"] = params.get("ports")
        else:
            payload["targets"] = params.get("targets")
    elif op_id == "tg_start_stateful_stream":
        payload = {
            "mult": params.get("mult", 1),
            "duration": params.get("duration", -1),
        }
    elif op_id == "tg_start_custom_l7_stream":
        # 组合 op 的逻辑载荷：apply 的 template/tunables + start 的 mult/duration。
        # tunables 缺省为 {}，原样传给 tg_apply_stateful_template。
        payload = {
            "template": params.get("template") or "http-attack",
            "tunables": params.get("tunables") if params.get("tunables") is not None else {},
            "mult": params.get("mult", 1),
            "duration": params.get("duration", 30),
        }
        if params.get("scenario") is not None:
            payload["scenario"] = params["scenario"]
    elif op_id == "tg_start_pcap_stream":
        # pcap/cps 由 runner 组装成 p2p-replay 的 tunables 后再 apply。
        payload = {
            "pcap": params.get("pcap"),
            "cps": params.get("cps", 10),
            "mult": params.get("mult", 1),
            "duration": params.get("duration", 30),
            "client_ip": params.get("client_ip"),
            "server_ip": params.get("server_ip"),
        }
    elif op_id == "tg_switch_stateful_profile":
        # 切换组合 op：template/tunables 走 apply，mult/duration 走 start，
        # settle_ms 是 stop 之后、apply 之前的 drain 等待（runner 本地消费）。
        payload = {
            "template": params.get("template"),
            "tunables": params.get("tunables") if params.get("tunables") is not None else {},
            "mult": params.get("mult", 1),
            "duration": params.get("duration", 30),
            "settle_ms": params.get("settle_ms", DEFAULT_SWITCH_SETTLE_MS),
        }
        if params.get("scenario") is not None:
            payload["scenario"] = params["scenario"]
    elif op_id == "tg_verify_stateful_metrics":
        payload = {}
        max_loss = params.get("max_loss")
        if max_loss is not None:
            payload["max_loss"] = max_loss
        # 2026-10-30：端口级丢包阈值（百分比，0-100），trex-api 侧按端口
        # 双向对账判定；不传则只返回诊断段（port_loss），不做端口判定。
        port_max_loss = params.get("port_max_loss")
        if port_max_loss is not None:
            payload["port_max_loss"] = port_max_loss
    elif op_id == "tg_stop_stateful_stream":
        payload = {}
    elif op_id == "tg_delete_stateful_template":
        payload = {}
    elif op_id == "tg_verify_health":
        # GET 无请求体；require_ok 是 runner 本地判定开关，不下发给服务端。
        payload = {"require_ok": params.get("require_ok", True)}
    elif op_id == "tg_verify_ownership":
        # GET 查询无请求体
        payload: dict[str, Any] = {}
    elif op_id == "tg_query_port_status":
        # 只读诊断查询：ports 可选（缺省=全部），user_id 仅选池内 client
        payload = {}
        ports = params.get("ports")
        if ports:
            payload["ports"] = ports
    elif op_id in {"tg_start_capture", "tg_stop_capture"}:
        ports = params.get("ports")
        if not isinstance(ports, list) or not ports:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ports must be a non-empty list of logical port names.",
                {"field": "ports"},
            )
        payload = {
            "ports": ports,
            "rxport": params.get("rxport"),
        }
        for key in ("txport", "capture_port"):
            value = params.get(key)
            if value is not None:
                payload[key] = value
        if op_id == "tg_stop_capture":
            for key in ("check_vlan", "check_no_vlan", "check_fragment", "check_l4_protocol",
                        "check_ip_version", "check_min_packets", "check_arp_opcode",
                        "check_eth_dst", "check_arp_sender_ips"):
                value = params.get(key)
                if value is not None:
                    payload[key] = value
    elif op_id == "tg_send_arp":
        ports = params.get("ports")
        if not isinstance(ports, list) or not ports:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ports must be a non-empty list of logical port names.",
                {"field": "ports"},
            )
        targets = params.get("targets")
        if not isinstance(targets, list) or not targets:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "targets must be a non-empty list of addresses (IPv4 for mode=arp, IPv6 for mode=nd).",
                {"field": "targets"},
            )
        payload = {
            "ports": ports,
            "txport": params.get("txport"),
            "targets": targets,
        }
        for optional in ("sender_ip", "sender_mac", "count", "pps", "vlan",
                         "mode", "opcode", "dst_mac", "dst_ip"):
            value = params.get(optional)
            if value is not None:
                payload[optional] = value
    else:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this TRex operation.",
            {"op_id": op_id, "supported_ops": [*TREX_OPS, *sorted(COMPOSITE_STATEFUL_OPS)]},
        )
    # 多用户占用模式：非 default 的 user_id 转发到 trex-api（default/省略走旧 force 模式）
    if op_id in _USER_ID_FORWARD_OPS:
        user_id = params.get("user_id")
        if user_id is not None and user_id != "default":
            payload["user_id"] = user_id
    return validate_trex_payload(op_id, payload)


def _is_mac_literal(value: str) -> bool:
    """6 组十六进制 MAC 校验（容忍 -/: 分隔，大小写不敏感）。"""
    parts = value.replace("-", ":").lower().split(":")
    return len(parts) == 6 and all(
        len(part) == 2 and all(ch in "0123456789abcdef" for ch in part) for part in parts
    )


def validate_trex_payload(op_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Validate the trex-api payload against the operation contract locally."""
    if op_id == "tg_acquire_ports":
        _validate_user_id(payload.get("user_id"))
        ports = payload.get("ports")
        if not isinstance(ports, list) or not ports:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ports must be a non-empty list of logical port names.",
                {"field": "ports"},
            )
    elif op_id == "tg_release_ports":
        _validate_user_id(payload.get("user_id"))
        ports = payload.get("ports")
        if ports is not None and (not isinstance(ports, list) or not ports):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ports must be a non-empty list or omitted to release all.",
                {"field": "ports"},
            )
    elif op_id == "tg_config_interface":
        _validate_interfaces(payload.get("interfaces"))
    elif op_id == "tg_apply_traffic_template":
        _validate_template_name(payload.get("template"), field="template")
        _require_payload_str(payload, "tx_port")
        _require_payload_str(payload, "rx_port")
        ip_version = payload.get("ip_version", "ipv4")
        if ip_version not in ("ipv4", "ipv6"):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ip_version must be ipv4 or ipv6.",
                {"field": "ip_version", "actual": ip_version},
            )
        l4_proto = payload.get("l4_protocol")
        if l4_proto not in ("tcp", "udp", "icmp"):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "l4_protocol must be tcp, udp or icmp.",
                {"field": "l4_protocol", "actual": l4_proto},
            )
        if l4_proto in ("tcp", "udp"):
            payload["l4_sport"] = _validate_port_int("l4_sport", payload.get("l4_sport"))
            payload["l4_dport"] = _validate_port_int("l4_dport", payload.get("l4_dport"))
        else:
            # ICMP 无端口
            payload["l4_sport"] = None
            payload["l4_dport"] = None
        traffic_mode = payload.get("traffic_mode")
        if traffic_mode not in ("count", "continuous"):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "traffic_mode must be count or continuous.",
                {"field": "traffic_mode", "actual": traffic_mode},
            )
        rate = payload.get("rate")
        if not isinstance(rate, str) or not RATE_RE.fullmatch(rate):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "rate must use TRex-style units such as 100pps or 10mbps.",
                {"field": "rate", "actual": rate},
            )
        if traffic_mode == "count":
            count = payload.get("count")
            if count is None:
                if payload.get("l4_protocol") == "icmp":
                    # ICMP 默认 5 个报文（与 ping 一致），可用 --count 覆盖
                    count = 5
                else:
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        "count is required when traffic_mode=count.",
                        {"field": "count"},
                    )
            payload["count"] = _validate_positive_int("count", count)
        elif payload.get("count") is not None:
            payload["count"] = _validate_positive_int("count", payload["count"])
        if payload.get("frame_size") is not None:
            payload["frame_size"] = _validate_min_int("frame_size", payload["frame_size"], minimum=64)
        _validate_ip_pair(ip_version, payload.get("src_ip"), payload.get("dst_ip"))
        # 多流（stream_count，2026-09-22 分口观测）：l4_sport 是**起始**端口，
        # 展开成 N 条源端口连续的五元组；count 仍是**总包数**。
        # 口径与 trex-api schema 一致：ICMP 无 L4 端口可变化 -> 任何非空
        # stream_count 都拒绝（服务端同口径）；tcp/udp 的起始端口已由上方分支
        # 强制必填（l4_sport 缺失在本地即被拒），故服务端那条「stream_count 有值
        # 而 l4_sport 为 None -> 多流静默退化为单流」的形态在本地不可达。
        stream_count = payload.get("stream_count")
        if stream_count is not None:
            if l4_proto == "icmp":
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "stream_count is not valid for icmp (no L4 ports to vary).",
                    {"field": "stream_count", "l4_protocol": l4_proto},
                )
            stream_count = _validate_positive_int("stream_count", stream_count)
            # 资源守卫（非协议约束）：单模板展开的流数上限。2026-09-23 由 1000 提到
            # 10000 —— 用户需按 10000 个端口构造大规模多流（端口空间本身由下方
            # l4_sport/l4_dport 越界检查兜底，与本上限是两回事）。服务端 trex-api
            # schemas.py 的 le 必须同步放开，否则请求在服务端 422。
            if stream_count > 10000:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "stream_count must not exceed 10000.",
                    {"field": "stream_count", "actual": stream_count},
                )
            if payload["l4_sport"] + stream_count - 1 > 65535:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "l4_sport + stream_count - 1 must not exceed 65535.",
                    {
                        "field": "stream_count",
                        "l4_sport": payload["l4_sport"],
                        "stream_count": stream_count,
                    },
                )
            payload["stream_count"] = stream_count
    elif op_id in {"tg_start_traffic_stream", "tg_stop_traffic_stream", "tg_verify_traffic_loss"}:
        ports = _validate_ports_list(payload.get("ports"))
        payload["ports"] = ports
        _require_payload_str(payload, "txport")
        rxports = _validate_rxport(payload.get("rxport"), ports)
        # 允许 txport==rxport（ICMP 应答回同一口；非 ICMP 由 trex-api 按模板协议拒绝）
        if payload["txport"] not in ports:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "txport must be included in ports.",
                {"ports": ports, "txport": payload["txport"]},
            )
        _require_payload_str(payload, "name")
        if op_id == "tg_start_traffic_stream":
            _validate_template_name(payload.get("template"), field="template")
        if op_id == "tg_verify_traffic_loss":
            max_loss = payload.get("max_loss")
            if not isinstance(max_loss, (int, float)) or isinstance(max_loss, bool) or max_loss < 0:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "max_loss must be a non-negative number.",
                    {"field": "max_loss", "actual": max_loss},
                )
            payload["max_loss"] = float(max_loss)
            if payload.get("expect_ports") is not None:
                _validate_expect_ports(payload["expect_ports"], rxports)
            tolerance = payload.get("tolerance")
            if tolerance is not None:
                if (
                    not isinstance(tolerance, (int, float))
                    or isinstance(tolerance, bool)
                    or not 0 <= tolerance <= 100
                ):
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        "tolerance must be a number between 0 and 100.",
                        {"field": "tolerance", "actual": tolerance},
                    )
                payload["tolerance"] = float(tolerance)
            stats_source = payload.get("stats_source")
            if stats_source is not None:
                if stats_source not in ("auto", "flow_capture", "port_stats"):
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        "stats_source must be one of auto, flow_capture, port_stats.",
                        {"field": "stats_source", "actual": stats_source},
                    )
                if stats_source == "port_stats" and payload.get("expect_ports") is not None:
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        "stats_source=port_stats has no per-port breakdown and cannot be "
                        "combined with expect_ports.",
                        {"field": "stats_source", "actual": stats_source},
                    )
    elif op_id == "tg_delete_traffic_template":
        _validate_template_name(payload.get("template"), field="template")
    elif op_id == "tg_apply_stateful_template":
        _validate_template_name(payload.get("template"), field="template")
        scenario = _validate_scenario_payload(payload.get("scenario"))
        if scenario is not None:
            payload["scenario"] = scenario
    elif op_id == "tg_config_stateful_interface":
        interfaces = payload.get("interfaces")
        if not isinstance(interfaces, list) or not interfaces:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "interfaces must be a non-empty list.",
                {"field": "interfaces"},
            )
    elif op_id == "tg_config_stateful_virtual_interfaces":
        interfaces = payload.get("interfaces")
        if not isinstance(interfaces, list) or not interfaces:
            raise RunnerError("RUNNER_VALIDATION_FAILED", "interfaces must be a non-empty list.", {"field": "interfaces"})
        for item in interfaces:
            if not isinstance(item, dict):
                raise RunnerError("RUNNER_VALIDATION_FAILED", "interfaces[] must be objects.", {"field": "interfaces"})
            if not item.get("port") or not item.get("mac"):
                raise RunnerError("RUNNER_VALIDATION_FAILED", "virtual interface requires port and mac.", {"field": "interfaces", "item": item})
            if not item.get("ip") and not item.get("ipv6"):
                raise RunnerError("RUNNER_VALIDATION_FAILED", "virtual interface requires ip or ipv6.", {"field": "interfaces", "item": item})
    elif op_id == "tg_delete_stateful_virtual_interfaces":
        interfaces = payload.get("interfaces")
        if not isinstance(interfaces, list) or not interfaces:
            raise RunnerError("RUNNER_VALIDATION_FAILED", "interfaces must be a non-empty list.", {"field": "interfaces"})
        for item in interfaces:
            if not isinstance(item, dict) or not item.get("port") or not item.get("mac"):
                raise RunnerError("RUNNER_VALIDATION_FAILED", "delete requires port and mac.", {"field": "interfaces", "item": item})
    elif op_id == "tg_verify_stateful_virtual_interfaces":
        ports = payload.get("ports")
        if ports is not None and (not isinstance(ports, list) or not ports):
            raise RunnerError("RUNNER_VALIDATION_FAILED", "ports must be a non-empty list or omitted.", {"field": "ports"})
    elif op_id == "tg_resolve_stateful_gateway":
        targets = payload.get("targets")
        if not isinstance(targets, list) or not targets:
            raise RunnerError("RUNNER_VALIDATION_FAILED", "targets must be a non-empty list.", {"field": "targets"})
        for target in targets:
            if not isinstance(target, dict) or target.get("family") not in ("ipv4", "ipv6"):
                raise RunnerError("RUNNER_VALIDATION_FAILED", "target requires family ipv4/ipv6.", {"field": "targets", "target": target})
            for key in ("port", "src_ip", "gateway"):
                if not target.get(key):
                    raise RunnerError("RUNNER_VALIDATION_FAILED", f"target requires {key}.", {"field": "targets", "target": target})
    elif op_id == "tg_start_stateful_stream":
        mult = payload.get("mult", 1)
        if not isinstance(mult, int) or mult < 1:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "mult must be a positive integer.",
                {"field": "mult"},
            )
        duration = payload.get("duration", -1)
        if not isinstance(duration, int) or (duration != -1 and duration <= 0):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "duration must be -1 (continuous) or a positive integer.",
                {"field": "duration"},
            )
    elif op_id == "tg_start_custom_l7_stream":
        template = payload.get("template") or "http-attack"
        if template not in CUSTOM_L7_TEMPLATES:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"template must be one of {list(CUSTOM_L7_TEMPLATES)}.",
                {"field": "template", "actual": template},
            )
        payload["template"] = template
        tunables = payload.get("tunables")
        if tunables is None:
            tunables = {}
        if not isinstance(tunables, dict):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "tunables must be a JSON object.",
                {"field": "tunables", "type": type(tunables).__name__},
            )
        payload["tunables"] = tunables
        scenario = _validate_scenario_payload(payload.get("scenario"))
        if scenario is not None:
            payload["scenario"] = scenario
        _validate_composite_stream_params(payload)
    elif op_id == "tg_start_pcap_stream":
        pcap = payload.get("pcap")
        if not isinstance(pcap, str) or not pcap.strip():
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "pcap is required and must be a non-empty filename.",
                {"field": "pcap"},
            )
        if "/" in pcap or "\\" in pcap or ".." in pcap or not PCAP_NAME_RE.fullmatch(pcap):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "pcap must be a basename under the TG avl directory "
                "(no path separators and no '..').",
                {"field": "pcap", "actual": pcap},
            )
        cps = payload.get("cps", 10)
        if (
            isinstance(cps, bool)
            or not isinstance(cps, (int, float))
            or not math.isfinite(cps)
            or cps <= 0
        ):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "cps must be a positive number.",
                {"field": "cps", "actual": cps},
            )
        _validate_composite_stream_params(payload)
    elif op_id == "tg_switch_stateful_profile":
        # 泛化切换：任意已部署模板（不设白名单，模板清单由 trex-api 注册表决定，
        # 清单漂移由 apply 步骤的 RESOURCE_NOT_FOUND 暴露，不在 runner 侧复制）。
        template = payload.get("template")
        if not isinstance(template, str) or not TEMPLATE_RE.fullmatch(template):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "template is required and must match ^[a-z0-9_-]+$.",
                {"field": "template", "actual": template},
            )
        tunables = payload.get("tunables")
        if tunables is None:
            tunables = {}
        if not isinstance(tunables, dict):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "tunables must be a JSON object.",
                {"field": "tunables", "type": type(tunables).__name__},
            )
        payload["tunables"] = tunables
        scenario = _validate_scenario_payload(payload.get("scenario"))
        if scenario is not None:
            payload["scenario"] = scenario
        settle_ms = payload.get("settle_ms", DEFAULT_SWITCH_SETTLE_MS)
        if (
            isinstance(settle_ms, bool)
            or not isinstance(settle_ms, int)
            or not 0 <= settle_ms <= MAX_SETTLE_MS
        ):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"settle_ms must be an integer between 0 and {MAX_SETTLE_MS}.",
                {"field": "settle_ms", "actual": settle_ms},
            )
        payload["settle_ms"] = settle_ms
        _validate_composite_stream_params(payload)
    elif op_id in {"tg_start_capture", "tg_stop_capture"}:
        ports = payload.get("ports")
        if not isinstance(ports, list) or not ports:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ports must be a non-empty list of logical port names.",
                {"field": "ports"},
            )
        _require_payload_str(payload, "rxport")
        if payload.get("rxport") not in ports:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "rxport must be included in ports.",
                {"field": "rxport", "rxport": payload.get("rxport"), "ports": ports},
            )
        txport = payload.get("txport")
        capture_port = payload.get("capture_port")
        if capture_port is not None and capture_port not in ("rx", "tx"):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "capture_port must be 'rx' or 'tx'.",
                {"field": "capture_port"},
            )
        if capture_port == "tx" and not txport:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "txport is required when capture_port=tx.",
                {"field": "txport"},
            )
        if txport is not None and txport not in ports:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "txport must be included in ports.",
                {"field": "txport", "txport": txport, "ports": ports},
            )
        protocol = payload.get("check_l4_protocol")
        if protocol is not None and protocol not in ("tcp", "udp"):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "check_l4_protocol must be tcp or udp.",
                {"field": "check_l4_protocol"},
            )
        ip_version = payload.get("check_ip_version")
        if ip_version is not None and ip_version not in (4, 6):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "check_ip_version must be 4 or 6.",
                {"field": "check_ip_version"},
            )
        arp_opcode = payload.get("check_arp_opcode")
        if arp_opcode is not None and arp_opcode not in (1, 2):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "check_arp_opcode must be 1 (request) or 2 (reply).",
                {"field": "check_arp_opcode"},
            )
        if payload.get("check_vlan") is not None and payload.get("check_no_vlan") is True:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "check_vlan and check_no_vlan are mutually exclusive.",
                {"field": "check_vlan"},
            )
        sender_ips = payload.get("check_arp_sender_ips")
        if sender_ips is not None:
            if not isinstance(sender_ips, list) or not [x for x in sender_ips if str(x).strip()]:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "check_arp_sender_ips must be a non-empty list of IP addresses.",
                    {"field": "check_arp_sender_ips"},
                )
        eth_dst = payload.get("check_eth_dst")
        if eth_dst is not None and not str(eth_dst).strip():
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "check_eth_dst must be a non-empty MAC address.",
                {"field": "check_eth_dst"},
            )
    elif op_id == "tg_send_arp":
        ports = payload.get("ports")
        if not isinstance(ports, list) or not ports:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ports must be a non-empty list of logical port names.",
                {"field": "ports"},
            )
        _require_payload_str(payload, "txport")
        if payload.get("txport") not in ports:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "txport must be included in ports.",
                {"field": "txport", "txport": payload.get("txport"), "ports": ports},
            )
        targets = payload.get("targets")
        if not isinstance(targets, list) or not targets:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "targets must be a non-empty list of addresses (IPv4 for mode=arp, IPv6 for mode=nd).",
                {"field": "targets"},
            )
        mode = payload.get("mode", "arp")
        if mode not in ("arp", "nd"):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "mode must be 'arp' or 'nd'.",
                {"field": "mode", "value": mode},
            )
        opcode = payload.get("opcode", 1)
        if opcode not in (1, 2):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "opcode must be 1 (request) or 2 (reply).",
                {"field": "opcode", "value": opcode},
            )
        if mode == "nd" and opcode != 1:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "opcode only applies to mode='arp'; ND always sends NA.",
                {"field": "opcode", "value": opcode, "mode": mode},
            )
        want_version = 6 if mode == "nd" else 4
        for target in targets:
            try:
                parsed = ip_address(str(target))
            except (AddressValueError, ValueError):
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "targets must contain valid IP addresses.",
                    {"field": "targets", "value": target},
                )
            if parsed.version != want_version:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    f"mode={mode} requires IPv{want_version} target addresses.",
                    {"field": "targets", "value": target, "mode": mode},
                )
        for field_name in ("sender_ip", "dst_ip"):
            value = payload.get(field_name)
            if value is None:
                continue
            try:
                parsed = ip_address(str(value))
            except (AddressValueError, ValueError):
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    f"{field_name} must be a valid IP address.",
                    {"field": field_name, "value": value},
                )
            if parsed.version != want_version:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    f"mode={mode} requires IPv{want_version} {field_name}.",
                    {"field": field_name, "value": value, "mode": mode},
                )
        dst_mac = payload.get("dst_mac")
        if dst_mac is not None and not _is_mac_literal(str(dst_mac)):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "dst_mac must be a 6-octet MAC address.",
                {"field": "dst_mac", "value": dst_mac},
            )
        count = payload.get("count")
        if count is not None and not 1 <= int(count) <= 1000:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "count must be between 1 and 1000.",
                {"field": "count", "value": count},
            )
        pps = payload.get("pps")
        if pps is not None and not 1 <= int(pps) <= 10000:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "pps must be between 1 and 10000.",
                {"field": "pps", "value": pps},
            )
        vlan = payload.get("vlan")
        if vlan is not None and not 1 <= int(vlan) <= 4094:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "vlan must be between 1 and 4094.",
                {"field": "vlan", "value": vlan},
            )
    elif op_id in {"tg_verify_stateful_metrics", "tg_stop_stateful_stream", "tg_delete_stateful_template"}:
        if op_id == "tg_verify_stateful_metrics":
            # 2026-10-30：端口级丢包阈值 —— 百分比 0-100，本地数值门（服务端
            # schema 同口径；旧服务端会静默忽略未知字段，请求回显由
            # _verify_stateful_port_loss_echoed 兜底）。max_loss 维持原样透传。
            value = payload.get("port_max_loss")
            if value is not None:
                if (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or not 0 <= float(value) <= 100
                ):
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        "port_max_loss must be a number between 0 and 100 (percent).",
                        {"field": "port_max_loss", "actual": value},
                    )
                payload["port_max_loss"] = float(value)
    elif op_id == "tg_verify_health":
        require_ok = payload.get("require_ok", True)
        if not isinstance(require_ok, bool):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "require_ok must be a boolean.",
                {"field": "require_ok", "actual": require_ok},
            )
        payload["require_ok"] = require_ok
    elif op_id == "tg_verify_ownership":
        # GET 查询无请求体，无需校验
        pass
    elif op_id == "tg_query_port_status":
        ports = payload.get("ports")
        if ports is not None and (not isinstance(ports, list) or not ports):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "ports must be a non-empty list or omitted to query all.",
                {"field": "ports"},
            )
    else:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this TRex operation.",
            {"op_id": op_id, "supported_ops": [*TREX_OPS, *sorted(COMPOSITE_STATEFUL_OPS)]},
        )
    # 转发的 user_id 校验命名规范（覆盖 CLI 传参与 --payload-json 两种入口）
    if op_id in _USER_ID_FORWARD_OPS and "user_id" in payload:
        _validate_user_id(payload["user_id"])
    return payload


def build_composite_stateful_payloads(
    op_id: str, payload: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """把组合 op 的逻辑载荷拆成 apply 与 start 两个 trex-api 请求载荷。

    ``tg_start_custom_l7_stream`` -> apply ``http-attack``/``ftp-auth``；
    ``tg_start_pcap_stream`` -> apply ``p2p-replay``（pcap/cps 作为 tunables）；
    ``tg_switch_stateful_profile`` -> apply 任意模板（template/tunables 原样透传）。
    user_id 非 default 时同时下发给两个底层请求（多用户占用模式）。
    """
    if op_id not in COMPOSITE_STATEFUL_OPS:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this composite TRex operation.",
            {"op_id": op_id, "supported_ops": sorted(COMPOSITE_STATEFUL_OPS)},
        )
    if op_id == "tg_start_custom_l7_stream":
        apply_payload: dict[str, Any] = {
            "template": payload.get("template") or "http-attack",
            "tunables": payload.get("tunables") or {},
        }
        if payload.get("scenario") is not None:
            apply_payload["scenario"] = payload["scenario"]
    elif op_id == "tg_switch_stateful_profile":
        apply_payload = {
            "template": payload.get("template"),
            "tunables": payload.get("tunables") or {},
        }
        if payload.get("scenario") is not None:
            apply_payload["scenario"] = payload["scenario"]
    else:
        apply_payload = {
            "template": P2P_REPLAY_TEMPLATE,
            "tunables": {
                "pcap": payload.get("pcap"),
                "cps": payload.get("cps", 10),
                **({"client_ip": payload["client_ip"]} if payload.get("client_ip") else {}),
                **({"server_ip": payload["server_ip"]} if payload.get("server_ip") else {}),
            },
        }
    start_payload: dict[str, Any] = {
        "mult": payload.get("mult", 1),
        "duration": payload.get("duration", 30),
    }
    user_id = payload.get("user_id")
    if user_id is not None and user_id != "default":
        apply_payload["user_id"] = user_id
        start_payload["user_id"] = user_id
    return apply_payload, start_payload


def build_trex_dry_run(
    *,
    op_id: str,
    base_url: str,
    payload: dict[str, Any] | None,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    if op_id in COMPOSITE_STATEFUL_OPS:
        return _build_composite_dry_run(
            op_id=op_id,
            base_url=base_url,
            payload=payload or {},
            verify_tls=verify_tls,
            timeout=timeout,
        )
    method, _path = _method_path(op_id)
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": method,
            "url": _request_url(base_url, op_id),
            "auth": {"name": "(none)", "value": "<trex-no-auth>"},
            "content_type": "application/json",
            "payload": payload,
        },
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def _build_composite_dry_run(
    *,
    op_id: str,
    base_url: str,
    payload: dict[str, Any],
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """组合 op 的 dry-run：完整展示请求链，不发起 HTTP。

    常规组合 op 展示 apply -> start 两个请求；``tg_switch_stateful_profile``
    在前面多两步：幂等 stop（目标不存在也视为成功）与本地 drain 等待
    （settle_ms，不发 HTTP，故以 ``wait`` 子对象表达）。
    """
    apply_payload, start_payload = build_composite_stateful_payloads(op_id, payload)
    steps: list[dict[str, Any]] = []
    if op_id == "tg_switch_stateful_profile":
        stop_op = "tg_stop_stateful_stream"
        method, _path = _method_path(stop_op)
        steps.append(
            {
                "op_id": stop_op,
                "request": {
                    "method": method,
                    "url": _request_url(base_url, stop_op),
                    "auth": {"name": "(none)", "value": "<trex-no-auth>"},
                    "content_type": "application/json",
                    "payload": _stop_stateful_payload(payload),
                },
                "idempotent": True,
            }
        )
        steps.append({"wait": {"settle_ms": payload.get("settle_ms", DEFAULT_SWITCH_SETTLE_MS)}})
    for step_op, step_payload in (
        ("tg_apply_stateful_template", apply_payload),
        ("tg_start_stateful_stream", start_payload),
    ):
        method, _path = _method_path(step_op)
        steps.append(
            {
                "op_id": step_op,
                "request": {
                    "method": method,
                    "url": _request_url(base_url, step_op),
                    "auth": {"name": "(none)", "value": "<trex-no-auth>"},
                    "content_type": "application/json",
                    "payload": step_payload,
                },
            }
        )
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "composite": True,
        "payload": payload,
        "steps": steps,
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute_trex(
    *,
    op_id: str,
    base_url: str,
    payload: dict[str, Any] | None,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    if op_id in COMPOSITE_STATEFUL_OPS:
        return _execute_composite_stateful(
            op_id=op_id,
            base_url=base_url,
            payload=payload or {},
            verify_tls=verify_tls,
            timeout=timeout,
        )
    method, path = _method_path(op_id)
    if method == "GET":
        # GET 端点（ownership 查询 / 健康快照）：无请求体，响应是裸对象而非
        # OperationEnvelope —— HTTP 2xx 即请求成功，语义判定在本地做。
        status_code, response_payload, _text = request_json(
            "GET",
            _request_url(base_url, op_id),
            headers=None,
            json_payload=None,
            timeout=timeout,
            verify_tls=verify_tls,
        )
        if status_code not in SUCCESS_STATUS:
            raise RunnerError(
                "RUNNER_RESPONSE_INVALID",
                "TRex trex-api ownership query did not return a success HTTP status.",
                {
                    "op_id": op_id,
                    "status_code": status_code,
                    "response_keys": sorted(response_payload.keys()),
                },
            )
        _verify_health_snapshot(op_id, payload or {}, response_payload)
        return {
            "op_id": op_id,
            "status": "success",
            "status_code": status_code,
            "request": {"method": "GET", "path": path, "auth": {"name": "(none)"}},
            "response": response_payload,
        }
    method, path, status_code, data = _post_trex_operation(
        op_id=op_id,
        base_url=base_url,
        payload=payload,
        verify_tls=verify_tls,
        timeout=timeout,
    )
    return {
        "op_id": op_id,
        "status": "success",
        "status_code": status_code,
        "request": {"method": method, "path": path, "auth": {"name": "(none)"}},
        "response": data,
    }


def _post_trex_operation(
    *,
    op_id: str,
    base_url: str,
    payload: dict[str, Any] | None,
    verify_tls: bool,
    timeout: float,
) -> tuple[str, str, int, dict[str, Any]]:
    """执行单个 trex-api POST op，返回 (method, path, status_code, data)。"""
    method, path = _method_path(op_id)
    headers = {"Content-Type": "application/json"}
    status_code, response_payload, _text = request_json(
        method,
        _request_url(base_url, op_id),
        headers=headers,
        json_payload=payload,
        timeout=timeout,
        verify_tls=verify_tls,
    )
    if status_code not in SUCCESS_STATUS:
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "TRex trex-api request did not return a success HTTP status.",
            {
                "op_id": op_id,
                "status_code": status_code,
                "response_keys": sorted(response_payload.keys()),
            },
        )
    envelope_status = str(response_payload.get("status") or "")
    if envelope_status == "success":
        data = response_payload.get("data") or {}
        _verify_capture_checks_echoed(op_id, payload or {}, data)
        _verify_stateful_port_loss_echoed(op_id, payload or {}, data)
        return method, path, status_code, data
    error_type = str(response_payload.get("error_type") or "INTERNAL_ERROR")
    error_code, retryable = ERROR_TYPE_MAP.get(error_type, ("RUNNER_RESPONSE_INVALID", False))
    details: dict[str, Any] = {
        "op_id": op_id,
        "envelope_status": envelope_status or "unknown",
        "error_type": error_type,
        "data": response_payload.get("data") or {},
        "diag_snapshot_ref": response_payload.get("diag_snapshot_ref") or "",
    }
    # 幂等停流统一键（CT-REM-ATOM-STOP v1.1）：命中登记表才追加；未命中 details 逐键不变
    details.update(idempotent_error_details(op_id, error_type))
    # 2026-10-23：停流目标不存在 = 目标状态已达成（atom 声明 idempotent：
    # tg_stop_traffic_stream/RESOURCE_NOT_FOUND）→ 归一为 success，避免清理/前置
    # 停流步被判 FAIL（用例侧 tg_stop_traffic_stream 幂等失败）。
    # 2026-10-30：改为按幂等登记表判定，tg_stop_stateful_stream 同口径接入 ——
    # trex-api 在无运行流时答 RESOURCE_NOT_FOUND「no running stateful stream」，
    # 语义同为「目标状态已达成」（原子停流步与组合 op 的前置 stop 都会碰到）。
    if error_type in IDEMPOTENT_ERROR_TYPES.get(op_id, frozenset()):
        data = dict(response_payload.get("data") or {})
        data.update(idempotent_error_details(op_id, error_type))
        data["idempotent_note"] = "停流目标不存在，按目标状态已达成归一为成功"
        return method, path, status_code, data
    raise RunnerError(
        error_code,
        f"TRex trex-api operation {op_id} failed with error_type {error_type}.",
        details,
        retryable=retryable,
    )


def _stop_stateful_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """前置 stop 的请求体：仅非 default 的 user_id 需要下发（其余走 trex-api 默认）。"""
    user_id = payload.get("user_id")
    if user_id and user_id != "default":
        return {"user_id": user_id}
    return {}


def _is_profile_state_error(exc: RunnerError) -> bool:
    """trex-api 的 profile 状态类拒绝（旧 profile 尚未卸干净时可重试）。

    2026-10-22 真机原文：``Could not load profile, error: Invalid state:
    Transmitting``；stop 返回后引擎仍可能处于 Transmitting 的收尾窗口。
    """
    blob = f"{exc.message} {json.dumps(exc.details, ensure_ascii=False, default=str)}"
    return "Invalid state" in blob or "Transmitting" in blob


def _execute_composite_stateful(
    *,
    op_id: str,
    base_url: str,
    payload: dict[str, Any],
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    """组合 op：幂等 stop ->（切换类 drain 等待）-> apply 模板 -> start 流。

    apply 失败时不发 start；``tg_switch_stateful_profile`` 在 stop 之后按
    ``settle_ms`` 等待 ASTF 引擎卸下旧 profile 再 apply，且 apply 命中
    profile 状态错误（Transmitting / Invalid state）时再等一轮重试一次。
    其余组合 op 同样只在该状态错误上重试一次（其它错误不重试，逐键语义不变）。
    """
    apply_op = "tg_apply_stateful_template"
    start_op = "tg_start_stateful_stream"
    apply_payload, start_payload = build_composite_stateful_payloads(op_id, payload)
    settle_ms = (
        int(payload.get("settle_ms") or 0)
        if op_id == "tg_switch_stateful_profile"
        else 0
    )

    # 2026-10-22：trex-api 的 apply（load profile）与 start 都只接受 Idle/Loaded
    # profile 状态；上一条用例/上一步的流（duration 未到）仍在 Transmitting 时
    # apply 会以「Could not load profile, error: Invalid state: Transmitting」失败。
    # 因此幂等 stop 必须前置到 apply 之前（无流可停时 trex-api 返回 stopped=true，
    # stop 自身失败不阻断后续流程）。
    stop_result: dict[str, Any]
    try:
        _m, _p, stop_status, stop_data = _post_trex_operation(
            op_id="tg_stop_stateful_stream",
            base_url=base_url,
            payload=_stop_stateful_payload(payload),
            verify_tls=verify_tls,
            timeout=timeout,
        )
        stop_result = {
            "op_id": "tg_stop_stateful_stream",
            "status": "success",
            "status_code": stop_status,
            "response": stop_data,
        }
    except RunnerError as exc:
        # stop 失败不阻断后续（apply/start 是否可行由它们自己判定），但保留证据
        stop_result = {
            "op_id": "tg_stop_stateful_stream",
            "status": "error",
            "error_code": exc.error_code,
            "error": exc.message,
            "details": exc.details,
        }
    if settle_ms:
        time.sleep(settle_ms / 1000)

    apply_error: RunnerError | None = None
    apply_path = ""
    apply_status = 0
    apply_data: dict[str, Any] = {}
    # 最多两次：首次 + 一次状态错误重试（重试前等一轮 drain）
    for attempt in (1, 2):
        try:
            _method, apply_path, apply_status, apply_data = _post_trex_operation(
                op_id=apply_op,
                base_url=base_url,
                payload=apply_payload,
                verify_tls=verify_tls,
                timeout=timeout,
            )
            apply_error = None
            break
        except RunnerError as exc:
            apply_error = exc
            if attempt == 1 and _is_profile_state_error(exc):
                time.sleep((settle_ms or DEFAULT_SWITCH_SETTLE_MS) / 1000)
                continue
            break
    if apply_error is not None:
        details = dict(apply_error.details)
        details.update(
            {
                "composite_op_id": op_id,
                "composite_step": "apply",
                "start_skipped": True,
            }
        )
        raise RunnerError(
            apply_error.error_code,
            apply_error.message,
            details,
            retryable=apply_error.retryable,
            suggestion=apply_error.suggestion,
        ) from apply_error

    apply_result = {
        "op_id": apply_op,
        "status": "success",
        "status_code": apply_status,
        "response": apply_data,
    }

    try:
        _method, start_path, start_status, start_data = _post_trex_operation(
            op_id=start_op,
            base_url=base_url,
            payload=start_payload,
            verify_tls=verify_tls,
            timeout=timeout,
        )
    except RunnerError as exc:
        details = dict(exc.details)
        details.update(
            {
                "composite_op_id": op_id,
                "composite_step": "start",
                "apply": apply_result,
            }
        )
        raise RunnerError(
            exc.error_code,
            exc.message,
            details,
            retryable=exc.retryable,
            suggestion=exc.suggestion,
        ) from exc

    start_result = {
        "op_id": start_op,
        "status": "success",
        "status_code": start_status,
        "response": start_data,
    }
    data: dict[str, Any] = {
        "user_id": payload.get("user_id") or "default",
        "template": apply_payload["template"],
        "tunables": apply_payload["tunables"],
        "mult": payload.get("mult", 1),
        "duration": payload.get("duration", 30),
        "stop": stop_result,
        "apply": apply_result,
        "start": start_result,
    }
    if op_id == "tg_start_pcap_stream":
        data["pcap"] = payload.get("pcap")
        data["cps"] = payload.get("cps", 10)
    if op_id == "tg_switch_stateful_profile":
        data["settle_ms"] = settle_ms
    steps = [
        {
            "op_id": "tg_stop_stateful_stream",
            "path": _method_path("tg_stop_stateful_stream")[1],
            "payload": _stop_stateful_payload(payload),
        },
    ]
    if op_id == "tg_switch_stateful_profile":
        steps.append({"wait": {"settle_ms": settle_ms}})
    steps.extend(
        [
            {"op_id": apply_op, "path": apply_path, "payload": apply_payload},
            {"op_id": start_op, "path": start_path, "payload": start_payload},
        ]
    )
    return {
        "op_id": op_id,
        "status": "success",
        "status_code": start_status,
        "request": {
            "method": "POST",
            "auth": {"name": "(none)"},
            "steps": steps,
        },
        "response": data,
    }


def _verify_health_snapshot(
    op_id: str, payload: dict[str, Any], data: dict[str, Any]
) -> None:
    """``tg_verify_health`` 的语义判定：require_ok=true 时 status 必须为 ok。

    trex-api 的 `/api/v1/health/detail` 返回 ``status``（ok / degraded / down）：
    - down：全部 ASTF 实例 RPC 不可达（引擎进程可能已崩溃）；
    - degraded：部分实例不可达（多实例部署下的单引擎故障）。
    ``require_ok=false`` 时只读取快照不判定（用于「先看健康再决定」的诊断场景）。
    """
    if op_id != "tg_verify_health":
        return
    if not payload.get("require_ok", True):
        return
    status = str(data.get("status") or "")
    if status != "ok":
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"TG health status is {status!r}, expected 'ok'.",
            {"op_id": op_id, "health_status": status, "health": data},
        )


def _verify_capture_checks_echoed(op_id: str, payload: dict[str, Any], data: dict[str, Any]) -> None:
    """防「静默空过」：请求了 check_* 但响应 checks[] 里没有对应项，判为部署不匹配。

    背景（2026-09-12 真机实测）：服务端 pydantic 对**未知字段默认静默忽略**，所以把
    新断言（如 check_arp_opcode）发给**尚未部署该断言**的旧版 trex-api 时，会被悄悄丢弃 ——
    没做任何判定 -> checks=[] -> mismatches=[] -> passed=true -> 上层的用例**假绿通过**。

    这里按 `check_<name>` -> 响应 checks[].name 回读核对；缺哪项就报错并提示部署。
    仅对 tg_stop_capture 生效（其余 op 无 checks 结构）。
    """
    if op_id != "tg_stop_capture":
        return
    requested = {key[len("check_"):] for key in payload if key.startswith("check_")}
    if not requested:
        return  # 纯观测调用，无断言
    checks = data.get("checks")
    echoed = {
        str(item.get("name"))
        for item in (checks or [])
        if isinstance(item, dict)
    }
    missing = sorted(requested - echoed)
    if missing:
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "trex-api did not evaluate the requested capture check(s); "
            "the deployed service likely predates them.",
            {
                "op_id": op_id,
                "missing_checks": missing,
                "echoed_checks": sorted(echoed),
                "hint": "在 TG 主机升级/重启 trex-api 后重试（旧版会静默忽略未知 check 字段，"
                        "导致断言空过、用例假绿）",
            },
        )


def _verify_stateful_port_loss_echoed(
    op_id: str, payload: dict[str, Any], data: dict[str, Any]
) -> None:
    """防「静默空过」：请求了 port_max_loss 但响应没有 port_loss 判定面 → 报部署不匹配。

    背景（2026-10-30）：trex-api 的 pydantic 对**未知字段静默忽略**，把
    `port_max_loss` 发给尚未部署端口级判定的旧服务端时会被丢弃 —— 服务端只做
    L7 吞吐判定、返回 success 且没有 port_loss 段，用例会误判为「端口零丢包」。
    与 :func:`_verify_capture_checks_echoed` 同构。未请求阈值时不校验（旧服务端
    仍可只做诊断输出，保持向后兼容）。
    """
    if op_id != "tg_verify_stateful_metrics":
        return
    if payload.get("port_max_loss") is None:
        return
    port_loss = data.get("port_loss")
    if not isinstance(port_loss, dict) or data.get("port_max_loss") is None:
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "trex-api did not evaluate port_max_loss; the deployed service "
            "likely predates the port-level loss check.",
            {
                "op_id": op_id,
                "requested_port_max_loss": payload.get("port_max_loss"),
                "response_keys": sorted(data),
                "hint": "在 TG 主机升级/重启 trex-api 后重试（旧版静默忽略未知字段，"
                        "会让端口级判定假绿）",
            },
        )


def _method_path(op_id: str) -> tuple[str, str]:
    try:
        return TREX_OPS[op_id]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_UNSUPPORTED_OP",
            "Runner does not support this TRex operation.",
            {"op_id": op_id, "supported_ops": [*TREX_OPS, *sorted(COMPOSITE_STATEFUL_OPS)]},
        ) from exc


def _request_url(base_url: str, op_id: str) -> str:
    """Build the full trex-api URL.

    When the TREX_API_URL environment variable is set it takes precedence over
    ``base_url`` so that TG operations can target a different host than the
    NGFW management address supplied via ``--base-url``.
    """
    import os as _os
    tg_url = _os.environ.get("TREX_API_URL", "")
    if tg_url:
        _, path = _method_path(op_id)
        return f"{tg_url.rstrip('/')}{path}"
    _method, path = _method_path(op_id)
    return f"{normalize_base_url(base_url)}{path}"


def _validate_user_id(value: Any) -> str:
    """校验 user_id 命名规范：default 或 dev<ip末段>-<序号>。"""
    if not isinstance(value, str) or not value:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "user_id is required.",
            {"field": "user_id"},
        )
    if not USER_ID_RE.fullmatch(value):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "user_id must be 'default' or match 'dev<ip-suffix>-<seq>' (e.g. dev172-1).",
            {"field": "user_id", "actual": value},
        )
    return value


def _validate_interfaces(interfaces: Any) -> None:
    if not isinstance(interfaces, list) or not interfaces:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "interfaces must be a non-empty list.",
            {"field": "interfaces"},
        )
    for index, item in enumerate(interfaces):
        if not isinstance(item, dict):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Each interface entry must be an object.",
                {"field": "interfaces", "index": index},
            )
        for required in ("port", "ip", "gateway"):
            value = item.get(required)
            if not isinstance(value, str) or not value.strip():
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    f"Interface entry is missing required field {required}.",
                    {"field": f"interfaces[{index}].{required}"},
                )
        try:
            ip_version = ip_address(item["ip"]).version
            gateway_version = ip_address(item["gateway"]).version
        except (AddressValueError, ValueError) as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Interface ip or gateway is not a valid IP address.",
                {"field": f"interfaces[{index}]", "ip": item.get("ip"), "gateway": item.get("gateway")},
            ) from exc
        if ip_version != gateway_version:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Interface ip and gateway must use the same IP version.",
                {"field": f"interfaces[{index}]", "ip": item["ip"], "gateway": item["gateway"]},
            )


def _validate_template_name(value: Any, *, field: str) -> str:
    if not isinstance(value, str) or not TEMPLATE_RE.fullmatch(value):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{field} must match ^[a-z0-9_-]+$.",
            {"field": field, "actual": value},
        )
    return value


def _validate_scenario_payload(value: Any) -> dict[str, Any] | None:
    """场景计划本地校验：字段形状与 routed/nat/transparent 语义。"""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "scenario must be a JSON object.",
            {"field": "scenario", "type": type(value).__name__},
        )
    mode = value.get("mode", "routed")
    if mode not in ("routed", "nat", "transparent"):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "scenario.mode must be routed, nat or transparent.",
            {"field": "scenario.mode", "actual": mode},
        )
    if mode == "nat":
        nat = value.get("nat")
        if not isinstance(nat, dict):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "scenario.mode=nat requires scenario.nat object.",
                {"field": "scenario.nat"},
            )
        nat_type = nat.get("type", "dnat")
        if nat_type not in ("dnat", "snat", "dnat+snat", "nat66"):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "scenario.nat.type must be dnat, snat, dnat+snat or nat66.",
                {"field": "scenario.nat.type", "actual": nat_type},
            )
    elif value.get("nat") is not None:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "scenario.nat is only valid when scenario.mode=nat.",
            {"field": "scenario.nat"},
        )
    return value


def _validate_ports_list(value: Any) -> list[str]:
    if not isinstance(value, list) or not value:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ports must be a non-empty list.",
            {"field": "ports"},
        )
    ports: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Each port entry must be a non-empty string.",
                {"field": "ports", "actual": item},
            )
        ports.append(item)
    return ports


def _validate_rxport(value: Any, ports: list[str]) -> list[str]:
    """归一并校验 rxport：单值字符串或字符串列表，每一项都须在 ports 内。

    多口 = 分口观测（一次抓包覆盖全部 rx 口，回包按 port_id 分口计数）。
    单值是原形态，请求体形状不变；返回**归一的列表**仅供本地成员检查使用，
    payload 里的原形态不动（由 trex-api schema 归一）。
    """
    if isinstance(value, str):
        rxports = [value] if value.strip() else []
    elif isinstance(value, list) and all(isinstance(item, str) and item.strip() for item in value):
        rxports = list(value)
    else:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "rxport must be a port id or a non-empty list of port ids.",
            {"field": "rxport", "actual": value},
        )
    if not rxports:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "rxport must contain at least one port id.",
            {"field": "rxport", "actual": value},
        )
    missing = [port for port in rxports if port not in ports]
    if missing:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "rxport must be included in ports.",
            {"field": "rxport", "ports": ports, "rxport": value, "missing": missing},
        )
    return rxports


def _validate_expect_ports(value: Any, rxports: list[str]) -> None:
    """本地预校验分口期望分布：形状、端口归属、占比之和。

    与 trex-api schema 同口径 —— 这里先拦是为了让用法错误在 dry-run 静态门
    就暴露（错误信息落在用例侧，而不是等 TG 回一个 INVALID_PARAM）。
    占比之和只允许 100（按比例分布）或 0（要求各口都收不到包）。
    """
    if not isinstance(value, list) or not value:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "expect_ports must be a non-empty list of {port, ratio} objects.",
            {"field": "expect_ports", "actual": value},
        )
    seen: set[str] = set()
    total = 0.0
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "expect_ports entries must be objects with port and ratio.",
                {"field": "expect_ports", "index": index, "actual": item},
            )
        port = item.get("port")
        if not isinstance(port, str) or not port.strip():
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "expect_ports entry requires a port id.",
                {"field": "expect_ports", "index": index, "actual": item},
            )
        if port not in rxports:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "expect_ports port must be one of rxport.",
                {"field": "expect_ports", "index": index, "port": port, "rxport": rxports},
            )
        if port in seen:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "expect_ports must not repeat a port.",
                {"field": "expect_ports", "index": index, "port": port},
            )
        seen.add(port)
        ratio = item.get("ratio")
        if (
            not isinstance(ratio, (int, float))
            or isinstance(ratio, bool)
            or not 0 <= ratio <= 100
        ):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "expect_ports ratio must be a number between 0 and 100.",
                {"field": "expect_ports", "index": index, "ratio": ratio},
            )
        total += float(ratio)
    if abs(total - 100.0) > 1e-6 and abs(total) > 1e-6:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "expect_ports ratio sum must be 100 (ratio split) or 0 (no traffic).",
            {"field": "expect_ports", "total_ratio": total},
        )


def _validate_port_int(field: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        try:
            value = int(value)
        except (TypeError, ValueError) as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"{field} must be an integer port number.",
                {"field": field, "actual": value},
            ) from exc
    if value < 0 or value > 65535:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{field} must be between 0 and 65535.",
            {"field": field, "actual": value},
        )
    return value


def _validate_composite_stream_params(payload: dict[str, Any]) -> None:
    """校验组合 op 共享的 mult/duration 语义。

    mult 必须是正整数；duration 必须是 -1（持续）或正整数。显式排除 bool
    （``isinstance(True, int)`` 为真，不拦会把 True 当成 1 静默放行）。
    """
    mult = payload.get("mult", 1)
    if isinstance(mult, bool) or not isinstance(mult, int) or mult < 1:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "mult must be a positive integer.",
            {"field": "mult", "actual": mult},
        )
    duration = payload.get("duration", 30)
    if (
        isinstance(duration, bool)
        or not isinstance(duration, int)
        or (duration != -1 and duration <= 0)
    ):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "duration must be -1 (continuous) or a positive integer.",
            {"field": "duration", "actual": duration},
        )


def _validate_positive_int(field: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        try:
            value = int(value)
        except (TypeError, ValueError) as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"{field} must be a positive integer.",
                {"field": field, "actual": value},
            ) from exc
    if value <= 0:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{field} must be a positive integer.",
            {"field": field, "actual": value},
        )
    return value


def _validate_min_int(field: str, value: Any, *, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        try:
            value = int(value)
        except (TypeError, ValueError) as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"{field} must be an integer.",
                {"field": field, "actual": value},
            ) from exc
    if value < minimum:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{field} must be >= {minimum}.",
            {"field": field, "actual": value, "minimum": minimum},
        )
    return value


def _validate_ip_pair(ip_version: str, src_ip: Any, dst_ip: Any) -> None:
    expected = 6 if ip_version == "ipv6" else 4
    src_present = src_ip is not None
    dst_present = dst_ip is not None
    if src_present and dst_present:
        try:
            src_version = ip_address(src_ip).version
            dst_version = ip_address(dst_ip).version
        except (AddressValueError, ValueError) as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "src_ip or dst_ip is not a valid IP address.",
                {"src_ip": src_ip, "dst_ip": dst_ip},
            ) from exc
        if src_version != dst_version:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "src_ip and dst_ip must use the same IP version.",
                {"src_ip": src_ip, "dst_ip": dst_ip},
            )
        if src_version != expected:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "src_ip and dst_ip do not match ip_version.",
                {"ip_version": ip_version, "src_ip": src_ip, "dst_ip": dst_ip},
            )
    elif ip_version == "ipv6":
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "IPv6 traffic requires both src_ip and dst_ip.",
            {"ip_version": ip_version},
        )
    elif src_present or dst_present:
        address = src_ip if src_present else dst_ip
        try:
            actual = ip_address(address).version
        except (AddressValueError, ValueError) as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "src_ip or dst_ip is not a valid IP address.",
                {"address": address},
            ) from exc
        if actual != expected:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "src_ip or dst_ip does not match ip_version.",
                {"ip_version": ip_version, "address": address},
            )


def _require_payload_str(payload: dict[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"Required field {key} is missing or empty.",
            {"field": key},
        )
    return value
