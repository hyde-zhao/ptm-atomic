"""Network interface runner commands."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from atomic_ops.commands import CommandSpec
from atomic_ops.commands.run import (
    _arg_list,
    _require_arg,
    _single_arg,
    _to_run_envelope,
    _write_output,
    resolve_run_context,
)
from atomic_ops.errors import CliError, write_error, write_warning
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.session import resolve_session_file


class _RemovedPppoePasswordAction(argparse.Action):
    # 2026-09：--pppoe-password 明文入口已删除（明文不进入 CLI 参数/进程列表/payload
    # 构造，安全口径对齐 pppoe-config）。保留参数名仅为让既有调用获得可诊断错误并
    # 指路环境变量注入方式；传值即 argparse error（exit 2），不静默忽略。
    def __call__(self, parser, namespace, values, option_string=None):
        parser.error(
            f"{option_string} is removed: plaintext PPPoE passwords are not accepted. "
            "Supply the dial password through an environment variable and rerun with "
            "--pppoe-password-env <ENV> --execute."
        )


def build_subtree() -> tuple[CommandSpec, ...]:
    return (
        CommandSpec(name="create", help="Create a new network interface.", description="Create a new NGFW network interface.", handler=_run_create, add_args=_add_interface_args),
        CommandSpec(name="update", help="Update an existing network interface.", description="Update an existing NGFW network interface.", handler=_run_update, add_args=_add_interface_args),
        CommandSpec(name="delete", help="Delete a network interface.", description="Delete a single NGFW network interface.", handler=_run_delete, add_args=_add_delete_args),
        CommandSpec(name="delete-batch", help="Delete multiple network interfaces.", description="Batch-delete NGFW network interfaces.", handler=_run_delete_batch, add_args=_add_delete_args),
        CommandSpec(name="verify", help="Verify a network interface.", description="Verify a NGFW network interface.", handler=_run_verify, add_args=_add_verify_args),
        CommandSpec(
            name="status",
            help="Query interface runtime status, counters and client DHCP/DHCPv6 leases.",
            description=(
                "Query interface runtime status through GET /api/v1/intf?intfStats=true, "
                "optionally with page/size. Rows are flat (name is the identifier) and "
                "each carries a stat block with link state, rx/tx counters and the "
                "dhcp_lease / dhcpv6_lease objects (empty when the interface holds no "
                "client dynamic lease)."
            ),
            handler=_run_status,
            add_args=_add_status_args,
        ),
        CommandSpec(
            name="counter-delta",
            help="Sample interface rx/tx counters and return the delta over a window.",
            description=(
                "Sample GET /api/v1/intf?intfStats=true twice with a configurable window and "
                "return delta_rx / delta_tx for the given interface. Intended for assertions "
                "that need to know which interface a flow egresses (e.g. source-route reverse "
                "path cases), since success_condition cannot compare two separate steps."
            ),
            handler=_run_counter_delta,
            add_args=_add_counter_delta_args,
        ),
        CommandSpec(
            name="disable",
            help="Disable a physical interface, releasing its DHCP/DHCPv6 client addresses.",
            description=(
                "Disable an interface by replaying its live configuration with enabled=false "
                "through PUT /api/v1/intf. The operation reads all interfaces first, locates "
                "--id by name, strips the read-only stat block and replays the entry verbatim; "
                "only the enabled flag changes. On a DHCP client interface this releases the "
                "dynamically acquired IPv4/IPv6 addresses. Success means the PUT was accepted; "
                "confirm with 'interface status'."
            ),
            handler=_run_disable,
            add_args=_add_power_args,
        ),
        CommandSpec(
            name="enable",
            help="Enable a physical interface, re-acquiring DHCP/DHCPv6 client addresses.",
            description=(
                "Enable an interface by replaying its live configuration with enabled=true "
                "through PUT /api/v1/intf. The operation reads all interfaces first, locates "
                "--id by name, strips the read-only stat block and replays the entry verbatim; "
                "only the enabled flag changes. Address re-acquisition is asynchronous (live "
                "probe: link up in ~6 s, IPv4 lease ~15 s, IPv6 lease ~18 s), so verify with "
                "'interface status'."
            ),
            handler=_run_enable,
            add_args=_add_power_args,
        ),
        CommandSpec(name="pppoe-config", help="Configure a PPPoE dial interface.", description="PUT /api/v1/intf with an RSA-encrypted PPPoE password.", handler=_run_pppoe_config, add_args=_add_pppoe_args),
        CommandSpec(name="pair-config", help="Create an interface pair.", description="Create an NGFW interface pair through POST /api/v1/intf/pair. Prepare both physical ports with 'interface update --mode Pair' first.", handler=_run_pair_config, add_args=_add_pair_config_args),
        CommandSpec(name="pair-update", help="Update an interface pair.", description="Update an NGFW interface pair through PUT /api/v1/intf/pair.", handler=_run_pair_update, add_args=_add_pair_update_args),
        CommandSpec(name="pair-verify", help="Query or filter interface pairs.", description="Query NGFW interface pairs through GET /api/v1/intf/pair with optional page/size and client-side name/receive/transmit filters.", handler=_run_pair_verify, add_args=_add_pair_verify_args),
        CommandSpec(name="pair-delete", help="Delete an interface pair by name.", description="Delete an NGFW interface pair through DELETE /api/v1/intf/pair?id=<pair-name>.", handler=_run_pair_delete, add_args=_add_pair_delete_args),

        CommandSpec(
            name="verify-bond-traffic-split",
            help="Read every bond member's physical-interface counters and compute its share of the bond traffic.",
            description=(
                "Sample GET /api/v1/intf?intfStats=true before and after a traffic burst, diff each "
                "member interface's rx_packets/tx_packets, and report its share of the bond total. "
                "With --min-member-share it asserts that every member actually carried traffic, so "
                "load-balance distribution is judged from DUT counters instead of TG packet capture."
            ),
            handler=_run_bond_traffic_split,
            add_args=_add_bond_split_args,
        ),    )


def _add_interface_args(parser: argparse.ArgumentParser) -> None:
    # --id / --interface-kind 不在 argparse 层强制（2026-09-21）：整包重放时两者由
    # payload 自带（PUT /api/v1/intf 是覆盖式 PUT，body 的 id + val 就是完整定义）。
    # 缺参的结构化调用改由 _run_interface 内的 _require_arg 给出结构化
    # RUNNER_VALIDATION_FAILED（而非 argparse 的 usage 报错），与 --payload 的 help
    # 承诺一致 —— 与 run_policy_route.py 的 update 同款处置（先例：缺口 D）。
    # 起因：ptm-team 的 restore_snapshot 回滚把设备 verify 返回的 {"id":..,"val":{..}}
    # 整包经 --payload-json 回灌（op_mapper.handle_rollback），此前 argparse 先拦下
    # 「required: --id, --interface-kind」-> 接口快照永远重放不出去。
    parser.add_argument("--id", action="append", help="Entry id. May be repeated for batch operations. Required unless --payload-json/--payload-file is given.")
    parser.add_argument("--interface-kind", choices=("bvi", "sub", "physical", "bond", "tunnel", "pppoe"), help="NGFW interface kind. Tunnel interfaces support PUT and GET only. Required unless --payload-json/--payload-file is given.")
    parser.add_argument("--mode", choices=("Route", "Switch", "Pair", "Monitor"), default="Route", help="NGFW interface mode.")
    parser.add_argument("--level", type=int, default=None,
                        help="Interface level (device 'interface role' label): 100 = intranet port, 0 = internet port. Omit to keep the device default (100).")
    parser.add_argument("--name", help="Interface val.name. Defaults to --id.")
    parser.add_argument("--desc", default="", help="Interface description.")
    interface_enabled_group = parser.add_mutually_exclusive_group()
    # P2-42 告警：fw_update_interface 是覆盖式 PUT（全量替换），未传的字段会被清空。
    # 只改开关时必须回填 --ip-address，或加 --keep-ip 让 runner 先查现值回填。
    interface_enabled_group.add_argument("--interface-enabled", dest="interface_enabled", action="store_true", default=True, help="Enable the NGFW interface. WARNING: update is a full-replacement PUT; fields not passed (e.g. --ip-address) are wiped on the device. Use --keep-ip or re-pass --ip-address when only toggling the switch.")
    interface_enabled_group.add_argument("--interface-disabled", dest="interface_enabled", action="store_false", help="Disable the NGFW interface. WARNING: update is a full-replacement PUT; fields not passed (e.g. --ip-address) are wiped on the device. Use --keep-ip or re-pass --ip-address when only toggling the switch.")
    parser.add_argument("--ip-address", action="append", default=[], help="Interface CIDR address. May be repeated for IPv4 and IPv6. WARNING: 'interface update' is a full-replacement PUT; omitting this flag wipes existing IPs unless --keep-ip is given.")
    # P2-42：--keep-ip 让 runner 在 execute 前先 GET 现值 ip_addresses 回填进 payload，
    # 使「只改 enabled 不传 IP」不再清空设备 IP。默认关闭（保持既有全量覆盖语义）。
    parser.add_argument("--keep-ip", action="store_true", default=False, help="(interface update only) Before sending, look up the current device ip_addresses for the id and fill them into the PUT payload, so omitting --ip-address does not wipe existing IPs. Requires --execute (dry-run cannot query the device). Explicit --ip-address values always win.")
    # 2026-11-11：聚合成员口加入 bond 前必须先清掉自身 IP，否则设备回
    # eIntfBondUnexpectedPort2。--clear-ip 与 --keep-ip 语义相反，互斥。
    parser.add_argument("--clear-ip", action="store_true", default=False, help="(interface update only) Send an empty ip_addresses, removing all IPv4/IPv6 addresses from the interface. Mutually exclusive with --keep-ip. Used before adding a physical port as a bond member (device rejects member ports that still carry an IP with eIntfBondUnexpectedPort2).")
    parser.add_argument("--parent-name", help="Subinterface parent interface name, or optional BVI bridge member interface name (bvi kind). When given, the member port must be Switch mode with pvid equal to the BVI instance and linkType 1; prepare it with 'interface update' first.")
    parser.add_argument("--sub-id", type=int, help="Subinterface VLAN/sub id.")
    parser.add_argument("--bvi-instance", type=int, help="BVI instance id. Member port pvid must equal this value.")
    # P2-bond-schema：bond 字段说明。--bond-member 是 append 参数：多成员必须重复
    # 传参（--bond-member GE0_1 --bond-member GE0_2）；逗号串会被当成一个成员名下发。
    parser.add_argument("--bond-id", type=int, help="Bond id (bond kind). Defaults to the number in the entry id, e.g. bond1 -> 1.")
    parser.add_argument("--bond-member", action="append", default=[], help="Physical interface member for a bond (bond kind). May be repeated for multiple members, e.g. --bond-member GE0_1 --bond-member GE0_2. A comma-joined string is sent as ONE member name, not a list.")
    parser.add_argument("--bond-mode", type=int, default=5, help="Bond mode field (bond kind, val.bond.mode).")
    parser.add_argument("--bond-lb", type=int, default=0, help="Bond load-balance field (bond kind, val.bond.lb).")
    parser.add_argument("--pppoe-username", help="PPPoE username (pppoe kind only).")
    parser.add_argument(
        "--pppoe-password", action=_RemovedPppoePasswordAction,
        metavar="PASSWORD",
        help="[REMOVED] Plaintext PPPoE passwords are not accepted; use --pppoe-password-env.",
    )
    parser.add_argument(
        "--pppoe-password-env",
        help="Name of the environment variable holding the PPPoE dial password "
        "(pppoe kind only). Required for --execute; the runner RSA-encrypts the "
        "value with the login public key before sending.",
    )
    parser.add_argument("--link-type", type=int, help="Interface linkType field. BVI bridge member ports require 1 (access); the device defaults to 2 (trunk) when omitted, which is rejected as a BVI member.")
    parser.add_argument("--pvid", type=int, default=1, help="Switch/Pair/Monitor mode PVID.")
    parser.add_argument("--allow-pass", help="Switch/Pair/Monitor mode allowPass field.")
    # 免费 ARP 定时发送（接口级，val.enable_garp_timed_send / val.garp_send_interval）。
    # 设备契约与设计取舍见 runner/interface.py::_apply_garp。
    garp_timed_send_group = parser.add_mutually_exclusive_group()
    garp_timed_send_group.add_argument(
        "--enable-garp-timed-send", dest="garp_timed_send", action="store_true", default=None,
        help="Enable periodic gratuitous-ARP sending (val.enable_garp_timed_send).",
    )
    garp_timed_send_group.add_argument(
        "--disable-garp-timed-send", dest="garp_timed_send", action="store_false",
        help="Disable periodic gratuitous-ARP sending.",
    )
    parser.add_argument(
        "--garp-send-interval",
        help="Gratuitous-ARP send interval in seconds (device range 1-3600). "
             "Implies --enable-garp-timed-send unless explicitly disabled. "
             "Out-of-range / non-numeric values are passed through for the DUT to reject.",
    )
    parser.add_argument("--tunnel-type", choices=("4over6", "6over4", "gre"), help="IP tunnel variant (tunnel kind only). 4over6 maps to type 15, 6over4 to type 16, gre to type 11.")
    parser.add_argument("--src-addr", help="Tunnel source endpoint address (tunnel kind only).")
    parser.add_argument("--dst-addr", help="Tunnel destination endpoint address (tunnel kind only).")
    parser.add_argument("--gre-tunnel-type", type=int, default=1, help="GRE tunnel_type field (gre only).")
    parser.add_argument("--gre-key", type=int, default=None, help="GRE key field (gre only; omitted by default — some device models' GreLink lacks this field and rejects it).")
    # 2026-11-13：GRE 布尔开关改为三态（None=未传 / True / False）。
    # 用例显式 False 必须可下发（此前单侧 store_true 被静默丢弃，载荷变 None）。
    parser.add_argument("--gre-check-sum", action=argparse.BooleanOptionalAction,
                        default=None, help="Enable/disable GRE checksum (gre only).")
    parser.add_argument("--gre-keepalive-enable", action=argparse.BooleanOptionalAction,
                        default=None, help="Enable/disable GRE keepalive (gre only).")
    parser.add_argument("--ip6-nd-prefix", action="append", default=None, help="IPv6 ND prefix for val.ip6_nd.ip_prefix (bvi/sub/physical), e.g. 66::/96. May be repeated. Omitted from the payload when not set.")
    parser.add_argument("--ip6-racfg-suppress", type=int, help="val.ip6_racfg.suppress flag, 0 or 1 (bvi/sub/physical). Omitted from the payload when not set.")
    # 地址获取方式（val.ipv[46]_address_mode_config.address_mode）：
    # 0 = 静态地址（缺省，保持既有行为），1 = DHCP 客户端。规格与实机证据见
    # runner/interface.py::_apply_address_modes。
    parser.add_argument("--ipv4-address-mode", type=int, choices=(0, 1), help="IPv4 address acquisition mode: 0 = static (default), 1 = DHCP client. For mode 1 pass no --ip-address (or accept the DUT's verdict) so the DHCP-supplied address is used.")
    parser.add_argument("--ipv6-address-mode", type=int, choices=(0, 1), help="IPv6 address acquisition mode: 0 = static (default), 1 = DHCP client.")
    ipv6_default_route_group = parser.add_mutually_exclusive_group()
    ipv6_default_route_group.add_argument(
        "--ipv6-install-default-route", dest="ipv6_install_default_route", action="store_true", default=None,
        help="Set val.ipv6_address_mode_config.install_default_route to true.",
    )
    ipv6_default_route_group.add_argument(
        "--no-ipv6-install-default-route", dest="ipv6_install_default_route", action="store_false",
        help="Set val.ipv6_address_mode_config.install_default_route to false.",
    )
    # 源进源出（CFG-OUTINTF-018）：/api/v1/intf 的 ipv4_reverse_path + ipv4_gateway 两字段。
    # 缺省与历史行为一致（空串 / False），只有显式传参才改变下发内容 —— 既有用例零影响。
    parser.add_argument("--ipv4-gateway", help="val.ipv4_gateway (source-route reverse path next hop, e.g. 10.0.0.1). Defaults to an empty string.")
    parser.add_argument("--mtu", type=int, help="Interface MTU, written to val.mtus[0] (68-9216). Omitted keeps the previous default 1500.")    # bool 互斥对（同 --interface-enabled/--interface-disabled）：op_mapper 的
    # BOOL_MUTEX_FLAGS 需要 True/False 两个 flag，单 store_true 会让用例传的
    # False 被渲染成 `--ipv4-reverse-path False`（argparse 拒收该尾值）。
    ipv4_rp_group = parser.add_mutually_exclusive_group()
    ipv4_rp_group.add_argument("--ipv4-reverse-path", dest="ipv4_reverse_path", action="store_true", default=False, help="Set val.ipv4_reverse_path to true (strict source-route reverse path). Off by default.")
    ipv4_rp_group.add_argument("--no-ipv4-reverse-path", dest="ipv4_reverse_path", action="store_false", help="Set val.ipv4_reverse_path to false (the default).")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    # #batch-id-list（STORY-REM-02-04）：--id 支持三形态（重复传参 / 逗号分隔 /
    # --id-file 读文件），归并在 handler 内完成；单值形态解析结果与改动前一致。
    parser.add_argument("--id", action="append", help="Entry id. May be repeated, comma-separated (a,b,c), or supplied through --id-file (delete-batch only).")
    parser.add_argument("--id-file", help="Path to a file with one entry id per line ('#' starts a comment; blank lines are ignored). delete-batch only.")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")
    # P2 delete 未就绪缺口：DUT 未就绪时 delete 直达 exit 46。--retry 提供可选内部
    # 重试（默认 0 关闭，向后兼容）；仅单条 delete 生效，delete-batch 不自动重试。
    parser.add_argument("--retry", type=int, default=0, help="Optional internal retries when the device is unreachable (exit 46: no response at all). Default 0 (no retry). Applies to single delete only.")
    parser.add_argument("--retry-backoff", type=float, default=1.0, help="Seconds to wait between delete retries. Default 1.0.")


def _read_id_file(path: str) -> list[str]:
    """按行读取 --id-file（忽略空行与 '#' 注释行；兼容 \\r\\n 与 \\n 行尾）。

    文件不可读（OSError）→ RUNNER_VALIDATION_FAILED（含路径），不静默跳过。
    """
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "--id-file is not readable.",
            {"argument": "--id-file", "path": path, "reason": exc.strerror or str(exc)},
        ) from exc
    entry_ids: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        entry_ids.append(stripped)
    return entry_ids


def _batch_delete_entry_ids(args: argparse.Namespace) -> list[str]:
    """归并 --id 三形态为 id 列表（确定性顺序：文件行序 → 传参顺序 → 逗号拆分）。

    单值形态（无逗号、无文件）的解析结果与改动前逐元素一致（兼容承诺）；
    空元素与全空输入显式报错（不静默丢弃、不静默跳过）。
    """
    merged: list[str] = []
    id_file = getattr(args, "id_file", None)
    if id_file:
        merged.extend(_read_id_file(id_file))
    for raw in _arg_list(args, "id"):
        text = str(raw)
        if "," in text:
            merged.extend(part.strip() for part in text.split(","))
        else:
            merged.append(text)
    if not merged:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Missing required runner argument.",
            {"argument": "--id"},
        )
    if any(not item.strip() for item in merged):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Entry id must be a non-empty value (blank elements are rejected, not skipped).",
            {"argument": "--id"},
        )
    return merged


def _reject_id_file(args: argparse.Namespace) -> None:
    """单条 op 不支持 --id-file：显式拒绝而非静默忽略。"""
    if getattr(args, "id_file", None):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "--id-file is only supported by delete-batch.",
            {"argument": "--id-file"},
        )


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", action="append", help="Entry id.")
    parser.add_argument("--page", type=int, help="Page number for the paginated interface query (fw_verify_interface).")
    parser.add_argument("--size", type=int, help="Page size for the paginated interface query (fw_verify_interface).")
    # P2 大批量 verify 缺口：--page-size 开启内部翻页聚合（默认不传行为不变），
    # 避免 --size 5000 之类的单次超大查询让 DUT 长时间无响应直至连接中断。
    parser.add_argument("--page-size", type=int, help="Aggregate mode: fetch ALL interfaces with internal pagination of this page size instead of one oversized query (use instead of e.g. --size 5000).")


def _add_status_args(parser: argparse.ArgumentParser) -> None:
    """状态/统计/客户端租约查询（补充规范 1.1）。

    ``intfStats`` 固定为 true，不开放 flag；分页可选且必须为正整数（runner 校验）。
    """
    parser.add_argument("--page", type=int, help="Page number for the status query.")
    parser.add_argument("--size", type=int, help="Page size for the status query. Omit both page and size to return every interface.")


def _add_power_args(parser: argparse.ArgumentParser) -> None:
    """接口启停（补充规范 2.1/2.2）：只接受接口名。

    PUT body 由读回的整条接口配置生成，故不给任何配置 flag —— 给了反而会让
    调用方以为「没说到的字段会保留」，而 PUT 是覆盖式替换。
    """
    parser.add_argument(
        "--id",
        action="append",
        help="Interface name to disable/enable (e.g. GE0_9). Required.",
    )


def _add_pair_common_args(parser: argparse.ArgumentParser, *, include_name: bool = True) -> None:
    # 标量 flag 一律 action="append"，消费侧统一走 _single_arg：重复给出报结构化
    # RUNNER_VALIDATION_FAILED，而不是 argparse 默认的「后者静默胜出」。
    if include_name:
        parser.add_argument("--name", action="append", help="Interface-pair val.name. Required for pair-config; defaults to --id for pair-update.")
    parser.add_argument("--receive-interface", action="append", help="Receive-side physical interface name. Required unless --payload-json/--payload-file is given; the port must already be mode=Pair through 'interface update'.")
    parser.add_argument("--transmit-interface", action="append", help="Transmit-side physical interface name. Required unless --payload-json/--payload-file is given; the port must already be mode=Pair through 'interface update'.")
    parser.add_argument("--remark", action="append", help="Interface-pair description. Defaults to an empty string.")
    parser.add_argument("--allowed-vlan", action="append", help='Allowed VLAN range as a string, e.g. "0" (untagged) or "1-4094". Defaults to "0".')
    status_sync_group = parser.add_mutually_exclusive_group()
    status_sync_group.add_argument("--status-sync", dest="status_sync", action="store_true", default=False, help="Synchronize the link status of both ports (val.status_sync=true).")
    status_sync_group.add_argument("--no-status-sync", dest="status_sync", action="store_false", help="Do not synchronize link status (default).")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_pair_config_args(parser: argparse.ArgumentParser) -> None:
    _add_pair_common_args(parser)


def _add_pair_update_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", action="append", help="Existing interface-pair name (also the top-level id). Required unless --payload-json/--payload-file is given.")
    _add_pair_common_args(parser)


def _add_pair_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--page", type=int, help="Page number for the interface-pair query. Must be paired with --size when filters are used.")
    parser.add_argument("--size", type=int, help="Page size for the interface-pair query. Must be paired with --page when filters are used.")
    parser.add_argument("--name", action="append", help="Client-side exact-match filter on the pair name.")
    parser.add_argument("--receive-interface", action="append", help="Client-side exact-match filter on the receive interface.")
    parser.add_argument("--transmit-interface", action="append", help="Client-side exact-match filter on the transmit interface.")


def _add_pair_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", action="append", help="Interface-pair name to delete (single value; also the DELETE ?id= value).")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_pppoe_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", required=True, help="PPPoE interface id, e.g. TE0_21.")
    parser.add_argument("--username", required=True, help="PPPoE dial username.")
    parser.add_argument("--password-env", help="Name of the environment variable holding the PPPoE password. Required for --execute.")


def _run_pppoe_config(args: argparse.Namespace) -> int:
    from atomic_ops.runner.pppoe import build_pppoe_config_dry_run, execute_pppoe_config

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."}, output_format)

        session_file = resolve_session_file(ctx.get("session_file"))
        intf_id = getattr(args, "id")
        username = getattr(args, "username")
        if not ctx.get("execute"):
            result = build_pppoe_config_dry_run(
                base_url=ctx["base_url"], session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                intf_id=intf_id, username=username,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            password_env = getattr(args, "password_env", None)
            if not password_env:
                raise RunnerError(
                    "RUNNER_CREDENTIAL_MISSING",
                    "--password-env is required when using --execute.",
                    {"missing": "password_env"},
                )
            result = execute_pppoe_config(
                base_url=ctx["base_url"], session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                intf_id=intf_id, username=username, password_env=password_env,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_create(args: argparse.Namespace) -> int:
    return _run_interface(args, "fw_config_interface")


def _run_update(args: argparse.Namespace) -> int:
    return _run_interface(args, "fw_update_interface")


def _run_delete(args: argparse.Namespace) -> int:
    return _run_interface(args, "fw_delete_interface")


def _run_delete_batch(args: argparse.Namespace) -> int:
    return _run_interface(args, "fw_delete_batch_interface")


def _run_verify(args: argparse.Namespace) -> int:
    return _run_interface(args, "fw_verify_interface")


def _run_status(args: argparse.Namespace) -> int:
    return _run_interface(args, "fw_verify_interface_status")


def _add_counter_delta_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", required=True, help="Interface id/name to sample, e.g. GE0_2.")
    parser.add_argument(
        "--seconds",
        type=int,
        default=5,
        help="Sampling window in seconds (1-60, default 5).",
    )


def _run_counter_delta(args: argparse.Namespace) -> int:
    from atomic_ops.runner.interface import (
        build_interface_counter_delta_dry_run,
        execute_interface_counter_delta,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."}, output_format)
        session_file = resolve_session_file(ctx.get("session_file"))
        kwargs = {
            "base_url": ctx["base_url"],
            "session_file": session_file,
            "auth_header": ctx.get("auth_header", "Authorization"),
            "entry_id": str(getattr(args, "id", "") or ""),
            "seconds": float(getattr(args, "seconds", 5) or 5),
            "verify_tls": bool(ctx.get("verify_tls")),
            "timeout": float(ctx.get("timeout", 10.0)),
        }
        if ctx.get("execute"):
            result = execute_interface_counter_delta(**kwargs)
        else:
            result = build_interface_counter_delta_dry_run(**kwargs)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )
    except Exception as exc:  # noqa: BLE001 - CLI 边界统一收敛
        return write_error(CliError("RUNNER_UNKNOWN_ERROR", str(exc)), output_format)


def _run_disable(args: argparse.Namespace) -> int:
    return _run_interface(args, "fw_disable_interface")


def _run_enable(args: argparse.Namespace) -> int:
    return _run_interface(args, "fw_enable_interface")


def _run_pair_config(args: argparse.Namespace) -> int:
    return _run_interface_pair(args, "fw_config_interface_pair")


def _run_pair_update(args: argparse.Namespace) -> int:
    return _run_interface_pair(args, "fw_update_interface_pair")


def _run_pair_verify(args: argparse.Namespace) -> int:
    return _run_interface_pair(args, "fw_verify_interface_pair")


def _run_pair_delete(args: argparse.Namespace) -> int:
    return _run_interface_pair(args, "fw_delete_interface_pair")


def _pair_query(args: argparse.Namespace) -> dict[str, int] | None:
    page = getattr(args, "page", None)
    size = getattr(args, "size", None)
    if page is None and size is None:
        return None
    query: dict[str, int] = {}
    for name, value in (("page", page), ("size", size)):
        if value is None:
            continue
        if value < 1:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Interface-pair pagination parameter must be a positive integer.",
                {"field": name, "value": value},
            )
        query[name] = value
    return query


def _run_interface_pair(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.interface_pair import (
        build_interface_pair_dry_run,
        build_interface_pair_filters,
        build_interface_pair_payload,
        build_interface_pair_update_payload,
        execute_interface_pair,
        validate_interface_pair_payload,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."}, output_format)

        session_file = resolve_session_file(ctx.get("session_file"))
        raw_payload = load_json_payload(
            payload_file=getattr(args, "payload_file", None),
            payload_json=getattr(args, "payload_json", None),
        )
        payload: dict[str, Any] | None = None
        query: dict[str, int] | None = None
        filters: dict[str, str] | None = None

        if op_id == "fw_verify_interface_pair":
            if raw_payload is not None:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "Interface-pair verify is a GET operation and accepts no request payload.",
                    {"op_id": op_id},
                )
            query = _pair_query(args)
            filters = build_interface_pair_filters(
                name=_single_arg(args, "name"),
                receive_interface=_single_arg(args, "receive_interface"),
                transmit_interface=_single_arg(args, "transmit_interface"),
            ) or None
        elif op_id == "fw_delete_interface_pair":
            if raw_payload is not None:
                payload = validate_interface_pair_payload(raw_payload, op_id=op_id)
            else:
                _require_arg(args, "id")
                payload = validate_interface_pair_payload(
                    {"id": _single_arg(args, "id")},
                    op_id=op_id,
                )
        elif op_id == "fw_update_interface_pair":
            if raw_payload is not None:
                payload = validate_interface_pair_payload(raw_payload, op_id=op_id)
            else:
                _require_arg(args, "id")
                _require_arg(args, "receive_interface")
                _require_arg(args, "transmit_interface")
                entry_id = _single_arg(args, "id")
                payload = build_interface_pair_update_payload(
                    entry_id=entry_id or "",
                    name=_single_arg(args, "name"),
                    receive_interface=_single_arg(args, "receive_interface") or "",
                    transmit_interface=_single_arg(args, "transmit_interface") or "",
                    remark=_single_arg(args, "remark") or "",
                    status_sync=bool(getattr(args, "status_sync", False)),
                    allowed_vlan=_single_arg(args, "allowed_vlan") or "0",
                )
                payload = validate_interface_pair_payload(payload, op_id=op_id)
        else:
            if raw_payload is not None:
                payload = validate_interface_pair_payload(raw_payload, op_id=op_id)
            else:
                _require_arg(args, "name")
                _require_arg(args, "receive_interface")
                _require_arg(args, "transmit_interface")
                payload = build_interface_pair_payload(
                    name=_single_arg(args, "name") or "",
                    receive_interface=_single_arg(args, "receive_interface") or "",
                    transmit_interface=_single_arg(args, "transmit_interface") or "",
                    remark=_single_arg(args, "remark") or "",
                    status_sync=bool(getattr(args, "status_sync", False)),
                    allowed_vlan=_single_arg(args, "allowed_vlan") or "0",
                )
                payload = validate_interface_pair_payload(payload, op_id=op_id)

        if not ctx.get("execute"):
            result = build_interface_pair_dry_run(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                query=query,
                filters=filters,
            )
        else:
            result = execute_interface_pair(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                query=query,
                filters=filters,
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _verify_query(args: argparse.Namespace, op_id: str) -> dict[str, Any] | None:
    if op_id == "fw_verify_interface_status":
        from atomic_ops.runner.interface import build_interface_status_query

        return build_interface_status_query(
            page=getattr(args, "page", None),
            size=getattr(args, "size", None),
        )
    if op_id != "fw_verify_interface":
        return None
    page = getattr(args, "page", None)
    size = getattr(args, "size", None)
    if page is None and size is None:
        return None
    query: dict[str, int] = {}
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


def _run_interface(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner.interface import (
        build_interface_batch_delete_payload,
        build_interface_dry_run,
        build_interface_payload,
        build_interface_toggle_dry_run,
        execute_interface,
        execute_interface_toggle,
        fetch_interface_ip_addresses,
        load_json_payload,
        validate_delete_payload,
        validate_interface_payload,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."}, output_format)

        session_file = resolve_session_file(ctx.get("session_file"))

        # 接口启停（补充规范 2.1/2.2）：PUT body 在执行期从 GET 读回生成，独立于
        # 下文的 payload 流程。--id 的必填与重复校验都必须在 try 内，才能给出
        # 结构化 RUNNER_VALIDATION_FAILED 而不是裸 traceback。
        if op_id in {"fw_disable_interface", "fw_enable_interface"}:
            _require_arg(args, "id")
            power_kwargs = {
                "op_id": op_id,
                "base_url": ctx["base_url"],
                "session_file": session_file,
                "auth_header": ctx.get("auth_header", "Authorization"),
                "entry_id": _single_arg(args, "id") or "",
                "verify_tls": bool(ctx.get("verify_tls")),
                "timeout": float(ctx.get("timeout", 10.0)),
            }
            if not ctx.get("execute"):
                result = build_interface_toggle_dry_run(**power_kwargs)
            else:
                result = execute_interface_toggle(**power_kwargs)
            _write_output(_to_run_envelope(result), output_format)
            return 0

        raw_payload = load_json_payload(
            payload_file=getattr(args, "payload_file", None),
            payload_json=getattr(args, "payload_json", None),
        )
        payload: dict[str, Any] | None

        if op_id in {"fw_verify_interface", "fw_verify_interface_status"}:
            payload = None
        elif op_id == "fw_delete_interface":
            _reject_id_file(args)
            payload = raw_payload or {"id": _single_arg(args, "id")}
            payload = validate_delete_payload(payload)
        elif op_id == "fw_delete_batch_interface":
            # #batch-id-list（STORY-REM-02-04）：--id 三形态归并；payload 直传优先
            # 的既有语义不变（给了 --payload-* 时不读 --id / --id-file）。
            payload = raw_payload or build_interface_batch_delete_payload(
                entry_ids=_batch_delete_entry_ids(args)
            )
            payload = validate_interface_payload(payload, op_id=op_id)
        else:
            if raw_payload is not None:
                payload = validate_interface_payload(raw_payload, op_id=op_id)
            else:
                # 2026-11-10：update 不再强制 --interface-kind——设备把「带 kind 的更新」
                # 当作修改接口类型并 400 拒绝；kind 由 build_interface_payload 按 id 推断，
                # 最终 val 还会与设备现状合并（type/vltype 原样保留）。
                if op_id != "fw_update_interface":
                    _require_arg(args, "interface_kind")
                _require_arg(args, "id")
                # P2-42：--keep-ip 仅对 fw_update_interface 生效。显式传了 --ip-address
                # 时以显式值为准；未传且 execute 时先 GET 现值回填，避免覆盖式 PUT 清空
                # 设备 IP（现场故障：STEP-014 恢复只传 enabled，50.0.0.1/24 被清空）。
                # dry-run 不发查询请求，ip_addresses 保持 CLI 值，由 dry-run envelope
                # 的 keep_ip 字段标注意图。
                keep_ip_requested = bool(getattr(args, "keep_ip", False)) and op_id == "fw_update_interface"
                clear_ip_requested = bool(getattr(args, "clear_ip", False)) and op_id == "fw_update_interface"
                if keep_ip_requested and clear_ip_requested:
                    parser.error("--keep-ip and --clear-ip are mutually exclusive.")
                explicit_ips = _arg_list(args, "ip_address")
                effective_ips = explicit_ips
                if keep_ip_requested and not explicit_ips and ctx.get("execute"):
                    effective_ips = fetch_interface_ip_addresses(
                        base_url=ctx["base_url"],
                        session_file=session_file,
                        auth_header=ctx.get("auth_header", "Authorization"),
                        entry_id=_single_arg(args, "id") or "",
                        verify_tls=bool(ctx.get("verify_tls")),
                        timeout=float(ctx.get("timeout", 10.0)),
                    )
                payload = build_interface_payload(
                    level=int(getattr(args, "level") if getattr(args, "level", None) is not None else 100),
                    interface_kind=getattr(args, "interface_kind"),
                    entry_id=_single_arg(args, "id"),
                    mode=getattr(args, "mode", "Route"),
                    ip_addresses=effective_ips,
                    name=getattr(args, "name"),
                    desc=getattr(args, "desc", ""),
                    enabled=bool(getattr(args, "interface_enabled", True)),
                    parent_name=getattr(args, "parent_name"),
                    sub_id=getattr(args, "sub_id"),
                    bvi_instance=getattr(args, "bvi_instance"),
                    bond_id=getattr(args, "bond_id"),
                    bond_members=_arg_list(args, "bond_member"),
                    bond_mode=int(getattr(args, "bond_mode", 5)),
                    bond_lb=int(getattr(args, "bond_lb", 0)),
                    pppoe_username=getattr(args, "pppoe_username"),
                    link_type=getattr(args, "link_type"),
                    pvid=int(getattr(args, "pvid", 1)),
                    allow_pass=getattr(args, "allow_pass"),
                    tunnel_type=getattr(args, "tunnel_type"),
                    src_addr=getattr(args, "src_addr"),
                    dst_addr=getattr(args, "dst_addr"),
                    gre_tunnel_type=int(getattr(args, "gre_tunnel_type", 1)),
                    gre_key=getattr(args, "gre_key", None),
                    gre_check_sum=getattr(args, "gre_check_sum", None),
                    gre_keepalive_enable=getattr(args, "gre_keepalive_enable", None),
                    ip6_nd_prefixes=list(getattr(args, "ip6_nd_prefix") or []) or None,
                    ip6_racfg_suppress=getattr(args, "ip6_racfg_suppress"),
                    ipv4_gateway=getattr(args, "ipv4_gateway", None),
                    ipv4_reverse_path=bool(getattr(args, "ipv4_reverse_path", False)),
                    garp_timed_send=getattr(args, "garp_timed_send", None),
                    garp_send_interval=getattr(args, "garp_send_interval", None),
                    ipv4_address_mode=getattr(args, "ipv4_address_mode", None),
                    ipv6_address_mode=getattr(args, "ipv6_address_mode", None),
                    ipv6_install_default_route=getattr(args, "ipv6_install_default_route", None),
                    op_id=op_id,
                    mtu=getattr(args, "mtu", None),
                )
            payload = validate_interface_payload(payload, op_id=op_id)

        if not ctx.get("execute"):
            result = build_interface_dry_run(
                op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"), payload=payload,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                query=_verify_query(args, op_id),
                # P2-42：dry-run 无法查询现值，仅标注 --keep-ip 意图
                keep_ip=bool(getattr(args, "keep_ip", False)) and op_id == "fw_update_interface",
                clear_ip=bool(getattr(args, "clear_ip", False)) and op_id == "fw_update_interface",
            )
        else:
            result = execute_interface(
                op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"), payload=payload,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                query=_verify_query(args, op_id),
                pppoe_password_env=getattr(args, "pppoe_password_env", None),
                clear_ip=bool(getattr(args, "clear_ip", False)) and op_id == "fw_update_interface",
                # P2 大批量 verify 缺口：--page-size 聚合模式（默认 None 行为不变）
                aggregate_page_size=getattr(args, "page_size", None),
                # P2 delete 未就绪缺口：删除类 op 可选内部重试（默认 0）
                retries=int(getattr(args, "retry", 0) or 0),
                retry_backoff_seconds=float(getattr(args, "retry_backoff", 1.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_bond_split_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--bond-name",
        required=True,
        help="Bond interface id, e.g. bond1.",
    )
    parser.add_argument(
        "--members",
        help=(
            "Comma-separated member interface names to report. Defaults to the bond's "
            "bonded_interfaces (recommended: let the device decide)."
        ),
    )
    parser.add_argument(
        "--direction",
        choices=("both", "rx", "tx"),
        default="both",
        help=(
            "Which counter direction counts toward the share. Use tx on the transmitting "
            "DUT and rx on the receiving DUT; both sums them and works on either side."
        ),
    )
    parser.add_argument(
        "--sample-seconds",
        type=float,
        default=0.0,
        help=(
            "Sample, wait this many seconds, sample again, and diff. Use it while a "
            "continuous stream runs. 0 (default) reports absolute counters with zero deltas."
        ),
    )
    parser.add_argument(
        "--min-member-share",
        type=float,
        default=0.0,
        help=(
            "Assert every member's share is at least this percentage of the bond total. "
            "0 (default) reports without asserting."
        ),
    )


def _run_bond_traffic_split(args: argparse.Namespace) -> int:
    from atomic_ops.runner import bond_split

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        raw_members = getattr(args, "members", None) or ""
        members = [part.strip() for part in raw_members.split(",") if part.strip()] or None
        common = dict(
            op_id=bond_split.OP_ID,
            base_url=ctx["base_url"],
            session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
            bond_name=str(getattr(args, "bond_name", "") or ""),
            members=members,
            direction=getattr(args, "direction", "both"),
            sample_seconds=float(getattr(args, "sample_seconds", 0.0) or 0.0),
            min_member_share=float(getattr(args, "min_member_share", 0.0) or 0.0),
            verify_tls=bool(ctx.get("verify_tls")),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        result = bond_split.build_dry_run(**common) if not ctx.get("execute") else bond_split.execute(**common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )
