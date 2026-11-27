"""TRex traffic generator runner commands (tg trex <action>)."""

from __future__ import annotations

import argparse
import ipaddress
import json
from typing import Any

from atomic_ops.commands import CommandGroup, CommandSpec
from atomic_ops.commands.run import (
    _to_run_envelope,
    _write_output,
    resolve_run_context,
)
from atomic_ops.errors import CliError, write_error
from atomic_ops.runner.errors import RunnerError


def build_subtree() -> tuple[CommandGroup, ...]:
    return (
        CommandGroup(
            name="tg",
            help="Traffic generator operations.",
            description="Traffic generator (tg) operations.",
            children=(
                CommandGroup(
                    name="trex",
                    help="TRex traffic generator operations.",
                    description="TRex trex-api template and stream lifecycle operations.",
                    children=(
                        CommandSpec(
                            name="acquire-ports",
                            help="Acquire TRex ports for exclusive use by a user.",
                            description="Acquire TRex ports (force=False) and bind them to a user_id until release or timeout.",
                            handler=_run_acquire_ports,
                            add_args=_add_acquire_ports_args,
                        ),
                        CommandSpec(
                            name="config-interface",
                            help="Configure TRex interfaces and learn gateway MACs.",
                            description="Configure TRex IPv4 or IPv6 interfaces and learn gateway MAC addresses.",
                            handler=_run_config_interface,
                            add_args=_add_config_interface_args,
                        ),
                        CommandSpec(
                            name="apply-template",
                            help="Apply a TRex traffic template.",
                            description="Create or update a TRex traffic template YAML on the TG host.",
                            handler=_run_apply_template,
                            add_args=_add_apply_template_args,
                        ),
                        CommandSpec(
                            name="delete-template",
                            help="Delete a TRex traffic template.",
                            description="Delete a TRex traffic template when no runtime stream uses it.",
                            handler=_run_delete_template,
                            add_args=_add_delete_template_args,
                        ),
                        CommandSpec(
                            name="start-stream",
                            help="Start a TRex traffic stream.",
                            description="Start a TRex traffic stream from a predefined traffic template.",
                            handler=_run_start_stream,
                            add_args=_add_start_stream_args,
                        ),
                        CommandSpec(
                            name="stop-stream",
                            help="Stop a TRex traffic stream.",
                            description="Stop a TRex traffic stream and clean its runtime configuration.",
                            handler=_run_stop_stream,
                            add_args=_add_stop_stream_args,
                        ),
                        CommandSpec(
                            name="verify-loss",
                            help="Verify TRex traffic loss.",
                            description="Verify TRex port statistics against a maximum allowed loss ratio.",
                            handler=_run_verify_loss,
                            add_args=_add_verify_loss_args,
                        ),
                        CommandSpec(
                            name="start-capture",
                            help="Start packet capture on a TRex port.",
                            description="Start rx (default) or tx packet capture on a TRex port; pair with stop-capture.",
                            handler=_run_start_capture,
                            add_args=_add_start_capture_args,
                        ),
                        CommandSpec(
                            name="stop-capture",
                            help="Stop packet capture and return parsed packets.",
                            description="Stop capture, return parsed packets (incl. ARP fields) and evaluate check_* assertions.",
                            handler=_run_stop_capture,
                            add_args=_add_stop_capture_args,
                        ),
                        CommandSpec(
                            name="send-arp",
                            help="Send ARP requests from a TRex port.",
                            description="Send ARP requests for one or more target IPs; pair with start-capture/stop-capture to assert replies.",
                            handler=_run_send_arp,
                            add_args=_add_send_arp_args,
                        ),
                        CommandSpec(
                            name="release-ports",
                            help="Release TRex ports previously acquired by a user.",
                            description="Release TRex ports held by a user_id (all or a subset).",
                            handler=_run_release_ports,
                            add_args=_add_release_ports_args,
                        ),
                        CommandSpec(
                            name="query-port-status",
                            help="Query TRex port status (read-only diagnostics).",
                            description="Read-only TRex port status query (zero acquire): link/status/mac/src_ipv4 per port.",
                            handler=_run_query_port_status,
                            add_args=_add_query_port_status_args,
                        ),
                        CommandSpec(
                            name="verify-ownership",
                            help="Query TRex port ownership across all users.",
                            description="Query the trex-api ownership registry for current port occupation by all users.",
                            handler=_run_verify_ownership,
                            add_args=_add_verify_ownership_args,
                        ),
                        CommandSpec(
                            name="verify-health",
                            help="Query trex-api health snapshot and verify engine reachability.",
                            description=(
                                "Composite-status health check: ASTF instance RPC probes, port "
                                "link/status, running stateful streams and the runtime-state "
                                "restore summary. Fails locally (STATE_INVALID style) unless "
                                "status == 'ok'; use --allow-degraded to only read the snapshot."
                            ),
                            handler=_run_verify_health,
                            add_args=_add_verify_health_args,
                        ),
                        CommandSpec(
                            name="config-stateful-interface",
                            help="Configure ASTF interfaces and learn gateway MACs.",
                            description="Configure ASTF IPv4 or IPv6 interfaces (set_l3_mode) and learn gateway MAC addresses via ARP.",
                            handler=_run_config_stateful_interface,
                            add_args=_add_config_stateful_interface_args,
                        ),
                        CommandSpec(
                            name="config-stateful-virtual-interfaces",
                            help="Create ASTF namespace virtual interfaces.",
                            description=(
                                "Create Linux namespace nodes (virtual interfaces) on ASTF ports. "
                                "Service mode is enabled for the batch and restored afterwards."
                            ),
                            handler=_run_config_stateful_virtual_interfaces,
                            add_args=_add_config_stateful_virtual_interfaces_args,
                        ),
                        CommandSpec(
                            name="delete-stateful-virtual-interfaces",
                            help="Delete ASTF namespace virtual interfaces.",
                            description="Delete namespace nodes by port+mac (targeted remove_node).",
                            handler=_run_delete_stateful_virtual_interfaces,
                            add_args=_add_delete_stateful_virtual_interfaces_args,
                        ),
                        CommandSpec(
                            name="verify-stateful-virtual-interfaces",
                            help="Query ASTF namespace virtual interfaces.",
                            description="Read namespace nodes and their IP/VLAN/MAC information.",
                            handler=_run_verify_stateful_virtual_interfaces,
                            add_args=_add_verify_stateful_virtual_interfaces_args,
                        ),
                        CommandSpec(
                            name="resolve-stateful-gateway",
                            help="Resolve ASTF gateways via ARP/ND.",
                            description=(
                                "Resolve explicit gateway targets via ARP (IPv4) or ND (IPv6) "
                                "and return the DMAC for each target."
                            ),
                            handler=_run_resolve_stateful_gateway,
                            add_args=_add_resolve_stateful_gateway_args,
                        ),
                        CommandSpec(
                            name="apply-stateful-template",
                            help="Load a pre-defined ASTF template.",
                            description="Load an ASTF profile template onto the TRex ASTF instance.",
                            handler=_run_apply_stateful_template,
                            add_args=_add_apply_stateful_template_args,
                        ),
                        CommandSpec(
                            name="start-stateful-stream",
                            help="Start ASTF stateful traffic.",
                            description="Start ASTF stateful traffic from a loaded profile.",
                            handler=_run_start_stateful_stream,
                            add_args=_add_start_stateful_stream_args,
                        ),
                        CommandSpec(
                            name="start-custom-l7-stream",
                            help="Apply a custom L7 ASTF template and start traffic.",
                            description=(
                                "Composite operation: apply a custom L7 ASTF template "
                                "(http-attack or ftp-auth) with tunables, then start "
                                "stateful traffic. Apply failure aborts before start."
                            ),
                            handler=_run_start_custom_l7_stream,
                            add_args=_add_start_custom_l7_stream_args,
                        ),
                        CommandSpec(
                            name="start-pcap-stream",
                            help="Apply the p2p-replay ASTF template and start pcap replay.",
                            description=(
                                "Composite operation: apply the p2p-replay ASTF template "
                                "with a pcap basename and cps, then start stateful traffic. "
                                "Apply failure aborts before start."
                            ),
                            handler=_run_start_pcap_stream,
                            add_args=_add_start_pcap_stream_args,
                        ),
                        CommandSpec(
                            name="switch-stateful-profile",
                            help="Switch the ASTF profile and (re)start traffic.",
                            description=(
                                "Composite operation: idempotent stop, drain wait "
                                "(settle-ms), apply any deployed ASTF template with "
                                "tunables, then start stateful traffic. Use it to switch "
                                "between templates (e.g. udp-dnat <-> http-simple) or to "
                                "restart the same profile without a Transmitting-state "
                                "apply failure. Apply failure aborts before start."
                            ),
                            handler=_run_switch_stateful_profile,
                            add_args=_add_switch_stateful_profile_args,
                        ),
                        CommandSpec(
                            name="verify-stateful-metrics",
                            help="Verify ASTF stateful metrics.",
                            description="Query real-time ASTF statistics and optionally verify loss ratio.",
                            handler=_run_verify_stateful_metrics,
                            add_args=_add_verify_stateful_metrics_args,
                        ),
                        CommandSpec(
                            name="stop-stateful-stream",
                            help="Stop ASTF stateful traffic.",
                            description="Stop ASTF stateful traffic and clear runtime state.",
                            handler=_run_stop_stateful_stream,
                            add_args=_add_stop_stateful_stream_args,
                        ),
                        CommandSpec(
                            name="delete-stateful-template",
                            help="Unload ASTF template.",
                            description="Unload the ASTF profile from the TRex ASTF instance.",
                            handler=_run_delete_stateful_template,
                            add_args=_add_delete_stateful_template_args,
                        ),
                    ),
                ),
            ),
        ),
    )


# ── 参数注册 ──────────────────────────────────────────────


def _add_payload_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_user_id_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--user-id",
        default="default",
        help="TRex multi-user owner id (default 'default' = legacy force mode; set "
        "dev<ip-suffix>-<seq> like dev171-1 to pair with acquire-ports for owned mode).",
    )


def _add_acquire_ports_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--user-id",
        required=True,
        help="Occupant identifier, format dev<ip-suffix>-<seq> (e.g. dev172-1).",
    )
    parser.add_argument(
        "--ports",
        required=True,
        help="Comma-separated logical port names to acquire, e.g. 2_1,2_2.",
    )
    _add_payload_args(parser)


def _add_release_ports_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--user-id",
        required=True,
        help="Occupant identifier that previously acquired the ports.",
    )
    parser.add_argument(
        "--ports",
        default=None,
        help="Comma-separated logical port names to release. If omitted, releases all ports held by the user-id.",
    )
    _add_payload_args(parser)


def _add_config_interface_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument(
        "--interfaces",
        required=True,
        help="JSON array of interface objects: port, ip, gateway, and optional mac/peer-mac/vlan fields.",
    )
    _add_payload_args(parser)


def _add_apply_template_args(parser: argparse.ArgumentParser) -> None:
    # 2026-09-23：以下 6 个"必填"参数改由 build_trex_payload 在**未直传 payload** 时
    # 校验（见 runner/trex.py 的 tg_apply_traffic_template 分支）。原为 argparse
    # required=True，即使给了 --payload-json/--payload-file 也强制要求 —— 而 `_run_trex`
    # 的 payload 分支根本不读这些值，逃生口形同虚设（真机 exit=2 usage 报错）。
    # 语义对齐 `fw_update_timeobject`："Required unless --payload-json/--payload-file
    # is given"。不能直传 payload 的参数（如 --ip-version 有默认值）不受影响。
    optional_when_payload = " Required unless --payload-json/--payload-file is given."
    parser.add_argument("--template", required=False, default=None, help="Traffic template name (^[a-z0-9_-]+$)." + optional_when_payload)
    parser.add_argument("--tx-port", required=False, default=None, help="Default TX port stored in the template." + optional_when_payload)
    parser.add_argument("--rx-port", required=False, default=None, help="Default RX port stored in the template." + optional_when_payload)
    parser.add_argument(
        "--ip-version",
        choices=("ipv4", "ipv6"),
        default="ipv4",
        help="Network layer packet type. Defaults to ipv4.",
    )
    parser.add_argument("--l4-protocol", choices=("tcp", "udp", "icmp"), required=False, default=None, help="Layer 4 protocol (icmp = echo request, no ports)." + optional_when_payload)
    parser.add_argument("--l4-sport", type=int, required=False, default=None, help="Layer 4 source port (tcp/udp only).")
    parser.add_argument("--l4-dport", type=int, required=False, default=None, help="Layer 4 destination port (tcp/udp only).")
    parser.add_argument(
        "--stream-count",
        type=int,
        default=None,
        help=(
            "Expand into N flows with consecutive L4 source ports starting at --l4-sport "
            "(tcp/udp only; default 1 = single flow). --count stays the TOTAL packet count."
        ),
    )
    parser.add_argument("--traffic-mode", choices=("count", "continuous"), required=False, default=None, help="Traffic mode." + optional_when_payload)
    parser.add_argument("--rate", required=False, default=None, help="TRex-style rate string such as 100pps or 10mbps." + optional_when_payload)
    parser.add_argument("--count", type=int, default=None, help="Packet count (required when traffic-mode=count except ICMP defaults to 5).")
    parser.add_argument("--frame-size", type=int, default=None, help="Ethernet frame size in bytes (>= 64).")
    parser.add_argument("--vlan", default=None, help="VLAN ID or VLAN stack.")
    parser.add_argument(
        "--pcap",
        default=None,
        help=(
            "Stateless pcap replay: pcap basename under the TG avl directory "
            "(e.g. ipsec-frag-1400.pcap). Frames are replayed as-is (IP fragmentation "
            "preserved); construction fields except src_mac/dst_mac are ignored."
        ),
    )
    parser.add_argument("--src-ip", default=None, help="Optional source IP.")
    parser.add_argument("--dst-ip", default=None, help="Optional destination IP.")
    parser.add_argument("--src-mac", default=None, help="Optional source MAC.")
    parser.add_argument("--dst-mac", default=None, help="Optional destination MAC.")
    _add_user_id_arg(parser)
    _add_payload_args(parser)


def _add_delete_template_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument("--template", required=True, help="Traffic template name to delete.")
    _add_payload_args(parser)


def _add_start_stream_args(parser: argparse.ArgumentParser) -> None:
    _add_stream_args(parser, include_template=True)


def _add_stop_stream_args(parser: argparse.ArgumentParser) -> None:
    _add_stream_args(parser, include_template=False)


def _add_stream_args(parser: argparse.ArgumentParser, *, include_template: bool) -> None:
    _add_user_id_arg(parser)
    parser.add_argument("--ports", required=True, help="Comma-separated TRex port IDs occupied by this operation.")
    parser.add_argument("--txport", required=True, help="TRex port ID that transmits traffic.")
    parser.add_argument(
        "--rxport",
        required=True,
        help=(
            "TRex port ID that receives traffic, or comma-separated IDs for multi-port "
            "observation (e.g. 2_4,2_5): one capture spans all listed ports and received "
            "packets are counted per port."
        ),
    )
    parser.add_argument("--name", required=True, help="Runtime stream instance name.")
    if include_template:
        parser.add_argument("--template", required=True, help="Traffic template name created by apply-template.")
    _add_payload_args(parser)


def _add_verify_loss_args(parser: argparse.ArgumentParser) -> None:
    _add_stream_args(parser, include_template=False)
    parser.add_argument("--max-loss", type=float, required=True, help="Maximum allowed loss ratio (>= 0).")
    parser.add_argument(
        "--expect-ports",
        default=None,
        help=(
            "JSON array of per-port expected ratios for multi-port observation, e.g. "
            "'[{\"port\":\"2_4\",\"ratio\":100},{\"port\":\"2_5\",\"ratio\":0}]'. "
            "Ratios must sum to 100 (ratio split) or 0 (no packet at all)."
        ),
    )
    parser.add_argument(
        "--tolerance",
        type=float,
        default=None,
        help=(
            "Allowed deviation in percentage points for intermediate ratios "
            "(0 and 100 stay strict; omitted = 0)."
        ),
    )
    parser.add_argument(
        "--stats-source",
        choices=("auto", "flow_capture", "port_stats"),
        default=None,
        help=(
            "Statistics source for loss verification. auto (default): flow-filtered "
            "counters when capture ran, otherwise TRex port counters. flow_capture: "
            "require flow-filtered counters (fail if capture did not run). port_stats: "
            "force port counters, e.g. BVI forwarding where the capture filter matches "
            "no business packets; mixes background packets and yields no rx_by_port "
            "breakdown (mutually exclusive with --expect-ports)."
        ),
    )


def _add_capture_common_args(parser: argparse.ArgumentParser) -> None:
    """start/stop capture 共用的定位参数（与已有 start/stop stream 同形）。"""
    _add_user_id_arg(parser)
    parser.add_argument("--ports", required=True, help="Comma-separated TRex port IDs occupied by this operation.")
    parser.add_argument("--rxport", required=True, help="TRex port ID that receives traffic (default capture port).")
    parser.add_argument("--txport", help="TRex port ID that transmits traffic (required when capturing tx).")
    parser.add_argument(
        "--capture-port",
        choices=("rx", "tx"),
        help="Which port to capture: rx (default) or tx. Must match between start and stop.",
    )


def _add_start_capture_args(parser: argparse.ArgumentParser) -> None:
    _add_capture_common_args(parser)
    _add_payload_args(parser)


def _add_stop_capture_args(parser: argparse.ArgumentParser) -> None:
    _add_capture_common_args(parser)
    # check_* 传哪个验哪个；不传的项不参与判定（观测模式）。
    # ⚠️ check 不通过时服务端返回失败 envelope（STATE_MISMATCH），断言才能驱动用例 PASS/FAIL。
    parser.add_argument("--check-vlan", type=int, help="Every captured packet must carry this VLAN tag.")
    no_vlan = parser.add_mutually_exclusive_group()
    no_vlan.add_argument("--check-no-vlan", dest="check_no_vlan", action="store_true", default=None,
                         help="Every captured packet must be untagged.")
    no_vlan.add_argument("--check-vlan-present", dest="check_no_vlan", action="store_false",
                         help="Captured packets must carry a VLAN tag (inverse of --check-no-vlan).")
    fragment = parser.add_mutually_exclusive_group()
    fragment.add_argument("--check-fragment", dest="check_fragment", action="store_true", default=None,
                          help="Fragmented packets must be present.")
    fragment.add_argument("--check-no-fragment", dest="check_fragment", action="store_false",
                          help="Fragmented packets must be absent.")
    parser.add_argument("--check-l4-protocol", choices=("tcp", "udp"), help="L4 protocol must be tcp or udp.")
    parser.add_argument("--check-ip-version", type=int, choices=(4, 6), help="IP version must be 4 or 6.")
    parser.add_argument("--check-min-packets", type=int, help="At least this many packets must be captured.")
    parser.add_argument("--check-arp-opcode", type=int, choices=(1, 2),
                        help="Every ARP packet must have this opcode (1=request, 2=reply) and at least one must exist.")
    parser.add_argument("--check-arp-sender-ips",
                        help="Comma-separated ARP sender IPs; each must appear at least once in the capture "
                             "(asserts 'all interface addresses are sent' / Bug-226456 missing-IP regression).")
    parser.add_argument("--check-eth-dst",
                        help="At least one captured packet must have this destination MAC (case-insensitive). "
                             "Used for static-ARP DMAC-rewrite assertions; requires the capture port to be "
                             "acquired (promiscuous) or the frame to be broadcast.")
    # 2026-10-26 DNAT P2：客户端本地断言（trex-api 不认这两个字段，故不下发，只在
    # 拿到 packets[] 后本地判定；避免受 TG 部署版本影响）。
    parser.add_argument("--check-no-arp", action="store_true", default=None,
                        help="Client-side check: no ARP packets may be present in the capture.")
    parser.add_argument("--check-arp-target-ips",
                        help="Client-side check: comma-separated ARP target IPs; each must appear at least "
                             "once among captured ARP packets.")
    parser.add_argument("--check-arp-reply-sender-ips",
                        help="Client-side check: comma-separated ARP sender IPs; each must appear at least "
                             "once among captured ARP **replies** (arp_op=2). Use this after tg_send_arp to "
                             "assert the DUT answered, without being confused by background ARP requests.")
    parser.add_argument("--check-arp-request-sender-ips",
                        help="Client-side check: comma-separated ARP sender IPs; each must appear at least "
                             "once among captured ARP **requests** (arp_op=1, i.e. gratuitous ARP).")
    parser.add_argument("--check-no-arp-request-sender-ips",
                        help="Client-side check: comma-separated ARP sender IPs; none may appear among "
                             "captured ARP requests (arp_op=1). Use to assert no gratuitous ARP was sent.")
    parser.add_argument("--check-no-arp-reply-sender-ips",
                        help="Client-side check: comma-separated ARP sender IPs; none may appear among "
                             "captured ARP replies (arp_op=2). Use to assert the DUT did not answer ARP.")
    # 2026-11-06 HA 主备 ARP：按 ARP 载荷 sender MAC 断言（arp_sender_mac）。
    # 虚 MAC 场景下 eth_src 仍是物理 MAC、而 ARP 载荷 sender MAC 为虚 MAC，
    # 故「只有主机响应」「虚 MAC 响应」必须看 arp_sender_mac 而非 eth_src。
    parser.add_argument("--check-arp-reply-sender-macs",
                        help="Client-side check: comma-separated ARP payload sender MACs; each must appear "
                             "at least once among captured ARP replies (arp_op=2).")
    parser.add_argument("--check-no-arp-reply-sender-macs",
                        help="Client-side check: comma-separated ARP payload sender MACs; none may appear "
                             "among captured ARP replies (arp_op=2). Use to assert the backup did not answer.")
    parser.add_argument("--check-arp-request-sender-macs",
                        help="Client-side check: comma-separated ARP payload sender MACs; each must appear "
                             "at least once among captured ARP requests (arp_op=1, gratuitous ARP).")
    parser.add_argument("--check-no-arp-request-sender-macs",
                        help="Client-side check: comma-separated ARP payload sender MACs; none may appear "
                             "among captured ARP requests (arp_op=1).")
    parser.add_argument("--check-dst-ip-min",
                        help="Client-side check: comma-separated 'IP=MIN' entries; each destination IP "
                             "must appear at least MIN times among captured packets (load-balance nodes).")
    parser.add_argument("--check-dst-ip-max",
                        help="Client-side check: comma-separated 'IP=MAX' entries; each destination IP "
                             "must appear at most MAX times among captured packets (removed node = 0).")
    parser.add_argument("--check-dst-ip-count", type=int,
                        help="Client-side check: exactly this many distinct destination IPs must appear "
                             "among captured packets (server-load hash pinning / multi-node spread).")
    parser.add_argument("--check-dst-ip-count-min", type=int,
                        help="Client-side check: at least this many distinct destination IPs must appear "
                             "among captured packets (pool address spread when the per-flow mapping is "
                             "not deterministic across runs).")
    parser.add_argument("--check-dst-ip-count-cidr",
                        help="Restrict destination-IP counting to this CIDR (e.g. 11.1.1.0/24); "
                             "background IPv6/broadcast packets outside the CIDR are ignored.")
    _add_payload_args(parser)


def _run_start_capture(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_start_capture")


def _run_stop_capture(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_stop_capture")


def _add_send_arp_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument("--ports", required=True, help="Comma-separated TRex port IDs occupied by this operation.")
    parser.add_argument("--txport", required=True, help="TRex port ID that transmits the ARP requests.")
    parser.add_argument("--targets", required=True,
                        help="Comma-separated target IPv4 addresses; one ARP request stream per target.")
    parser.add_argument("--sender-ip", help="Sender IPv4 address (defaults to the configured TG interface IP).")
    parser.add_argument("--sender-mac", help="Sender MAC override (defaults to the TRex port hardware MAC).")
    parser.add_argument("--count", type=int, help="Packets per target (1-1000, default 3).")
    parser.add_argument("--pps", type=int, help="Send rate in packets per second (1-10000, default 10).")
    parser.add_argument("--vlan", type=int, help="Optional VLAN tag (1-4094).")
    parser.add_argument(
        "--mode",
        choices=("arp", "nd"),
        default=None,
        help="arp (ARP request/reply) or nd (IPv6 neighbour advertisement). Defaults to arp.",
    )
    parser.add_argument(
        "--opcode",
        type=int,
        choices=(1, 2),
        default=None,
        help="ARP opcode: 1=request (default), 2=reply (spoofed). Only valid with --mode arp.",
    )
    parser.add_argument("--dst-mac", help="Ethernet destination MAC (default ff:ff:ff:ff:ff:ff).")
    parser.add_argument("--dst-ip", help="IPv6 destination for --mode nd (defaults to each target).")
    _add_payload_args(parser)


def _run_send_arp(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_send_arp")


def _add_verify_ownership_args(parser: argparse.ArgumentParser) -> None:
    _add_payload_args(parser)


def _add_verify_health_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--allow-degraded",
        action="store_true",
        help=(
            "Only read the health snapshot; do not fail when status is "
            "degraded/down (default: require status == 'ok')."
        ),
    )
    _add_payload_args(parser)


def _add_query_port_status_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument(
        "--ports",
        default=None,
        help="Comma-separated logical port names to query, e.g. 2_1,2_2. If omitted, queries all ports.",
    )
    _add_payload_args(parser)


def _add_config_stateful_interface_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument(
        "--interfaces",
        required=True,
        help="JSON array of interface objects: port, ip, gateway, and optional mac/peer-mac/vlan fields.",
    )
    _add_payload_args(parser)


def _add_config_stateful_virtual_interfaces_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument("--interfaces", required=True,
                        help="JSON array of virtual interfaces: port, mac, ip/gateway, ipv6/gwv6, vlan.")
    _add_payload_args(parser)


def _add_delete_stateful_virtual_interfaces_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument("--interfaces", required=True,
                        help="JSON array of virtual interface keys: port, mac.")
    _add_payload_args(parser)


def _add_verify_stateful_virtual_interfaces_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument("--ports", default=None,
                        help="Comma-separated logical port names to query (default: TE2_1,TE2_3).")
    _add_payload_args(parser)


def _add_resolve_stateful_gateway_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument("--targets", required=True,
                        help="JSON array of targets: family, port, src_ip, gateway, vlan, src_mac, refresh.")
    _add_payload_args(parser)


def _add_apply_stateful_template_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument(
        "--template",
        required=True,
        help="Pre-defined ASTF template name (http-simple, http-multi, http-attack, ftp-auth, p2p-replay, dns-query, ftp-download, mixed-services, udp-dnat).",
    )
    parser.add_argument(
        "--tunables",
        default=None,
        help="JSON string of template-specific tunables (e.g. '{\"fsize\": 500}').",
    )
    parser.add_argument(
        "--scenario",
        default=None,
        help=(
            "JSON object of scenario plan (mode=routed|nat; nat.vip/backend/ports). "
            "Kept separate from template tunables."
        ),
    )
    _add_payload_args(parser)


def _add_start_stateful_stream_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument("--mult", type=int, default=1, help="CPS multiplier (default 1).")
    parser.add_argument("--duration", type=int, default=-1, help="Duration in seconds (-1 = continuous).")
    _add_payload_args(parser)


def _add_start_custom_l7_stream_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument(
        "--template",
        choices=("http-attack", "ftp-auth"),
        default="http-attack",
        help="Custom L7 ASTF template to apply and start (default http-attack).",
    )
    parser.add_argument(
        "--tunables",
        default=None,
        help=(
            "JSON object of template-specific tunables, passed unchanged to "
            "tg_apply_stateful_template (e.g. '{\"method\":\"POST\",\"uri\":\"/login\"}')."
        ),
    )
    parser.add_argument("--mult", type=int, default=1, help="CPS multiplier (default 1).")
    parser.add_argument(
        "--scenario",
        default=None,
        help="JSON object of scenario plan (mode=routed|nat; nat.vip/backend/ports).",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=30,
        help="Duration in seconds (-1 = continuous until stopped). Defaults to 30.",
    )
    _add_payload_args(parser)


def _add_start_pcap_stream_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument(
        "--pcap",
        required=False,
        default=None,
        help=(
            "pcap basename under the TG avl directory (no path separators or '..'). "
            "Required unless --payload-json/--payload-file is given."
        ),
    )
    parser.add_argument(
        "--cps",
        type=float,
        default=10,
        help="Connections per second for pcap replay (default 10).",
    )
    parser.add_argument("--mult", type=int, default=1, help="CPS multiplier (default 1).")
    parser.add_argument(
        "--duration",
        type=int,
        default=30,
        help="Duration in seconds (-1 = continuous until stopped). Defaults to 30.",
    )
    parser.add_argument(
        "--client-ip",
        default=None,
        help="Client-side IP for the p2p-replay template (ASTF profile requires it).",
    )
    parser.add_argument(
        "--server-ip",
        default=None,
        help="Server-side IP for the p2p-replay template (ASTF profile requires it).",
    )
    _add_payload_args(parser)


def _add_switch_stateful_profile_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument(
        "--template",
        required=False,
        default=None,
        help=(
            "Any ASTF template registered on trex-api (e.g. udp-dnat, http-simple, "
            "mixed-services). Required unless --payload-json/--payload-file is given."
        ),
    )
    parser.add_argument(
        "--tunables",
        default=None,
        help=(
            "JSON object of template-specific tunables, passed unchanged to "
            "tg_apply_stateful_template (e.g. '{\"client_ip\":\"83.0.0.2\"}')."
        ),
    )
    parser.add_argument("--mult", type=int, default=1, help="CPS multiplier (default 1).")
    parser.add_argument(
        "--duration",
        type=int,
        default=30,
        help="Duration in seconds (-1 = continuous until stopped). Defaults to 30.",
    )
    parser.add_argument(
        "--scenario",
        default=None,
        help=(
            "JSON object of scenario plan (mode=routed|nat; nat.vip/backend/ports), "
            "passed to the apply step."
        ),
    )
    parser.add_argument(
        "--settle-ms",
        type=int,
        default=1500,
        help=(
            "Drain wait in milliseconds between the idempotent stop and apply "
            "(0-10000, default 1500)."
        ),
    )
    _add_payload_args(parser)


def _add_verify_stateful_metrics_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    parser.add_argument(
        "--max-loss",
        type=float,
        default=None,
        help="Maximum allowed loss ratio. If omitted, only returns stats.",
    )
    parser.add_argument(
        "--port-max-loss",
        type=float,
        default=None,
        help=(
            "Maximum allowed PORT-level loss as a percentage (0-100), judged by "
            "two-way per-port reconciliation (port0 tx vs port1 rx and vice "
            "versa). Independent of --max-loss (L7 throughput). If omitted, the "
            "port_loss diagnostic section is still returned but not judged."
        ),
    )
    _add_payload_args(parser)


def _add_stop_stateful_stream_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    _add_payload_args(parser)


def _add_delete_stateful_template_args(parser: argparse.ArgumentParser) -> None:
    _add_user_id_arg(parser)
    _add_payload_args(parser)


# ── Handler 函数 ──────────────────────────────────────────


def _run_acquire_ports(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_acquire_ports")


def _run_config_interface(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_config_interface")


def _run_apply_template(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_apply_traffic_template")


def _run_delete_template(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_delete_traffic_template")


def _run_start_stream(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_start_traffic_stream")


def _run_stop_stream(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_stop_traffic_stream")


def _run_verify_loss(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_verify_traffic_loss")


def _run_release_ports(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_release_ports")


def _run_query_port_status(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_query_port_status")


def _run_verify_ownership(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_verify_ownership")


def _run_verify_health(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_verify_health")


def _run_config_stateful_interface(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_config_stateful_interface")


def _run_config_stateful_virtual_interfaces(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_config_stateful_virtual_interfaces")


def _run_delete_stateful_virtual_interfaces(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_delete_stateful_virtual_interfaces")


def _run_verify_stateful_virtual_interfaces(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_verify_stateful_virtual_interfaces")


def _run_resolve_stateful_gateway(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_resolve_stateful_gateway")


def _run_apply_stateful_template(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_apply_stateful_template")


def _run_start_stateful_stream(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_start_stateful_stream")


def _run_start_custom_l7_stream(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_start_custom_l7_stream")


def _run_start_pcap_stream(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_start_pcap_stream")


def _run_switch_stateful_profile(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_switch_stateful_profile")


def _run_verify_stateful_metrics(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_verify_stateful_metrics")


def _run_stop_stateful_stream(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_stop_stateful_stream")


def _run_delete_stateful_template(args: argparse.Namespace) -> int:
    return _run_trex(args, "tg_delete_stateful_template")


# TG 长事务超时（2026-11-24 现场实测）
#
# 共享参数 --timeout 缺省 10s，对 count 模式打流不够：trex-api 侧
# `wait_on_traffic(timeout=60)` + rx 终态 settle(≤5s) 会让 HTTP 请求阻塞到
# 发完为止。实测 1000 包 @100pps 即触发 ReadTimeout，报
# RUNNER_DEVICE_UNREACHABLE，而**流其实已经启动并发完**——是超时口径问题，
# 不是设备不可达。声明值与本仓 atoms/tg/*.yaml 的 timeout_ms 对齐。
_DEFAULT_ARG_TIMEOUT = 10.0
_TG_OP_TIMEOUT_S: dict[str, float] = {
    "tg_start_traffic_stream": 90.0,     # wait_on_traffic 60s + settle 5s + 余量
    "tg_start_stateful_stream": 90.0,
    "tg_apply_traffic_template": 30.0,
    "tg_verify_traffic_loss": 60.0,      # verify_sample_seconds + settle
    "tg_config_interface": 60.0,         # ARP/ND resolve 重试窗口
    "tg_stop_capture": 60.0,
    "tg_start_capture": 30.0,
    "tg_send_arp": 30.0,
}


def _trex_timeout(op_id: str, ctx: dict) -> float:
    """用户显式给了 --timeout 就按用户的；否则按 op 的声明值，缺省 10s。"""
    arg_timeout = float(ctx.get("timeout", _DEFAULT_ARG_TIMEOUT))
    if arg_timeout != _DEFAULT_ARG_TIMEOUT:
        return arg_timeout
    return _TG_OP_TIMEOUT_S.get(op_id, arg_timeout)


def _run_trex(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner.trex import (
        build_trex_dry_run,
        build_trex_payload,
        execute_trex,
        load_trex_json_payload,
        validate_trex_payload,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        raw_payload = load_trex_json_payload(
            payload_file=getattr(args, "payload_file", None),
            payload_json=getattr(args, "payload_json", None),
        )
        if raw_payload is not None:
            payload = validate_trex_payload(op_id, raw_payload)
        else:
            payload = build_trex_payload(op_id, _params_from_args(args, op_id))

        if not ctx.get("execute"):
            result = build_trex_dry_run(
                op_id=op_id,
                base_url=ctx["base_url"],
                payload=payload,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=_trex_timeout(op_id, ctx),
            )
        else:
            result = execute_trex(
                op_id=op_id,
                base_url=ctx["base_url"],
                payload=payload,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=_trex_timeout(op_id, ctx),
            )
            _apply_local_capture_checks(op_id, args, result)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _apply_local_capture_checks(op_id: str, args: argparse.Namespace, result: dict[str, Any]) -> None:
    """在客户端评估 trex-api 未支持的 capture 断言（2026-10-26 DNAT P2）。

    trex-api 的 check_* 由服务端评估并回显 checks[]；新增断言需要升级 TG 服务，
    而现场部署存在漂移（见 [[tg-trexapi-deploy-drift]]）。这里利用响应中已有的
    packets[]（含 is_arp / arp_target_ip）在 CLI 侧判定，不影响既有 check_* 通道。
    """
    if op_id != "tg_stop_capture":
        return
    no_arp = getattr(args, "check_no_arp", None)
    target_ips = getattr(args, "check_arp_target_ips", None)
    reply_sender_ips = getattr(args, "check_arp_reply_sender_ips", None)
    request_sender_ips = getattr(args, "check_arp_request_sender_ips", None)
    no_request_sender_ips = getattr(args, "check_no_arp_request_sender_ips", None)
    no_reply_sender_ips = getattr(args, "check_no_arp_reply_sender_ips", None)
    reply_sender_macs = getattr(args, "check_arp_reply_sender_macs", None)
    no_reply_sender_macs = getattr(args, "check_no_arp_reply_sender_macs", None)
    request_sender_macs = getattr(args, "check_arp_request_sender_macs", None)
    no_request_sender_macs = getattr(args, "check_no_arp_request_sender_macs", None)
    dst_min = getattr(args, "check_dst_ip_min", None)
    dst_max = getattr(args, "check_dst_ip_max", None)
    dst_count = getattr(args, "check_dst_ip_count", None)
    dst_count_min = getattr(args, "check_dst_ip_count_min", None)
    if (not no_arp and not target_ips and not reply_sender_ips and not request_sender_ips
            and not no_request_sender_ips and not no_reply_sender_ips
            and not reply_sender_macs and not no_reply_sender_macs
            and not request_sender_macs and not no_request_sender_macs
            and not dst_min and not dst_max and dst_count is None
            and dst_count_min is None):
        return
    data = result.get("response") or {}
    packets = data.get("packets") or []
    arp_packets = [p for p in packets if isinstance(p, dict) and p.get("is_arp")]
    local_checks: list[dict[str, Any]] = result.setdefault("local_checks", [])
    if no_arp:
        if arp_packets:
            raise RunnerError(
                "STATE_MISMATCH",
                "Capture contains ARP packets but none were expected.",
                {"op_id": op_id, "arp_count": len(arp_packets),
                 "arp_target_ips": [p.get("arp_target_ip") for p in arp_packets]},
            )
        local_checks.append({"name": "no_arp", "passed": True, "expected": 0, "actual": 0})
    if target_ips:
        wanted = [item.strip() for item in str(target_ips).split(",") if item.strip()]
        actual = [p.get("arp_target_ip") for p in arp_packets]
        missing = [item for item in wanted if item not in actual]
        if missing:
            raise RunnerError(
                "STATE_MISMATCH",
                "Capture is missing expected ARP target IP(s).",
                {"op_id": op_id, "expected": wanted, "actual": actual, "missing": missing},
            )
        local_checks.append({"name": "arp_target_ips", "passed": True,
                             "expected": wanted, "actual": actual})
    if reply_sender_ips:
        wanted_reply = [item.strip() for item in str(reply_sender_ips).split(",") if item.strip()]
        reply_senders = [p.get("arp_sender_ip") for p in arp_packets if p.get("arp_op") == 2]
        missing_reply = [item for item in wanted_reply if item not in reply_senders]
        if missing_reply:
            raise RunnerError(
                "STATE_MISMATCH",
                "Capture is missing expected ARP reply sender IP(s).",
                {"op_id": op_id, "expected": wanted_reply,
                 "actual": reply_senders, "missing": missing_reply},
            )
        local_checks.append({"name": "arp_reply_sender_ips", "passed": True,
                             "expected": wanted_reply, "actual": reply_senders})
    if request_sender_ips:
        wanted_req = [item.strip() for item in str(request_sender_ips).split(",") if item.strip()]
        request_senders = [p.get("arp_sender_ip") for p in arp_packets if p.get("arp_op") == 1]
        missing_req = [item for item in wanted_req if item not in request_senders]
        if missing_req:
            raise RunnerError(
                "STATE_MISMATCH",
                "Capture is missing expected ARP request sender IP(s) (gratuitous ARP).",
                {"op_id": op_id, "expected": wanted_req,
                 "actual": request_senders, "missing": missing_req},
            )
        local_checks.append({"name": "arp_request_sender_ips", "passed": True,
                             "expected": wanted_req, "actual": request_senders})
    if no_request_sender_ips:
        forbidden = [item.strip() for item in str(no_request_sender_ips).split(",") if item.strip()]
        request_senders = [p.get("arp_sender_ip") for p in arp_packets if p.get("arp_op") == 1]
        hits = [item for item in forbidden if item in request_senders]
        if hits:
            raise RunnerError(
                "STATE_MISMATCH",
                "Capture contains unexpected ARP request sender IP(s) (gratuitous ARP should be absent).",
                {"op_id": op_id, "forbidden": forbidden,
                 "actual": request_senders, "hits": hits},
            )
        local_checks.append({"name": "no_arp_request_sender_ips", "passed": True,
                             "expected": forbidden, "actual": request_senders})
    if no_reply_sender_ips:
        forbidden_reply = [item.strip() for item in str(no_reply_sender_ips).split(",") if item.strip()]
        reply_senders = [p.get("arp_sender_ip") for p in arp_packets if p.get("arp_op") == 2]
        hits_reply = [item for item in forbidden_reply if item in reply_senders]
        if hits_reply:
            raise RunnerError(
                "STATE_MISMATCH",
                "Capture contains unexpected ARP reply sender IP(s) (DUT should not answer).",
                {"op_id": op_id, "forbidden": forbidden_reply,
                 "actual": reply_senders, "hits": hits_reply},
            )
        local_checks.append({"name": "no_arp_reply_sender_ips", "passed": True,
                             "expected": forbidden_reply, "actual": reply_senders})
    # 2026-11-06 HA：ARP 载荷 sender MAC 断言（虚 MAC 场景 eth_src 为物理 MAC，
    # ARP 载荷 sender MAC 才是虚 MAC；备机不响应则其物理 MAC 不应出现在应答中）。
    if reply_sender_macs:
        wanted_macs = [m.strip().lower() for m in str(reply_sender_macs).split(",") if m.strip()]
        reply_macs = [str(p.get("arp_sender_mac") or "").lower()
                      for p in arp_packets if p.get("arp_op") == 2]
        missing_macs = [m for m in wanted_macs if m not in reply_macs]
        if missing_macs:
            raise RunnerError(
                "STATE_MISMATCH",
                "Capture is missing expected ARP reply sender MAC(s).",
                {"op_id": op_id, "expected": wanted_macs,
                 "actual": reply_macs, "missing": missing_macs},
            )
        local_checks.append({"name": "arp_reply_sender_macs", "passed": True,
                             "expected": wanted_macs, "actual": reply_macs})
    if no_reply_sender_macs:
        forbidden_macs = [m.strip().lower() for m in str(no_reply_sender_macs).split(",") if m.strip()]
        reply_macs = [str(p.get("arp_sender_mac") or "").lower()
                      for p in arp_packets if p.get("arp_op") == 2]
        hits_macs = [m for m in forbidden_macs if m in reply_macs]
        if hits_macs:
            raise RunnerError(
                "STATE_MISMATCH",
                "Capture contains unexpected ARP reply sender MAC(s) (backup must not answer).",
                {"op_id": op_id, "forbidden": forbidden_macs,
                 "actual": reply_macs, "hits": hits_macs},
            )
        local_checks.append({"name": "no_arp_reply_sender_macs", "passed": True,
                             "expected": forbidden_macs, "actual": reply_macs})
    if request_sender_macs:
        wanted_req_macs = [m.strip().lower() for m in str(request_sender_macs).split(",") if m.strip()]
        request_macs = [str(p.get("arp_sender_mac") or "").lower()
                        for p in arp_packets if p.get("arp_op") == 1]
        missing_req_macs = [m for m in wanted_req_macs if m not in request_macs]
        if missing_req_macs:
            raise RunnerError(
                "STATE_MISMATCH",
                "Capture is missing expected ARP request sender MAC(s) (gratuitous ARP).",
                {"op_id": op_id, "expected": wanted_req_macs,
                 "actual": request_macs, "missing": missing_req_macs},
            )
        local_checks.append({"name": "arp_request_sender_macs", "passed": True,
                             "expected": wanted_req_macs, "actual": request_macs})
    if no_request_sender_macs:
        forbidden_req_macs = [m.strip().lower() for m in str(no_request_sender_macs).split(",") if m.strip()]
        request_macs = [str(p.get("arp_sender_mac") or "").lower()
                        for p in arp_packets if p.get("arp_op") == 1]
        hits_req_macs = [m for m in forbidden_req_macs if m in request_macs]
        if hits_req_macs:
            raise RunnerError(
                "STATE_MISMATCH",
                "Capture contains unexpected ARP request sender MAC(s).",
                {"op_id": op_id, "forbidden": forbidden_req_macs,
                 "actual": request_macs, "hits": hits_req_macs},
            )
        local_checks.append({"name": "no_arp_request_sender_macs", "passed": True,
                             "expected": forbidden_req_macs, "actual": request_macs})
    if dst_min or dst_max or dst_count is not None or dst_count_min is not None:
        counts: dict[str, int] = {}
        cidr_raw = getattr(args, "check_dst_ip_count_cidr", None)
        count_cidr = None
        if cidr_raw:
            try:
                count_cidr = ipaddress.ip_network(str(cidr_raw), strict=False)
            except ValueError as exc:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "check_dst_ip_count_cidr must be a valid CIDR.",
                    {"op_id": op_id, "value": cidr_raw},
                ) from exc
        for p in packets:
            if isinstance(p, dict):
                ip = p.get("dst_ip")
                if not ip:
                    continue
                if count_cidr is not None:
                    try:
                        if ipaddress.ip_address(ip) not in count_cidr:
                            continue
                    except ValueError:
                        continue
                counts[ip] = counts.get(ip, 0) + 1

        def _parse_pairs(raw: str) -> list[tuple[str, int]]:
            pairs: list[tuple[str, int]] = []
            for item in str(raw).split(","):
                item = item.strip()
                if not item:
                    continue
                if "=" not in item:
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        "Destination-IP capture checks must use IP=COUNT entries.",
                        {"op_id": op_id, "entry": item},
                    )
                ip, _, count = item.partition("=")
                try:
                    pairs.append((ip.strip(), int(count)))
                except ValueError as exc:
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        "Destination-IP capture check count is not an integer.",
                        {"op_id": op_id, "entry": item},
                    ) from exc
            return pairs

        if dst_min:
            wanted_min = _parse_pairs(dst_min)
            low = [(ip, n, counts.get(ip, 0)) for ip, n in wanted_min
                   if counts.get(ip, 0) < n]
            if low:
                raise RunnerError(
                    "STATE_MISMATCH",
                    "Capture is missing expected destination-IP packets.",
                    {"op_id": op_id, "expected_min": wanted_min, "actual": counts,
                     "below_min": [{"ip": ip, "expected": n, "actual": a} for ip, n, a in low]},
                )
            local_checks.append({"name": "dst_ip_min", "passed": True,
                                 "expected": wanted_min, "actual": counts})
        if dst_max:
            wanted_max = _parse_pairs(dst_max)
            high = [(ip, n, counts.get(ip, 0)) for ip, n in wanted_max
                    if counts.get(ip, 0) > n]
            if high:
                raise RunnerError(
                    "STATE_MISMATCH",
                    "Capture has more packets than expected for a destination IP.",
                    {"op_id": op_id, "expected_max": wanted_max, "actual": counts,
                     "above_max": [{"ip": ip, "expected": n, "actual": a} for ip, n, a in high]},
                )
            local_checks.append({"name": "dst_ip_max", "passed": True,
                                 "expected": wanted_max, "actual": counts})
        if dst_count is not None and len(counts) != dst_count:
            raise RunnerError(
                "STATE_MISMATCH",
                "Capture destination-IP distinct count does not match.",
                {"op_id": op_id, "expected_count": dst_count, "actual": counts},
            )
        if dst_count is not None:
            local_checks.append({"name": "dst_ip_count", "passed": True,
                                 "expected": dst_count, "actual": len(counts)})
        if dst_count_min is not None and len(counts) < dst_count_min:
            raise RunnerError(
                "STATE_MISMATCH",
                "Capture destination-IP distinct count is below minimum.",
                {"op_id": op_id, "expected_min_count": dst_count_min,
                 "actual_count": len(counts), "actual": counts},
            )
        if dst_count_min is not None:
            local_checks.append({"name": "dst_ip_count_min", "passed": True,
                                 "expected_min": dst_count_min, "actual": len(counts)})


def _params_from_args(args: argparse.Namespace, op_id: str) -> dict[str, Any]:
    if op_id == "tg_acquire_ports":
        return {"user_id": getattr(args, "user_id", None), "ports": _parse_ports(getattr(args, "ports", ""))}
    if op_id == "tg_release_ports":
        params: dict[str, Any] = {"user_id": getattr(args, "user_id", None)}
        ports_str = getattr(args, "ports", None)
        if ports_str:
            params["ports"] = _parse_ports(ports_str)
        return params
    if op_id == "tg_verify_ownership":
        return {}
    if op_id in {"tg_start_capture", "tg_stop_capture"}:
        params: dict[str, Any] = {
            "user_id": getattr(args, "user_id", "default"),
            "ports": _parse_ports(getattr(args, "ports", "")),
            "rxport": getattr(args, "rxport", None),
        }
        for key in ("txport", "capture_port"):
            value = getattr(args, key, None)
            if value is not None:
                params[key] = value
        if op_id == "tg_stop_capture":
            # check_* 传哪个验哪个；None（未传）不进 payload，服务端不参与判定
            for key in ("check_vlan", "check_no_vlan", "check_fragment", "check_l4_protocol",
                        "check_ip_version", "check_min_packets", "check_arp_opcode",
                        "check_eth_dst", "check_arp_sender_ips"):
                value = getattr(args, key, None)
                if value is not None:
                    # check_arp_sender_ips 是列表语义，CLI 收逗号串 -> 拆成 list
                    if key == "check_arp_sender_ips" and isinstance(value, str):
                        value = [item.strip() for item in value.split(",") if item.strip()]
                    params[key] = value
        return params
    if op_id == "tg_send_arp":
        params: dict[str, Any] = {
            "user_id": getattr(args, "user_id", "default"),
            "ports": _parse_ports(getattr(args, "ports", "")),
            "txport": getattr(args, "txport", None),
            "targets": [item.strip() for item in str(getattr(args, "targets", "")).split(",") if item.strip()],
        }
        for key in ("sender_ip", "sender_mac", "count", "pps", "vlan",
                    "mode", "opcode", "dst_mac", "dst_ip"):
            value = getattr(args, key, None)
            if value is not None:
                params[key] = value
        return params
    if op_id == "tg_query_port_status":
        params: dict[str, Any] = {"user_id": getattr(args, "user_id", "default")}
        ports_str = getattr(args, "ports", None)
        if ports_str:
            params["ports"] = _parse_ports(ports_str)
        return params
    if op_id == "tg_config_interface":
        return {
            "user_id": getattr(args, "user_id", "default"),
            "interfaces": _parse_interfaces(getattr(args, "interfaces", "")),
        }
    if op_id == "tg_apply_traffic_template":
        return {
            "user_id": getattr(args, "user_id", "default"),
            "template": getattr(args, "template", None),
            "tx_port": getattr(args, "tx_port", None),
            "rx_port": getattr(args, "rx_port", None),
            "ip_version": getattr(args, "ip_version", "ipv4"),
            "l4_protocol": getattr(args, "l4_protocol", None),
            "l4_sport": getattr(args, "l4_sport", None),
            "l4_dport": getattr(args, "l4_dport", None),
            "stream_count": getattr(args, "stream_count", None),
            "traffic_mode": getattr(args, "traffic_mode", None),
            "rate": getattr(args, "rate", None),
            "count": getattr(args, "count", None),
            "frame_size": getattr(args, "frame_size", None),
            "vlan": getattr(args, "vlan", None),
            "src_ip": getattr(args, "src_ip", None),
            "dst_ip": getattr(args, "dst_ip", None),
            "src_mac": getattr(args, "src_mac", None),
            "dst_mac": getattr(args, "dst_mac", None),
            "pcap": getattr(args, "pcap", None),
        }
    if op_id in {"tg_start_traffic_stream", "tg_stop_traffic_stream", "tg_verify_traffic_loss"}:
        params = {
            "user_id": getattr(args, "user_id", "default"),
            "ports": _parse_ports(getattr(args, "ports", "")),
            "txport": getattr(args, "txport", None),
            "rxport": _parse_rxport(getattr(args, "rxport", None)),
            "name": getattr(args, "name", None),
        }
        if op_id == "tg_start_traffic_stream":
            params["template"] = getattr(args, "template", None)
        if op_id == "tg_verify_traffic_loss":
            params["max_loss"] = getattr(args, "max_loss", None)
            expect_ports = getattr(args, "expect_ports", None)
            if expect_ports:
                params["expect_ports"] = _parse_expect_ports(expect_ports)
            tolerance = getattr(args, "tolerance", None)
            if tolerance is not None:
                params["tolerance"] = tolerance
            stats_source = getattr(args, "stats_source", None)
            if stats_source is not None:
                params["stats_source"] = stats_source
        return params
    if op_id == "tg_delete_traffic_template":
        return {"user_id": getattr(args, "user_id", "default"), "template": getattr(args, "template", None)}
    if op_id == "tg_config_stateful_interface":
        return {
            "user_id": getattr(args, "user_id", "default"),
            "interfaces": _parse_interfaces(getattr(args, "interfaces", "")),
        }
    if op_id == "tg_config_stateful_virtual_interfaces":
        return {
            "user_id": getattr(args, "user_id", "default"),
            "interfaces": _parse_json_list("interfaces", getattr(args, "interfaces", "")),
        }
    if op_id == "tg_delete_stateful_virtual_interfaces":
        return {
            "user_id": getattr(args, "user_id", "default"),
            "interfaces": _parse_json_list("interfaces", getattr(args, "interfaces", "")),
        }
    if op_id == "tg_verify_stateful_virtual_interfaces":
        params = {"user_id": getattr(args, "user_id", "default")}
        ports_str = getattr(args, "ports", None)
        if ports_str:
            params["ports"] = _parse_ports(ports_str)
        return params
    if op_id == "tg_resolve_stateful_gateway":
        return {
            "user_id": getattr(args, "user_id", "default"),
            "targets": _parse_json_list("targets", getattr(args, "targets", "")),
        }
    if op_id == "tg_apply_stateful_template":
        params: dict[str, Any] = {
            "user_id": getattr(args, "user_id", "default"),
            "template": getattr(args, "template", None),
        }
        tunables_str = getattr(args, "tunables", None)
        if tunables_str:
            params["tunables"] = json.loads(tunables_str)
        scenario_str = getattr(args, "scenario", None)
        if scenario_str:
            params["scenario"] = _parse_json_object("scenario", scenario_str)
        return params
    if op_id == "tg_start_stateful_stream":
        return {
            "user_id": getattr(args, "user_id", "default"),
            "mult": getattr(args, "mult", 1),
            "duration": getattr(args, "duration", -1),
        }
    if op_id == "tg_start_custom_l7_stream":
        params: dict[str, Any] = {
            "user_id": getattr(args, "user_id", "default"),
            "template": getattr(args, "template", "http-attack"),
            "mult": getattr(args, "mult", 1),
            "duration": getattr(args, "duration", 30),
        }
        tunables_str = getattr(args, "tunables", None)
        if tunables_str:
            params["tunables"] = _parse_json_object("tunables", tunables_str)
        scenario_str = getattr(args, "scenario", None)
        if scenario_str:
            params["scenario"] = _parse_json_object("scenario", scenario_str)
        return params
    if op_id == "tg_start_pcap_stream":
        return {
            "user_id": getattr(args, "user_id", "default"),
            "pcap": getattr(args, "pcap", None),
            "cps": getattr(args, "cps", 10),
            "mult": getattr(args, "mult", 1),
            "duration": getattr(args, "duration", 30),
            "client_ip": getattr(args, "client_ip", None),
            "server_ip": getattr(args, "server_ip", None),
        }
    if op_id == "tg_switch_stateful_profile":
        params: dict[str, Any] = {
            "user_id": getattr(args, "user_id", "default"),
            "template": getattr(args, "template", None),
            "mult": getattr(args, "mult", 1),
            "duration": getattr(args, "duration", 30),
            "settle_ms": getattr(args, "settle_ms", 1500),
        }
        tunables_str = getattr(args, "tunables", None)
        if tunables_str:
            params["tunables"] = _parse_json_object("tunables", tunables_str)
        scenario_str = getattr(args, "scenario", None)
        if scenario_str:
            params["scenario"] = _parse_json_object("scenario", scenario_str)
        return params
    if op_id == "tg_verify_stateful_metrics":
        params = {"user_id": getattr(args, "user_id", "default")}
        max_loss = getattr(args, "max_loss", None)
        if max_loss is not None:
            params["max_loss"] = max_loss
        port_max_loss = getattr(args, "port_max_loss", None)
        if port_max_loss is not None:
            params["port_max_loss"] = port_max_loss
        return params
    if op_id == "tg_verify_health":
        return {"require_ok": not getattr(args, "allow_degraded", False)}
    if op_id in {"tg_stop_stateful_stream", "tg_delete_stateful_template"}:
        return {"user_id": getattr(args, "user_id", "default")}
    return {}


def _parse_ports(value: str) -> list[str]:
    ports = [item.strip() for item in (value or "").split(",") if item.strip()]
    if not ports:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ports must contain at least one port id.",
            {"field": "ports"},
        )
    return ports


def _parse_rxport(value: str | None) -> str | list[str]:
    """接收口：单值保持字符串（请求体形状不变），逗号分隔多值转列表。

    多口 = 分口观测：一次抓包覆盖全部 rx 口，回包按 port_id 分口计数。
    单值仍回字符串，既有单口请求逐字不变。
    """
    ports = [item.strip() for item in (value or "").split(",") if item.strip()]
    if not ports:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "rxport must contain at least one port id.",
            {"field": "rxport"},
        )
    return ports[0] if len(ports) == 1 else ports


def _parse_expect_ports(value: str) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "expect-ports must be a JSON array.",
            {"field": "expect_ports", "reason": exc.msg},
        ) from exc
    if not isinstance(parsed, list):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "expect-ports must be a JSON array of {port, ratio} objects.",
            {"field": "expect_ports"},
        )
    return parsed


def _parse_json_object(field: str, value: str) -> dict[str, Any]:
    """解析 JSON 对象参数（tunables 等）：拒绝非对象根节点。"""
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{field} must be a JSON object.",
            {"field": field, "reason": exc.msg},
        ) from exc
    if not isinstance(parsed, dict):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{field} must be a JSON object.",
            {"field": field, "type": type(parsed).__name__},
        )
    return parsed


def _parse_json_list(field: str, value: str) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{field} must be a JSON array.",
            {"field": field, "reason": exc.msg},
        ) from exc
    if not isinstance(parsed, list):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{field} must be a JSON array of objects.",
            {"field": field},
        )
    return parsed


def _parse_interfaces(value: str) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "interfaces must be a JSON array.",
            {"field": "interfaces", "reason": exc.msg},
        ) from exc
    if not isinstance(parsed, list):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "interfaces must be a JSON array of objects.",
            {"field": "interfaces"},
        )
    return parsed
