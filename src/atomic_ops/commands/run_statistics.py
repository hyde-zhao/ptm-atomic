"""流量统计族命令（实时 / 历史）。

WUI「流量监控」页两个只读查询接口：

    run statistics live            实时接口速率（窗口态 5 分钟采样 / 秒级 id=N）
    run statistics interface-stat  接口状态与累计收发计数（REST 精确对账口径）
    run statistics history         历史流量统计（维度 × 统计内容 × 周期）

契约由 web-capture 录制（2026-11-12）+ 总览页接口实测（2026-11-13）确认：
- live（窗口态）：GET /api/v1/monitor/intfspeed?starttime=&endtime=&timetype=
- live（秒级）：GET /api/v1/monitor/intfspeed?id=<采样间隔秒>[&name=<接口>]
- interface-stat：GET /api/v1/intf/stat（if_index/link 状态/累计 rx/tx + ip4/ip6/unknown 分类）
- history：POST /api/v1/statistics/traffic（POST 仅用于传参，语义只读）

默认 dry-run 只打印请求计划；--execute 才向设备发查询。
"""

from __future__ import annotations

import argparse

from atomic_ops.commands import CommandGroup, CommandSpec
from atomic_ops.commands.run import _to_run_envelope, _write_output, resolve_run_context
from atomic_ops.errors import CliError, write_error, write_warning
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.session import resolve_session_file
from atomic_ops.runner.statistics import (
    FLOW_TYPES,
    HISTORY_TIMETYPES,
    REPORT_TYPE_ALIASES,
    build_history_payload,
    build_live_query,
    execute_history,
    execute_interface_stat,
    execute_live,
)


def build_subtree() -> tuple[CommandGroup, ...]:
    """注册 statistics 族。"""
    return (
        CommandGroup(
            name="statistics",
            help="Traffic statistics operations (live / history).",
            description=(
                "Read-only traffic statistics from the NGFW WUI: live per-interface "
                "rates with IPv4/IPv6/unknown breakdown, and historical traffic "
                "(report type x flow type x time window)."
            ),
            children=(
                CommandSpec(
                    name="live",
                    help="Query live per-interface traffic rates (IPv4/IPv6/unknown).",
                    description=(
                        "Query GET /api/v1/monitor/intfspeed. Window form (default): "
                        "starttime/endtime/timetype, ~5-minute samples per interface; "
                        "rows carry send/recive rates split into ip4_*, ip6_* and "
                        "unknown_* counters, --interface filters rows client-side. "
                        "Second-level form: --sample-interval N sends id=N (device "
                        "sample interval in seconds) with optional --interface as the "
                        "server-side name filter -- the dashboard live curve uses this."
                    ),
                    handler=_run_live,
                    add_args=_add_live_args,
                ),
                CommandSpec(
                    name="interface-stat",
                    help="Query interface status and cumulative rx/tx counters.",
                    description=(
                        "Query GET /api/v1/intf/stat: per interface if_index, "
                        "is_admin_state_up/is_link_state_up, link_speed, l2_address and "
                        "cumulative counters (rx/tx packets+bytes with ip4_*/ip6_*/"
                        "unknown_* breakdown). Counters are device totals excluding CRC "
                        "-- a REST-side precise reconciliation source (equivalent to "
                        "vppctl ip4-rx/ip4-tx). --interface filters rows by name."
                    ),
                    handler=_run_interface_stat,
                    add_args=_add_interface_stat_args,
                ),
                CommandSpec(
                    name="history",
                    help="Query historical traffic statistics (report x flow x window).",
                    description=(
                        "Query POST /api/v1/statistics/traffic with report_type "
                        "(sip/dip/intf/app/user/policy/service), flow_type "
                        "(total/up/down/session) and timetype (1h/24h/3d/7d/1m/custom). "
                        "Historical data is inserted every 5 minutes and only after "
                        "sessions end or are cleared, so callers must allow for that "
                        "delay before asserting zero/nonzero values."
                    ),
                    handler=_run_history,
                    add_args=_add_history_args,
                ),
            ),
        ),
    )


def _add_live_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--sample-interval",
        type=int,
        help=(
            "Second-level form: device sample interval in seconds (sent as id=N, "
            "window ~60 points). Omit for the window form (5-minute samples)."
        ),
    )
    parser.add_argument(
        "--starttime", type=int, help="Window start, epoch seconds (default: now-1h)."
    )
    parser.add_argument(
        "--endtime", type=int, help="Window end, epoch seconds (default: now)."
    )
    parser.add_argument(
        "--interface",
        action="append",
        help="Interface name to keep (repeatable, e.g. --interface TE0_7).",
    )


def _add_interface_stat_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--interface",
        action="append",
        help="Interface name to keep (repeatable, e.g. --interface TE0_25).",
    )


def _add_history_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--report-type",
        default="sip",
        help=(
            "Report dimension: sip|dip|intf|app|user|policy|service "
            "(default sip). 'service' maps to backend protoReport."
        ),
    )
    parser.add_argument(
        "--flow-type",
        default="total",
        choices=FLOW_TYPES,
        help="Statistics content: total|up|down|session (default total).",
    )
    parser.add_argument(
        "--timetype",
        default="1h",
        choices=HISTORY_TIMETYPES,
        help="Time window: 1h|24h|3d|7d|1m|custom (default 1h).",
    )
    parser.add_argument(
        "--time-begin", type=int, help="Window start, epoch seconds (required for custom)."
    )
    parser.add_argument(
        "--time-end", type=int, help="Window end, epoch seconds (default: now)."
    )
    parser.add_argument("--page", type=int, default=1, help="Page number (default 1).")
    parser.add_argument("--size", type=int, default=10, help="Page size (default 10).")
    parser.add_argument("--filter", default="", help="Backend filter string (default empty).")


def _run_live(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning(
                {
                    "warning_code": "TLS_VERIFY_DISABLED",
                    "message": "Device TLS verification is disabled.",
                },
                output_format,
            )
        session_file = resolve_session_file(ctx.get("session_file"))
        sample_interval = getattr(args, "sample_interval", None)
        interfaces = getattr(args, "interface", None)
        query = build_live_query(
            starttime=getattr(args, "starttime", None),
            endtime=getattr(args, "endtime", None),
            sample_interval=sample_interval,
            # 秒级形态：单接口过滤交给服务端（name=）；多接口仍走客户端过滤。
            interface_name=(interfaces[0] if sample_interval is not None and interfaces else None),
        )
        if not ctx.get("execute"):
            result = {
                "op_id": "fw_verify_traffic_statistics",
                "status": "dry_run",
                "execute_required": True,
                "request": {
                    "method": "GET",
                    "url": ctx["base_url"].rstrip("/") + "/api/v1/monitor/intfspeed",
                    "auth": {"name": ctx.get("auth_header", "Authorization"), "value": "<session-ref>"},
                    "query": query,
                    "interface_filter": interfaces or None,
                },
                "session_file": str(session_file),
                "verify_tls": bool(ctx.get("verify_tls")),
                "timeout": float(ctx.get("timeout", 10.0)),
            }
        else:
            result = execute_live(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                query=query,
                interface_names=interfaces,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(
                exc.error_code,
                exc.message,
                exc.details,
                retryable=exc.retryable,
                suggestion=exc.suggestion,
            ),
            output_format,
        )


def _run_interface_stat(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning(
                {
                    "warning_code": "TLS_VERIFY_DISABLED",
                    "message": "Device TLS verification is disabled.",
                },
                output_format,
            )
        session_file = resolve_session_file(ctx.get("session_file"))
        interfaces = getattr(args, "interface", None)
        if not ctx.get("execute"):
            result = {
                "op_id": "fw_verify_interface_stat",
                "status": "dry_run",
                "execute_required": True,
                "request": {
                    "method": "GET",
                    "url": ctx["base_url"].rstrip("/") + "/api/v1/intf/stat",
                    "auth": {"name": ctx.get("auth_header", "Authorization"), "value": "<session-ref>"},
                    "interface_filter": interfaces or None,
                },
                "session_file": str(session_file),
                "verify_tls": bool(ctx.get("verify_tls")),
                "timeout": float(ctx.get("timeout", 10.0)),
            }
        else:
            result = execute_interface_stat(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                interface_names=interfaces,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(
                exc.error_code,
                exc.message,
                exc.details,
                retryable=exc.retryable,
                suggestion=exc.suggestion,
            ),
            output_format,
        )


def _run_history(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning(
                {
                    "warning_code": "TLS_VERIFY_DISABLED",
                    "message": "Device TLS verification is disabled.",
                },
                output_format,
            )
        session_file = resolve_session_file(ctx.get("session_file"))
        payload = build_history_payload(
            report_type=getattr(args, "report_type", "sip"),
            flow_type=getattr(args, "flow_type", "total"),
            timetype=getattr(args, "timetype", "1h"),
            time_begin=getattr(args, "time_begin", None),
            time_end=getattr(args, "time_end", None),
            page=getattr(args, "page", 1),
            size=getattr(args, "size", 10),
            filter_value=getattr(args, "filter", ""),
        )
        if not ctx.get("execute"):
            result = {
                "op_id": "fw_verify_traffic_history",
                "status": "dry_run",
                "execute_required": True,
                "request": {
                    "method": "POST",
                    "url": ctx["base_url"].rstrip("/") + "/api/v1/statistics/traffic",
                    "auth": {"name": ctx.get("auth_header", "Authorization"), "value": "<session-ref>"},
                    "content_type": "application/json",
                    "payload": payload,
                },
                "allowed_report_types": sorted(set(REPORT_TYPE_ALIASES.values())),
                "note": (
                    "Historical statistics are inserted every 5 minutes and only "
                    "after sessions end/clear; allow for that delay before asserting."
                ),
                "session_file": str(session_file),
                "verify_tls": bool(ctx.get("verify_tls")),
                "timeout": float(ctx.get("timeout", 10.0)),
            }
        else:
            result = execute_history(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(
                exc.error_code,
                exc.message,
                exc.details,
                retryable=exc.retryable,
                suggestion=exc.suggestion,
            ),
            output_format,
        )
