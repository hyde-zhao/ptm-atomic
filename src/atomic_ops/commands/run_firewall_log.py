"""Firewall-log (ACL application-control) query commands."""

from __future__ import annotations

import argparse
from typing import Any

from atomic_ops.commands import CommandGroup, CommandSpec
from atomic_ops.commands.run import _to_run_envelope, _write_output, resolve_run_context
from atomic_ops.errors import CliError, write_error, write_warning
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.session import resolve_session_file


def build_subtree() -> tuple[CommandGroup, ...]:
    return (
        CommandGroup(
            name="firewall-log",
            help="Firewall (ACL) log query operations.",
            description="Query ACL application-control logs via /api/v1/monitor/firewalllog.",
            children=(
                CommandSpec(
                    name="clear",
                    help="Clear firewall-log entries (DELETE /api/v1/deletelog).",
                    description="Clear the ACL application-control log store for deterministic verification.",
                    handler=_run_clear,
                    add_args=_add_clear_args,
                ),
                CommandSpec(
                    name="query",
                    help="Query firewall-log entries.",
                    description="Query NGFW firewall-log entries with filters and a time window.",
                    handler=_run_query,
                    add_args=_add_query_args,
                ),
            ),
        ),
    )


def _add_query_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--page", type=int, default=1, help="Paginated query page.")
    parser.add_argument("--size", type=int, default=10, help="Paginated query page size.")
    parser.add_argument(
        "--timetype",
        choices=("1h", "24h", "7d", "1m", "custom", "all"),
        default="24h",
        help="Time window preset; custom requires --starttime/--endtime (YYYY-MM-DD HH:mm:ss).",
    )
    parser.add_argument("--starttime", help="Custom start time, e.g. '2026-11-16 00:00:00'.")
    parser.add_argument("--endtime", help="Custom end time, e.g. '2026-11-16 23:59:59'.")
    parser.add_argument("--policyid", help="Policy name filter (exact match).")
    parser.add_argument("--action", type=int, help="Action filter (1=permit, 0=deny).")
    parser.add_argument("--sip", help="Source IPv4 address filter.")
    parser.add_argument("--dip", help="Destination IPv4 address filter.")
    parser.add_argument("--sport", type=int, help="Source port filter.")
    parser.add_argument("--dport", type=int, help="Destination port filter.")
    parser.add_argument("--proto", help="Protocol filter, e.g. UDP/TCP/ICMP.")
    parser.add_argument("--szone", help="Source security-zone filter.")
    parser.add_argument("--dzone", help="Destination security-zone filter.")
    parser.add_argument("--application", help="Application filter.")
    parser.add_argument("--keywords", help="Full-text keyword filter.")


def _run_query(args: argparse.Namespace) -> int:
    from atomic_ops.runner.firewall_log import build_firewall_log_dry_run, execute_firewall_log

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED",
                           "message": "Device TLS verification is disabled."}, output_format)
        session_file = resolve_session_file(ctx.get("session_file"))
        filters: dict[str, Any] = {
            key: getattr(args, key, None)
            for key in ("policyid", "action", "sip", "dip", "sport", "dport",
                        "proto", "szone", "dzone", "application", "keywords")
        }
        kwargs = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
            page=int(getattr(args, "page", 1)),
            size=int(getattr(args, "size", 10)),
            timetype=getattr(args, "timetype", "24h"),
            starttime=getattr(args, "starttime", None),
            endtime=getattr(args, "endtime", None),
            filters=filters,
            verify_tls=bool(ctx.get("verify_tls")),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_firewall_log_dry_run(**kwargs)
        else:
            result = execute_firewall_log(**kwargs)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details,
                     retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_clear_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--logtype", default="firewalllog",
                        help="Log type to clear; defaults to firewalllog.")
    parser.add_argument("--tbl-type", default="realtime", dest="tbl_type",
                        help="Table type; firewalllog only supports realtime.")


def _run_clear(args: argparse.Namespace) -> int:
    from atomic_ops.runner.firewall_log import (
        build_clear_firewall_log_dry_run, execute_clear_firewall_log,
    )
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED",
                           "message": "Device TLS verification is disabled."}, output_format)
        session_file = resolve_session_file(ctx.get("session_file"))
        kwargs = dict(
            base_url=ctx["base_url"], session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
            logtype=args.logtype, tbl_type=args.tbl_type,
            verify_tls=bool(ctx.get("verify_tls")),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        result = (build_clear_firewall_log_dry_run(**kwargs) if not ctx.get("execute")
                  else execute_clear_firewall_log(**kwargs))
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(CliError(exc.error_code, exc.message, exc.details,
                                    retryable=exc.retryable, suggestion=exc.suggestion),
                           output_format)
