"""CLI runner commands for link load-balance policy atoms (链路负载分担)."""

from __future__ import annotations

import argparse

from atomic_ops.commands import CommandGroup, CommandSpec
from atomic_ops.commands.run import (
    _to_run_envelope,
    _write_output,
    resolve_run_context,
)
from atomic_ops.errors import CliError, write_error
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.session import resolve_session_file
from atomic_ops.runner.loadbalance import (
    _build_payload,
    build_delete_link_loadbalance_dry_run,
    build_link_loadbalance_dry_run,
    build_update_link_loadbalance_dry_run,
    build_verify_link_loadbalance_dry_run,
    execute_verify_link_loadbalance,
    execute_delete_link_loadbalance,
    execute_link_loadbalance,
    execute_update_link_loadbalance,
)


def build_subtree() -> tuple[CommandGroup, ...]:
    return (
        CommandGroup(
            name="loadbalance",
            help="Link load-balance policy operations.",
            description="Create/verify link load-balance policy (链路负载分担).",
            children=(
                CommandSpec(
                    name="config",
                    help="Create a link load-balance policy.",
                    description="Create a new link load-balance policy via /api/v1/loadbalancepolicy.",
                    handler=_run_config,
                    add_args=_add_config_args,
                ),
                CommandSpec(
                    name="verify",
                    help="Query link load-balance policies (GET /api/v1/loadbalancepolicy).",
                    description="List link load-balance policies; optionally filter by policy name.",
                    handler=_run_verify,
                    add_args=_add_verify_args,
                ),
                CommandSpec(
                    name="update",
                    help="Update an existing link load-balance policy (PUT /api/v1/loadbalancepolicy).",
                    description="Update a link load-balance policy by numeric id; the body is "
                                "{id, val} with the same val shape as create.",
                    handler=_run_update,
                    add_args=_add_update_args,
                ),
                CommandSpec(
                    name="delete",
                    help="Delete a link load-balance policy by id (DELETE /api/v1/loadbalancepolicy?id=).",
                    description="Delete a link load-balance policy by its numeric id.",
                    handler=_run_delete,
                    add_args=_add_delete_args,
                ),
            ),
        ),
    )

_IFACE_KEYS = ("bandwidth", "weight", "priority", "threshold")


def _parse_interface_spec(text: str) -> dict:
    """解析 `NAME[,bandwidth=N][,weight=N][,priority=N][,threshold=N]`。"""
    parts = [seg.strip() for seg in str(text).split(",") if seg.strip()]
    if not parts:
        raise CliError("CLI_VALIDATION_FAILED", "interface spec is empty.", {"spec": text})
    entry = {"name": parts[0]}
    for seg in parts[1:]:
        if "=" not in seg:
            raise CliError(
                "CLI_VALIDATION_FAILED",
                f"interface spec segment '{seg}' must be key=value.",
                {"spec": text},
            )
        key, value = seg.split("=", 1)
        key = key.strip()
        if key not in _IFACE_KEYS:
            raise CliError(
                "CLI_VALIDATION_FAILED",
                f"unknown interface field '{key}'. Allowed: {', '.join(_IFACE_KEYS)}.",
                {"spec": text},
            )
        try:
            entry[key] = int(value)
        except ValueError:
            raise CliError(
                "CLI_VALIDATION_FAILED",
                f"interface field '{key}' must be an integer, got '{value}'.",
                {"spec": text},
            )
    return entry


def _add_config_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name", required=True, help="Policy name.")
    parser.add_argument("--mode", type=int, required=True, choices=(1, 2, 4),
                        help="Load-balance mode: 1=链路带宽, 2=链路权重, 4=链路主备备份.")
    parser.add_argument("--enable", dest="enable", action="store_true", default=True,
                        help="Enable policy (default).")
    parser.add_argument("--disable", dest="enable", action="store_false",
                        help="Disable policy (used as cleanup: this op has no delete).")
    parser.add_argument("--interface", action="append", default=[],
                        help="Egress interface name. May be repeated (need >=2).")
    parser.add_argument("--interface-spec", action="append", default=[],
                        help="Egress interface with per-link fields: "
                             "NAME[,bandwidth=N][,weight=N][,priority=N][,threshold=N]. "
                             "May be repeated (need >=2 in total with --interface).")
    parser.add_argument("--session-hold", action="store_true", help="Enable session hold.")
    parser.add_argument("--overload-protection", action="store_true", help="Enable overload protection.")
    parser.add_argument("--link-detection-parameter", type=int, default=1,
                        help="Link detection parameter (default 1).")
    parser.add_argument("--link-detection-interval", type=int, default=1,
                        help="Link detection interval (default 1).")
    parser.add_argument("--link-detection-pkt", type=int, default=1,
                        help="Link detection packet count (default 1).")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _run_config(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        interfaces = list(getattr(args, "interface") or [])
        interfaces += [_parse_interface_spec(s) for s in (getattr(args, "interface_spec") or [])]
        payload = _build_payload(
            name=getattr(args, "name"),
            enable=bool(getattr(args, "enable", True)),
            mode=int(getattr(args, "mode", 1)),
            interfaces=interfaces,
            session_hold=bool(getattr(args, "session_hold", False)),
            overload_protection=bool(getattr(args, "overload_protection", False)),
            link_detection_parameter=int(getattr(args, "link_detection_parameter", 1)),
            link_detection_interval=int(getattr(args, "link_detection_interval", 1)),
            link_detection_pkt=int(getattr(args, "link_detection_pkt", 1)),
            payload_file=getattr(args, "payload_file", None),
            payload_json=getattr(args, "payload_json", None),
        )
        if not ctx.get("execute"):
            result = build_link_loadbalance_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_link_loadbalance(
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
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_update_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", type=int, required=True,
                        help="Numeric policy id to update (from the create response).")
    _add_config_args(parser)


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", type=int, required=True, help="Numeric policy id to delete.")


def _run_update(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        interfaces = list(getattr(args, "interface") or [])
        interfaces += [_parse_interface_spec(s) for s in (getattr(args, "interface_spec") or [])]
        payload = _build_payload(
            policy_id=int(getattr(args, "id")),
            name=getattr(args, "name"),
            enable=bool(getattr(args, "enable", True)),
            mode=int(getattr(args, "mode", 1)),
            interfaces=interfaces,
            session_hold=bool(getattr(args, "session_hold", False)),
            overload_protection=bool(getattr(args, "overload_protection", False)),
            link_detection_parameter=int(getattr(args, "link_detection_parameter", 1)),
            link_detection_interval=int(getattr(args, "link_detection_interval", 1)),
            link_detection_pkt=int(getattr(args, "link_detection_pkt", 1)),
            payload_file=getattr(args, "payload_file", None),
            payload_json=getattr(args, "payload_json", None),
        )
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
            payload=payload,
            verify_tls=bool(ctx.get("verify_tls")),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_update_link_loadbalance_dry_run(**common)
        else:
            result = execute_update_link_loadbalance(**common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details,
                     retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_delete(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
            policy_id=int(getattr(args, "id")),
            verify_tls=bool(ctx.get("verify_tls")),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_delete_link_loadbalance_dry_run(**common)
        else:
            result = execute_delete_link_loadbalance(**common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details,
                     retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name", default="", help="Only report this policy name.")
    # 分页参数：op_mapper 的 id_source=query 解析会固定带 page/size，且其它 verify
    # 族同形；不接受会在查询式回滚时被 argparse 拒掉（解析不到 id → 无法清理）。
    parser.add_argument("--page", type=int, default=1, help="Page number (accepted for parity).")
    parser.add_argument("--size", type=int, default=100, help="Page size (accepted for parity).")


def _run_verify(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
            name=getattr(args, "name", "") or "",
            verify_tls=bool(ctx.get("verify_tls")),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_verify_link_loadbalance_dry_run(**common)
        else:
            result = execute_verify_link_loadbalance(**common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details,
                     retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )
