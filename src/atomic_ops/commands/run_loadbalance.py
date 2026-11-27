"""CLI runner commands for link load-balance policy atoms (链路负载分担)."""

from __future__ import annotations

import argparse

from atomic_ops.commands import CommandGroup, CommandSpec
from atomic_ops.commands.run import (
    _to_run_envelope,
    _write_output,
    resolve_run_context,
)
from atomic_ops.errors import CliError, write_error, write_warning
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
                # 2026-11-24 本分支（fw_*_loadbalance_policy 三件套，payload/val 通道）：
                # 与上面的 config/verify/update/delete（fw_*_link_loadbalance，结构化 flag）
                # 同属 /api/v1/loadbalancepolicy，保留两套子命令以兼容既有用例。
                CommandSpec(
                    name="config-policy",
                    help="Create or modify a load-balance policy (val/payload channel).",
                    description=(
                        "Upsert a load-balance policy through POST /api/v1/loadbalancepolicy "
                        "(keyed by val.name). mode: 1=bandwidth, 2=weight, 4=master/backup."
                    ),
                    handler=_make_policy_handler("fw_config_loadbalance_policy"),
                    add_args=_add_policy_config_args,
                ),
                CommandSpec(
                    name="verify-policy",
                    help="Query load-balance policies (val/payload channel).",
                    description=(
                        "Query load-balance policies through GET /api/v1/loadbalancepolicy. "
                        "--id passes the device ?id= filter; --name filters client-side."
                    ),
                    handler=_make_policy_handler("fw_verify_loadbalance_policy"),
                    add_args=_add_policy_verify_args,
                ),
                CommandSpec(
                    name="delete-policy",
                    help="Delete a load-balance policy by name or numeric id.",
                    description=(
                        "Delete a load-balance policy. The device takes a NUMERIC id as the ?id= "
                        "query value; when --id is a name the runner first resolves its numeric id."
                    ),
                    handler=_make_policy_handler("fw_delete_loadbalance_policy"),
                    add_args=_add_policy_delete_args,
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


# ===== fw_*_loadbalance_policy（2026-11-24 本分支批次，val/payload 通道）=====


def _make_policy_handler(op_id: str):
    def handler(args: argparse.Namespace) -> int:
        return _run_loadbalance_policy(args, op_id)

    return handler


def _add_policy_val_source_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--val-file", help="Path to a JSON file holding only the val object.")
    parser.add_argument("--val-json", help="JSON string holding only the val object.")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_policy_config_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_val_source_args(parser)


def _add_policy_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", help="Exact policy name passed as the device ?id= filter.")
    parser.add_argument("--name", help="Client-side name substring filter.")


def _add_policy_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", required=True, help="Policy name or numeric id.")


def _run_loadbalance_policy(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.loadbalance_policy import (
        execute_loadbalance,
        build_loadbalance_dry_run,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning(
                {"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."},
                output_format,
            )
        session_file = resolve_session_file(ctx.get("session_file"))
        payload = None
        if op_id == "fw_config_loadbalance_policy":
            raw = load_json_payload(
                payload_file=getattr(args, "payload_file", None),
                payload_json=getattr(args, "payload_json", None),
            )
            if raw is not None:
                if not isinstance(raw, dict) or "val" not in raw:
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        'config-policy payload must be {"val": {...}}.',
                        {"op_id": op_id},
                    )
                payload = raw
            else:
                val = load_json_payload(
                    payload_file=getattr(args, "val_file", None),
                    payload_json=getattr(args, "val_json", None),
                )
                payload = {"val": val}
        entry_id = getattr(args, "id", None) if op_id in (
            "fw_verify_loadbalance_policy", "fw_delete_loadbalance_policy"
        ) else None
        name_filter = getattr(args, "name", None) if op_id == "fw_verify_loadbalance_policy" else None

        if not ctx.get("execute"):
            result = build_loadbalance_dry_run(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                entry_id=entry_id,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 30.0)),
            )
        else:
            result = execute_loadbalance(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                entry_id=entry_id,
                name=name_filter,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 30.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details,
                     retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )
