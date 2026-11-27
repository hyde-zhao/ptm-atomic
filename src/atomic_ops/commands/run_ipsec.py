"""IPsec runner commands."""

from __future__ import annotations

import argparse
from typing import Any

from atomic_ops.commands import CommandGroup, CommandSpec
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


def build_subtree() -> tuple[CommandGroup, ...]:
    children: tuple[CommandSpec, ...] = (
        CommandSpec(
            name="config-policy",
            help="Create or modify an IPsec policy.",
            description=(
                "Create or modify an NGFW IPsec policy. PUT /api/v1/ipsec is an upsert: "
                "--id is the policy name and decides which object the device writes."
            ),
            handler=_make_handler("fw_config_ipsec_policy"),
            add_args=_add_ipsec_policy_args,
        ),
        CommandSpec(
            name="delete-policy",
            help="Delete an IPsec policy by name.",
            description="Delete a single NGFW IPsec policy. The name is sent as the id query value.",
            handler=_make_handler("fw_delete_ipsec_policy"),
            add_args=_add_ipsec_delete_args,
        ),
        CommandSpec(
            name="verify-policy",
            help="Query IPsec policies.",
            description="Query NGFW IPsec policies. The request carries no body and no query parameters.",
            handler=_make_handler("fw_verify_ipsec_policy"),
            add_args=_add_no_args,
        ),
        CommandSpec(
            name="update-port",
            help="Update IPsec port and NAT-T settings.",
            description="Update NGFW IPsec port and NAT-T settings. The device fixes the envelope id at 0.",
            handler=_make_handler("fw_update_ipsec_port"),
            add_args=_add_ipsec_port_args,
        ),
        CommandSpec(
            name="verify-port",
            help="Query IPsec port and NAT-T settings.",
            description="Query NGFW IPsec port and NAT-T settings. The request carries no body and no query parameters.",
            handler=_make_handler("fw_verify_ipsec_port"),
            add_args=_add_no_args,
        ),
        CommandSpec(
            name="verify-ikesa",
            help="Query IKE SAs.",
            description=(
                "Query NGFW IKE security associations with pagination. "
                "--state/--peer filter the returned rows client-side."
            ),
            handler=_make_handler("fw_verify_ipsec_ikesa"),
            add_args=_add_sa_query_args,
        ),
        CommandSpec(
            name="verify-sa",
            help="Query IPsec child SAs.",
            description=(
                "Query NGFW IPsec child security associations with pagination. "
                "--state/--peer filter the returned rows client-side."
            ),
            handler=_make_handler("fw_verify_ipsec_sa"),
            add_args=_add_sa_query_args,
        ),
        CommandSpec(
            name="capacity-probe",
            help="Probe IPsec SA/policy capacity limits (selectors/policies).",
            description=(
                "Bulk-create policies to probe the shared 1024 SA/selector budget, attempt one more "
                "than the limit, record the device behavior, then clean up in batches. Used by "
                "PERF-LIMIT-002/004 and PERF-SPEC-006/007/008 spec tests."
            ),
            handler=_run_capacity_probe,
            add_args=_add_capacity_probe_args,
        ),
        CommandSpec(
            name="query-perf",
            help="Measure IPsec SA list query latency at scale.",
            description=(
                "Create a policy with N selectors (N SA records, no peer/traffic needed), time "
                "GET /api/v1/ipsec/ipsecsa at several page sizes, then clean up. Used by "
                "PERF-LIMIT-005 large-scale SA query performance test."
            ),
            handler=_run_sa_query_perf,
            add_args=_add_sa_query_perf_args,
        ),
        CommandSpec(
            name="delete-batch",
            help="Delete multiple IPsec policies.",
            description="Batch-delete IPsec policies inside a single device through /api/v1/batch.",
            handler=_make_handler("fw_delete_batch_ipsec"),
            add_args=_add_ipsec_batch_args,
        ),
        CommandSpec(
            name="config-log",
            help="Enable or disable IPsec VPN logging.",
            description="Enable/disable IPsec VPN logging through PUT /api/v1/ipsec/ipseclog.",
            handler=_make_handler("fw_config_ipsec_log"),
            add_args=_add_ipsec_log_args,
        ),
        CommandSpec(
            name="verify-log-switch",
            help="Query the IPsec VPN logging switch.",
            description="Query the IPsec VPN logging switch through GET /api/v1/ipsec/ipseclog.",
            handler=_make_handler("fw_verify_ipsec_log"),
            add_args=_add_no_args,
        ),
        CommandSpec(
            name="verify-vpnlog",
            help="Query the IPsec VPN log.",
            description=(
                "Query the IPsec VPN log through GET /api/v1/monitor/vpnlog with pagination and "
                "timetype; --policy-name/--level/--expect-substring filter entries client-side."
            ),
            handler=_make_handler("fw_verify_vpn_log"),
            add_args=_add_vpn_log_args,
        ),
    )
    return (
        CommandGroup(
            name="ipsec",
            help="IPsec policy and tunnel operations.",
            description=(
                "IPsec policy upsert, delete, batch-delete, port/NAT-T update, VPN log switch, "
                "and policy / port / IKE SA / IPsec SA / VPN log query operations."
            ),
            children=children,
        ),
    )


def _make_handler(op_id: str):
    def handler(args: argparse.Namespace) -> int:
        return _run_ipsec(args, op_id)

    return handler


def _add_no_args(parser: argparse.ArgumentParser) -> None:
    """策略与端口的查询在抓包里既无 body 也无查询参数 —— 故意不注册任何参数。"""
    return None


def _add_sa_query_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--page", type=int, default=1, help="Page number (default 1).")
    parser.add_argument("--size", type=int, default=10, help="Page size (default 10).")
    parser.add_argument(
        "--state",
        help="Client-side filter on the SA state, e.g. ESTABLISHED (IKE) / INSTALLED (child SA).",
    )
    parser.add_argument(
        "--peer",
        help="Client-side filter on remote_ip of the SA row.",
    )
    parser.add_argument(
        "--ts",
        help="Client-side filter on local_ts/remote_ts array membership, e.g. 198.18.0.1/32. "
             "Filtering to a single overlapping-selector SA makes bytes_in_total/bytes_out_total "
             "that SA's own counters.",
    )
    parser.add_argument(
        "--require-fields",
        help="Comma-separated client-side field-completeness check on every returned SA row "
             "(e.g. local_ip,remote_ip,state). Missing/empty fields fail the operation.",
    )


def _add_val_source_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--val-file", help="Path to a JSON file holding only the val object.")
    parser.add_argument("--val-json", help="JSON string holding only the val object.")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload (overrides val sources).")
    parser.add_argument("--payload-json", help="Complete JSON request payload (overrides val sources).")


def _add_ipsec_policy_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--id",
        help="Policy name. Also the upsert key. Required unless --payload-json/--payload-file is given.",
    )
    _add_val_source_args(parser)


def _add_ipsec_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", required=True, help="Policy name. Sent as the id query value.")


def _add_ipsec_port_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--local-port", type=int, help="Local port, e.g. 500.")
    parser.add_argument("--remote-port", type=int, help="Remote port, e.g. 500.")
    parser.add_argument("--ip-protocol", help="Protocol record this update rewrites: ipv4 or ipv6.")
    parser.add_argument("--nat-t", choices=("enable", "disable"), help="NAT traversal state.")
    _add_val_source_args(parser)


def _add_ipsec_log_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--enable", action="store_true", help="Enable IPsec VPN logging.")
    group.add_argument("--disable", action="store_true", help="Disable IPsec VPN logging.")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_vpn_log_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--page", type=int, default=1, help="Positive page number.")
    parser.add_argument("--size", type=int, default=40, help="Positive page size.")
    parser.add_argument("--timetype", default="24h", help="Time window, e.g. 1h/24h/7d.")
    parser.add_argument("--policy-name", help="Client-side filter: policy name substring.")
    parser.add_argument("--level", help="Client-side filter: exact log level, e.g. error/info.")
    parser.add_argument("--expect-substring", help="Client-side filter: message substring.")


def _add_capacity_probe_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--kind", choices=("selectors", "policies"), required=True,
                        help="selectors: one policy with <limit> selectors then a second policy; "
                             "policies: <limit> policies x 1 selector then one more.")
    parser.add_argument("--limit", type=int, default=1024, help="Capacity limit to probe (default 1024).")
    parser.add_argument("--local-intf", default="GE0_1", help="Policy local interface (default GE0_1).")
    parser.add_argument("--local-addr", default="198.18.2.254", help="Policy local IKE address.")
    parser.add_argument("--remote-addr", default="198.18.2.1", help="Policy remote IKE address.")
    parser.add_argument("--ike-version", type=int, choices=(1, 2), default=1, help="IKE version (1/2).")
    parser.add_argument("--name-prefix", default="pcap-probe", help="Policy name prefix.")
    parser.add_argument("--no-cleanup", dest="cleanup", action="store_false", default=True,
                        help="Keep the created policies (default: batch-delete them).")


def _add_sa_query_perf_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--selectors", type=int, default=1000,
                        help="Number of selectors / SA records to create (default 1000).")
    parser.add_argument("--sizes", default="10,100,1000",
                        help="Comma-separated page sizes to time (default 10,100,1000).")
    parser.add_argument("--samples", type=int, default=3, help="Timed samples per page size (default 3).")
    parser.add_argument("--latency-limit-ms", type=int, default=5000,
                        help="Average latency ceiling for the largest page size (default 5000 ms).")
    parser.add_argument("--local-intf", default="GE0_1", help="Policy local interface (default GE0_1).")
    parser.add_argument("--local-addr", default="198.18.2.254", help="Policy local IKE address.")
    parser.add_argument("--remote-addr", default="198.18.2.1", help="Policy remote IKE address.")
    parser.add_argument("--ike-version", type=int, choices=(1, 2), default=1, help="IKE version (1/2).")
    parser.add_argument("--name-prefix", default="sa-query-probe", help="Policy name prefix.")
    parser.add_argument("--no-cleanup", dest="cleanup", action="store_false", default=True,
                        help="Keep the created policy (default: delete it).")


def _run_sa_query_perf(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ipsec_capacity import execute_sa_query_perf

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning(
                {"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."},
                output_format,
            )
        session_file = resolve_session_file(ctx.get("session_file"))
        sizes = [int(part) for part in str(args.sizes).split(",") if part.strip()]
        common = dict(
            base_url=ctx["base_url"], session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
            selectors=int(args.selectors), sizes=sizes, samples=int(args.samples),
            local_intf=args.local_intf, local_addr=args.local_addr, remote_addr=args.remote_addr,
            ike_version=int(args.ike_version), name_prefix=args.name_prefix,
            latency_limit_ms=int(args.latency_limit_ms),
            cleanup=bool(args.cleanup), verify_tls=bool(ctx.get("verify_tls")),
            timeout=float(ctx.get("timeout", 60.0)),
        )
        if not ctx.get("execute"):
            result = {
                "op_id": "fw_probe_ipsec_sa_query_perf",
                "status": "dry_run",
                "execute_required": True,
                "selectors": int(args.selectors),
                "sizes": sizes,
                "samples": int(args.samples),
                "latency_limit_ms": int(args.latency_limit_ms),
                "cleanup": bool(args.cleanup),
                "session_file": str(session_file),
                "timeout": float(ctx.get("timeout", 60.0)),
            }
        else:
            result = execute_sa_query_perf(**common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_capacity_probe(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ipsec_capacity import execute_capacity_probe

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning(
                {"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."},
                output_format,
            )
        session_file = resolve_session_file(ctx.get("session_file"))
        common = dict(
            base_url=ctx["base_url"], session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
            kind=args.kind, limit=int(args.limit),
            local_intf=args.local_intf, local_addr=args.local_addr, remote_addr=args.remote_addr,
            ike_version=int(args.ike_version), name_prefix=args.name_prefix,
            cleanup=bool(args.cleanup), verify_tls=bool(ctx.get("verify_tls")),
            timeout=float(ctx.get("timeout", 60.0)),
        )
        if not ctx.get("execute"):
            result = {
                "op_id": "fw_probe_ipsec_capacity",
                "status": "dry_run",
                "execute_required": True,
                "kind": args.kind,
                "limit": int(args.limit),
                "ike_version": int(args.ike_version),
                "cleanup": bool(args.cleanup),
                "session_file": str(session_file),
                "timeout": float(ctx.get("timeout", 60.0)),
            }
        else:
            result = execute_capacity_probe(**common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_ipsec_batch_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", action="append", default=[], help="Policy name. May be repeated.")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _build_port_val(args: argparse.Namespace) -> dict[str, Any] | None:
    """从扁平 flag 组装 val；四个 flag 全缺时返回 None 交给 val 逃生口。"""
    val: dict[str, Any] = {}
    if getattr(args, "local_port", None) is not None:
        val["local_port"] = int(args.local_port)
    if getattr(args, "remote_port", None) is not None:
        val["remote_port"] = int(args.remote_port)
    if getattr(args, "ip_protocol", None) is not None:
        val["ip_protocol"] = str(args.ip_protocol)
    if getattr(args, "nat_t", None) is not None:
        val["nat_t"] = str(args.nat_t)
    return val or None


def _run_ipsec(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.ipsec import (
        BATCH_OPS,
        DELETE_OPS,
        GET_OPS,
        LOG_CONFIG_OPS,
        PAGED_GET_OPS,
        PORT_UPDATE_OPS,
        VPN_LOG_OPS,
        UPSERT_OPS,
        build_ipsec_batch_delete_payload,
        build_ipsec_dry_run,
        build_ipsec_policy_payload,
        build_ipsec_port_payload,
        execute_ipsec,
        validate_ipsec_payload,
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
        entry_id: str | None = None

        if op_id in UPSERT_OPS:
            if raw_payload is not None:
                # 直传 payload 优先。信封要求 {"id":...,"val":{...}}：payload 自带 id 时不再
                # 要求 --id（回滚重放走此路径，op_mapper 只给 payload_json）。
                if isinstance(raw_payload, dict) and raw_payload.get("id") in (None, ""):
                    _require_arg(args, "id")
                    raw_payload = dict(raw_payload)
                    raw_payload["id"] = _single_arg(args, "id")
                payload = build_ipsec_policy_payload(op_id=op_id, envelope=raw_payload)
            else:
                _require_arg(args, "id")
                payload = build_ipsec_policy_payload(
                    op_id=op_id,
                    envelope={
                        "id": _single_arg(args, "id"),
                        "val": load_json_payload(
                            payload_file=getattr(args, "val_file", None),
                            payload_json=getattr(args, "val_json", None),
                        ),
                    },
                )
        elif op_id in PORT_UPDATE_OPS:
            if raw_payload is not None:
                payload = raw_payload
            else:
                val = load_json_payload(
                    payload_file=getattr(args, "val_file", None),
                    payload_json=getattr(args, "val_json", None),
                )
                if val is None:
                    val = _build_port_val(args)
                payload = build_ipsec_port_payload(val=val)
            payload = validate_ipsec_payload(payload, op_id=op_id)
        elif op_id in DELETE_OPS:
            # id 走查询串，不下发 body。
            entry_id = _single_arg(args, "id")
        elif op_id in BATCH_OPS:
            policy_names = [str(name) for name in _arg_list(args, "id")]
            payload = raw_payload or build_ipsec_batch_delete_payload(policy_names=policy_names)
            payload = validate_ipsec_payload(payload, op_id=op_id)
        elif op_id in LOG_CONFIG_OPS:
            if raw_payload is not None:
                payload = raw_payload
            else:
                enable = bool(getattr(args, "enable", False))
                disable = bool(getattr(args, "disable", False))
                if enable == disable:
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        "config-log requires exactly one of --enable/--disable.",
                        {"field": "enable/disable"},
                    )
                payload = {"id": "ipseclog", "val": {"enable": enable}}
        elif op_id in GET_OPS:
            payload = None

        runner_kwargs: dict[str, Any] = {
            "op_id": op_id,
            "base_url": ctx["base_url"],
            "session_file": session_file,
            "auth_header": ctx.get("auth_header", "Authorization"),
            "payload": payload,
            "verify_tls": bool(ctx.get("verify_tls")),
            "timeout": float(ctx.get("timeout", 10.0)),
            "page": int(getattr(args, "page")) if op_id in PAGED_GET_OPS else None,
            "size": int(getattr(args, "size")) if op_id in PAGED_GET_OPS else None,
            "entry_id": entry_id,
            "timetype": (
                getattr(args, "timetype", None) if op_id in VPN_LOG_OPS else None
            ),
            "filters": (
                {
                    key: getattr(args, key)
                    for key in (
                        ("policy_name", "level", "expect_substring")
                        if op_id in VPN_LOG_OPS
                        else ("state", "peer", "ts")
                    )
                    if op_id in PAGED_GET_OPS and getattr(args, key, None)
                }
                or None
            ),
            "require_fields": (
                [
                    field.strip()
                    for field in str(getattr(args, "require_fields", "") or "").split(",")
                    if field.strip()
                ]
                if op_id in PAGED_GET_OPS and getattr(args, "require_fields", None)
                else None
            ),
        }
        if not ctx.get("execute"):
            result = build_ipsec_dry_run(**runner_kwargs)
        else:
            result = execute_ipsec(**runner_kwargs)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )
