"""ISP route runner commands (config/delete/delete-batch/verify)."""

from __future__ import annotations

import argparse
from typing import Any

from atomic_ops.commands import CommandSpec
from atomic_ops.commands.run import (
    _arg_list,
    _require_arg,
    _to_run_envelope,
    _write_output,
    resolve_run_context,
)
from atomic_ops.errors import CliError, write_error, write_warning
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.session import resolve_session_file


def build_subtree() -> tuple[CommandSpec, ...]:
    return (
        CommandSpec(
            name="config",
            help="Configure an ISP route on the NGFW device.",
            description="Create an NGFW ISP route for an existing ISP address pool.",
            handler=_run_isp_route_config,
            add_args=_add_route_config_args,
        ),
        CommandSpec(
            name="delete",
            help="Delete an ISP route.",
            description="Delete a single NGFW ISP route by numeric id.",
            handler=_run_isp_route_delete,
            add_args=_add_delete_args,
        ),
        CommandSpec(
            name="delete-batch",
            help="Delete multiple ISP routes.",
            description="Batch-delete NGFW ISP routes by numeric id.",
            handler=_run_isp_route_delete_batch,
            add_args=_add_delete_batch_args,
        ),
        CommandSpec(
            name="verify",
            help="Verify ISP routes.",
            description="Query NGFW ISP routes through /api/v1/isproute?is_ip6=.",
            handler=_run_isp_route_verify,
            add_args=_add_verify_args,
        ),
    )


def _add_payload_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_route_config_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--name",
        help="ISP address-pool name the route belongs to. Required unless a payload is given.",
    )
    parser.add_argument("--next-hop", help="Next-hop IP address (mutually exclusive with --outgoing-interface).")
    parser.add_argument(
        "--outgoing-interface",
        help="Outgoing interface such as Null0 (mutually exclusive with --next-hop).",
    )
    parser.add_argument("--ipv6", action="store_true", help="Create an IPv6 route (is_ip6=true).")
    parser.add_argument(
        "--preference",
        type=int,
        default=1,
        help="Route preference 1-255. Default 1; 0 is rejected because the device stores it as 1.",
    )
    parser.add_argument(
        "--health-check-name",
        help='Optional iplink name; sends health_check {"type":"iplink","name":<name>}.',
    )
    _add_payload_args(parser)


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", required=True, help="Numeric ISP route id to delete.")


def _add_delete_batch_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--id",
        action="append",
        required=True,
        help="Numeric ISP route id to delete. May be repeated.",
    )


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--ipv6", action="store_true", help="Query IPv6 routes (sends is_ip6=true).")
    parser.add_argument("--id", help="Optional numeric route id; filters the returned list client-side.")
    parser.add_argument(
        "--name",
        help="Optional ISP address-pool name; filters the returned list client-side.",
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the JSON-serialized filtered response; mismatch raises STATE_MISMATCH.",
    )


def _run_isp_route_config(args: argparse.Namespace) -> int:
    return _run_isp_route(args, "fw_config_isp_route")


def _run_isp_route_delete(args: argparse.Namespace) -> int:
    _require_arg(args, "id")
    return _run_isp_route(args, "fw_delete_isp_route")


def _run_isp_route_delete_batch(args: argparse.Namespace) -> int:
    _require_arg(args, "id")
    return _run_isp_route(args, "fw_delete_batch_isp_route")


def _run_isp_route_verify(args: argparse.Namespace) -> int:
    return _run_isp_route(args, "fw_verify_isp_route")


def _run_isp_route(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.isp_route import (
        build_isp_route_batch_delete_payload,
        build_isp_route_dry_run,
        build_isp_route_payload,
        execute_isp_route,
        validate_isp_route_payload,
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
        is_ip6 = bool(getattr(args, "ipv6", False))
        entry_id = getattr(args, "id", None) if op_id == "fw_verify_isp_route" else None
        name = getattr(args, "name", None) if op_id == "fw_verify_isp_route" else None
        expect_substring = getattr(args, "expect_substring", None) if op_id == "fw_verify_isp_route" else None
        payload: dict[str, Any] | None

        if op_id == "fw_config_isp_route":
            raw_payload = load_json_payload(
                payload_file=getattr(args, "payload_file", None),
                payload_json=getattr(args, "payload_json", None),
            )
            if raw_payload is not None:
                payload = raw_payload
            else:
                _require_arg(args, "name")
                payload = build_isp_route_payload(
                    name=getattr(args, "name"),
                    next_hop_addr=getattr(args, "next_hop", None),
                    outgoing_interface=getattr(args, "outgoing_interface", None),
                    is_ip6=is_ip6,
                    preference=getattr(args, "preference", 1),
                    health_check_name=getattr(args, "health_check_name", None),
                )
        elif op_id == "fw_delete_isp_route":
            payload = {"id": getattr(args, "id", "")}
        elif op_id == "fw_delete_batch_isp_route":
            payload = build_isp_route_batch_delete_payload(entry_ids=_arg_list(args, "id"))
            payload = validate_isp_route_payload(payload, op_id=op_id)
        else:
            payload = None

        if not ctx.get("execute"):
            result = build_isp_route_dry_run(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                is_ip6=is_ip6,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                entry_id=entry_id,
                name=name,
                expect_substring=expect_substring,
            )
        else:
            result = execute_isp_route(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                is_ip6=is_ip6,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                entry_id=entry_id,
                name=name,
                expect_substring=expect_substring,
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )
