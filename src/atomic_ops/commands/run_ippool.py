"""NAT IPv4 address-pool runner commands (ippool config/update/delete/delete-batch/verify)."""

from __future__ import annotations

import argparse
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


def build_subtree() -> tuple[CommandSpec, ...]:
    return (
        CommandSpec(
            name="config",
            help="Configure a NAT IPv4 address pool on the NGFW device.",
            description="Create an NGFW NAT IPv4 address pool (type=5).",
            handler=_run_ippool_config,
            add_args=_add_ippool_args,
        ),
        CommandSpec(
            name="update",
            help="Update a NAT IPv4 address pool.",
            description="Update an existing NGFW NAT IPv4 address pool by name.",
            handler=_run_ippool_update,
            add_args=_add_ippool_update_args,
        ),
        CommandSpec(
            name="delete",
            help="Delete a NAT IPv4 address pool.",
            description="Delete a single NGFW NAT IPv4 address pool by name (DELETE ?id=).",
            handler=_run_ippool_delete,
            add_args=_add_delete_args,
        ),
        CommandSpec(
            name="delete-batch",
            help="Delete multiple NAT IPv4 address pools.",
            description="Batch-delete NGFW NAT IPv4 address pools by name.",
            handler=_run_ippool_delete_batch,
            add_args=_add_delete_batch_args,
        ),
        CommandSpec(
            name="verify",
            help="Verify NAT IPv4 address pools.",
            description="Query NGFW NAT IPv4 address pools through /api/v1/ippool?type=NAT.",
            handler=_run_ippool_verify,
            add_args=_add_verify_args,
        ),
    )


def _add_payload_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_ippool_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name", help="NAT address-pool name. Required unless --payload-json/--payload-file is given.")
    parser.add_argument("--desc", default="", help="Optional description.")
    parser.add_argument(
        "--range",
        action="append",
        default=[],
        help="Address range in START~END form (e.g. 33.1.1.1~33.1.1.10). May be repeated.",
    )
    parser.add_argument(
        "--blackhole-router",
        action="store_true",
        help="Set blackHoleRouter=true for the pool.",
    )
    _add_payload_args(parser)


def _add_ippool_update_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", help="NAT address-pool name to update. Required unless --payload-json/--payload-file is given.")
    _add_ippool_args(parser)


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", required=True, help="Entry name to delete.")


def _add_delete_batch_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--id",
        action="append",
        required=True,
        help="Entry name to delete. May be repeated for batch operations.",
    )


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--page", type=int, default=1, help="Paginated query page.")
    parser.add_argument("--size", type=int, default=40, help="Paginated query page size.")
    parser.add_argument(
        "--name",
        help="Optional pool name; the runner keeps only the matching entry so single-pool assertions (e.g. refcnt) are unambiguous.",
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the JSON-serialized query response; mismatch raises STATE_MISMATCH.",
    )


def _run_ippool_config(args: argparse.Namespace) -> int:
    return _run_ippool(args, "fw_config_ippool")


def _run_ippool_update(args: argparse.Namespace) -> int:
    return _run_ippool(args, "fw_update_ippool")


def _run_ippool_delete(args: argparse.Namespace) -> int:
    _require_arg(args, "id")
    return _run_ippool(args, "fw_delete_ippool")


def _run_ippool_delete_batch(args: argparse.Namespace) -> int:
    _require_arg(args, "id")
    return _run_ippool(args, "fw_delete_batch_ippool")


def _run_ippool_verify(args: argparse.Namespace) -> int:
    return _run_ippool(args, "fw_verify_ippool")


def _run_ippool(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.ippool import (
        build_ippool_batch_delete_payload,
        build_ippool_dry_run,
        build_ippool_payload,
        build_ippool_update_payload,
        execute_ippool,
        validate_ippool_payload,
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
        page = int(getattr(args, "page", 1))
        size = int(getattr(args, "size", 40))
        name = getattr(args, "name", None) if op_id == "fw_verify_ippool" else None
        expect_substring = getattr(args, "expect_substring", None) if op_id == "fw_verify_ippool" else None
        payload: dict[str, Any] | None

        if op_id == "fw_config_ippool":
            raw_payload = load_json_payload(
                payload_file=getattr(args, "payload_file", None),
                payload_json=getattr(args, "payload_json", None),
            )
            if raw_payload is not None:
                payload = raw_payload
            else:
                _require_arg(args, "name")
                payload = build_ippool_payload(
                    name=getattr(args, "name"),
                    desc=getattr(args, "desc", ""),
                    ranges=_arg_list(args, "range"),
                    blackhole_router=bool(getattr(args, "blackhole_router", False)),
                )
        elif op_id == "fw_update_ippool":
            raw_payload = load_json_payload(
                payload_file=getattr(args, "payload_file", None),
                payload_json=getattr(args, "payload_json", None),
            )
            if raw_payload is not None:
                payload = raw_payload
            else:
                _require_arg(args, "id")
                _require_arg(args, "name")
                payload = build_ippool_update_payload(
                    entry_id=_single_arg(args, "id") or "",
                    name=getattr(args, "name"),
                    desc=getattr(args, "desc", ""),
                    ranges=_arg_list(args, "range"),
                    blackhole_router=bool(getattr(args, "blackhole_router", False)),
                )
        elif op_id == "fw_delete_ippool":
            payload = {"id": _single_arg(args, "id") or ""}
        elif op_id == "fw_delete_batch_ippool":
            entry_ids = _arg_list(args, "id")
            payload = build_ippool_batch_delete_payload(entry_ids=entry_ids)
            payload = validate_ippool_payload(payload, op_id=op_id)
        else:
            payload = None

        if not ctx.get("execute"):
            result = build_ippool_dry_run(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                page=page,
                size=size,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                name=name,
                expect_substring=expect_substring,
            )
        else:
            result = execute_ippool(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                page=page,
                size=size,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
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
