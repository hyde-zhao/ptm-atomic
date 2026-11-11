"""IP-MAC binding runner commands (ipmacbind config/update/delete/delete-batch/verify)."""

from __future__ import annotations

import argparse
from typing import Any

from atomic_ops.commands import CommandSpec
from atomic_ops.commands.run import (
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
            help="Create an IP-MAC binding.",
            description="Create a new NGFW IPv4/IPv6 IP-MAC binding through /api/v1/ipmacbind.",
            handler=_run_config,
            add_args=_add_config_args,
        ),
        CommandSpec(
            name="update",
            help="Update an IP-MAC binding.",
            description="Update an existing NGFW IP-MAC binding by rule name through /api/v1/ipmacbind.",
            handler=_run_update,
            add_args=_add_update_args,
        ),
        CommandSpec(
            name="delete",
            help="Delete an IP-MAC binding.",
            description="Delete a single NGFW IP-MAC binding by rule name through /api/v1/ipmacbind.",
            handler=_run_delete,
            add_args=_add_delete_args,
        ),
        CommandSpec(
            name="delete-batch",
            help="Batch-delete IP-MAC bindings.",
            description="Batch-delete multiple NGFW IP-MAC bindings by rule name through /api/v1/batch.",
            handler=_run_delete_batch,
            add_args=_add_delete_batch_args,
        ),
        CommandSpec(
            name="verify",
            help="Query IP-MAC bindings.",
            description="Query NGFW IP-MAC bindings through /api/v1/ipmacbind (nested vals[].binds[]).",
            handler=_run_verify,
            add_args=_add_verify_args,
        ),
    )


def _add_payload_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_binding_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name", required=True, help="Rule name (also used as the update/delete id).")
    parser.add_argument("--ip-address", required=True, help="Bound IP address (IPv4 or IPv6; family auto-detected by the device).")
    parser.add_argument("--phys-address", required=True, help="Bound MAC address (e.g. 02:03:0a:00:53:0c).")
    parser.add_argument("--desc", default="", help="Optional description.")
    parser.add_argument(
        "--unique",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Strict binding (IP/MAC uniqueness enforced); default false = non-strict.",
    )


def _add_config_args(parser: argparse.ArgumentParser) -> None:
    _add_binding_args(parser)
    _add_payload_args(parser)


def _add_update_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", default=None, help="Existing rule name to update; defaults to --name.")
    _add_binding_args(parser)
    _add_payload_args(parser)


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", required=True, help="Rule name to delete.")
    _add_payload_args(parser)


def _add_delete_batch_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--id",
        action="append",
        required=True,
        help="Rule name to delete. May be repeated for batch operations.",
    )
    _add_payload_args(parser)


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--page", type=int, default=1, help="Paginated query page.")
    parser.add_argument("--size", type=int, default=40, help="Paginated query page size.")
    parser.add_argument(
        "--page-size",
        type=int,
        default=None,
        help=(
            "Internal aggregated pagination: fetch ALL pages by count/size and merge "
            "vals[].binds[] (replaces --size/--page for full-table queries)."
        ),
    )
    parser.add_argument(
        "--is-ip6",
        type=int,
        choices=(0, 1),
        default=0,
        help="Address family selector; 0 queries IPv4 bindings and 1 queries IPv6 bindings. Defaults to 0.",
    )
    parser.add_argument("--name", default="", help="Optional local filter by exact rule name.")
    parser.add_argument("--ip-address", default="", help="Optional local filter by exact bound IP address.")
    parser.add_argument(
        "--unique-only",
        action="store_true",
        help="Optional local filter: only strict (unique=true) bindings.",
    )


def _run_config(args: argparse.Namespace) -> int:
    return _run_ipmacbind(args, "fw_config_ipmacbind")


def _run_update(args: argparse.Namespace) -> int:
    return _run_ipmacbind(args, "fw_update_ipmacbind")


def _run_delete(args: argparse.Namespace) -> int:
    return _run_ipmacbind(args, "fw_delete_ipmacbind")


def _run_delete_batch(args: argparse.Namespace) -> int:
    return _run_ipmacbind(args, "fw_delete_batch_ipmacbind")


def _run_verify(args: argparse.Namespace) -> int:
    return _run_ipmacbind(args, "fw_verify_ipmacbind")


def _run_ipmacbind(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.ipmacbind import (
        build_ipmacbind_batch_delete_payload,
        build_ipmacbind_delete_payload,
        build_ipmacbind_dry_run,
        build_ipmacbind_payload,
        execute_ipmacbind,
        validate_ipmacbind_payload,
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
        raw_payload = load_json_payload(
            payload_file=getattr(args, "payload_file", None),
            payload_json=getattr(args, "payload_json", None),
        )
        page = int(getattr(args, "page", 1))
        size = int(getattr(args, "size", 40))
        is_ip6 = int(getattr(args, "is_ip6", 0))
        page_size = getattr(args, "page_size", None)
        filter_name = getattr(args, "name", "") or ""
        filter_ip = getattr(args, "ip_address", "") or ""
        unique_only = bool(getattr(args, "unique_only", False))
        payload: dict[str, Any] | None

        if op_id in {"fw_config_ipmacbind", "fw_update_ipmacbind"}:
            if raw_payload is not None:
                payload = validate_ipmacbind_payload(raw_payload, op_id=op_id)
            else:
                entry_id = getattr(args, "id", None) or getattr(args, "name", "")
                payload = build_ipmacbind_payload(
                    name=getattr(args, "name"),
                    ip_address=getattr(args, "ip_address"),
                    phys_address=getattr(args, "phys_address"),
                    desc=getattr(args, "desc", ""),
                    unique=bool(getattr(args, "unique", False)),
                    entry_id=entry_id,
                    op_id=op_id,
                )
                payload = validate_ipmacbind_payload(payload, op_id=op_id)
        elif op_id == "fw_delete_ipmacbind":
            if raw_payload is not None:
                payload = validate_ipmacbind_payload(raw_payload, op_id=op_id)
            else:
                payload = build_ipmacbind_delete_payload(entry_id=getattr(args, "id"))
                payload = validate_ipmacbind_payload(payload, op_id=op_id)
        elif op_id == "fw_delete_batch_ipmacbind":
            if raw_payload is not None:
                payload = validate_ipmacbind_payload(raw_payload, op_id=op_id)
            else:
                payload = build_ipmacbind_batch_delete_payload(
                    entry_ids=list(getattr(args, "id") or [])
                )
                payload = validate_ipmacbind_payload(payload, op_id=op_id)
        else:
            payload = None

        if not ctx.get("execute"):
            result = build_ipmacbind_dry_run(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                page=page,
                size=size,
                is_ip6=is_ip6,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_ipmacbind(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                page=page,
                size=size,
                is_ip6=is_ip6,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                filter_name=filter_name,
                filter_ip=filter_ip,
                unique_only=unique_only,
                aggregate_page_size=int(page_size) if page_size else None,
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )
