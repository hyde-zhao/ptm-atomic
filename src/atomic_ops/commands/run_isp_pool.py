"""ISP address-pool runner commands (IPv4 and IPv6 families)."""

from __future__ import annotations

import argparse
from functools import partial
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


OP_IDS = {
    ("ipv4", "config"): "fw_config_isp_ippool",
    ("ipv4", "update"): "fw_update_isp_ippool",
    ("ipv4", "delete"): "fw_delete_isp_ippool",
    ("ipv4", "delete-batch"): "fw_delete_batch_isp_ippool",
    ("ipv4", "verify"): "fw_verify_isp_ippool",
    ("ipv4", "refcount"): "fw_verify_isp_ippool_refcount",
    ("ipv6", "config"): "fw_config_isp_ip6pool",
    ("ipv6", "update"): "fw_update_isp_ip6pool",
    ("ipv6", "delete"): "fw_delete_isp_ip6pool",
    ("ipv6", "delete-batch"): "fw_delete_batch_isp_ip6pool",
    ("ipv6", "verify"): "fw_verify_isp_ip6pool",
    ("ipv6", "refcount"): "fw_verify_isp_ip6pool_refcount",
}


def build_subtree(family: str) -> tuple[CommandSpec, ...]:
    family_label = "IPv4" if family == "ipv4" else "IPv6"
    module = "ippool" if family == "ipv4" else "ip6pool"
    return (
        CommandSpec(
            name="config",
            help=f"Configure an {family_label} ISP address pool.",
            description=f"Create an NGFW {family_label} ISP address pool (type=7).",
            handler=partial(_run_isp_pool, family=family, action="config"),
            add_args=_add_pool_args,
        ),
        CommandSpec(
            name="update",
            help=f"Update an {family_label} ISP address pool.",
            description=f"Update an existing NGFW {family_label} ISP address pool by name.",
            handler=partial(_run_isp_pool, family=family, action="update"),
            add_args=_add_pool_update_args,
        ),
        CommandSpec(
            name="delete",
            help=f"Delete an {family_label} ISP address pool.",
            description=f"Delete a single NGFW {family_label} ISP address pool by name.",
            handler=partial(_run_isp_pool, family=family, action="delete"),
            add_args=_add_delete_args,
        ),
        CommandSpec(
            name="delete-batch",
            help=f"Delete multiple {family_label} ISP address pools.",
            description=f"Batch-delete NGFW {family_label} ISP address pools by name.",
            handler=partial(_run_isp_pool, family=family, action="delete-batch"),
            add_args=_add_delete_batch_args,
        ),
        CommandSpec(
            name="verify",
            help=f"Verify {family_label} ISP address pools.",
            description=f"Query NGFW {family_label} ISP address pools through type=7.",
            handler=partial(_run_isp_pool, family=family, action="verify"),
            add_args=_add_verify_args,
        ),
        CommandSpec(
            name="refcount",
            help=f"Query {family_label} ISP address-pool reference count.",
            description=(
                f"GET /api/v1/refcount?module={module}&key=<prefixed pool name> "
                "(total/counts/referers)."
            ),
            handler=partial(_run_isp_pool_refcount, family=family),
            add_args=_add_refcount_args,
        ),
    )


def _add_payload_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_pool_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--name",
        help="ISP address-pool name. Required unless --payload-json/--payload-file is given.",
    )
    parser.add_argument("--desc", default="", help="Optional description.")
    parser.add_argument(
        "--range",
        action="append",
        default=[],
        help="Inclusive address range in START~END form. May be repeated.",
    )
    parser.add_argument(
        "--network",
        action="append",
        default=[],
        help="Network in ADDRESS/MASK form, for example 193.168.1.1/24. May be repeated.",
    )
    _add_payload_args(parser)


def _add_pool_update_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--id",
        help="Pool name to update (the IPV4_ISP/IPV6_ISP prefix is accepted and stripped).",
    )
    _add_pool_args(parser)


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--id",
        required=True,
        help="Pool name or family-prefixed id to delete; normalized automatically.",
    )


def _add_delete_batch_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--id",
        action="append",
        required=True,
        help="Pool name or family-prefixed id to delete; normalized automatically. May be repeated.",
    )


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--page", type=int, default=1, help="Paginated query page.")
    parser.add_argument("--size", type=int, default=40, help="Paginated query page size.")
    parser.add_argument(
        "--name",
        help="Optional pool name; the runner keeps only the matching entry (raw or prefixed name).",
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the JSON-serialized filtered response; mismatch raises STATE_MISMATCH.",
    )


def _add_refcount_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--name",
        required=True,
        help="ISP address-pool name; raw or IPV4_ISP/IPV6_ISP prefixed (normalized to the prefixed key).",
    )
    parser.add_argument("--page", type=int, default=1, help="Paginated referrer page.")
    parser.add_argument("--size", type=int, default=10, help="Paginated referrer page size.")
    parser.add_argument(
        "--expect-total",
        type=int,
        default=None,
        help="Assert the reference total equals N (mismatch -> RUNNER_STATE_MISMATCH).",
    )


def _run_isp_pool_refcount(args: argparse.Namespace, *, family: str) -> int:
    from atomic_ops.runner.isp_pool import (
        build_isp_pool_refcount_dry_run,
        execute_isp_pool_refcount,
    )

    op_id = OP_IDS[(family, "refcount")]
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        params = dict(
            op_id=op_id,
            base_url=ctx["base_url"],
            session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
            key=getattr(args, "name"),
            page=int(getattr(args, "page", 1) or 1),
            size=int(getattr(args, "size", 10) or 10),
            expect_total=getattr(args, "expect_total", None),
            verify_tls=bool(ctx.get("verify_tls")),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        result = (
            build_isp_pool_refcount_dry_run(**params)
            if not ctx.get("execute")
            else execute_isp_pool_refcount(**params)
        )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_isp_pool(args: argparse.Namespace, *, family: str, action: str) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.isp_pool import (
        build_isp_pool_batch_delete_payload,
        build_isp_pool_dry_run,
        build_isp_pool_payload,
        build_isp_pool_update_payload,
        execute_isp_pool,
        validate_isp_pool_payload,
    )

    op_id = OP_IDS[(family, action)]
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
        name = getattr(args, "name", None) if action == "verify" else None
        expect_substring = getattr(args, "expect_substring", None) if action == "verify" else None
        payload: dict[str, Any] | None

        if action == "config":
            raw_payload = load_json_payload(
                payload_file=getattr(args, "payload_file", None),
                payload_json=getattr(args, "payload_json", None),
            )
            if raw_payload is not None:
                payload = raw_payload
            else:
                _require_arg(args, "name")
                payload = build_isp_pool_payload(
                    family=family,
                    name=getattr(args, "name"),
                    desc=getattr(args, "desc", ""),
                    ranges=_arg_list(args, "range"),
                    networks=_arg_list(args, "network"),
                )
        elif action == "update":
            raw_payload = load_json_payload(
                payload_file=getattr(args, "payload_file", None),
                payload_json=getattr(args, "payload_json", None),
            )
            if raw_payload is not None:
                payload = raw_payload
            else:
                _require_arg(args, "id")
                _require_arg(args, "name")
                payload = build_isp_pool_update_payload(
                    family=family,
                    entry_id=getattr(args, "id"),
                    name=getattr(args, "name"),
                    desc=getattr(args, "desc", ""),
                    ranges=_arg_list(args, "range"),
                    networks=_arg_list(args, "network"),
                )
        elif action == "delete":
            payload = {"id": getattr(args, "id", "")}
        elif action == "delete-batch":
            entry_ids = _arg_list(args, "id")
            payload = build_isp_pool_batch_delete_payload(family=family, entry_ids=entry_ids)
            payload = validate_isp_pool_payload(payload, op_id=op_id, family=family)
        else:
            payload = None

        if not ctx.get("execute"):
            result = build_isp_pool_dry_run(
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
            result = execute_isp_pool(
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
