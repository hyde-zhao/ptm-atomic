"""Address object runner commands (object config/update/delete/delete-batch/verify)."""

from __future__ import annotations

import argparse
import json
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
            help="Configure an address object on the NGFW device.",
            description="Create an NGFW address object.",
            handler=_run_object_config,
            add_args=_add_object_args,
        ),
        CommandSpec(
            name="update",
            help="Update an address object.",
            description="Update an existing NGFW address object.",
            handler=_run_object_update,
            add_args=_add_object_args,
        ),
        CommandSpec(
            name="delete",
            help="Delete an address object.",
            description="Delete a single NGFW address object by name.",
            handler=_run_object_delete,
            add_args=_add_delete_args,
        ),
        CommandSpec(
            name="delete-batch",
            help="Delete multiple address objects.",
            description="Batch-delete NGFW address objects by name.",
            handler=_run_object_delete_batch,
            add_args=_add_delete_batch_args,
        ),
        CommandSpec(
            name="verify",
            help="Verify address objects.",
            description="Query NGFW address objects.",
            handler=_run_object_verify,
            add_args=_add_verify_args,
        ),
        CommandSpec(
            name="batch-config",
            help="Batch-create address objects via /api/v1/batch.",
            description=(
                "Create N distinct IPv4 address objects in chunked /api/v1/batch requests "
                "(names <prefix><index:03d>, addresses incrementing from --ip-base)."
            ),
            handler=_run_object_batch_config,
            add_args=_add_batch_config_args,
        ),
    )


def _add_object_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--object-name", required=True, help="Address-object name.")
    parser.add_argument("--ipaddr", help="IPv4 address or network address (omit when --ranges is used).")
    parser.add_argument("--mask", help="IPv4 mask length, for example 16 or 24 (omit when --ranges is used).")
    parser.add_argument(
        "--ranges",
        help='JSON list of inclusive ranges, for example \'[{"start":"192.168.0.1","end":"192.168.0.4"}]\'.',
    )
    parser.add_argument("--object-desc", help="Optional address-object description.")
    parser.add_argument(
        "--excl-ranges",
        help='JSON list of excluded ranges, for example \'[{"s_start":1,"s_end":10}]\'.',
    )
    parser.add_argument(
        "--excl-networks",
        help='JSON list of excluded networks, for example \'[{"ipaddr":"192.168.0.5","mask":""}]\'.',
    )


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--object-name", required=True, help="Address-object name to delete.")
    # P2 delete 未就绪缺口：可选内部重试（默认 0 关闭，向后兼容）；仅对「根本没拿到
    # 响应」（46）重试，设备拒绝（48）不重试。
    parser.add_argument("--retry", type=int, default=0, help="Optional internal retries when the device is unreachable (exit 46: no response at all). Default 0 (no retry).")
    parser.add_argument("--retry-backoff", type=float, default=1.0, help="Seconds to wait between delete retries. Default 1.0.")


def _add_delete_batch_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--object-name",
        action="append",
        required=True,
        help="Address-object name to delete. May be repeated for batch operations.",
    )


def _add_batch_config_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name-prefix", required=True, help="Object name prefix; names become <prefix><index:03d> (index starts at 0).")
    parser.add_argument("--count", type=int, required=True, help="Number of objects to create (1..2000).")
    parser.add_argument("--ip-base", required=True, help="Starting IPv4 address; each object increments by one.")
    parser.add_argument("--mask", default="32", help="IPv4 mask length for every object. Default 32.")
    parser.add_argument("--object-desc", help="Optional description applied to every object.")
    parser.add_argument("--chunk-size", type=int, default=100, help="Objects per /api/v1/batch request (1..500). Default 100.")


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--page", type=int, default=1, help="Paginated query page.")
    parser.add_argument("--size", type=int, default=40, help="Paginated query page size.")
    # P2 大批量 verify 缺口：--page-size 开启内部翻页聚合（默认不传行为不变）。
    parser.add_argument("--page-size", type=int, help="Aggregate mode: fetch ALL entries with internal pagination of this page size instead of one oversized query (use instead of e.g. --size 5000).")


def _parse_json_list(raw: str | None) -> list[dict[str, Any]] | None:
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "JSON list argument must be valid JSON.",
            {"reason": exc.msg},
        ) from exc
    if not isinstance(parsed, list):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "JSON list argument must decode to a JSON array.",
        )
    return parsed


def _run_object_config(args: argparse.Namespace) -> int:
    return _run_object(args, "fw_config_object")


def _run_object_update(args: argparse.Namespace) -> int:
    return _run_object(args, "fw_update_object")


def _run_object_delete(args: argparse.Namespace) -> int:
    _require_arg(args, "object_name")
    return _run_object(args, "fw_delete_object")


def _run_object_delete_batch(args: argparse.Namespace) -> int:
    _require_arg(args, "object_name")
    return _run_object(args, "fw_delete_batch_object")


def _run_object_verify(args: argparse.Namespace) -> int:
    return _run_object(args, "fw_verify_object")


def _run_object_batch_config(args: argparse.Namespace) -> int:
    from atomic_ops.runner.object import (
        build_batch_address_objects_dry_run,
        build_batch_address_objects_payload,
        execute_batch_address_objects,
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
        payload = build_batch_address_objects_payload(
            name_prefix=str(getattr(args, "name_prefix", "") or ""),
            count=int(getattr(args, "count", 0) or 0),
            ip_base=str(getattr(args, "ip_base", "") or ""),
            mask=str(getattr(args, "mask", "32") or "32"),
            object_desc=getattr(args, "object_desc", None),
        )
        chunk_size = int(getattr(args, "chunk_size", 100) or 100)
        if chunk_size < 1 or chunk_size > 500:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Batch chunk size must be within 1..500.",
                {"field": "chunk_size", "value": chunk_size},
            )
        if not ctx.get("execute"):
            result = build_batch_address_objects_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                chunk_size=chunk_size,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_batch_address_objects(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                chunk_size=chunk_size,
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


def _run_object(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner.object import (
        build_address_object_payload,
        build_address_object_update_payload,
        build_object_batch_delete_payload,
        build_object_dry_run,
        execute_object,
        validate_object_payload,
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
        ranges = _parse_json_list(getattr(args, "ranges", None))
        payload: dict[str, Any] | None
        if op_id == "fw_config_object":
            payload = build_address_object_payload(
                object_name=getattr(args, "object_name"),
                ipaddr=getattr(args, "ipaddr"),
                mask=getattr(args, "mask"),
                object_desc=getattr(args, "object_desc"),
                ranges=ranges,
                exclranges=_parse_json_list(getattr(args, "excl_ranges", None)),
                exclnetworks=_parse_json_list(getattr(args, "excl_networks", None)),
            )
        elif op_id == "fw_update_object":
            payload = build_address_object_update_payload(
                object_name=getattr(args, "object_name"),
                ipaddr=getattr(args, "ipaddr"),
                mask=getattr(args, "mask"),
                object_desc=getattr(args, "object_desc"),
                ranges=ranges,
                exclranges=_parse_json_list(getattr(args, "excl_ranges", None)),
                exclnetworks=_parse_json_list(getattr(args, "excl_networks", None)),
            )
        elif op_id == "fw_delete_object":
            payload = {"id": getattr(args, "object_name")}
        elif op_id == "fw_delete_batch_object":
            payload = build_object_batch_delete_payload(entry_ids=_arg_list(args, "object_name"))
            payload = validate_object_payload(payload, op_id=op_id)
        else:
            payload = None

        if not ctx.get("execute"):
            result = build_object_dry_run(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                page=page,
                size=size,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_object(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                page=page,
                size=size,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                # P2 大批量 verify 缺口：--page-size 聚合模式（默认 None 行为不变）
                aggregate_page_size=getattr(args, "page_size", None),
                # P2 delete 未就绪缺口：删除类 op 可选内部重试（默认 0）
                retries=int(getattr(args, "retry", 0) or 0),
                retry_backoff_seconds=float(getattr(args, "retry_backoff", 1.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )
