"""Interface collaboration-group runner commands (/api/v1/collaboration_group)."""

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
    return (
        CommandGroup(
            name="collab-group",
            help="Interface collaboration-group operations.",
            description="Interface collaboration-group create, update, delete, and verify operations (/api/v1/collaboration_group).",
            children=(
                CommandSpec(name="config", help="Create a collaboration group.", description="Create an NGFW interface collaboration group through POST /api/v1/collaboration_group.", handler=_run_config, add_args=_add_config_args),
                CommandSpec(name="update", help="Update a collaboration group.", description="Update an NGFW interface collaboration group through PUT /api/v1/collaboration_group (numeric id from verify).", handler=_run_update, add_args=_add_update_args),
                CommandSpec(name="delete", help="Delete a collaboration group.", description="Delete an NGFW interface collaboration group through DELETE /api/v1/collaboration_group?id=<id>.", handler=_run_delete, add_args=_add_delete_args),
                CommandSpec(name="verify", help="Query collaboration groups.", description="Query NGFW interface collaboration groups with client-side name/id filters.", handler=_run_verify, add_args=_add_verify_args),
            ),
        ),
    )


def _add_common_args(parser: argparse.ArgumentParser, *, include_name: bool = True) -> None:
    if include_name:
        parser.add_argument("--name", action="append", help="Collaboration-group name (1-31 chars).")
    parser.add_argument("--desc", action="append", help="Collaboration-group description (0-127 chars). Defaults to an empty string.")
    parser.add_argument("--intf", action="append", help="Member interface name. Repeat 2 to 8 times.")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_config_args(parser: argparse.ArgumentParser) -> None:
    _add_common_args(parser)


def _add_update_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", action="append", help="Numeric collaboration-group id (resolved by verify).")
    _add_common_args(parser)


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", action="append", help="Numeric collaboration-group id to delete.")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name", action="append", help="Client-side exact-match filter on the group name.")
    parser.add_argument("--id", action="append", help="Client-side exact-match filter on the numeric group id.")


def _run_config(args: argparse.Namespace) -> int:
    return _run_collab_group(args, "fw_config_collaboration_group")


def _run_update(args: argparse.Namespace) -> int:
    return _run_collab_group(args, "fw_update_collaboration_group")


def _run_delete(args: argparse.Namespace) -> int:
    return _run_collab_group(args, "fw_delete_collaboration_group")


def _run_verify(args: argparse.Namespace) -> int:
    return _run_collab_group(args, "fw_verify_collaboration_group")


def _run_collab_group(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.collab_group import (
        build_collaboration_group_dry_run,
        build_collaboration_group_filters,
        build_collaboration_group_payload,
        build_collaboration_group_update_payload,
        execute_collaboration_group,
        validate_collaboration_group_payload,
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
        filters: dict[str, str] | None = None

        if op_id == "fw_verify_collaboration_group":
            if raw_payload is not None:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "Collaboration-group verify is a GET operation and accepts no request payload.",
                    {"op_id": op_id},
                )
            filters = build_collaboration_group_filters(
                name=_single_arg(args, "name"),
                entry_id=_single_arg(args, "id"),
            ) or None
        elif op_id == "fw_delete_collaboration_group":
            if raw_payload is not None:
                payload = validate_collaboration_group_payload(raw_payload, op_id=op_id)
            else:
                _require_arg(args, "id")
                payload = validate_collaboration_group_payload(
                    {"id": _single_arg(args, "id")},
                    op_id=op_id,
                )
        elif op_id == "fw_update_collaboration_group":
            if raw_payload is not None:
                payload = validate_collaboration_group_payload(raw_payload, op_id=op_id)
            else:
                _require_arg(args, "id")
                _require_arg(args, "name")
                _require_arg(args, "intf")
                payload = build_collaboration_group_update_payload(
                    entry_id=_single_arg(args, "id") or "",
                    name=_single_arg(args, "name") or "",
                    desc=_single_arg(args, "desc") or "",
                    intfs=_arg_list(args, "intf"),
                )
                payload = validate_collaboration_group_payload(payload, op_id=op_id)
        else:
            if raw_payload is not None:
                payload = validate_collaboration_group_payload(raw_payload, op_id=op_id)
            else:
                _require_arg(args, "name")
                _require_arg(args, "intf")
                payload = build_collaboration_group_payload(
                    name=_single_arg(args, "name") or "",
                    desc=_single_arg(args, "desc") or "",
                    intfs=_arg_list(args, "intf"),
                )
                payload = validate_collaboration_group_payload(payload, op_id=op_id)

        if not ctx.get("execute"):
            result = build_collaboration_group_dry_run(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                filters=filters,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_collaboration_group(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                filters=filters,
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
