"""IPv4 policy export/import commands."""

from __future__ import annotations

import argparse

from atomic_ops.commands import CommandGroup, CommandSpec
from atomic_ops.commands.run import _to_run_envelope, _write_output, resolve_run_context
from atomic_ops.errors import CliError, write_error, write_warning
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.session import resolve_session_file


def _str2bool(raw: str) -> bool:
    value = str(raw).strip().lower()
    if value in ("true", "1", "yes", "on"):
        return True
    if value in ("false", "0", "no", "off"):
        return False
    raise argparse.ArgumentTypeError("expected true/false")


def build_subtree() -> tuple[CommandGroup, ...]:
    return (
        CommandGroup(
            name="policy-transfer",
            help="IPv4 policy export/import.",
            description="Export/import IPv4 control policies as xlsx.",
            children=(
                CommandSpec(name="export", help="Export IPv4 control policies to an xlsx file.",
                            description="GET /api/v1/dataexport + /downloadfile.",
                            handler=_run_export, add_args=_add_export_args),
                CommandSpec(name="import", help="Import IPv4 control policies from an xlsx file.",
                            description="POST /api/v1/upload + /dataimport, then poll /dataimport/status.",
                            handler=_run_import, add_args=_add_import_args),
                CommandSpec(name="error-file", help="Download the last failed import error file.",
                            description="POST /api/v1/ip4policy/uploadpolicy + /downloadfile, then parse error rows.",
                            handler=_run_error_file, add_args=_add_error_file_args),
                CommandSpec(name="import-async", help="Start an IPv4 policy import without waiting.",
                            description="POST /api/v1/upload + /dataimport, return immediately; poll with import-status.",
                            handler=_run_import_async, add_args=_add_import_args),
                CommandSpec(name="import-status", help="Read the current IPv4 policy import status.",
                            description="GET /api/v1/dataimport/status once (caller polls with retry).",
                            handler=_run_import_status, add_args=_add_import_status_args),
            ),
        ),
    )


def _add_export_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--output", required=True, help="Local path for the exported xlsx.")
    parser.add_argument("--module", default="ip4policy", help="Export module; defaults to ip4policy.")


def _add_import_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--file", required=True, dest="file_path", help="Local xlsx file to import.")
    parser.add_argument("--module", default="ip4policy", help="Import module; defaults to ip4policy.")
    parser.add_argument("--skip-dup", type=_str2bool, default=False,
                        help="true/false: skip duplicate policy names instead of failing.")


def _add_error_file_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--output", required=True, help="Local path for the downloaded error xlsx.")
    parser.add_argument("--module", default="ip4policy", help="Import module; defaults to ip4policy.")


def _add_import_status_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--module", default="ip4policy", help="Import module; defaults to ip4policy.")


def _run_export(args: argparse.Namespace) -> int:
    from atomic_ops.runner.policy_transfer import execute_export_ip4policy
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED",
                           "message": "Device TLS verification is disabled."}, output_format)
        if not ctx.get("execute"):
            result = {"op_id": "fw_export_ip4policy", "status": "dry_run",
                      "execute_required": True,
                      "request": {"method": "GET", "path": "/api/v1/dataexport",
                                  "type": args.module, "output": args.output}}
        else:
            result = execute_export_ip4policy(
                base_url=ctx["base_url"], session_file=resolve_session_file(ctx.get("session_file")),
                auth_header=ctx.get("auth_header", "Authorization"), module=args.module,
                output_path=args.output, verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)))
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(CliError(exc.error_code, exc.message, exc.details,
                                    retryable=exc.retryable, suggestion=exc.suggestion), output_format)


def _run_import(args: argparse.Namespace) -> int:
    from atomic_ops.runner.policy_transfer import execute_import_ip4policy
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED",
                           "message": "Device TLS verification is disabled."}, output_format)
        if not ctx.get("execute"):
            result = {"op_id": "fw_import_ip4policy", "status": "dry_run",
                      "execute_required": True,
                      "request": {"method": "POST", "path": "/api/v1/dataimport",
                                  "file": args.file_path, "module": args.module,
                                  "skip_dup": bool(args.skip_dup)}}
        else:
            result = execute_import_ip4policy(
                base_url=ctx["base_url"], session_file=resolve_session_file(ctx.get("session_file")),
                auth_header=ctx.get("auth_header", "Authorization"), module=args.module,
                file_path=args.file_path, skip_dup=bool(args.skip_dup),
                verify_tls=bool(ctx.get("verify_tls")), timeout=float(ctx.get("timeout", 10.0)))
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(CliError(exc.error_code, exc.message, exc.details,
                                    retryable=exc.retryable, suggestion=exc.suggestion), output_format)


def _run_error_file(args: argparse.Namespace) -> int:
    from atomic_ops.runner.policy_transfer import execute_download_import_error_file
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED",
                           "message": "Device TLS verification is disabled."}, output_format)
        if not ctx.get("execute"):
            result = {"op_id": "fw_download_import_error_file", "status": "dry_run",
                      "execute_required": True,
                      "request": {"method": "POST", "path": "/api/v1/ip4policy/uploadpolicy",
                                  "uploadType": args.module, "output": args.output}}
        else:
            result = execute_download_import_error_file(
                base_url=ctx["base_url"], session_file=resolve_session_file(ctx.get("session_file")),
                auth_header=ctx.get("auth_header", "Authorization"), module=args.module,
                output_path=args.output, verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)))
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(CliError(exc.error_code, exc.message, exc.details,
                                    retryable=exc.retryable, suggestion=exc.suggestion), output_format)


def _run_import_async(args: argparse.Namespace) -> int:
    from atomic_ops.runner.policy_transfer import execute_import_ip4policy
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED",
                           "message": "Device TLS verification is disabled."}, output_format)
        if not ctx.get("execute"):
            result = {"op_id": "fw_import_ip4policy_async", "status": "dry_run",
                      "execute_required": True,
                      "request": {"method": "POST", "path": "/api/v1/dataimport",
                                  "file": args.file_path, "module": args.module,
                                  "skip_dup": bool(args.skip_dup), "wait": False}}
        else:
            result = execute_import_ip4policy(
                base_url=ctx["base_url"], session_file=resolve_session_file(ctx.get("session_file")),
                auth_header=ctx.get("auth_header", "Authorization"), module=args.module,
                file_path=args.file_path, skip_dup=bool(args.skip_dup),
                verify_tls=bool(ctx.get("verify_tls")), timeout=float(ctx.get("timeout", 10.0)),
                wait=False)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(CliError(exc.error_code, exc.message, exc.details,
                                    retryable=exc.retryable, suggestion=exc.suggestion), output_format)


def _run_import_status(args: argparse.Namespace) -> int:
    from atomic_ops.runner.policy_transfer import execute_verify_import_status
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED",
                           "message": "Device TLS verification is disabled."}, output_format)
        if not ctx.get("execute"):
            result = {"op_id": "fw_verify_import_status", "status": "dry_run",
                      "execute_required": True,
                      "request": {"method": "GET", "path": "/api/v1/dataimport/status",
                                  "module": args.module}}
        else:
            result = execute_verify_import_status(
                base_url=ctx["base_url"], session_file=resolve_session_file(ctx.get("session_file")),
                auth_header=ctx.get("auth_header", "Authorization"), module=args.module,
                verify_tls=bool(ctx.get("verify_tls")), timeout=float(ctx.get("timeout", 10.0)))
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(CliError(exc.error_code, exc.message, exc.details,
                                    retryable=exc.retryable, suggestion=exc.suggestion), output_format)
