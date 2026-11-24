"""Log-setting (logger storage switch) commands."""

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
            name="log-setting",
            help="Log filter/storage settings.",
            description="Read-modify-write NGFW log module settings via /api/v1/logsetting/logger.",
            children=(
                CommandSpec(
                    name="set-storage",
                    help="Enable/disable database storage for one log module.",
                    description="Set the storage flag of a named logger (read-modify-write).",
                    handler=_run_set_storage,
                    add_args=_add_set_storage_args,
                ),
            ),
        ),
    )


def _add_set_storage_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--logger", required=True,
                        help="Logger name, e.g. vpppolicypluginlog (ACL control-policy log).")
    parser.add_argument("--enabled", required=True, type=_str2bool,
                        help="true/false: whether this log module is stored in the database.")


def _run_set_storage(args: argparse.Namespace) -> int:
    from atomic_ops.runner.log_setting import build_log_storage_dry_run, execute_log_storage

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED",
                           "message": "Device TLS verification is disabled."}, output_format)
        session_file = resolve_session_file(ctx.get("session_file"))
        kwargs = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
            logger=args.logger,
            enabled=bool(args.enabled),
            verify_tls=bool(ctx.get("verify_tls")),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        result = build_log_storage_dry_run(**kwargs) if not ctx.get("execute") else execute_log_storage(**kwargs)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details,
                     retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )
