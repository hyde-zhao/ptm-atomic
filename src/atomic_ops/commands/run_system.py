"""System time runner commands (GET + PUT /api/v1/systime)."""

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


def build_subtree() -> tuple[CommandGroup, ...]:
    return (
        CommandGroup(
            name="system",
            help="System management operations.",
            description="System management queries and settings such as system time.",
            children=(
                CommandSpec(
                    name="time-verify",
                    help="Read the NGFW system time and optionally assert date/time.",
                    description=(
                        "Read GET /api/v1/systime?id=systime and return vals[0] "
                        "name/enable/date/time/ntp. Optional --expected-date and "
                        "--expected-time produce exact-match flags. Read-only: this "
                        "operation never changes the device clock."
                    ),
                    handler=_run_time_verify,
                    add_args=_add_time_verify_args,
                ),
                CommandSpec(
                    name="config-debug",
                    help="Enable or disable NGFW debug logging (PUT /api/v1/debugconf).",
                    description=(
                        "PUT /api/v1/debugconf {\"id\":\"0\",\"val\":{\"state\":<bool>,\"lifeCycle\":<s>}}. "
                        "Debug log is required to expose /trace/log/charon.log (IKE retransmissions). "
                        "--state false forces lifeCycle=0. Restore state=false after the test."
                    ),
                    handler=_run_config_debug,
                    add_args=_add_config_debug_args,
                ),
                CommandSpec(
                    name="debug-verify",
                    help="Read NGFW debug logging state (GET /api/v1/debugconf).",
                    description="Read GET /api/v1/debugconf and return state/lifeCycle/startAt.",
                    handler=_run_debug_verify,
                    add_args=_add_debug_verify_args,
                ),
                CommandSpec(
                    name="time-set",
                    help="Set the NGFW system time (PUT /api/v1/systime).",
                    description=(
                        "PUT /api/v1/systime to set a manual device clock "
                        "(--date YYYY-MM-DD plus --time HH:MM:SS), or resolve the target "
                        "from the runner-side UTC+8 clock with --offset-seconds "
                        "(--offset-seconds 0 restores Beijing time). This changes a global "
                        "device setting: restore the clock after the test."
                    ),
                    handler=_run_time_set,
                    add_args=_add_time_set_args,
                ),
                CommandSpec(
                    name="first-check-set",
                    help="Set TCP first-packet check (sessionconf.first_pkg_check.tcp).",
                    description=(
                        "Read GET /api/v1/system/setting/sessionconf, merge "
                        "first_pkg_check.tcp=<enable-int>, then PUT the whole val back so the "
                        "timeouts/session_log settings are preserved. true = only SYN packets "
                        "may create a TCP session (non-SYN first packets are dropped); false = "
                        "non-SYN first packets are accepted. Restore the previous value after "
                        "the test (the op returns previous_tcp_first_check_int for step refs)."
                    ),
                    handler=_run_first_check_set,
                    add_args=_add_first_check_set_args,
                ),
                CommandSpec(
                    name="first-check-verify",
                    help="Read TCP first-packet check state (GET sessionconf).",
                    description="Read GET /api/v1/system/setting/sessionconf and return first_pkg_check.tcp.",
                    handler=_run_first_check_verify,
                    add_args=_add_first_check_verify_args,
                ),
            ),
        ),
    )


def _add_time_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--expected-date",
        help="Optional expected date in YYYY-MM-DD form for an exact-match assertion.",
    )
    parser.add_argument(
        "--expected-time",
        help="Optional expected time in HH:MM:SS form for an exact-match assertion.",
    )


def _add_time_set_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--date",
        help="Target date in YYYY-MM-DD form (manual mode; requires --time).",
    )
    parser.add_argument(
        "--time",
        help="Target time in HH:MM:SS form (manual mode; requires --date).",
    )
    parser.add_argument(
        "--offset-seconds",
        type=int,
        help=(
            "Resolve date/time from the runner-side UTC+8 (Beijing) clock plus this "
            "offset; 0 restores the current Beijing time. Mutually exclusive with "
            "--date/--time."
        ),
    )
    parser.add_argument(
        "--enable-ntp",
        dest="enable_ntp",
        action="store_true",
        default=False,
        help="Enable NTP automatic time sync (mutually exclusive with --disable-ntp).",
    )
    parser.add_argument(
        "--disable-ntp",
        dest="enable_ntp",
        action="store_false",
        help="Use manual date/time instead of NTP (default).",
    )
    parser.add_argument(
        "--ntp-main-server",
        default="0.centos.pool.ntp.org",
        help="NTP main server stored with the setting (captured default: 0.centos.pool.ntp.org).",
    )
    parser.add_argument(
        "--ntp-interval",
        type=int,
        default=10,
        help="NTP sync interval stored with the setting (captured default: 10).",
    )


def _run_time_set(args: argparse.Namespace) -> int:
    from atomic_ops.runner.system_time import (
        build_system_time_set_dry_run,
        build_system_time_set_payload,
        execute_system_time_set,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."}, output_format)

        session_file = resolve_session_file(ctx.get("session_file"))
        payload, intent = build_system_time_set_payload(
            date=getattr(args, "date", None),
            time=getattr(args, "time", None),
            offset_seconds=getattr(args, "offset_seconds", None),
            enable_ntp=bool(getattr(args, "enable_ntp", False)),
            ntp_main_server=getattr(args, "ntp_main_server", "0.centos.pool.ntp.org") or "",
            ntp_interval=getattr(args, "ntp_interval", 10),
        )
        if not ctx.get("execute"):
            result = build_system_time_set_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_system_time_set(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        result["requested"] = intent
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_time_verify(args: argparse.Namespace) -> int:
    from atomic_ops.runner.system_time import build_system_time_dry_run, execute_system_time

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."}, output_format)

        session_file = resolve_session_file(ctx.get("session_file"))
        expected_date = getattr(args, "expected_date", None)
        expected_time = getattr(args, "expected_time", None)
        if not ctx.get("execute"):
            result = build_system_time_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                expected_date=expected_date,
                expected_time=expected_time,
            )
        else:
            result = execute_system_time(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                expected_date=expected_date,
                expected_time=expected_time,
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_config_debug_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--state", type=lambda v: str(v).lower(), choices=("true", "false"), default="true", help="true = enable debug log, false = disable (case-insensitive).")
    parser.add_argument("--life-cycle", type=int, default=5, help="Auto-disable MINUTES (device accepts 1-60; forced 0 when --state false).")


def _add_debug_verify_args(parser: argparse.ArgumentParser) -> None:
    return None


def _run_config_debug(args: argparse.Namespace) -> int:
    from atomic_ops.runner.debug_conf import build_debug_conf_dry_run, execute_debug_conf

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."}, output_format)
        session_file = resolve_session_file(ctx.get("session_file"))
        state = str(getattr(args, "state", "true")).lower() == "true"
        life_cycle = int(getattr(args, "life_cycle", 5)) if state else 0
        if not ctx.get("execute"):
            result = build_debug_conf_dry_run(
                base_url=ctx["base_url"], session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                state=state, life_cycle=life_cycle,
            )
        else:
            result = execute_debug_conf(
                base_url=ctx["base_url"], session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                state=state, life_cycle=life_cycle,
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_debug_verify(args: argparse.Namespace) -> int:
    from atomic_ops.runner.debug_conf import build_debug_conf_verify_dry_run, execute_debug_conf_verify

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        if not ctx.get("execute"):
            result = build_debug_conf_verify_dry_run(
                base_url=ctx["base_url"], session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_debug_conf_verify(
                base_url=ctx["base_url"], session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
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


def _add_first_check_set_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--enable-int", type=int, choices=(0, 1), required=True,
        help="1 = 仅 SYN 可建 TCP 会话（非 SYN 首包丢弃），0 = 非 SYN 首包也放行。",
    )


def _add_first_check_verify_args(parser: argparse.ArgumentParser) -> None:
    return None


def _run_first_check_set(args: argparse.Namespace) -> int:
    from atomic_ops.runner.session_conf import (
        execute_first_check_set,
        execute_first_check_verify,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."}, output_format)
        session_file = resolve_session_file(ctx.get("session_file"))
        common = dict(
            base_url=ctx["base_url"], session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
            verify_tls=bool(ctx.get("verify_tls")),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = execute_first_check_verify(**common)
            result.update({
                "status": "dry_run",
                "execute_required": True,
                "op_id": "fw_config_tcp_first_check",
                "requested_enable_int": int(args.enable_int),
                "session_file": str(session_file),
            })
        else:
            result = execute_first_check_set(enable_int=int(args.enable_int), **common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_first_check_verify(args: argparse.Namespace) -> int:
    from atomic_ops.runner.session_conf import execute_first_check_verify

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."}, output_format)
        session_file = resolve_session_file(ctx.get("session_file"))
        result = execute_first_check_verify(
            base_url=ctx["base_url"], session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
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
