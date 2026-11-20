"""Local control policy (localpolicy) CLI commands.

Subcommands:
- ``config``   POST /api/v1/localpolicy/ip4policy|ip6policy
- ``update``   PUT  /api/v1/localpolicy/ip4policy|ip6policy (id = policy name)
- ``delete``   DELETE ?id=<policy name>
- ``verify``   GET  ?page=&size=&name=
- ``priority`` POST /api/v1/localpolicy/ip4policypri|ip6policypri
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from atomic_ops.commands import CommandSpec
from atomic_ops.commands.run import (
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
        CommandSpec(name="config", help="Create a local control policy.", description="Create an NGFW IPv4 or IPv6 local control policy.", handler=_run_config, add_args=_add_config_args),
        CommandSpec(name="update", help="Update a local control policy.", description="Update an NGFW local control policy by name (PUT id=name).", handler=_run_update, add_args=_add_update_args),
        CommandSpec(name="delete", help="Delete a local control policy.", description="Delete a local control policy by name.", handler=_run_delete, add_args=_add_delete_args),
        CommandSpec(name="verify", help="Query local control policies.", description="Query NGFW local control policies with pagination and name search.", handler=_run_verify, add_args=_add_verify_args),
        CommandSpec(name="priority", help="Move a local control policy.", description="Move a local control policy to first/last/before/after.", handler=_run_priority, add_args=_add_priority_args),
        CommandSpec(name="update-batch", help="Batch enable/disable local policies.", description="Batch PUT enable/disable through /api/v1/batchv2.", handler=_run_update_batch, add_args=_add_batch_update_args),
        CommandSpec(name="delete-batch", help="Batch delete local policies.", description="Batch DELETE through /api/v1/batchv2.", handler=_run_delete_batch, add_args=_add_batch_delete_args),
        CommandSpec(name="reset-hitcount", help="Reset local-policy hit counts.", description="DELETE local policy hitcount (single/all/default).", handler=_run_reset_hitcount, add_args=_add_reset_hitcount_args),
        CommandSpec(name="default-verify", help="Query default local policies.", description="GET local policy ?id=default (default-in/default-out).", handler=_run_default_verify, add_args=_add_default_verify_args),
        CommandSpec(name="default-config", help="Configure a default local policy.", description="PUT local policy id=default-in/default-out with a full val.", handler=_run_default_config, add_args=_add_default_config_args),
        CommandSpec(name="verify-hitcount", help="Query local-policy hit counts.", description="GET local policy list and read hitcount.", handler=_run_verify_hitcount, add_args=_add_verify_hitcount_args),
        CommandSpec(name="log", help="Query local-policy logs.", description="GET /api/v1/monitor/localpolicylog.", handler=_run_log, add_args=_add_log_args),
        CommandSpec(name="log-export", help="Export local-policy logs.", description="GET /api/v1/export with logtype=localfirewalllog.", handler=_run_log_export, add_args=_add_log_export_args),
        CommandSpec(name="logdb-config", help="Toggle local-policy log storage.", description="PUT /api/v1/logsetting/logger localacllog.storage.", handler=_run_logdb_config, add_args=_add_logdb_config_args),
        CommandSpec(name="logdb-verify", help="Query local-policy log storage.", description="GET /api/v1/logsetting/logger localacllog.storage.", handler=_run_logdb_verify, add_args=_add_logdb_verify_args),
    )


def _add_policy_type(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--policy-type", choices=("ipv4", "ipv6"), default="ipv4",
                        help="Address family; selects ip4policy or ip6policy path.")


def _add_bool(parser: argparse.ArgumentParser, name: str, dest: str, help_text: str) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument(f"--{name}", dest=dest, action="store_true", default=None, help=help_text)
    group.add_argument(f"--no-{name}" if not name.startswith("no-") else name.replace("no-", ""),
                       dest=dest, action="store_false", help=f"Disable {help_text.lower()}")


def _add_val_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--name", help="Policy name (required for config).")
    parser.add_argument("--desc", default=None, help="Policy description.")
    parser.add_argument("--szone", default=None, help="Source security zone name (default any).")
    parser.add_argument("--dzone", default=None, help="Destination security zone name (default any).")
    parser.add_argument("--sintf", default=None, help='Source interface JSON array, e.g. ["any"] or ["GE0_1"].')
    parser.add_argument("--dintf", default=None, help='Destination interface JSON array.')
    parser.add_argument("--saddr", default=None, help='Source address JSON array of {name,is_group}.')
    parser.add_argument("--daddr", default=None, help='Destination address JSON array of {name,is_group}.')
    parser.add_argument("--service", default=None, help='Service JSON array of {name,is_group}.')
    parser.add_argument("--action", type=int, choices=(0, 1), default=None, help="0=deny, 1=permit.")
    _add_bool(parser, "enable", "enable", "Policy enable state (default enabled).")
    _add_bool(parser, "log-enable", "log_enable", "Policy log switch (default disabled).")
    parser.add_argument("--val-json", default=None,
                        help="Complete val object (JSON) for restore/replay; bypasses structured merge.")


def _add_config_args(parser: argparse.ArgumentParser) -> None:
    _add_val_args(parser)
    parser.set_defaults(_require_name=True)


def _add_update_args(parser: argparse.ArgumentParser) -> None:
    _add_val_args(parser)
    parser.add_argument("--id", required=True, help="Policy name (PUT id=name).")


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--id", required=True, help="Policy name to delete.")


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--page", type=int, default=1, help="Page number.")
    parser.add_argument("--size", type=int, default=10, help="Page size.")
    parser.add_argument("--name", default="", help="Policy-name search filter.")


def _add_batch_filter_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--page", type=int, default=1, help="List page to select from.")
    parser.add_argument("--size", type=int, default=200, help="List page size to select from.")
    parser.add_argument("--name", default="", help="Policy-name filter (substring accepted by device).")


def _add_batch_update_args(parser: argparse.ArgumentParser) -> None:
    _add_batch_filter_args(parser)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--enable", dest="enabled", action="store_true", default=None,
                       help="Enable selected policies (default).")
    group.add_argument("--disable", dest="enabled", action="store_false",
                       help="Disable selected policies.")


def _add_batch_delete_args(parser: argparse.ArgumentParser) -> None:
    _add_batch_filter_args(parser)


def _add_reset_hitcount_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--id", default="", help="Policy name whose hitcount is cleared.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--all", action="store_true", help="Clear all custom-policy hitcounts.")
    group.add_argument("--default", action="store_true", help="Clear default-policy hitcounts (id=0).")


def _add_default_verify_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)


def _add_default_config_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--direction", required=True, choices=("in", "out"),
                        help="Default direction: in -> default-in, out -> default-out.")
    parser.add_argument("--action", type=int, choices=(0, 1), default=None,
                        help="0=deny, 1=permit; omit to keep current.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--log-enable", dest="log_enable", action="store_true", default=None,
                       help="Enable default-policy logging.")
    group.add_argument("--no-log-enable", dest="log_enable", action="store_false",
                       help="Disable default-policy logging.")


def _add_verify_hitcount_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--page", type=int, default=1, help="Page number.")
    parser.add_argument("--size", type=int, default=40, help="Page size.")
    parser.add_argument("--name", default="", help="Policy-name filter.")
    parser.add_argument("--default", action="store_true", help="Read default-in/default-out hitcounts.")


def _add_log_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--page", type=int, default=1, help="Page number.")
    parser.add_argument("--size", type=int, default=20, help="Page size.")
    parser.add_argument("--timetype", default="1h", help="Time window (1h/24h/...).")
    parser.add_argument("--policy", default="", help="Policy-name filter.")
    parser.add_argument("--direction", choices=("in", "out"), default=None,
                        help="Client-side direction filter (sintf/dintf '-').")


def _add_log_export_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--output-path", default="", help="Caller-side target path (informational).")
    parser.add_argument("--timetype", default="1h", help="Time window.")
    parser.add_argument("--type", default="csv", help="Export format (csv).")
    parser.add_argument("--logtype", default="localfirewalllog", help="Device log type (localfirewalllog).")


def _add_logdb_config_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--enable", dest="enabled", action="store_true", default=None,
                       help="Enable local-policy log storage.")
    group.add_argument("--disable", dest="enabled", action="store_false",
                       help="Disable local-policy log storage.")


def _add_logdb_verify_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)


def _add_priority_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--s-name", required=True, help="Policy name to move.")
    parser.add_argument("--mode", required=True, choices=("first", "last", "before", "after"),
                        help="Move mode; before/after require --t-name.")
    parser.add_argument("--d-name", "--t-name", dest="d_name", default=None,
                        help="Target policy name for before/after (device field d_name).")


def _json_array(raw: Any, field: str) -> list[Any] | None:
    if raw is None:
        return None
    try:
        value = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{field} must be a JSON array.",
            {"field": field, "reason": str(exc)},
        ) from exc
    if not isinstance(value, list):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"{field} must be a JSON array.",
            {"field": field, "type": type(value).__name__},
        )
    return value


def _load_val_json(raw: Any) -> dict[str, Any] | None:
    if not raw:
        return None
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "--val-json is not valid JSON.",
            {"field": "val_json", "reason": exc.msg},
        ) from exc
    if not isinstance(value, dict) or not value:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "--val-json must be a non-empty JSON object.",
            {"field": "val_json"},
        )
    return value


def _overrides(args: argparse.Namespace) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for attr, key in (
        ("enable", "enable"), ("log_enable", "log_enable"), ("action", "action"),
        ("desc", "desc"), ("szone", "szone"), ("dzone", "dzone"),
    ):
        value = getattr(args, attr, None)
        if value is not None:
            out[key] = value
    for attr, key in (("sintf", "sintf"), ("dintf", "dintf"), ("saddr", "saddr"),
                      ("daddr", "daddr"), ("service", "service")):
        parsed = _json_array(getattr(args, attr, None), attr)
        if parsed is not None:
            out[key] = parsed
    return out


def _run_config(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_config_local_policy")


def _run_update(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_update_local_policy")


def _run_delete(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_delete_local_policy")


def _run_verify(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_verify_local_policy")


def _run_priority(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_update_local_policy_priority")


def _run_update_batch(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_update_batch_local_policy")


def _run_delete_batch(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_delete_batch_local_policy")


def _run_reset_hitcount(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_reset_local_policy_hitcount")


def _run_default_verify(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_verify_local_policy_default")


def _run_default_config(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_config_local_policy_default")


def _run_verify_hitcount(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_verify_local_policy_hitcount")


def _run_log(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_capture_local_policy_log")


def _run_log_export(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_export_local_policy_log")


def _run_logdb_config(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_config_local_policy_logdb")


def _run_logdb_verify(args: argparse.Namespace) -> int:
    return _run_local_policy(args, "fw_verify_local_policy_logdb")


def _run_local_policy(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner.local_policy import (
        build_local_policy_config_payload,
        build_local_policy_delete_payload,
        build_local_policy_dry_run,
        build_local_policy_priority_payload,
        execute_local_policy,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."}, output_format)

        session_file = resolve_session_file(ctx.get("session_file"))
        policy_type = getattr(args, "policy_type", "ipv4")
        page = int(getattr(args, "page", 1))
        size = int(getattr(args, "size", 10))
        name = getattr(args, "name", "") or ""
        overrides: dict[str, Any] = {}
        payload: dict[str, Any] | None = None

        if op_id == "fw_config_local_policy":
            name = getattr(args, "name", "") or ""
            full_val = _load_val_json(getattr(args, "val_json", None))
            if full_val is not None:
                payload = {"val": full_val}
            else:
                _require_arg(args, "name")
                payload = build_local_policy_config_payload(
                    policy_type=policy_type,
                    name=name,
                    enable=getattr(args, "enable", None),
                    desc=getattr(args, "desc", None),
                    szone=getattr(args, "szone", None),
                    sintf=_json_array(getattr(args, "sintf", None), "sintf"),
                    saddr=_json_array(getattr(args, "saddr", None), "saddr"),
                    dzone=getattr(args, "dzone", None),
                    dintf=_json_array(getattr(args, "dintf", None), "dintf"),
                    daddr=_json_array(getattr(args, "daddr", None), "daddr"),
                    service=_json_array(getattr(args, "service", None), "service"),
                    action=getattr(args, "action", None),
                    log_enable=getattr(args, "log_enable", None),
                )
        elif op_id == "fw_update_local_policy":
            name = _single_arg(args, "id")
            _require_arg(args, "id")
            full_val = _load_val_json(getattr(args, "val_json", None))
            if full_val is not None:
                payload = {"id": name, "val": full_val}
            else:
                overrides = _overrides(args)
        elif op_id == "fw_delete_local_policy":
            name = _single_arg(args, "id")
            _require_arg(args, "id")
            payload = build_local_policy_delete_payload(name=name)
        elif op_id == "fw_update_local_policy_priority":
            payload = build_local_policy_priority_payload(
                s_name=getattr(args, "s_name"),
                mode=getattr(args, "mode"),
                d_name=getattr(args, "d_name", None),
            )
        elif op_id in ("fw_update_batch_local_policy", "fw_delete_batch_local_policy"):
            name = getattr(args, "name", "") or ""
            if op_id == "fw_update_batch_local_policy":
                overrides = {"enable": bool(getattr(args, "enabled", True))}
        elif op_id == "fw_reset_local_policy_hitcount":
            name = getattr(args, "id", "") or ""
            overrides = {"all": bool(getattr(args, "all", False)),
                         "default": bool(getattr(args, "default", False))}
        elif op_id == "fw_config_local_policy_default":
            overrides = {"direction": getattr(args, "direction"),
                         "action": getattr(args, "action", None),
                         "log_enable": getattr(args, "log_enable", None)}
        elif op_id == "fw_verify_local_policy_hitcount":
            name = getattr(args, "name", "") or ""
            overrides = {"default": bool(getattr(args, "default", False))}
        elif op_id == "fw_capture_local_policy_log":
            name = getattr(args, "policy", "") or ""
            overrides = {"timetype": getattr(args, "timetype", "1h"),
                         "direction": getattr(args, "direction", None)}
        elif op_id == "fw_export_local_policy_log":
            overrides = {"timetype": getattr(args, "timetype", "1h"),
                         "type": getattr(args, "type", "csv"),
                         "logtype": getattr(args, "logtype", "localfirewalllog"),
                         "output_path": getattr(args, "output_path", "")}
        elif op_id == "fw_config_local_policy_logdb":
            overrides = {"enabled": bool(getattr(args, "enabled", True))}
        # verify/default-verify/logdb-verify: no payload

        if not ctx.get("execute"):
            result = build_local_policy_dry_run(
                op_id=op_id,
                base_url=ctx["base_url"],
                policy_type=policy_type,
                payload=payload,
                name=name if op_id != "fw_verify_local_policy" else getattr(args, "name", ""),
                overrides=overrides,
                page=page,
                size=size,
            )
        else:
            result = execute_local_policy(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                policy_type=policy_type,
                payload=payload,
                name=name if op_id != "fw_verify_local_policy" else getattr(args, "name", ""),
                overrides=overrides,
                page=page,
                size=size,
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
