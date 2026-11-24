"""Policy-analysis runner commands (2026-11-10)."""

from __future__ import annotations

import argparse
from typing import Any

from atomic_ops.commands import CommandGroup, CommandSpec
from atomic_ops.commands.run import _to_run_envelope, _write_output, resolve_run_context
from atomic_ops.errors import CliError, write_error, write_warning
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.session import resolve_session_file

MODULES = ("ip4policy", "ip6policy", "ip4policyroute", "ip6policyroute",
           "ip4ahqos", "ip6ahqos", "ip4snat", "ip6snat", "ip4lvuser", "ip6lvuser")
CATEGORIES = ("conflict", "merge", "redundancy", "hide", "expiration", "disable", "missed", "ignore")


def build_subtree() -> tuple[CommandGroup, ...]:
    return (
        CommandGroup(
            name="policy-analysis",
            help="Policy analysis operations.",
            description="Trigger policy analysis and query/ignore analysis results.",
            children=(
                CommandSpec(name="run", help="Trigger a manual policy-analysis run.",
                            description="PUT /api/v1/policy_analysis/manual for one module.",
                            handler=_run_trigger, add_args=_add_run_args),
                CommandSpec(name="result", help="Verify policy-analysis summary counts.",
                            description="GET /api/v1/policy_analysis/result?module_name=<module>.",
                            handler=_run_result, add_args=_add_result_args),
                CommandSpec(name="list", help="Query policy-analysis category details.",
                            description="GET /api/v1/policy_analysis/filter?module_name=&filter=&page=&size=.",
                            handler=_run_list, add_args=_add_list_args),
                CommandSpec(name="ignore-add", help="Add policies to the analysis ignore list.",
                            description="POST /api/v1/policy_analysis/filter with group ids.",
                            handler=_run_ignore_add, add_args=_add_ignore_args),
                CommandSpec(name="ignore-delete", help="Remove policies from the analysis ignore list.",
                            description="DELETE /api/v1/policy_analysis/filter with group ids.",
                            handler=_run_ignore_delete, add_args=_add_ignore_args),
                CommandSpec(name="config", help="Configure automatic policy analysis.",
                            description="PUT /api/v1/policy_analysis/autoconfig with a full val object.",
                            handler=_run_config, add_args=_add_config_args),
                CommandSpec(name="config-get", help="Query automatic policy analysis config.",
                            description="GET /api/v1/policy_analysis/autoconfig.",
                            handler=_run_config_get),
            ),
        ),
    )


def _add_run_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--module-name", required=True, choices=MODULES,
                        help="Policy-analysis module name (SNAT44 = ip4snat).")


def _add_result_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--module-name", required=True, choices=MODULES)
    for field in ("redundancy", "hide", "merge", "expiration", "ignore", "disable", "missed", "conflict"):
        parser.add_argument(f"--expect-{field}-count", type=int, default=None,
                            help=f"Fail with STATE_MISMATCH unless {field}_count equals this value.")
    parser.add_argument("--expect-sip-fitness", default=None,
                        help="Fail unless sip_fitness equals this comma-separated 4-int list "
                             "(准确,正常,较宽松,极宽松).")
    parser.add_argument("--expect-dip-fitness", default=None,
                        help="Fail unless dip_fitness equals this comma-separated 4-int list "
                             "(准确,正常,较宽松,极宽松).")
    parser.add_argument("--expect-manual-finish-within-seconds", type=int, default=None,
                        help="Fail unless the last manual-analysis finish_time is within this many "
                             "seconds of the device clock.")
    parser.add_argument("--expect-manual-finish-between", default=None,
                        help="Fail unless the manual-analysis finish time-of-day is inside "
                             "HH:MM:SS,HH:MM:SS on the device clock.")
    parser.add_argument("--expect-manual-finish-today", action="store_true",
                        help="Fail unless the manual-analysis finish date equals the device date.")


def _parse_fitness(raw: str, field: str) -> list[int]:
    try:
        values = [int(x.strip()) for x in str(raw).split(",") if x.strip()]
    except ValueError as exc:
        raise RunnerError("RUNNER_VALIDATION_FAILED",
                          f"{field} must be four comma-separated integers.",
                          {"field": field, "value": raw}) from exc
    if len(values) != 4:
        raise RunnerError("RUNNER_VALIDATION_FAILED",
                          f"{field} must contain exactly four buckets.",
                          {"field": field, "value": raw, "parsed": values})
    return values


def _parse_between(raw: str) -> tuple[str, str]:
    parts = [x.strip() for x in str(raw).split(",") if x.strip()]
    if len(parts) != 2:
        raise RunnerError("RUNNER_VALIDATION_FAILED",
                          "expect_manual_finish_between must be HH:MM:SS,HH:MM:SS.",
                          {"value": raw})
    return parts[0], parts[1]


def _add_list_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--module-name", required=True, choices=MODULES)
    parser.add_argument("--filter", required=True, choices=CATEGORIES,
                        help="Analysis category: merge/redundancy/hide/expiration/disable/missed/ignore.")
    parser.add_argument("--page", type=int, default=1)
    parser.add_argument("--size", type=int, default=10)
    parser.add_argument("--expect-count", type=int, default=None,
                        help="Fail unless the returned group count equals this value.")
    parser.add_argument("--expect-policy-ids", default=None,
                        help="Comma-separated policy IDs that must appear in filter_list.")
    parser.add_argument("--expect-excluded-policy-ids", default=None,
                        help="Comma-separated policy IDs that must NOT appear in any group id or filter_list.")


def _add_ignore_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--module-name", required=True, choices=MODULES,
                        help="Analysis module; SNAT44 is ip4snat.")
    parser.add_argument("--ids", required=True,
                        help="Comma-separated analysis group ids (the 'id' returned by list).")


def _add_config_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--val-json", required=True,
                        help="Full autoconfig val JSON: timeObj/enable/limited_cpu/limited_mem/module_list. "
                             "Fields omitted from the object are removed on the device (full replace).")
    parser.add_argument("--config-id", default="autoconfig",
                        help="Top-level request id; defaults to autoconfig.")


def _parse_val_json(raw: str) -> dict[str, Any]:
    import json
    try:
        val = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "autoconfig val-json is not valid JSON.",
                          {"error": str(exc)}) from exc
    if not isinstance(val, dict):
        raise RunnerError("RUNNER_VALIDATION_FAILED", "autoconfig val-json must be a JSON object.",
                          {"val_type": type(val).__name__})
    return val


def _parse_ids(raw: str) -> list[int]:
    try:
        return [int(x.strip()) for x in str(raw).split(",") if x.strip()]
    except ValueError as exc:
        raise RunnerError("RUNNER_VALIDATION_FAILED", "ignore ids must be comma-separated integers.",
                          {"ids": raw}) from exc


def _run_common(args: argparse.Namespace):
    ctx = resolve_run_context(args)
    session_file = resolve_session_file(ctx.get("session_file"))
    auth_header = ctx.get("auth_header", "Authorization")
    verify_tls = bool(ctx.get("verify_tls"))
    timeout = float(ctx.get("timeout", 10.0))
    if not verify_tls:
        write_warning({"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."},
                      ctx.get("output_format", "yaml"))
    return ctx, session_file, auth_header, verify_tls, timeout


def _handle(ctx, session_file, auth_header, verify_tls, timeout, *, op_id, method, path,
            params=None, payload=None, fn=None, **kwargs) -> int:
    from atomic_ops.runner.policy_analysis import build_dry_run
    try:
        if not ctx.get("execute"):
            result = build_dry_run(op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                                   auth_header=auth_header, method=method, path=path,
                                   params=params, payload=payload, verify_tls=verify_tls, timeout=timeout)
        else:
            result = fn(base_url=ctx["base_url"], session_file=session_file, auth_header=auth_header,
                        verify_tls=verify_tls, timeout=timeout, **kwargs)
        _write_output(_to_run_envelope(result), ctx.get("output_format", "yaml"))
        return 0
    except RunnerError as exc:
        return write_error(CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable,
                                    suggestion=exc.suggestion), ctx.get("output_format", "yaml"))


def _run_trigger(args: argparse.Namespace) -> int:
    from atomic_ops.runner.policy_analysis import execute_run
    ctx, sf, ah, vt, to = _run_common(args)
    return _handle(ctx, sf, ah, vt, to, op_id="fw_run_policy_analysis", method="PUT",
                   path="/api/v1/policy_analysis/manual",
                   payload={"id": "manual", "val": {"module_name": args.module_name}},
                   fn=execute_run, module_name=args.module_name)


def _run_result(args: argparse.Namespace) -> int:
    from atomic_ops.runner.policy_analysis import execute_result
    ctx, sf, ah, vt, to = _run_common(args)
    expected = {
        "redundancy_count": args.expect_redundancy_count,
        "hide_count": args.expect_hide_count,
        "merge_count": args.expect_merge_count,
        "expiration_count": args.expect_expiration_count,
        "ignore_count": args.expect_ignore_count,
        "disable_count": args.expect_disable_count,
        "missed_count": args.expect_missed_count,
        "conflict_count": args.expect_conflict_count,
    }
    return _handle(ctx, sf, ah, vt, to, op_id="fw_verify_policy_analysis_result", method="GET",
                   path="/api/v1/policy_analysis/result", params={"module_name": args.module_name},
                   fn=execute_result, module_name=args.module_name, expected=expected,
                   expected_fitness={
                       "sip_fitness": (_parse_fitness(args.expect_sip_fitness, "sip_fitness")
                                       if args.expect_sip_fitness else None),
                       "dip_fitness": (_parse_fitness(args.expect_dip_fitness, "dip_fitness")
                                       if args.expect_dip_fitness else None),
                   },
                   manual_finish_within_seconds=args.expect_manual_finish_within_seconds,
                   manual_finish_between=(_parse_between(args.expect_manual_finish_between)
                                          if args.expect_manual_finish_between else None),
                   manual_finish_today=args.expect_manual_finish_today)


def _run_list(args: argparse.Namespace) -> int:
    from atomic_ops.runner.policy_analysis import execute_filter
    ctx, sf, ah, vt, to = _run_common(args)
    ids = _parse_ids(args.expect_policy_ids) if args.expect_policy_ids else None
    excluded = (_parse_ids(args.expect_excluded_policy_ids)
                if args.expect_excluded_policy_ids else None)
    return _handle(ctx, sf, ah, vt, to, op_id="fw_capture_policy_analysis_filter", method="GET",
                   path="/api/v1/policy_analysis/filter",
                   params={"module_name": args.module_name, "filter": args.filter,
                           "page": args.page, "size": args.size},
                   fn=execute_filter, module_name=args.module_name, category=args.filter,
                   page=args.page, size=args.size, expect_group_count=args.expect_count,
                   expect_policy_ids=ids, expect_excluded_policy_ids=excluded)


def _run_ignore_add(args: argparse.Namespace) -> int:
    from atomic_ops.runner.policy_analysis import execute_ignore
    ctx, sf, ah, vt, to = _run_common(args)
    ids = _parse_ids(args.ids)
    return _handle(ctx, sf, ah, vt, to, op_id="fw_config_policy_analysis_ignore", method="PUT",
                   path="/api/v1/policy_analysis/filter",
                   payload={"id": "<username>", "val": {"name": args.module_name, "id": ids}},
                   fn=execute_ignore, module_name=args.module_name, ids=ids, add=True)


def _run_ignore_delete(args: argparse.Namespace) -> int:
    from atomic_ops.runner.policy_analysis import execute_ignore
    ctx, sf, ah, vt, to = _run_common(args)
    ids = _parse_ids(args.ids)
    return _handle(ctx, sf, ah, vt, to, op_id="fw_delete_policy_analysis_ignore", method="DELETE",
                   path="/api/v1/policy_analysis/filter",
                   params={"name": args.module_name, "id": ids},
                   fn=execute_ignore, module_name=args.module_name, ids=ids, add=False)


def _run_config(args: argparse.Namespace) -> int:
    from atomic_ops.runner.policy_analysis import execute_config
    ctx, sf, ah, vt, to = _run_common(args)
    val = _parse_val_json(args.val_json)
    return _handle(ctx, sf, ah, vt, to, op_id="fw_config_policy_analysis_autoconfig", method="PUT",
                   path="/api/v1/policy_analysis/autoconfig",
                   payload={"id": args.config_id, "val": val},
                   fn=execute_config, val=val, config_id=args.config_id)


def _run_config_get(args: argparse.Namespace) -> int:
    from atomic_ops.runner.policy_analysis import execute_config_get
    ctx, sf, ah, vt, to = _run_common(args)
    return _handle(ctx, sf, ah, vt, to, op_id="fw_verify_policy_analysis_autoconfig", method="GET",
                   path="/api/v1/policy_analysis/autoconfig", fn=execute_config_get)

