"""Blacklist / whitelist / DNS blacklist runner commands."""

from __future__ import annotations

import argparse
import json
from typing import Any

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
            name="blacklist",
            help="Blacklist, whitelist, and DNS blacklist operations.",
            description="Verified NGFW black/white/domain list operations.",
            children=(
                CommandSpec(name="config", help="Create/update/delete a list entry or DNS global switch.",
                            description="POST/PUT/DELETE /api/v1/blacklist, /whitelist, /domainBlackList.",
                            handler=_run_config, add_args=_add_config_args),
                CommandSpec(name="verify", help="Verify current entries or history records.",
                            description="GET /api/v1/blacklist, /whitelist, /domainBlackList, monitor records.",
                            handler=_run_verify, add_args=_add_verify_args),
                CommandSpec(name="hitcount", help="Verify list hitcount.",
                            description="GET list entries and assert hitcount mode.",
                            handler=_run_hitcount, add_args=_add_hitcount_args),
                CommandSpec(name="log", help="Query black/white/DNS hit logs.",
                            description="GET /api/v1/monitor/wblistlog or /domainBlackListLog.",
                            handler=_run_log, add_args=_add_log_args),
                CommandSpec(name="export", help="Export black/white list to CSV.",
                            description="POST /api/v1/downloadfilehandle and download the CSV file.",
                            handler=_run_export, add_args=_add_export_args),
                CommandSpec(name="import", help="Import black/white list from CSV.",
                            description="POST /api/v1/uploadfile + /api/v1/uploadfilehandle.",
                            handler=_run_import, add_args=_add_import_args),
                CommandSpec(name="batch", help="Batch-add IP/MAC/domain blacklist entries.",
                            description="POST /api/v1/batchblist or /api/v1/domainBlackListBatchAPI.",
                            handler=_run_batch, add_args=_add_batch_args),
            ),
        ),
    )


def _add_common_filter_args(parser: argparse.ArgumentParser) -> None:
    # atom 契约必填字段（atoms/fw/fw_*black_white_list*.yaml），CLI 侧只做透传/校验占位。
    parser.add_argument("--config-domain", default="black_white_list")
    parser.add_argument("--list-type", choices=("black", "white", "domain"), default="black")
    parser.add_argument("--family", choices=("ipv4", "ipv6", "mac", "domain", "all"), default="all")
    parser.add_argument("--page", type=int, default=1)
    parser.add_argument("--size", type=int, default=100)
    parser.add_argument("--entry-id")
    parser.add_argument("--entry-name")
    parser.add_argument("--src-addr")
    parser.add_argument("--dst-addr")
    parser.add_argument("--domain-name")
    parser.add_argument("--proto", type=int)
    parser.add_argument("--desc")
    parser.add_argument("--enable", dest="enable", action="store_true", default=None)
    parser.add_argument("--disable", dest="enable", action="store_false")
    parser.add_argument("--vrf-id", type=int)
    parser.add_argument("--record-uuid")
    parser.add_argument("--record-id")
    parser.add_argument("--fetch-all", dest="fetch_all", action="store_true", default=True)
    parser.add_argument("--no-fetch-all", dest="fetch_all", action="store_false")
    parser.add_argument("--fail-on-empty", action="store_true", default=False)
    parser.add_argument("--payload-file")
    parser.add_argument("--payload-json")


def _add_config_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--action",
                        choices=("create", "update", "delete", "enable", "disable", "clear", "global"),
                        default="create")
    _add_common_filter_args(parser)
    parser.add_argument("--name")
    # clear 的白名单批量删除目标（可重复）；缺省时执行层先查询全部名称再删除。
    parser.add_argument("--names", action="append", dest="names")
    parser.add_argument("--s-addr", action="append", dest="s_addrs")
    parser.add_argument("--d-addr", action="append", dest="d_addrs")
    parser.add_argument("--des")
    parser.add_argument("--domain-action", type=int, default=2)
    parser.add_argument("--lifespan", type=int, default=0)
    parser.add_argument("--lifestart")
    parser.add_argument("--is-choose-service", action="store_true")
    parser.add_argument("--s-is-domain", action="store_true")
    parser.add_argument("--d-is-domain", action="store_true")
    parser.add_argument("--s-is-mac", action="store_true")
    parser.add_argument("--d-is-mac", action="store_true")
    parser.add_argument("--onlyproto", action="store_true")
    parser.add_argument("--port", help="JSON object {s_start,s_end,d_start,d_end}.")


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    _add_common_filter_args(parser)
    parser.add_argument("--view", choices=("config", "record", "global"), default="config")
    parser.add_argument("--match-mode", choices=("exact", "contains"), default="exact")
    parser.add_argument("--expected-count", type=int)
    parser.add_argument("--expected-enable", dest="expected_enable", action="store_true", default=None)
    parser.add_argument("--expected-disable", dest="expected_enable", action="store_false")
    parser.add_argument("--expected-fields", help="JSON object of expected field values.")
    parser.add_argument("--expected-entries", help="JSON array of expected entries.")


def _add_hitcount_args(parser: argparse.ArgumentParser) -> None:
    _add_common_filter_args(parser)
    parser.add_argument("--view", choices=("config", "record"), default="config")
    parser.add_argument("--mode", choices=("at_least", "exact", "zero", "delta"), default="at_least")
    parser.add_argument("--min-count", type=int, default=1)
    parser.add_argument("--expected-count", type=int)
    parser.add_argument("--expected-delta", type=int)
    parser.add_argument("--baseline-hitcount", type=int, default=0)
    parser.add_argument("--fail-on-multiple", dest="fail_on_multiple", action="store_true", default=True)
    parser.add_argument("--allow-multiple", dest="fail_on_multiple", action="store_false")


def _add_batch_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--list-type", choices=("black", "white", "domain"), default="black")
    parser.add_argument("--family", choices=("ipv4", "ipv6"), default="ipv4")
    parser.add_argument("--operation", choices=("IPv4", "IPv6"), default="IPv4")
    parser.add_argument("--range", action="append", dest="range")
    parser.add_argument("--ranges", dest="ranges_json", help="JSON array of range strings or objects.")
    parser.add_argument("--name-prefix", dest="name_prefix", default="WL",
                        help="Whitelist entry name prefix for batch create (default WL).")
    parser.add_argument("--des")
    parser.add_argument("--desc")
    parser.add_argument("--domain-action", type=int, default=2)
    parser.add_argument("--lifespan", type=int, default=0)
    parser.add_argument("--payload-file")
    parser.add_argument("--payload-json")


def _params(args: argparse.Namespace) -> dict[str, Any]:
    params: dict[str, Any] = {}
    for key, value in vars(args).items():
        if key in {"output_format", "base_url", "session_file", "timeout", "verify_tls", "execute",
                   "auth_header", "payload_file", "payload_json", "handler", "func", "command", "run_subcommand", "blacklist_subcommand"}:
            continue
        if callable(value):
            continue
        if value is not None:
            params[key] = value
    if getattr(args, "port", None):
        params["port"] = json.loads(args.port)
    if getattr(args, "expected_fields", None):
        params["expected_fields"] = json.loads(args.expected_fields)
    if getattr(args, "expected_entries", None):
        params["expected_entries"] = json.loads(args.expected_entries)
    if getattr(args, "ranges_json", None) and getattr(args, "range", None):
        raise RunnerError("RUNNER_VALIDATION_FAILED", "--range and --ranges cannot be used together.")
    if getattr(args, "ranges_json", None):
        params["ranges"] = json.loads(args.ranges_json)
    elif getattr(args, "range", None):
        params["ranges"] = list(args.range)
    if getattr(args, "action", None) == "global":
        if getattr(args, "enable", None) is None:
            params["enable"] = True
    return params


def _run_config(args: argparse.Namespace) -> int:
    return _run_blacklist(args, "fw_config_black_white_list", "config")


def _run_verify(args: argparse.Namespace) -> int:
    return _run_blacklist(args, "fw_verify_black_white_list", "verify")


def _run_hitcount(args: argparse.Namespace) -> int:
    return _run_blacklist(args, "fw_verify_black_white_list_hitcount", "hitcount")


def _run_batch(args: argparse.Namespace) -> int:
    return _run_blacklist(args, "fw_config_batch_black_white_list", "batch")


def _add_log_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--list-type", choices=("black", "white", "domain"), default="black")
    parser.add_argument("--timetype", default="24h",
                        help="Log time window, e.g. 24h / absolute (device-defined).")
    parser.add_argument("--gid", type=int, default=1, help="DNS log group id (list_type=domain).")
    parser.add_argument("--page", type=int, default=1)
    parser.add_argument("--size", type=int, default=50)
    parser.add_argument("--log-type", type=int, dest="log_type",
                        help="0=whitelist, 1=blacklist; default derived from --list-type.")
    parser.add_argument("--entry-id")
    parser.add_argument("--src-addr")
    parser.add_argument("--dst-addr")
    parser.add_argument("--domain-name")
    parser.add_argument("--min-count", type=int)
    parser.add_argument("--expected-count", type=int)
    parser.add_argument("--fail-on-empty", action="store_true", default=False)


def _run_log(args: argparse.Namespace) -> int:
    return _run_blacklist(args, "fw_verify_black_white_list_log", "log")


def _add_export_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--list-type", choices=("black", "white"), default="black")
    parser.add_argument("--output-path", required=True, help="Local path for the exported CSV.")
    parser.add_argument("--poll-timeout-ms", type=int, default=5000,
                        help="Export poll timeout; default 5000.")
    parser.add_argument("--poll-interval-ms", type=int, default=2000)


def _add_import_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--list-type", choices=("black", "white"), default="black")
    parser.add_argument("--input-path", required=True, help="Local CSV file to import.")
    parser.add_argument("--poll-timeout-ms", type=int, default=5000,
                        help="Import poll timeout; default 5000.")
    parser.add_argument("--poll-interval-ms", type=int, default=2000)


def _run_export(args: argparse.Namespace) -> int:
    return _run_blacklist(args, "fw_config_black_white_list_export", "export")


def _run_import(args: argparse.Namespace) -> int:
    return _run_blacklist(args, "fw_config_black_white_list_import", "import")


def _run_blacklist(args: argparse.Namespace, op_id: str, kind: str) -> int:
    from atomic_ops.runner.blacklist import (
        build_batch_request, build_config_request, build_log_query, execute_batch,
        execute_config, execute_hitcount, execute_list_export, execute_list_import,
        execute_log_query, execute_query, load_json_payload,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED",
                           "message": "Device TLS verification is disabled."}, output_format)
        session_file = resolve_session_file(ctx.get("session_file"))
        raw = load_json_payload(payload_file=getattr(args, "payload_file", None),
                                payload_json=getattr(args, "payload_json", None))
        params = raw if raw is not None else _params(args)
        if not ctx.get("execute"):
            if kind == "config":
                method, path, body, query = build_config_request(params)
                result = {"op_id": op_id, "status": "dry_run",
                          "request": {"method": method, "path": path, "query": query, "payload": body}}
                if body is None and str(params.get("action") or "").lower() == "clear":
                    list_type = str(params.get("list_type") or "black").lower()
                    if list_type == "white":
                        result["deferred"] = (
                            "run 时先分页查询全部白名单名称，再 POST /api/v1/batch 批量删除"
                        )
                    elif list_type == "black":
                        result["deferred"] = (
                            "run 时先分页查询全部黑名单 ID，再 POST /api/v1/batch 批处理删除"
                        )
            elif kind == "batch":
                method, path, body, query = build_batch_request(params)
                result = {"op_id": op_id, "status": "dry_run",
                          "request": {"method": method, "path": path, "query": query, "payload": body}}
            elif kind == "log":
                path, query = build_log_query(params)
                result = {"op_id": op_id, "status": "dry_run",
                          "request": {"method": "GET", "path": path, "query": query}}
            elif kind == "export":
                result = {"op_id": op_id, "status": "dry_run",
                          "request": {"method": "POST", "path": "/api/v1/downloadfilehandle",
                                      "payload": {"val": {"dataId": [params.get("list_type", "black"), "IPv4"],
                                                          "moduletype": f"{params.get('list_type', 'black')}Rule",
                                                          "filetype": "csv"}}},
                          "output_path": params.get("output_path"),
                          "poll_timeout_ms": params.get("poll_timeout_ms")}
            elif kind == "import":
                result = {"op_id": op_id, "status": "dry_run",
                          "request": {"method": "POST", "path": "/api/v1/uploadfile",
                                      "fields": {"file_name": params.get("input_path"),
                                                 "chunkornot": "no", "filetype": "csv"}},
                          "input_path": params.get("input_path"),
                          "poll_timeout_ms": params.get("poll_timeout_ms")}
            else:
                result = {"op_id": op_id, "status": "dry_run", "request": {"params": params}}
        else:
            if kind == "config":
                result = execute_config(op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                                        auth_header=ctx.get("auth_header", "Authorization"), params=params,
                                        verify_tls=bool(ctx.get("verify_tls")),
                                        timeout=float(ctx.get("timeout", 10.0)))
            elif kind == "batch":
                result = execute_batch(op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                                       auth_header=ctx.get("auth_header", "Authorization"), params=params,
                                       verify_tls=bool(ctx.get("verify_tls")),
                                       timeout=float(ctx.get("timeout", 10.0)))
            elif kind == "hitcount":
                result = execute_hitcount(op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                                          auth_header=ctx.get("auth_header", "Authorization"), params=params,
                                          verify_tls=bool(ctx.get("verify_tls")),
                                          timeout=float(ctx.get("timeout", 10.0)))
            elif kind == "log":
                result = execute_log_query(op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                                           auth_header=ctx.get("auth_header", "Authorization"), params=params,
                                           verify_tls=bool(ctx.get("verify_tls")),
                                           timeout=float(ctx.get("timeout", 10.0)))
            elif kind == "export":
                result = execute_list_export(op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                                             auth_header=ctx.get("auth_header", "Authorization"), params=params,
                                             verify_tls=bool(ctx.get("verify_tls")),
                                             timeout=float(ctx.get("timeout", 10.0)))
            elif kind == "import":
                result = execute_list_import(op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                                             auth_header=ctx.get("auth_header", "Authorization"), params=params,
                                             verify_tls=bool(ctx.get("verify_tls")),
                                             timeout=float(ctx.get("timeout", 10.0)))
            else:
                result = execute_query(op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                                       auth_header=ctx.get("auth_header", "Authorization"), params=params,
                                       verify_tls=bool(ctx.get("verify_tls")),
                                       timeout=float(ctx.get("timeout", 10.0)))
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(CliError(exc.error_code, exc.message, exc.details,
                                    retryable=exc.retryable, suggestion=exc.suggestion), output_format)
