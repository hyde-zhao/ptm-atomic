"""Control-policy (acl_policy) runner commands (config/update/delete/delete-batch/verify).

控制策略覆盖 IPv4 与 IPv6，由叶子命令的 --policy-type 选择请求路径前缀。
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from atomic_ops.commands import CommandSpec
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


def build_subtree() -> tuple[CommandSpec, ...]:
    return (
        CommandSpec(name="config", help="Create a control policy.", description="Create an NGFW IPv4 or IPv6 control policy.", handler=_run_config, add_args=_add_common_args),
        CommandSpec(name="update", help="Update a control policy.", description="Update an NGFW control policy by id.", handler=_run_update, add_args=_add_update_args),
        CommandSpec(name="delete", help="Delete a control policy.", description="Delete a control policy by id.", handler=_run_delete, add_args=_add_delete_args),
        CommandSpec(name="reset-hitcount", help="Reset a control-policy hit count.", description="Reset an NGFW control-policy hit count to zero by id.", handler=_run_reset_hitcount, add_args=_add_reset_hitcount_args),
        CommandSpec(name="delete-batch", help="Delete multiple control policies.", description="Batch-delete control policies by id.", handler=_run_delete_batch, add_args=_add_delete_args),
        CommandSpec(name="verify", help="Verify control policies.", description="Query NGFW control policies.", handler=_run_verify, add_args=_add_verify_args),
        CommandSpec(name="delete-by-name", help="Delete a control policy by exact name.",
                    description="Query by name, then delete matching policy ids (import cleanup).",
                    handler=_run_delete_by_name, add_args=_add_delete_by_name_args),
        CommandSpec(name="move", help="Move a control policy in the priority order.",
                    description="Move an ACL policy with POST /api/v1/idpriority/fwaclidpriorityconf.",
                    handler=_run_move, add_args=_add_move_args),
        CommandSpec(name="baseline", help="Check IPv4 ACL baseline residue.",
                    description="Read-only check: only test/default policy and system objects are allowed.",
                    handler=_run_baseline, add_args=_add_baseline_args),
    )


def _add_policy_type(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--policy-type",
        choices=("ipv4", "ipv6"),
        default="ipv4",
        help="Control-policy address family; selects the ip4policy or ip6policy request path.",
    )


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    # 2026-10-26（exec-20261026-ips-fail22 / DFX-031）：--name 由 required 改为条件必填。
    # 上游 atom 的 rollback_strategy=restore_snapshot(rollback_apply.input_from=
    # pre_snapshot.full_config) 回放时只带 --id + --val-json，不带 --name；
    # 静态 required 会让回滚命令在 argparse 阶段被杀（清理恒失败）。缺 name 的校验
    # 下沉到 build_acl_policy_payload（非 val 回放路径仍强制非空）。
    parser.add_argument("--name", required=False, help="Control-policy name (required unless --val-json is given).")
    parser.add_argument(
        "--val-json",
        default=None,
        help=(
            "Complete val object (JSON) replayed verbatim; used by pre_snapshot "
            "rollback (restore_snapshot). When given, structured flags are ignored "
            "and --name may be omitted."
        ),
    )
    enable_group = parser.add_mutually_exclusive_group()
    enable_group.add_argument("--enable", dest="acl_policy_enable", action="store_true", default=True, help="Enable the control policy (default).")
    enable_group.add_argument("--disable", dest="acl_policy_enable", action="store_false", help="Disable the control policy.")
    parser.add_argument("--action", type=int, default=1, help="Control-policy action value (1=permit, 0=deny).")
    parser.add_argument("--log", action="store_true", help="Enable session logging for the control policy.")
    parser.add_argument("--szone", default="any", help="Source security zone name.")
    parser.add_argument("--dzone", default="any", help="Destination security zone name.")
    parser.add_argument("--policy-group", default="全部", help="Control-policy group name (default 全部).")
    parser.add_argument("--desc", default="", help="Control-policy description.")
    parser.add_argument("--src-addr", default="any", help="Source address object or address-group name.")
    parser.add_argument("--src-addr-is-group", action="store_true", help="Treat --src-addr as an address-group name.")
    parser.add_argument("--dst-addr", default="any", help="Destination address object or address-group name.")
    parser.add_argument("--dst-addr-is-group", action="store_true", help="Treat --dst-addr as an address-group name.")
    parser.add_argument("--service", default="any", help="Service object or service-group name.")
    parser.add_argument("--service-is-group", action="store_true", help="Treat --service as a service-group name.")
    parser.add_argument("--src-dns", default="", help="Source domain-object (domainpool) name to match; empty means any.")
    parser.add_argument("--dst-dns", default="", help="Destination domain-object (domainpool) name to match; empty means any.")
    # IPS 集成：ips-api.md 抓包中 fwaclconf 的 val.sec_obj_data 可携带
    # {profile_id, profile_name, model_name:"ips"}。便捷字段与原始列表二选一。
    ips_enable_group = parser.add_mutually_exclusive_group()
    ips_enable_group.add_argument(
        "--ips-enabled",
        dest="acl_policy_ips_enabled",
        action="store_true",
        default=None,
        help="Apply an IPS profile reference; requires --ips-profile-id and --ips-profile-name.",
    )
    ips_enable_group.add_argument(
        "--no-ips",
        dest="acl_policy_ips_enabled",
        action="store_false",
        help="Do not apply any IPS profile reference (empty sec_obj_data).",
    )
    parser.add_argument("--ips-profile-id", help="IPS protection-profile id to reference when IPS is enabled.")
    parser.add_argument("--ips-profile-name", help="IPS protection-profile name to reference when IPS is enabled.")
    parser.add_argument(
        "--sec-obj-data-json",
        help='Raw sec_obj_data JSON list, for example [{"profile_id":1003,"profile_name":"all","model_name":"ips"}].',
    )
    parser.add_argument(
        "--sec-obj-data-file",
        help="Path to a JSON file containing the raw sec_obj_data list.",
    )


def _add_update_args(parser: argparse.ArgumentParser) -> None:
    _add_common_args(parser)
    parser.add_argument("--id", required=True, help="Control-policy id to update (resolve via verify by policy_name).")


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--id", required=True, action="append", help="Control-policy id to delete. May be repeated for batch operations.")


def _add_reset_hitcount_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--id", required=True, help="Control-policy id whose hit count is reset to zero.")


def _add_delete_by_name_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--name", required=True, help="Exact policy name to delete.")


def _add_move_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--id", required=True, help="Control-policy id to move.")
    parser.add_argument("--targetsite", required=True, choices=("first", "last", "before", "after"),
                        help="Move to the first/last custom position or before/after --targetid.")
    parser.add_argument("--targetid", type=int, default=None,
                        help="Target policy id (required for before/after; default policy id=0 cannot be targeted).")


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_type(parser)
    parser.add_argument("--page", type=int, default=1, help="Paginated query page (filter mode).")
    parser.add_argument("--size", type=int, default=10, help="Paginated query page size (filter mode).")
    parser.add_argument("--policy-id", type=int, default=None, help="Single-policy lookup id; 0 returns the default policy. Switches to the ?id mode when set.")
    parser.add_argument("--content", default="", help="Free-text content filter (filter mode).")
    parser.add_argument("--policy-name", default="", help="Policy-name filter (filter mode); resolves the id for update.")
    parser.add_argument("--source", default="", help="Source-address filter (filter mode).")
    parser.add_argument("--destination", default="", help="Destination-address filter (filter mode).")
    parser.add_argument("--service", default="", help="Service filter (filter mode).")
    parser.add_argument("--policy-group", default="全部", help="Policy-group filter (filter mode, default 全部).")


def _run_config(args: argparse.Namespace) -> int:
    return _run_acl_policy(args, "fw_config_acl_policy")


def _run_update(args: argparse.Namespace) -> int:
    _require_arg(args, "id")
    return _run_acl_policy(args, "fw_update_acl_policy")


def _run_delete(args: argparse.Namespace) -> int:
    _require_arg(args, "id")
    return _run_acl_policy(args, "fw_delete_acl_policy")


def _run_reset_hitcount(args: argparse.Namespace) -> int:
    _require_arg(args, "id")
    return _run_acl_policy(args, "fw_reset_acl_policy_hitcount")


def _run_delete_batch(args: argparse.Namespace) -> int:
    _require_arg(args, "id")
    return _run_acl_policy(args, "fw_delete_batch_acl_policy")


def _run_verify(args: argparse.Namespace) -> int:
    return _run_acl_policy(args, "fw_verify_acl_policy")


def _run_delete_by_name(args: argparse.Namespace) -> int:
    from atomic_ops.runner.acl_policy import execute_delete_acl_policy_by_name
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED",
                           "message": "Device TLS verification is disabled."}, output_format)
        result = execute_delete_acl_policy_by_name(
            base_url=ctx["base_url"], session_file=resolve_session_file(ctx.get("session_file")),
            auth_header=ctx.get("auth_header", "Authorization"),
            policy_type=getattr(args, "policy_type", "ipv4"), name=args.name,
            verify_tls=bool(ctx.get("verify_tls")), timeout=float(ctx.get("timeout", 10.0)))
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(CliError(exc.error_code, exc.message, exc.details,
                                    retryable=exc.retryable, suggestion=exc.suggestion), output_format)


def _run_move(args: argparse.Namespace) -> int:
    from atomic_ops.runner.acl_policy import (
        build_acl_policy_move_dry_run, build_acl_policy_move_payload,
        execute_acl_policy_move,
    )
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning({"warning_code": "TLS_VERIFY_DISABLED",
                           "message": "Device TLS verification is disabled."}, output_format)
        session_file = resolve_session_file(ctx.get("session_file"))
        payload = build_acl_policy_move_payload(
            entry_id=args.id, targetsite=args.targetsite, targetid=args.targetid)
        kwargs = dict(
            base_url=ctx["base_url"], session_file=session_file,
            auth_header=ctx.get("auth_header", "Authorization"),
            policy_type=getattr(args, "policy_type", "ipv4"),
            payload=payload, verify_tls=bool(ctx.get("verify_tls")),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        result = (build_acl_policy_move_dry_run(**kwargs) if not ctx.get("execute")
                  else execute_acl_policy_move(**kwargs))
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(CliError(exc.error_code, exc.message, exc.details,
                                    retryable=exc.retryable, suggestion=exc.suggestion),
                           output_format)


def _run_acl_policy(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner.acl_policy import (
        build_acl_policy_batch_delete_payload,
        build_acl_policy_delete_payload,
        build_acl_policy_dry_run,
        build_acl_policy_hitcount_reset_payload,
        build_acl_policy_payload,
        execute_acl_policy,
        validate_acl_policy_payload,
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
        policy_id = getattr(args, "policy_id", None)
        payload: dict[str, Any] | None

        if op_id in {"fw_config_acl_policy", "fw_update_acl_policy"}:
            entry_id = _single_arg(args, "id") if op_id == "fw_update_acl_policy" else None
            full_val = None
            raw_val = getattr(args, "val_json", None)
            if raw_val:
                try:
                    full_val = json.loads(raw_val)
                except json.JSONDecodeError as exc:
                    raise RunnerError(
                        "VALIDATION_FAILED",
                        f"--val-json is not valid JSON: {exc}",
                        {"field": "val_json"},
                    ) from exc
                if not isinstance(full_val, dict) or not full_val:
                    raise RunnerError(
                        "VALIDATION_FAILED",
                        "--val-json must be a non-empty JSON object.",
                        {"field": "val_json"},
                    )
            payload = build_acl_policy_payload(
                policy_type=policy_type,
                name=getattr(args, "name"),
                enable=bool(getattr(args, "acl_policy_enable", True)),
                action=int(getattr(args, "action", 1)),
                log=bool(getattr(args, "log", False)),
                szone=getattr(args, "szone", "any"),
                dzone=getattr(args, "dzone", "any"),
                policy_group=getattr(args, "policy_group", "全部"),
                desc=getattr(args, "desc", ""),
                src_addr=getattr(args, "src_addr", "any"),
                src_addr_is_group=bool(getattr(args, "src_addr_is_group", False)),
                dst_addr=getattr(args, "dst_addr", "any"),
                dst_addr_is_group=bool(getattr(args, "dst_addr_is_group", False)),
                service=getattr(args, "service", "any"),
                service_is_group=bool(getattr(args, "service_is_group", False)),
                src_dns=getattr(args, "src_dns", "") or None,
                dst_dns=getattr(args, "dst_dns", "") or None,
                entry_id=entry_id,
                sec_obj_data=_load_sec_obj_data(args),
                ips_enabled=getattr(args, "acl_policy_ips_enabled", None),
                ips_profile_id=getattr(args, "ips_profile_id", None),
                ips_profile_name=getattr(args, "ips_profile_name", None),
                full_val=full_val,
            )
        elif op_id == "fw_delete_acl_policy":
            payload = build_acl_policy_delete_payload(entry_id=_single_arg(args, "id"))
        elif op_id == "fw_reset_acl_policy_hitcount":
            payload = build_acl_policy_hitcount_reset_payload(entry_id=_single_arg(args, "id"))
        elif op_id == "fw_delete_batch_acl_policy":
            payload = build_acl_policy_batch_delete_payload(
                entry_ids=_arg_list(args, "id"),
                policy_type=policy_type,
            )
            payload = validate_acl_policy_payload(payload, op_id=op_id)
        else:
            payload = None

        common_kwargs: dict[str, Any] = {
            "op_id": op_id,
            "base_url": ctx["base_url"],
            "session_file": session_file,
            "auth_header": ctx.get("auth_header", "Authorization"),
            "payload": payload,
            "policy_type": policy_type,
            "page": page,
            "size": size,
            "policy_id": policy_id,
            "content": getattr(args, "content", ""),
            "policy_name": getattr(args, "policy_name", ""),
            "source": getattr(args, "source", ""),
            "destination": getattr(args, "destination", ""),
            "service": getattr(args, "service", ""),
            "policy_group": getattr(args, "policy_group", "全部"),
            "verify_tls": bool(ctx.get("verify_tls")),
            "timeout": float(ctx.get("timeout", 10.0)),
        }

        if not ctx.get("execute"):
            result = build_acl_policy_dry_run(**common_kwargs)
        else:
            result = execute_acl_policy(**common_kwargs)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _load_sec_obj_data(args: argparse.Namespace) -> list[dict[str, Any]] | None:
    """加载原始 sec_obj_data JSON 列表；未提供时返回 None。"""
    raw_json = getattr(args, "sec_obj_data_json", None)
    raw_file = getattr(args, "sec_obj_data_file", None)
    if raw_json and raw_file:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "--sec-obj-data-json and --sec-obj-data-file cannot be used together.",
            {"fields": ["sec_obj_data_json", "sec_obj_data_file"]},
        )
    if not raw_json and not raw_file:
        return None
    try:
        raw = Path(raw_file).read_text(encoding="utf-8") if raw_file else str(raw_json)
        value = json.loads(raw)
    except OSError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "sec_obj_data file cannot be read.",
            {"path": raw_file, "reason": exc.__class__.__name__},
        ) from exc
    except json.JSONDecodeError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "sec_obj_data must be valid JSON.",
            {"reason": exc.msg},
        ) from exc
    if not isinstance(value, list):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "sec_obj_data JSON root must be a list.",
            {"type": type(value).__name__},
        )
    return value


def _add_baseline_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--allow-policies", default="test,default",
                        help="Comma-separated policy names allowed in the baseline.")
    parser.add_argument("--allow-objects",
                        default="any,ChinaMobile,ChinaTelecom,ChinaUnicom,Education,private,内网IPv4地址",
                        help="Comma-separated address-object names allowed in the baseline.")
    parser.add_argument("--allow-macs", default="any",
                        help="Comma-separated MAC-object names allowed in the baseline.")
    parser.add_argument("--allow-zones", default="any",
                        help="Comma-separated security-zone names allowed in the baseline.")
    parser.add_argument("--allow-domains", default="any,TIBLIST",
                        help="Comma-separated domain-object names allowed in the baseline.")
    parser.add_argument("--skip-match-mode", action="store_true",
                        help="Do not read/check policy-match-mode.")
    parser.add_argument("--credential-env", default="FW_SSH_PASSWORD",
                        help="SSH credential env for policy-match-mode read-back.")


def _split_csv(raw: str) -> set[str]:
    return {x.strip() for x in str(raw).split(",") if x.strip()}


def _run_baseline(args: argparse.Namespace) -> int:
    from atomic_ops.runner.acl_baseline import execute_baseline
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("execute"):
            result = {
                "op_id": "fw_verify_acl_baseline",
                "status": "dry_run",
                "execute_required": True,
                "allow_policies": sorted(_split_csv(args.allow_policies)),
                "allow_objects": sorted(_split_csv(args.allow_objects)),
                "allow_macs": sorted(_split_csv(args.allow_macs)),
                "allow_zones": sorted(_split_csv(args.allow_zones)),
                "allow_domains": sorted(_split_csv(args.allow_domains)),
                "check_match_mode": not args.skip_match_mode,
            }
        else:
            result = execute_baseline(
                base_url=ctx["base_url"],
                session_file=resolve_session_file(ctx.get("session_file")),
                auth_header=ctx.get("auth_header", "Authorization"),
                allow_policies=_split_csv(args.allow_policies),
                allow_objects=_split_csv(args.allow_objects),
                allow_macs=_split_csv(args.allow_macs),
                allow_zones=_split_csv(args.allow_zones),
                allow_domains=_split_csv(args.allow_domains),
                check_match_mode=not args.skip_match_mode,
                credential_env=args.credential_env,
                timeout=float(ctx.get("timeout", 10.0)),
                verify_tls=bool(ctx.get("verify_tls")),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(CliError(exc.error_code, exc.message, exc.details,
                                    retryable=exc.retryable, suggestion=exc.suggestion),
                           output_format)
