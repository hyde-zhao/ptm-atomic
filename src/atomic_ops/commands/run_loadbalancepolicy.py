"""Load-balance policy runner commands (链路负载均衡策略).

CLI 树：``ptm-atomic run loadbalancepolicy {config,update,delete,verify}``。
实现见 ``atomic_ops.runner.loadbalancepolicy``；契约来自 DUT WebUI 录制
（2026-11-16）。
"""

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
            name="loadbalancepolicy",
            help="Load-balance policy operations.",
            description=(
                "链路负载均衡策略 config/update/delete/verify（/api/v1/loadbalancepolicy）。"
                "用户约束：配置接口必须与策略路由出口完全相同，否则不生效。"
            ),
            children=(
                CommandSpec(
                    name="config",
                    help="Create a load-balance policy.",
                    description="Create a new NGFW load-balance policy entry.",
                    handler=_run_config,
                    add_args=_add_config_args,
                ),
                CommandSpec(
                    name="update",
                    help="Update a load-balance policy.",
                    description="Update an existing NGFW load-balance policy entry.",
                    handler=_run_update,
                    add_args=_add_config_args,
                ),
                CommandSpec(
                    name="delete",
                    help="Delete a load-balance policy.",
                    description="Delete a single NGFW load-balance policy entry by id.",
                    handler=_run_delete,
                    add_args=_add_delete_args,
                ),
                CommandSpec(
                    name="verify",
                    help="Verify/query load-balance policies.",
                    description="Query NGFW load-balance policy entries (page/size).",
                    handler=_run_verify,
                    add_args=_add_verify_args,
                ),
            ),
        ),
    )


def _add_config_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--id",
        help="Policy id (update: optional when --name is given — id resolved by query).",
    )
    parser.add_argument("--name", help="Policy val.name. Required unless --payload-json/--payload-file is given.")
    parser.add_argument(
        "--mode",
        choices=("band", "weight", "backup"),
        default="weight",
        help="Load-balance mode: band (按带宽 1) / weight (按权重 2) / backup (主备 4). Default weight.",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--enable", dest="enable", action="store_true", default=True, help="Enable policy (default).")
    group.add_argument("--disable", dest="enable", action="store_false", help="Disable policy.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--overload-protection", dest="overload_protection", action="store_true", default=False, help="Enable overload protection.")
    group.add_argument("--no-overload-protection", dest="overload_protection", action="store_false", help="Disable overload protection (default).")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--session-hold", dest="session_hold", action="store_true", default=False, help="Enable session hold.")
    group.add_argument("--no-session-hold", dest="session_hold", action="store_false", help="Disable session hold (default).")
    parser.add_argument("--link-detection-parameter", type=int, default=1, help="Link detection parameter (default 1).")
    parser.add_argument("--link-detection-interval", type=int, default=1, help="Link detection interval (default 1).")
    parser.add_argument("--link-detection-pkt", type=int, default=1, help="Link detection packet count (default 1).")
    parser.add_argument(
        "--interfaces-json",
        help=(
            "JSON list of interface entries: "
            '[{"name":"GE1_1","bandwidth":100,"weight":1,"priority":1,"threshold":90}, ...]'
        ),
    )
    parser.add_argument(
        "--policy-route-id",
        help=(
            "Optional: policy-route id used for the interface-consistency gate. "
            "用户约束：负载均衡接口必须与策略路由出口（forwarding_paths[].outgoing_interface）完全一致。"
        ),
    )
    parser.add_argument(
        "--policy-route-type",
        choices=("ipv4", "ipv6"),
        default="ipv4",
        help="Policy-route address family for the consistency gate (default ipv4).",
    )
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", help="Entry id to delete.")
    parser.add_argument("--name", help="Entry name to delete (id resolved by query).")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--page", type=int, default=1, help="Paginated query page.")
    parser.add_argument("--size", type=int, default=40, help="Paginated query page size.")


def _run_config(args: argparse.Namespace) -> int:
    return _run_loadbalancepolicy(args, "fw_config_loadbalancepolicy")


def _run_update(args: argparse.Namespace) -> int:
    return _run_loadbalancepolicy(args, "fw_update_loadbalancepolicy")


def _run_delete(args: argparse.Namespace) -> int:
    return _run_loadbalancepolicy(args, "fw_delete_loadbalancepolicy")


def _run_verify(args: argparse.Namespace) -> int:
    return _run_loadbalancepolicy(args, "fw_verify_loadbalancepolicy")


def _run_loadbalancepolicy(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner.loadbalancepolicy import (
        build_loadbalancepolicy_dry_run,
        check_policy_route_interface_consistency,
        execute_loadbalancepolicy,
        load_payload,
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
        payload = None
        if op_id in ("fw_config_loadbalancepolicy", "fw_update_loadbalancepolicy"):
            payload = load_payload(args)
            if op_id == "fw_update_loadbalancepolicy":
                entry_id = (
                    getattr(args, "id", None)
                    or (payload or {}).get("id")
                    or ((payload or {}).get("val") or {}).get("id")
                )
                entry_name = getattr(args, "name", None) or ((payload or {}).get("val") or {}).get(
                    "name"
                )
                if not entry_id and not entry_name:
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        "update requires --id or --name (id resolved by query when only name is given).",
                        {"field": ["id", "name"]},
                    )
                val = payload.setdefault("val", {})
                if entry_id:
                    payload["id"] = entry_id
                    val.setdefault("id", entry_id)
                # 仅给 --name：真实执行时 runner 先查询列表解析 id（设备创建不返回 id）；
                # dry-run 不做解析，请求体保持无 id 并在 plan 中说明。
                val.setdefault("vrfId", 0)
        elif op_id == "fw_delete_loadbalancepolicy":
            # delete 走 --id（或 payload.id），不构建 val 载荷
            payload_json = getattr(args, "payload_json", None)
            payload_file = getattr(args, "payload_file", None)
            if payload_json or payload_file:
                import json
                from pathlib import Path

                raw = payload_json or Path(payload_file).read_text(encoding="utf-8")
                try:
                    payload = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        "payload is not valid JSON.",
                        {"error": str(exc)},
                    ) from None
            else:
                entry_id = getattr(args, "id", None)
                entry_name = getattr(args, "name", None)
                if not entry_id and not entry_name:
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        "delete requires --id or --name.",
                        {"field": ["id", "name"]},
                    )
                payload = {"id": entry_id} if entry_id else {"name": entry_name}

        page = int(getattr(args, "page", 1) or 1)
        size = int(getattr(args, "size", 40) or 40)
        params = {
            "op_id": op_id,
            "base_url": ctx["base_url"],
            "session_file": session_file,
            "auth_header": ctx.get("auth_header", "Authorization"),
            "payload": payload,
            "page": page,
            "size": size,
            "verify_tls": bool(ctx.get("verify_tls")),
            "timeout": float(ctx.get("timeout", 10.0)),
        }

        # 接口一致性门（用户约束 2026-11-16）：仅在 config/update 且提供
        # --policy-route-id 的 --execute 路径执行；dry-run 只标注计划。
        gate: dict | None = None
        policy_route_id = getattr(args, "policy_route_id", None)
        if op_id in ("fw_config_loadbalancepolicy", "fw_update_loadbalancepolicy") and policy_route_id:
            from atomic_ops.runner.loadbalancepolicy import _interface_names_from_payload

            names = _interface_names_from_payload(payload)
            if not ctx.get("execute"):
                gate = {
                    "checked": None,
                    "policy_route_id": str(policy_route_id),
                    "planned": "执行时将校验负载均衡接口与策略路由出口完全一致",
                    "loadbalance_interfaces": sorted(n for n in names if n),
                }
            else:
                gate = check_policy_route_interface_consistency(
                    base_url=ctx["base_url"],
                    session_file=session_file,
                    auth_header=ctx.get("auth_header", "Authorization"),
                    verify_tls=bool(ctx.get("verify_tls")),
                    timeout=float(ctx.get("timeout", 10.0)),
                    policy_route_id=policy_route_id,
                    policy_route_type=getattr(args, "policy_route_type", "ipv4"),
                    loadbalance_interfaces=names,
                )
                if gate.get("warning"):
                    write_warning(
                        {"warning_code": "LB_INTERFACE_GATE_UNVERIFIABLE", "message": gate["warning"]},
                        output_format,
                    )

        result = (
            build_loadbalancepolicy_dry_run(**params)
            if not ctx.get("execute")
            else execute_loadbalancepolicy(**params)
        )
        if gate is not None:
            result["interface_consistency"] = gate
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(
                exc.error_code,
                exc.message,
                exc.details,
                retryable=exc.retryable,
                suggestion=exc.suggestion,
            ),
            output_format,
        )
