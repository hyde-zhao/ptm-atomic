"""Iplink and linkgroup runner commands."""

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
            name="iplink",
            help="Iplink (link-detection) operations.",
            description="Iplink create, update, delete, batch-delete, and verify operations.",
            children=(
                CommandSpec(name="config", help="Create an iplink.", description="Create a new NGFW iplink entry.", handler=_run_config, add_args=_add_iplink_args),
                CommandSpec(name="update", help="Update an iplink.", description="Update an existing NGFW iplink entry.", handler=_run_update, add_args=_add_iplink_args),
                CommandSpec(name="delete", help="Delete an iplink.", description="Delete a single NGFW iplink entry.", handler=_run_delete, add_args=_add_delete_args),
                CommandSpec(name="delete-batch", help="Delete multiple iplink entries.", description="Batch-delete NGFW iplink entries.", handler=_run_delete_batch, add_args=_add_delete_args),
                CommandSpec(name="verify", help="Verify iplink entries.", description="Query NGFW iplink entries.", handler=_run_verify, add_args=_add_verify_args),
                CommandSpec(
                    name="refcount",
                    help="Query reference count / referrer list (引用计数/引用详情).",
                    description="GET /api/v1/refcount?module=ipLink|ipLinkGroup&key= (total/counts/referers).",
                    handler=_run_refcount,
                    add_args=_add_refcount_args,
                ),
            ),
        ),
        CommandGroup(
            name="linkgroup",
            help="Iplink-group operations.",
            description="Iplink-group create, update, delete, and verify operations.",
            children=(
                CommandSpec(name="config", help="Create an iplink group.", description="Create a new NGFW iplink group.", handler=_run_group_config, add_args=_add_linkgroup_args),
                CommandSpec(name="update", help="Update an iplink group.", description="Update an existing NGFW iplink group.", handler=_run_group_update, add_args=_add_linkgroup_args),
                CommandSpec(name="delete", help="Delete an iplink group.", description="Delete a single NGFW iplink group.", handler=_run_group_delete, add_args=_add_delete_args),
                CommandSpec(name="verify", help="Verify iplink-group entries.", description="Query NGFW iplink-group entries.", handler=_run_group_verify, add_args=_add_verify_args),
                CommandSpec(name="delete-batch", help="Delete multiple iplink-group entries.", description="Batch-delete NGFW iplink-group entries.", handler=_run_group_delete_batch, add_args=_add_delete_args),
            ),
        ),
    )


def _add_iplink_args(parser: argparse.ArgumentParser) -> None:
    # --name / --destination / --interface 不在 argparse 层强制（2026-09-23）：整包重放时
    # 三者由 payload 自带（fw_update_iplink 的设备契约是 val.name 定位 + 完整定义）。
    # 缺参的结构化调用改由 _require_iplink_args 给出结构化 RUNNER_VALIDATION_FAILED
    # （而非 argparse 的 usage 报错），与 --payload-json 的 help 承诺一致 ——
    # 与 run_interface.py / run_policy_route.py 的 update 同款处置（先例：缺口 D/E）。
    # 起因：ptm-team 的 restore_snapshot 回滚把设备 verify 返回的记录整包经
    # --payload-json 回灌（op_mapper.handle_rollback），此前 argparse 先拦下
    # 「required: --name, --destination, --interface」-> iplink 快照永远重放不出去（缺口 F）。
    parser.add_argument("--name", help="Iplink val.name. Required unless --payload-json/--payload-file is given.")
    parser.add_argument("--destination", help="Iplink detection destination IP address. Required unless --payload-json/--payload-file is given.")
    parser.add_argument("--interface", help="Iplink detection interface name. Required unless --payload-json/--payload-file is given.")
    parser.add_argument("--port", type=int, default=0, help="Iplink detection destination port.")
    parser.add_argument("--detect-type", type=int, default=0, help="Iplink detectType field.")
    parser.add_argument("--interval", type=int, default=3, help="Iplink detection interval in seconds.")
    parser.add_argument("--retry", type=int, default=1, help="Iplink detection retry count.")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")
    # 容量用例（17266/17267）：批量创建 N 条，名称末尾数字递增（如 cap_1 -> cap_128）
    parser.add_argument("--count", type=int, default=1, help="Batch-create N entries with incrementing names (config only, default 1).")


def _require_iplink_args(args: argparse.Namespace) -> None:
    """结构化调用（非整包重放）时校验三必填参数（缺口 F，2026-09-23）。

    Args:
        args: argparse 命名空间

    Raises:
        RunnerError: RUNNER_VALIDATION_FAILED（缺参），details 列出缺失的 argument；
            与 argparse 的 usage 报错不同，本错误是**结构化信封**，可被上层判定消费。
    """
    missing = [
        flag for flag, attr in (("--name", "name"),
                                ("--destination", "destination"),
                                ("--interface", "interface"))
        if not str(getattr(args, attr, "") or "").strip()
    ]
    if missing:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Missing required runner argument(s).",
            {"argument": missing, "hint": "Pass them explicitly, or use --payload-json/--payload-file."},
        )


def _add_linkgroup_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name", required=True, help="Linkgroup val.name.")
    parser.add_argument("--description", default="", help="Linkgroup description.")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--mode-strict", dest="mode_strict", action="store_true", default=True, help="Enable strict mode (default).")
    mode_group.add_argument("--no-mode-strict", dest="mode_strict", action="store_false", help="Disable strict mode.")
    parser.add_argument("--link-name", action="append", default=[], help="Iplink name to aggregate. May be repeated.")
    parser.add_argument("--count", type=int, default=1, help="Batch-create N groups with incrementing names (default 1).")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", action="append", help="Entry id. May be repeated for batch operations.")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--page", type=int, default=1, help="Paginated query page.")
    parser.add_argument("--size", type=int, default=40, help="Paginated query page size.")
    parser.add_argument("--key", default="", help="Optional name filter for fuzzy search.")
    # 2026-11-20：按探测状态断言（仅 fw_verify_iplink 生效）。
    # 背景：链路探测用例原先靠 fw_verify_iplink_status_etcd 查 etcd 的
    # status/iplink/<name>/<state> key，但 10.113.55.122 实测该 key 不存在
    # （etcd 只写 iplink 配置键，无 status 键），导致每步轮询 15 次 × 2s 空转。
    # GET /api/v1/iplink 的 vals[].status（true=可达 / false=不可达）可直接断言。
    parser.add_argument(
        "--expect-status",
        choices=("true", "false"),
        default=None,
        help="Assert the matched entry's status field (true=reachable, false=unreachable). "
             "Only applies to fw_verify_iplink; mismatch raises STATE_MISMATCH.",
    )


def _add_refcount_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--module",
        required=True,
        choices=("ipLink", "ipLinkGroup"),
        help="Referenced object module: ipLink (IP-Link) / ipLinkGroup (IP-Link 组). 大小写敏感。",
    )
    parser.add_argument("--key", required=True, help="Referenced object name (iplink/组名).")
    parser.add_argument("--page", type=int, default=1, help="Paginated query page.")
    parser.add_argument("--size", type=int, default=10, help="Paginated query page size.")
    # 真实断言（success_condition 只做轮询退出，不判定）：total 不等于期望值即失败
    parser.add_argument("--expect-total", type=int, default=None, help="Assert reference total equals N (mismatch -> STATE_MISMATCH).")


def _run_config(args: argparse.Namespace) -> int:
    return _run_iplink(args, "fw_config_iplink")


def _run_update(args: argparse.Namespace) -> int:
    return _run_iplink(args, "fw_update_iplink")


def _run_delete(args: argparse.Namespace) -> int:
    _require_arg(args, "id")
    return _run_iplink(args, "fw_delete_iplink")


def _run_delete_batch(args: argparse.Namespace) -> int:
    return _run_iplink(args, "fw_delete_batch_iplink")


def _run_verify(args: argparse.Namespace) -> int:
    return _run_iplink(args, "fw_verify_iplink")


def _run_refcount(args: argparse.Namespace) -> int:
    """引用计数/引用详情查询（并进 iplink 族，不单独建文件）。"""
    from atomic_ops.runner.iplink import build_refcount_dry_run, execute_refcount

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        params = {
            "base_url": ctx["base_url"],
            "session_file": session_file,
            "auth_header": ctx.get("auth_header", "Authorization"),
            "module": getattr(args, "module"),
            "key": getattr(args, "key"),
            "page": int(getattr(args, "page", 1) or 1),
            "size": int(getattr(args, "size", 10) or 10),
            "expect_total": getattr(args, "expect_total", None),
            "verify_tls": bool(ctx.get("verify_tls")),
            "timeout": float(ctx.get("timeout", 10.0)),
        }
        result = build_refcount_dry_run(**params) if not ctx.get("execute") else execute_refcount(**params)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_group_config(args: argparse.Namespace) -> int:
    return _run_linkgroup(args, "fw_config_iplink_group")


def _run_group_update(args: argparse.Namespace) -> int:
    return _run_linkgroup(args, "fw_update_iplink_group")


def _run_group_delete(args: argparse.Namespace) -> int:
    _require_arg(args, "id")
    return _run_linkgroup(args, "fw_delete_iplink_group")


def _run_group_verify(args: argparse.Namespace) -> int:
    return _run_linkgroup(args, "fw_verify_iplink_group")


def _run_group_delete_batch(args: argparse.Namespace) -> int:
    return _run_linkgroup(args, "fw_delete_batch_iplink_group")


def _run_iplink(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner.iplink import (
        build_iplink_batch_delete_payload,
        build_iplink_dry_run,
        build_iplink_payload,
        execute_iplink,
        load_json_payload,
        validate_batch_payload,
        validate_iplink_payload,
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
        page = int(getattr(args, "page", 1))
        size = int(getattr(args, "size", 40))
        key = getattr(args, "key", "")
        payload: dict[str, Any] | None

        count = int(getattr(args, "count", 1) or 1)
        if op_id == "fw_config_iplink" and count > 1 and raw_payload is None:
            # 容量用例：循环逐条创建 count 条（名称递增），聚合结果
            from atomic_ops.runner.iplink import (
                build_iplink_batch_create_dry_run,
                build_iplink_payloads,
                execute_iplink_batch_create,
            )
            payloads = build_iplink_payloads(
                count=count,
                name=getattr(args, "name"),
                destination=getattr(args, "destination"),
                interface=getattr(args, "interface"),
                port=int(getattr(args, "port", 0)),
                detect_type=int(getattr(args, "detect_type", 0)),
                interval=int(getattr(args, "interval", 3)),
                retry=int(getattr(args, "retry", 1)),
            )
            batch_params = {
                "op_id": op_id, "base_url": ctx["base_url"], "session_file": session_file,
                "auth_header": ctx.get("auth_header", "Authorization"), "payloads": payloads,
                "verify_tls": bool(ctx.get("verify_tls")), "timeout": float(ctx.get("timeout", 10.0)),
            }
            batch_result = (
                build_iplink_batch_create_dry_run(**batch_params)
                if not ctx.get("execute") else execute_iplink_batch_create(**batch_params)
            )
            _write_output(_to_run_envelope(batch_result), output_format)
            return 0
        if op_id in {"fw_config_iplink", "fw_update_iplink"}:
            if raw_payload is None:
                _require_iplink_args(args)
            payload = raw_payload or build_iplink_payload(
                name=getattr(args, "name"),
                destination=getattr(args, "destination"),
                interface=getattr(args, "interface"),
                port=int(getattr(args, "port", 0)),
                detect_type=int(getattr(args, "detect_type", 0)),
                interval=int(getattr(args, "interval", 3)),
                retry=int(getattr(args, "retry", 1)),
            )
            # 2026-09-23 现场实证：**update 要求请求体带顶层 `id`**
            # —— 结构化调用（只有 {"val":{...}}）被设备拒：
            #   HTTP 400 eRequestBody / errMsg「请求中没有id字段」
            #   （真机：PC-STRATEGYROUTE-ROUTING-LOADBALANCE-012 STEP-015）。
            # 本族「**名即 id**」（P2-13 现场实测），故 update 时补 id = val.name。
            # **create 不带 id**（fw_config_iplink 同环境实测成功，加 id 反而可能被拒）。
            # 整包重放（--payload-json）自带 id（ptm-team 快照信封 {"id":..,"val":{..}}），
            # 此处不覆盖。
            if op_id == "fw_update_iplink" and "id" not in payload:
                payload = {"id": payload["val"]["name"], **payload}
            payload = validate_iplink_payload(payload)
            if op_id == "fw_update_iplink":
                # PUT 需要 id（被编辑的 iplink name），device 实测缺 id 报 eRequestBody
                payload["id"] = getattr(args, "name")
        elif op_id == "fw_delete_iplink":
            payload = raw_payload or {"id": _single_arg(args, "id")}
        elif op_id == "fw_delete_batch_iplink":
            ids = _arg_list(args, "id")
            if not ctx.get("execute"):
                payload = build_iplink_batch_delete_payload(entry_ids=ids)
                payload = validate_batch_payload(payload, allowed_resource="/api/v1/iplink")
            else:
                from atomic_ops.runner.iplink import execute_iplink_batch_delete_chunked
                batch_result = execute_iplink_batch_delete_chunked(
                    op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                    auth_header=ctx.get("auth_header", "Authorization"), entry_ids=ids,
                    verify_tls=bool(ctx.get("verify_tls")), timeout=float(ctx.get("timeout", 10.0)),
                )
                _write_output(_to_run_envelope(batch_result), output_format)
                return 0
        else:
            payload = None

        if not ctx.get("execute"):
            result = build_iplink_dry_run(
                op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"), payload=payload,
                page=page, size=size, key=key, verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_iplink(
                op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"), payload=payload,
                page=page, size=size, key=key, verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                expect_status=getattr(args, "expect_status", None),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_linkgroup(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner.iplink import (
        build_iplink_dry_run,
        build_linkgroup_batch_delete_payload,
        build_linkgroup_payload,
        execute_iplink,
        load_json_payload,
        validate_batch_payload,
        validate_linkgroup_payload,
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
        page = int(getattr(args, "page", 1))
        size = int(getattr(args, "size", 40))
        key = getattr(args, "key", "")
        payload: dict[str, Any] | None

        count = int(getattr(args, "count", 1) or 1)
        if op_id == "fw_config_iplink_group" and count > 1 and raw_payload is None:
            from atomic_ops.runner.iplink import (
                build_iplink_batch_create_dry_run,
                build_linkgroup_payloads,
                execute_iplink_batch_create,
            )
            payloads = build_linkgroup_payloads(
                count=count,
                name=getattr(args, "name"),
                description=getattr(args, "description", ""),
                mode_strict=bool(getattr(args, "mode_strict", True)),
                link_name=list(getattr(args, "link_name") or []),
            )
            batch_params = {
                "op_id": op_id, "base_url": ctx["base_url"], "session_file": session_file,
                "auth_header": ctx.get("auth_header", "Authorization"), "payloads": payloads,
                "verify_tls": bool(ctx.get("verify_tls")), "timeout": float(ctx.get("timeout", 10.0)),
            }
            batch_result = (
                build_iplink_batch_create_dry_run(**batch_params)
                if not ctx.get("execute") else execute_iplink_batch_create(**batch_params)
            )
            _write_output(_to_run_envelope(batch_result), output_format)
            return 0
        if op_id in {"fw_config_iplink_group", "fw_update_iplink_group"}:
            payload = raw_payload or build_linkgroup_payload(
                name=getattr(args, "name"),
                description=getattr(args, "description", ""),
                mode_strict=bool(getattr(args, "mode_strict", True)),
                link_name=list(getattr(args, "link_name") or []),
            )
            payload = validate_linkgroup_payload(payload)
            if op_id == "fw_update_iplink_group":
                # PUT 需要 id（被编辑的 linkgroup name）
                payload["id"] = getattr(args, "name")
        elif op_id == "fw_delete_iplink_group":
            payload = raw_payload or {"id": _single_arg(args, "id")}
        elif op_id == "fw_delete_batch_iplink_group":
            ids = _arg_list(args, "id")
            if not ctx.get("execute"):
                payload = build_linkgroup_batch_delete_payload(entry_ids=ids)
                payload = validate_batch_payload(payload, allowed_resource="/api/v1/linkgroup")
            else:
                from atomic_ops.runner.iplink import execute_iplink_batch_delete_chunked
                batch_result = execute_iplink_batch_delete_chunked(
                    op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                    auth_header=ctx.get("auth_header", "Authorization"), entry_ids=ids,
                    verify_tls=bool(ctx.get("verify_tls")), timeout=float(ctx.get("timeout", 10.0)),
                )
                _write_output(_to_run_envelope(batch_result), output_format)
                return 0
        else:
            payload = None

        if not ctx.get("execute"):
            result = build_iplink_dry_run(
                op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"), payload=payload,
                page=page, size=size, key=key, verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_iplink(
                op_id=op_id, base_url=ctx["base_url"], session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"), payload=payload,
                page=page, size=size, key=key, verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
                expect_status=getattr(args, "expect_status", None),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )
