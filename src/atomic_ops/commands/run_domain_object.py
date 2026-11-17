"""Domain object runner commands (domain-object config/delete/verify)."""

from __future__ import annotations

import argparse

from atomic_ops.commands import CommandSpec
from atomic_ops.commands.run import (
    _arg_list,
    _require_arg,
    _to_run_envelope,
    _write_output,
    resolve_run_context,
)
from atomic_ops.errors import CliError, write_error, write_warning
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.session import resolve_session_file


def build_subtree() -> tuple[CommandSpec, ...]:
    return (
        CommandSpec(
            name="config",
            help="Create a domain object.",
            description="Create an NGFW domain object through POST /api/v1/domainpool.",
            handler=_run_domain_object_config,
            add_args=_add_config_args,
        ),
        CommandSpec(
            name="delete",
            help="Delete a domain object.",
            description="Delete an NGFW domain object by name through DELETE /api/v1/domainpool?id=<name>.",
            handler=_run_domain_object_delete,
            add_args=_add_delete_args,
        ),
        CommandSpec(
            name="verify",
            help="Verify domain objects.",
            description="Query NGFW domain objects through GET /api/v1/domainpool.",
            handler=_run_domain_object_verify,
            add_args=_add_verify_args,
        ),
    )


def _add_config_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name", required=True, help="Domain-object name, for example 阻断对象example.com.")
    parser.add_argument(
        "--domain",
        action="append",
        required=True,
        help="Domain entry to include. May be repeated; supports one leading '*' wildcard per entry.",
    )
    parser.add_argument("--desc", help="Optional domain-object description.")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name", required=True, help="Domain-object name to delete.")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--page", type=int, default=1, help="Paginated query page.")
    parser.add_argument("--size", type=int, default=40, help="Paginated query page size.")
    parser.add_argument("--name", help="Name filter (substring match).")
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _run_domain_object_config(args: argparse.Namespace) -> int:
    from atomic_ops.runner.domain_object import (
        build_domain_object_payload,
        validate_domain_object_payload,
    )

    def _build():
        return build_domain_object_payload(
            name=getattr(args, "name"),
            domains=_arg_list(args, "domain"),
            desc=getattr(args, "desc", "") or "",
        )

    return _run_domain_object(args, "fw_config_domain_object", _build, validate_via=validate_domain_object_payload)


def _run_domain_object_delete(args: argparse.Namespace) -> int:
    from atomic_ops.runner.domain_object import (
        build_domain_object_delete_payload,
        validate_domain_object_delete_payload,
    )

    _require_arg(args, "name")
    return _run_domain_object(
        args,
        "fw_delete_domain_object",
        payload_builder=lambda: build_domain_object_delete_payload(name=getattr(args, "name")),
        validate_via=validate_domain_object_delete_payload,
    )


def _run_domain_object_verify(args: argparse.Namespace) -> int:
    return _run_domain_object(args, "fw_verify_domain_object", payload_builder=None)


# ── dispatcher ─────────────────────────────────────────────


def _run_domain_object(args: argparse.Namespace, op_id: str, payload_builder, *, validate_via=None) -> int:
    from atomic_ops.runner.domain_object import (
        build_domain_object_dry_run,
        execute_domain_object,
        load_json_payload,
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
        payload = raw_payload if raw_payload is not None else (payload_builder() if payload_builder else None)
        if validate_via is not None and payload is not None:
            payload = validate_via(payload)

        common_kwargs: dict = {
            "op_id": op_id,
            "base_url": ctx["base_url"],
            "session_file": session_file,
            "auth_header": ctx.get("auth_header", "Authorization"),
            "payload": payload,
            "page": int(getattr(args, "page", 1)),
            "size": int(getattr(args, "size", 40)),
            "name": getattr(args, "name", "") or "",
            "verify_tls": bool(ctx.get("verify_tls")),
            "timeout": float(ctx.get("timeout", 10.0)),
        }
        if not ctx.get("execute"):
            result = build_domain_object_dry_run(**common_kwargs)
        else:
            result = execute_domain_object(**common_kwargs)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )
