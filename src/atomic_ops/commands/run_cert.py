"""Certificate runner commands (localcert-config/update/issue/delete/verify/delete-batch + localcacert-config/verify/delete-batch)."""

from __future__ import annotations

import argparse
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
        CommandSpec(
            name="localcert-config",
            help="Create a local certificate.",
            description="Create an NGFW local certificate (RSA or SM2) through /api/v1/cert/localcert.",
            handler=_run_localcert_config,
            add_args=_add_localcert_args,
        ),
        CommandSpec(
            name="localcert-update",
            help="Update a local certificate definition.",
            description="Update an existing NGFW local certificate name/subject/option.",
            handler=_run_localcert_update,
            add_args=_add_localcert_update_args,
        ),
        CommandSpec(
            name="localcert-issue",
            help="Issue (sign) a local certificate.",
            description="Sign a pending NGFW local certificate through the /api/v1/cert/localcert PUT issue flow.",
            handler=_run_localcert_issue,
            add_args=_add_localcert_issue_args,
        ),
        CommandSpec(
            name="localcert-delete",
            help="Delete a local certificate.",
            description="Delete a single NGFW local certificate by numeric id (DELETE ?id=).",
            handler=_run_localcert_delete,
            add_args=_add_delete_args,
        ),
        CommandSpec(
            name="localcert-verify",
            help="Verify local certificates.",
            description="Query NGFW local certificates through /api/v1/cert/localcert.",
            handler=_run_localcert_verify,
            add_args=_add_verify_args,
        ),
        CommandSpec(
            name="localcert-delete-batch",
            help="Delete multiple local certificates.",
            description="Batch-delete NGFW local certificates by numeric id.",
            handler=_run_localcert_delete_batch,
            add_args=_add_delete_batch_args,
        ),
        CommandSpec(
            name="localcacert-config",
            help="Create a local CA certificate.",
            description="Create an NGFW self-signed local CA certificate through /api/v1/cert/localcacert.",
            handler=_run_localcacert_config,
            add_args=_add_localcacert_args,
        ),
        CommandSpec(
            name="localcacert-verify",
            help="Verify local CA certificates.",
            description="Query NGFW local CA certificates through /api/v1/cert/localcacert.",
            handler=_run_localcacert_verify,
            add_args=_add_verify_args,
        ),
        CommandSpec(
            name="localcacert-delete-batch",
            help="Delete multiple local CA certificates.",
            description="Batch-delete NGFW local CA certificates by numeric id.",
            handler=_run_localcacert_delete_batch,
            add_args=_add_delete_batch_args,
        ),
        CommandSpec(
            name="cacert-verify",
            help="Verify trusted (imported) CA certificates.",
            description="Query NGFW trusted CA store through /api/v1/cert/cacert.",
            handler=_run_cacert_verify,
            add_args=_add_verify_args,
        ),
        CommandSpec(
            name="cacert-delete-batch",
            help="Delete multiple trusted (imported) CA certificates.",
            description="Batch-delete NGFW trusted CA entries by numeric id.",
            handler=_run_cacert_delete_batch,
            add_args=_add_delete_batch_args,
        ),
        CommandSpec(
            name="download",
            help="Export a local certificate (PFX) or local CA (cert/key).",
            description=(
                "Trigger PUT /api/v1/cert/download (funcType localcert|localCA|CAcert|certcrl) "
                "and fetch the bytes via GET /api/v1/downloadfile as one folded workflow. "
                "2026-11-21 实测：localcert+pfx 导出含私钥的本地证书；localCA+cert/key 导出本地 CA。"
            ),
            handler=_run_cert_download,
            add_args=_add_cert_download_args,
        ),
        CommandSpec(
            name="import-localcert",
            help="Import a local certificate (PEM+key or PFX/P12).",
            description=(
                "Stage the certificate (and PEM key) via POST /api/v1/upload (module=localcert)"
                " and register it via PUT /api/v1/cert/upload (funcType=localcert), then look up"
                " the numeric id. 2026-11-20 实机：certType 仅 pem/pfx；pem 必须另给 key 文件。"
            ),
            handler=_run_import_localcert,
            add_args=_add_import_localcert_args,
        ),
        CommandSpec(
            name="import-localca",
            help="Import a CA certificate (localCA or trusted CAcert).",
            description=(
                "Stage the CA certificate (and optional PEM key) via POST /api/v1/upload"
                " (module=localcacert for funcType=localCA, module=cacert for funcType=CAcert)"
                " and register it via PUT /api/v1/cert/upload, then look up the numeric id."
                " 2026-11-23 实测：CA 不能用 module=localcert 暂存（会报密钥类型不匹配）。"
            ),
            handler=_run_import_localca,
            add_args=_add_import_localca_args,
        ),
        CommandSpec(
            name="crl-config",
            help="Upload and register a CRL certificate.",
            description=(
                "Stage a local .crl file (POST /api/v1/upload) and register it "
                "(PUT /api/v1/cert/upload) as one folded workflow."
            ),
            handler=_run_crl_config,
            add_args=_add_crl_config_args,
        ),
        CommandSpec(
            name="crl-verify",
            help="Query CRL certificates.",
            description="Query NGFW CRL certificates through /api/v1/cert/certcrl.",
            handler=_run_crl_verify,
            add_args=_add_crl_verify_args,
        ),
        CommandSpec(
            name="crl-download",
            help="Download a CRL certificate.",
            description=(
                "Trigger a CRL download (PUT /api/v1/cert/download) and fetch the bytes "
                "(GET /api/v1/downloadfile) as one folded workflow."
            ),
            handler=_run_crl_download,
            add_args=_add_crl_download_args,
        ),
        CommandSpec(
            name="crl-delete-batch",
            help="Delete multiple CRL certificates.",
            description="Batch-delete NGFW CRL certificates by id.",
            handler=_run_crl_delete_batch,
            add_args=_add_delete_batch_args,
        ),
    )


def _add_payload_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--payload-file", help="Path to a complete JSON request payload.")
    parser.add_argument("--payload-json", help="Complete JSON request payload.")


def _add_subject_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--country", default="", help="Subject country field.")
    parser.add_argument("--state", default="", help="Subject state field.")
    parser.add_argument("--location", default="", help="Subject location field.")
    parser.add_argument("--organization", default="", help="Subject organization field.")
    parser.add_argument("--organ-unit", default="", help="Subject organizational unit field.")


def _add_localcert_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name", help="Local certificate name. Required unless --payload-json/--payload-file is given.")
    parser.add_argument("--key-type", default="RSA", choices=["RSA", "SM2"], help="Certificate key algorithm.")
    parser.add_argument("--key-length", type=int, default=2048, help="RSA key length (ignored for SM2).")
    _add_subject_args(parser)
    _add_payload_args(parser)


def _add_localcert_update_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", help="Local certificate numeric id to update. Required unless --payload-json/--payload-file is given.")
    _add_localcert_args(parser)


def _add_localcert_issue_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", help="Local certificate numeric id to issue/sign.")
    parser.add_argument("--name", help="Local certificate name (e.g. teA.csr/.crt); resolved to its numeric id at runtime.")
    parser.add_argument("--cacert", default="defaultLocalCA.crt", help="CA certificate file to sign with.")
    parser.add_argument("--option", default="1", help="Issue option value.")
    parser.add_argument("--time-length", type=int, default=30, help="Certificate validity length in days.")
    _add_payload_args(parser)


def _add_localcacert_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name", help="Local CA certificate name. Required unless --payload-json/--payload-file is given.")
    parser.add_argument("--key-type", default="RSA", choices=["RSA", "SM2"], help="Certificate key algorithm.")
    parser.add_argument("--time-length", type=int, default=30, help="Certificate validity length in days.")
    _add_subject_args(parser)
    _add_payload_args(parser)


def _add_delete_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", help="Certificate numeric id to delete.")
    parser.add_argument("--name", help="Certificate name; resolved to its numeric id at runtime.")


def _add_delete_batch_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--id",
        action="append",
        default=[],
        help="Certificate numeric id to delete. May be repeated for batch operations.",
    )
    parser.add_argument(
        "--name",
        action="append",
        default=[],
        help="Certificate name to delete; resolved to its numeric id at runtime.",
    )


def _add_verify_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--page", type=int, default=1, help="Paginated query page.")
    parser.add_argument("--size", type=int, default=40, help="Paginated query page size.")
    parser.add_argument("--keywords", default="", help="Keyword filter for the query.")


def _add_import_localcert_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--file", help="Certificate file to stage (.crt/.cer/.pem or .pfx/.p12).")
    parser.add_argument("--key-file", default="", help="Private key file for PEM import (staged separately).")
    parser.add_argument("--cert-name", help="Registered certificate name. Defaults to the --file basename.")
    parser.add_argument("--key-name", default="", help="Registered key name. Defaults to the --key-file basename.")
    parser.add_argument("--cert-type", default="pem", choices=["pem", "pfx"], help="Import container type (default pem).")
    parser.add_argument("--pfx-passwd", default="", help="PKCS#12 passphrase for pfx import.")
    parser.add_argument("--key-passwd", default="", help="Private-key passphrase, when required.")
    parser.add_argument("--upload-type", default="local", choices=["local", "http"], help="local stages --file; http fetches --url-name.")
    parser.add_argument("--url-name", default="", help="Source URL for --upload-type http.")
    # 2026-11-23 CERT-008：国密双证书导入（UI 抓包口径：keyType=SM2 + localCertOpt）
    parser.add_argument("--key-type", default="RSA", choices=["RSA", "SM2"], help="Certificate key algorithm (RSA default).")
    parser.add_argument("--enc-file", default="", help="SM2 encryption certificate/PFX file to stage.")
    parser.add_argument("--enc-key-file", default="", help="SM2 encryption private key file to stage.")
    parser.add_argument("--gm-name", default="", help="SM2 display name (localCertOpt.gmName).")
    parser.add_argument("--enc-pfx-passwd", default="", help="Passphrase of the SM2 encryption PFX.")
    parser.add_argument("--ca-type", default="localCA", help="localCertOpt.caType (default localCA).")
    parser.add_argument("--ca-name", default="", help="localCertOpt.caName (empty = auto).")
    _add_payload_args(parser)


def _run_import_localcert(args: argparse.Namespace) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.cert import build_import_localcert_payload, execute_import_localcert

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning(
                {"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."},
                output_format,
            )
        session_file = resolve_session_file(ctx.get("session_file"))
        upload_file = getattr(args, "file", "") or ""
        upload_key_file = getattr(args, "key_file", "") or ""
        raw_payload = load_json_payload(
            payload_file=getattr(args, "payload_file", None),
            payload_json=getattr(args, "payload_json", None),
        )
        if raw_payload is not None:
            payload = raw_payload
        else:
            cert_name = getattr(args, "cert_name", "") or (Path(upload_file).name if upload_file else "")
            key_name = getattr(args, "key_name", "") or (Path(upload_key_file).name if upload_key_file else "")
            enc_file = getattr(args, "enc_file", "") or ""
            enc_key_file = getattr(args, "enc_key_file", "") or ""
            gm_name = getattr(args, "gm_name", "") or ""
            local_cert_opt = None
            if gm_name or enc_file:
                local_cert_opt = {
                    "choosekey": False,
                    "gmName": gm_name,
                    "encCertName": Path(enc_file).name if enc_file else "",
                    "encKeyName": Path(enc_key_file).name if enc_key_file else "",
                    "encPfxPasswd": getattr(args, "enc_pfx_passwd", "") or "",
                    "caType": getattr(args, "ca_type", "localCA") or "localCA",
                    "caName": getattr(args, "ca_name", "") or "",
                }
            payload = build_import_localcert_payload(
                cert_name=cert_name,
                key_name=key_name,
                cert_type=getattr(args, "cert_type", "pem") or "pem",
                pfx_passwd=getattr(args, "pfx_passwd", "") or "",
                key_passwd=getattr(args, "key_passwd", "") or "",
                upload_type=getattr(args, "upload_type", "local") or "local",
                url_name=getattr(args, "url_name", "") or "",
                key_type=getattr(args, "key_type", "RSA") or "RSA",
                local_cert_opt=local_cert_opt,
            )
        if not ctx.get("execute"):
            result = {
                "op_id": "fw_import_localcert",
                "status": "dry_run",
                "execute_required": True,
                "request": {
                    "commands": [
                        "POST /api/v1/upload (module=localcert, file)",
                        *(["POST /api/v1/upload (module=localcert, key)"] if upload_key_file else []),
                        "PUT /api/v1/cert/upload (funcType=localcert)",
                    ],
                    "payload": payload,
                },
                "file": upload_file,
                "key_file": upload_key_file,
                "session_file": str(session_file),
                "verify_tls": bool(ctx.get("verify_tls")),
                "timeout": float(ctx.get("timeout", 30.0)),
            }
        else:
            result = execute_import_localcert(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                upload_file=upload_file,
                upload_key_file=upload_key_file,
                upload_enc_file=getattr(args, "enc_file", "") or "",
                upload_enc_key_file=getattr(args, "enc_key_file", "") or "",
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 30.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_import_localca_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--file", help="CA certificate file to stage (.crt/.pem).")
    parser.add_argument("--key-file", default="", help="Private key file for a local CA (staged separately, optional).")
    parser.add_argument("--cert-name", help="Registered CA name. Defaults to the --file basename.")
    parser.add_argument("--key-name", default="", help="Registered key name. Defaults to the --key-file basename.")
    parser.add_argument("--func-type", default="localCA", choices=list(["localCA", "CAcert"]),
                        help="localCA (module=localcacert) or CAcert trusted CA (module=cacert). Default localCA.")
    parser.add_argument("--key-type", default="RSA", choices=["RSA", "SM2"], help="CA key algorithm.")
    parser.add_argument("--upload-type", default="local", choices=["local", "http"], help="local stages --file; http fetches --url-name.")
    parser.add_argument("--url-name", default="", help="Source URL for --upload-type http.")
    _add_payload_args(parser)


def _run_import_localca(args: argparse.Namespace) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.cert import (
        CA_IMPORT_MODULES,
        build_import_localca_payload,
        execute_import_localca,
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
        upload_file = getattr(args, "file", "") or ""
        upload_key_file = getattr(args, "key_file", "") or ""
        func_type = getattr(args, "func_type", "localCA") or "localCA"
        raw_payload = load_json_payload(
            payload_file=getattr(args, "payload_file", None),
            payload_json=getattr(args, "payload_json", None),
        )
        if raw_payload is not None:
            payload = raw_payload
            func_type = str((payload.get("val") or {}).get("funcType") or func_type)
        else:
            cert_name = getattr(args, "cert_name", "") or (Path(upload_file).name if upload_file else "")
            key_name = getattr(args, "key_name", "") or (Path(upload_key_file).name if upload_key_file else "")
            payload = build_import_localca_payload(
                cert_name=cert_name,
                key_name=key_name,
                func_type=func_type,
                key_type=getattr(args, "key_type", "RSA") or "RSA",
                upload_type=getattr(args, "upload_type", "local") or "local",
                url_name=getattr(args, "url_name", "") or "",
            )
        module = CA_IMPORT_MODULES.get(func_type, "localcacert")
        if not ctx.get("execute"):
            result = {
                "op_id": "fw_import_localca",
                "status": "dry_run",
                "execute_required": True,
                "request": {
                    "commands": [
                        f"POST /api/v1/upload (module={module}, file)",
                        *([f"POST /api/v1/upload (module={module}, key)"] if upload_key_file else []),
                        f"PUT /api/v1/cert/upload (funcType={func_type})",
                    ],
                    "payload": payload,
                },
                "file": upload_file,
                "key_file": upload_key_file,
                "func_type": func_type,
                "session_file": str(session_file),
                "verify_tls": bool(ctx.get("verify_tls")),
                "timeout": float(ctx.get("timeout", 30.0)),
            }
        else:
            result = execute_import_localca(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                upload_file=upload_file,
                upload_key_file=upload_key_file,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 30.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_crl_config_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--file",
        help="Local .crl file to stage. Required for --upload-type local (the default).",
    )
    parser.add_argument(
        "--cert-name",
        help="Registered certificate name. Defaults to the --file basename.",
    )
    parser.add_argument(
        "--upload-type",
        default="local",
        choices=["local", "http"],
        help="How the device obtains the file: local stages --file; http fetches --url-name.",
    )
    parser.add_argument("--key-type", default="RSA", choices=["RSA", "SM2"], help="CRL key algorithm.")
    parser.add_argument("--key-name", default="", help="Key name accompanying the CRL.")
    parser.add_argument("--cert-type", default="", help="Certificate type value.")
    parser.add_argument("--pfx-passwd", default="", help="PKCS#12 passphrase, when the CRL ships with one.")
    parser.add_argument("--key-passwd", default="", help="Private key passphrase, when one is required.")
    parser.add_argument("--url-name", default="", help="Source URL for --upload-type http.")
    parser.add_argument("--crl-auto-up-time", default="", help="Automatic CRL update time value.")
    _add_payload_args(parser)


def _add_crl_verify_args(parser: argparse.ArgumentParser) -> None:
    _add_verify_args(parser)


def _add_crl_download_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--cert-name", required=True, help="Registered CRL certificate name to download.")
    parser.add_argument(
        "--file-type",
        default="cert",
        choices=["cert", "key", "pfx", "csr"],
        help="Which artifact to download.",
    )
    parser.add_argument("--pfx-passwd", default="", help="PKCS#12 passphrase, when downloading file-type pfx.")
    parser.add_argument("--out", required=True, help="Local path to write the downloaded bytes to.")
    _add_payload_args(parser)


def _run_localcert_config(args: argparse.Namespace) -> int:
    return _run_cert(args, "fw_config_localcert")


def _run_localcert_update(args: argparse.Namespace) -> int:
    return _run_cert(args, "fw_update_localcert")


def _resolve_localcert_id(args: argparse.Namespace, name: str) -> str:
    """按证书名反查数值 id（issue/delete 只认数值 id，用例无法预知）。"""
    from atomic_ops.runner.cert import execute_cert

    ctx = resolve_run_context(args)
    session_file = resolve_session_file(ctx.get("session_file"))
    res = execute_cert(
        op_id="fw_verify_localcert",
        base_url=ctx["base_url"],
        session_file=session_file,
        auth_header=ctx.get("auth_header", "Authorization"),
        payload=None,
        page=1,
        size=200,
        keywords=name,
        verify_tls=bool(ctx.get("verify_tls")),
        timeout=float(ctx.get("timeout", 30.0)),
    )
    vals = ((res or {}).get("response") or {}).get("vals") or []
    candidates = {name, f"{name}.csr", f"{name}.crt"}
    match = next((v for v in vals if str(v.get("name")) in candidates), None)
    if match is None and vals:
        # 退一步按前缀匹配（teA -> teA.crt / teA.csr）
        match = next((v for v in vals if str(v.get("name", "")).startswith(name)), None)
    if match is None:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Local certificate not found by name.",
            {"name": name, "available": [v.get("name") for v in vals]},
        )
    return str(match.get("id"))


def _resolve_or_report(args: argparse.Namespace, resolver, name: str):
    """解析名称 -> 数值 id；失败时按 CLI 统一错误信封输出并返回 None。"""
    try:
        return resolver(args, name)
    except RunnerError as exc:
        ctx = resolve_run_context(args)
        write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            ctx.get("output_format", "yaml"),
        )
        return None


def _run_localcert_issue(args: argparse.Namespace) -> int:
    if not getattr(args, "id", None):
        name = getattr(args, "name", None)
        if not name:
            _require_arg(args, "id")
        resolved = _resolve_or_report(args, _resolve_localcert_id, name)
        if resolved is None:
            return 1
        args.id = resolved
    return _run_cert(args, "fw_update_localcert", variant="issue")


def _run_localcert_delete(args: argparse.Namespace) -> int:
    if not getattr(args, "id", None):
        name = getattr(args, "name", None)
        if not name:
            _require_arg(args, "id")
        resolved = _resolve_or_report(args, _resolve_localcert_id, name)
        if resolved is None:
            return 1
        args.id = resolved
    return _run_cert(args, "fw_delete_localcert")


def _add_cert_download_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--cert-name", required=True, help="Registered certificate / CA name to export.")
    parser.add_argument("--func-type", default="localcert", choices=["localcert", "localCA", "CAcert", "certcrl"],
                        help="Artifact family: localcert (local cert), localCA, CAcert, certcrl.")
    parser.add_argument("--file-type", default="pfx", choices=["cert", "key", "pfx", "crl"],
                        help="Which artifact to export (pfx = cert+key for localcert).")
    parser.add_argument("--pfx-passwd", default="", help="Passphrase used when exporting/importing PFX.")
    parser.add_argument("--out", required=True, help="Local path to write the exported bytes to.")
    _add_payload_args(parser)


def _run_cert_download(args: argparse.Namespace) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.cert import build_cert_download_payload, execute_cert_download

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        if not ctx.get("verify_tls"):
            write_warning(
                {"warning_code": "TLS_VERIFY_DISABLED", "message": "Device TLS verification is disabled."},
                output_format,
            )
        session_file = resolve_session_file(ctx.get("session_file"))
        out = getattr(args, "out")
        raw_payload = load_json_payload(
            payload_file=getattr(args, "payload_file", None),
            payload_json=getattr(args, "payload_json", None),
        )
        payload = raw_payload or build_cert_download_payload(
            cert_name=getattr(args, "cert_name"),
            func_type=getattr(args, "func_type", "localcert"),
            file_type=getattr(args, "file_type", "pfx"),
            pfx_passwd=getattr(args, "pfx_passwd", "") or "",
        )
        if not ctx.get("execute"):
            result = {
                "op_id": "fw_download_cert",
                "status": "dry_run",
                "execute_required": True,
                "request": {"command": "PUT /api/v1/cert/download + GET /api/v1/downloadfile", "payload": payload},
                "out": out,
                "session_file": str(session_file),
                "verify_tls": bool(ctx.get("verify_tls")),
                "timeout": float(ctx.get("timeout", 30.0)),
            }
        else:
            result = execute_cert_download(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                output_path=out,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 30.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_localcert_verify(args: argparse.Namespace) -> int:
    return _run_cert(args, "fw_verify_localcert")


def _run_localcert_delete_batch(args: argparse.Namespace) -> int:
    if getattr(args, "name", None):
        resolved = []
        for n in args.name:
            rid = _resolve_or_report(args, _resolve_localcert_id, n)
            if rid is None:
                return 1
            resolved.append(rid)
        args.id = list(getattr(args, "id", []) or []) + resolved
    _require_arg(args, "id")
    return _run_cert(args, "fw_delete_batch_localcert")


def _run_localcacert_config(args: argparse.Namespace) -> int:
    return _run_cert(args, "fw_config_localcacert")


def _run_localcacert_verify(args: argparse.Namespace) -> int:
    return _run_cert(args, "fw_verify_localcacert")


def _resolve_localcacert_id(args: argparse.Namespace, name: str) -> str:
    from atomic_ops.runner.cert import execute_cert

    ctx = resolve_run_context(args)
    session_file = resolve_session_file(ctx.get("session_file"))
    res = execute_cert(
        op_id="fw_verify_localcacert",
        base_url=ctx["base_url"],
        session_file=session_file,
        auth_header=ctx.get("auth_header", "Authorization"),
        payload=None,
        page=1,
        size=200,
        keywords=name,
        verify_tls=bool(ctx.get("verify_tls")),
        timeout=float(ctx.get("timeout", 30.0)),
    )
    vals = ((res or {}).get("response") or {}).get("vals") or []
    candidates = {name, f"{name}.crt"}
    match = next((v for v in vals if str(v.get("name")) in candidates), None)
    if match is None and vals:
        match = next((v for v in vals if str(v.get("name", "")).startswith(name)), None)
    if match is None:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Local CA certificate not found by name.",
            {"name": name, "available": [v.get("name") for v in vals]},
        )
    return str(match.get("id"))


def _run_localcacert_delete_batch(args: argparse.Namespace) -> int:
    if getattr(args, "name", None):
        resolved = []
        for n in args.name:
            rid = _resolve_or_report(args, _resolve_localcacert_id, n)
            if rid is None:
                return 1
            resolved.append(rid)
        args.id = list(getattr(args, "id", []) or []) + resolved
    _require_arg(args, "id")
    return _run_cert(args, "fw_delete_batch_localcacert")


def _run_cacert_verify(args: argparse.Namespace) -> int:
    return _run_cert(args, "fw_verify_cacert")


def _resolve_cacert_id(args: argparse.Namespace, name: str) -> str:
    from atomic_ops.runner.cert import execute_cert

    ctx = resolve_run_context(args)
    session_file = resolve_session_file(ctx.get("session_file"))
    res = execute_cert(
        op_id="fw_verify_cacert",
        base_url=ctx["base_url"],
        session_file=session_file,
        auth_header=ctx.get("auth_header", "Authorization"),
        payload=None,
        page=1,
        size=200,
        keywords=name,
        verify_tls=bool(ctx.get("verify_tls")),
        timeout=float(ctx.get("timeout", 30.0)),
    )
    vals = ((res or {}).get("response") or {}).get("vals") or []
    candidates = {name, f"{name}.crt"}
    match = next((v for v in vals if str(v.get("name")) in candidates), None)
    if match is None and vals:
        match = next((v for v in vals if str(v.get("name", "")).startswith(name)), None)
    if match is None:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Trusted CA certificate not found by name.",
            {"name": name, "available": [v.get("name") for v in vals]},
        )
    return str(match.get("id"))


def _run_cacert_delete_batch(args: argparse.Namespace) -> int:
    if getattr(args, "name", None):
        resolved = []
        for n in args.name:
            rid = _resolve_or_report(args, _resolve_cacert_id, n)
            if rid is None:
                return 1
            resolved.append(rid)
        args.id = list(getattr(args, "id", []) or []) + resolved
    _require_arg(args, "id")
    return _run_cert(args, "fw_delete_batch_cacert")


def _run_crl_config(args: argparse.Namespace) -> int:
    return _run_crl(args, "fw_config_crl")

def _run_crl_verify(args: argparse.Namespace) -> int:
    return _run_crl(args, "fw_verify_crl")


def _run_crl_download(args: argparse.Namespace) -> int:
    _require_arg(args, "cert_name")
    _require_arg(args, "out")
    return _run_crl(args, "fw_download_crl")


def _run_crl_delete_batch(args: argparse.Namespace) -> int:
    _require_arg(args, "id")
    return _run_crl(args, "fw_delete_batch_crl")


def _run_crl(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.crl import (
        build_crl_batch_delete_payload,
        build_crl_download_payload,
        build_crl_dry_run,
        build_crl_upload_payload,
        execute_crl,
        validate_crl_payload,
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
        page = int(getattr(args, "page", 1))
        size = int(getattr(args, "size", 40))
        keywords = getattr(args, "keywords", "") or ""
        upload_file = getattr(args, "file", "") or ""
        output_path = getattr(args, "out", "") or ""
        payload: dict[str, Any] | None

        raw_payload = load_json_payload(
            payload_file=getattr(args, "payload_file", None),
            payload_json=getattr(args, "payload_json", None),
        )
        if raw_payload is not None:
            payload = raw_payload
        elif op_id == "fw_config_crl":
            upload_type = getattr(args, "upload_type", "local")
            cert_name = getattr(args, "cert_name", "") or ""
            if not cert_name:
                if upload_type != "local":
                    raise RunnerError(
                        "RUNNER_VALIDATION_FAILED",
                        "CRL cert_name is required unless --upload-type local derives it from the file.",
                        {"field": "cert_name"},
                    )
                _require_arg(args, "file")
                cert_name = Path(upload_file).expanduser().name
            payload = build_crl_upload_payload(
                cert_name=cert_name,
                upload_type=upload_type,
                key_type=getattr(args, "key_type", "RSA"),
                cert_type=getattr(args, "cert_type", "") or "",
                key_name=getattr(args, "key_name", "") or "",
                pfx_passwd=getattr(args, "pfx_passwd", "") or "",
                key_passwd=getattr(args, "key_passwd", "") or "",
                url_name=getattr(args, "url_name", "") or "",
                crl_auto_up_time=getattr(args, "crl_auto_up_time", "") or "",
            )
        elif op_id == "fw_download_crl":
            payload = build_crl_download_payload(
                cert_name=getattr(args, "cert_name"),
                file_type=getattr(args, "file_type", "cert"),
                pfx_passwd=getattr(args, "pfx_passwd", "") or "",
            )
        elif op_id == "fw_delete_batch_crl":
            payload = build_crl_batch_delete_payload(entry_ids=_arg_list(args, "id"))
            payload = validate_crl_payload(payload, op_id=op_id)
        else:
            payload = None

        runner_kwargs = {
            "op_id": op_id,
            "base_url": ctx["base_url"],
            "session_file": session_file,
            "auth_header": ctx.get("auth_header", "Authorization"),
            "payload": payload,
            "page": page,
            "size": size,
            "keywords": keywords,
            "upload_file": upload_file,
            "output_path": output_path,
            "verify_tls": bool(ctx.get("verify_tls")),
            "timeout": float(ctx.get("timeout", 10.0)),
        }
        if not ctx.get("execute"):
            result = build_crl_dry_run(**runner_kwargs)
        else:
            result = execute_crl(**runner_kwargs)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_cert(args: argparse.Namespace, op_id: str, *, variant: str | None = None) -> int:
    from atomic_ops.runner._payload import load_json_payload
    from atomic_ops.runner.cert import (
        CACERT_RESOURCE,
        LOCALCACERT_RESOURCE,
        LOCALCERT_RESOURCE,
        build_cert_batch_delete_payload,
        build_cert_dry_run,
        build_localcacert_payload,
        build_localcert_issue_payload,
        build_localcert_payload,
        build_localcert_update_payload,
        execute_cert,
        validate_cert_payload,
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
        page = int(getattr(args, "page", 1))
        size = int(getattr(args, "size", 40))
        keywords = getattr(args, "keywords", "") or ""
        payload: dict[str, Any] | None

        if op_id in {"fw_config_localcert", "fw_update_localcert"}:
            if variant == "issue":
                raw_payload = load_json_payload(
                    payload_file=getattr(args, "payload_file", None),
                    payload_json=getattr(args, "payload_json", None),
                )
                if raw_payload is not None:
                    payload = raw_payload
                else:
                    _require_arg(args, "id")
                    payload = build_localcert_issue_payload(
                        entry_id=_single_arg(args, "id") or "",
                        cacert=getattr(args, "cacert", "defaultLocalCA.crt"),
                        option=getattr(args, "option", "1"),
                        time_length=int(getattr(args, "time_length", 30)),
                    )
            else:
                raw_payload = load_json_payload(
                    payload_file=getattr(args, "payload_file", None),
                    payload_json=getattr(args, "payload_json", None),
                )
                if raw_payload is not None:
                    payload = raw_payload
                else:
                    _require_arg(args, "name")
                    subject = _subject_from_args(args)
                    if op_id == "fw_config_localcert":
                        payload = build_localcert_payload(
                            name=getattr(args, "name"),
                            subject=subject,
                            key_type=getattr(args, "key_type", "RSA"),
                            key_length=int(getattr(args, "key_length", 2048)),
                        )
                    else:
                        _require_arg(args, "id")
                        payload = build_localcert_update_payload(
                            entry_id=_single_arg(args, "id") or "",
                            name=getattr(args, "name"),
                            subject=subject,
                            key_type=getattr(args, "key_type", "RSA"),
                            key_length=int(getattr(args, "key_length", 2048)),
                        )
        elif op_id == "fw_config_localcacert":
            raw_payload = load_json_payload(
                payload_file=getattr(args, "payload_file", None),
                payload_json=getattr(args, "payload_json", None),
            )
            if raw_payload is not None:
                payload = raw_payload
            else:
                _require_arg(args, "name")
                payload = build_localcacert_payload(
                    name=getattr(args, "name"),
                    subject=_subject_from_args(args),
                    key_type=getattr(args, "key_type", "RSA"),
                    time_length=int(getattr(args, "time_length", 30)),
                )
        elif op_id == "fw_delete_localcert":
            payload = {"id": _single_arg(args, "id") or ""}
        elif op_id in {"fw_delete_batch_localcert", "fw_delete_batch_localcacert", "fw_delete_batch_cacert"}:
            if op_id == "fw_delete_batch_localcert":
                resource = LOCALCERT_RESOURCE
            elif op_id == "fw_delete_batch_localcacert":
                resource = LOCALCACERT_RESOURCE
            else:
                resource = CACERT_RESOURCE
            entry_ids = _arg_list(args, "id")
            payload = build_cert_batch_delete_payload(entry_ids=entry_ids, resource=resource)
            payload = validate_cert_payload(payload, op_id=op_id)
        else:
            payload = None

        if not ctx.get("execute"):
            result = build_cert_dry_run(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                page=page,
                size=size,
                keywords=keywords,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_cert(
                op_id=op_id,
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                payload=payload,
                page=page,
                size=size,
                keywords=keywords,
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


def _subject_from_args(args: argparse.Namespace) -> dict[str, str]:
    return {
        "country": getattr(args, "country", "") or "",
        "state": getattr(args, "state", "") or "",
        "location": getattr(args, "location", "") or "",
        "organization": getattr(args, "organization", "") or "",
        "organUnit": getattr(args, "organ_unit", "") or "",
    }
