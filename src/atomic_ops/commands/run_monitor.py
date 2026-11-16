"""Monitor-family commands (tgfw-monitor control plane).

监控原子操作不是设备 atom：它们读取环境文件的 ``monitor`` 段，经 SSH 在监控
服务器上执行 tgfw-monitor 的脚本。CLI 形状见
``skills/tgfw-monitor/CONTRACT.md`` §3：

    run monitor query       按 [start,end] 查询已采集数据
    run monitor start       启动/确保设备采集（写操作，需 --execute）
    run monitor stop        停止设备采集（写操作，需 --execute）
    run monitor env-set     环境切换：停旧设备、启新设备（写操作，需 --execute）
    run monitor set-interval 临时采样周期（写操作，需 --execute）
    run monitor time-check  DUT 与监控服务器时间偏差（只读）

返回约定：
- 监控语义状态放在 ``data.status``（OK / NO_MONITOR / INSUFFICIENT_SAMPLES /
  TIME_SKEW / ERROR），与 CONTRACT.md §4 一致；
- 监控服务器不可达/返回不可解析时仍返回 envelope（rc=0），由用例决定 PASS/FAIL；
- 配置/凭据类错误走 CliError（rc 非 0）。
"""

from __future__ import annotations

import argparse
import json
import os
import shlex

import yaml

from atomic_ops.commands import CommandGroup, CommandSpec
from atomic_ops.commands.run import _write_output, resolve_run_context
from atomic_ops.errors import CliError, write_error

DEFAULT_WORK_DIR = "/opt/tgfw-monitor"
DEFAULT_SKILL_DIR = "skill"
DEFAULT_SERVER_ENV_FILE = "topology/.env"
DEFAULT_CONFIG = "skill/config/monitor.example.yaml"
DEFAULT_PASSWORD_ENV = "MONITOR_SSH_PASSWORD"
DEFAULT_INTERVAL = 30
DEFAULT_DURATION = 86400
DEFAULT_MAX_OFFSET = 2.0
DEFAULT_SSH_TIMEOUT = 180.0


class MonitorError(Exception):
    """监控原子操作的本地/传输错误（不直接抛出，由 handler 转为状态）。"""


def build_subtree() -> tuple[CommandGroup, ...]:
    return (
        CommandGroup(
            name="monitor",
            help="tgfw-monitor operations (query/start/stop/env-set/set-interval/time-check).",
            description=(
                "tgfw-monitor control-plane operations. They read the monitor section "
                "from the environment file and run tgfw-monitor scripts on the monitor "
                "server over SSH."
            ),
            children=(
                CommandSpec(
                    name="query",
                    help="Query monitor data in a time window.",
                    description="Query collected monitor data for [start,end] and return normalized anomalies.",
                    handler=_run_query,
                    add_args=_add_query_args,
                ),
                CommandSpec(
                    name="export",
                    help="Export anomalies in a time window (CSV/JSON).",
                    description=(
                        "Export normalized anomalies for [start,end] from monitor data. "
                        "Read-only: writes an export file on the monitor server; "
                        "--output additionally copies it to the local machine."
                    ),
                    handler=_run_export,
                    add_args=_add_export_args,
                ),
                CommandSpec(
                    name="start",
                    help="Ensure monitoring collection for a device.",
                    description="Start (or reuse) the monitor collector for a device (write; requires --execute).",
                    handler=_run_start,
                    add_args=_add_start_args,
                ),
                CommandSpec(
                    name="stop",
                    help="Stop monitoring collection for a device.",
                    description="Stop the monitor collector for a device (write; requires --execute).",
                    handler=_run_stop,
                    add_args=_add_stop_args,
                ),
                CommandSpec(
                    name="env-set",
                    help="Switch monitored devices with the environment.",
                    description="Stop collectors of the previous environment and start the new ones (write; requires --execute).",
                    handler=_run_env_set,
                    add_args=_add_env_set_args,
                ),
                CommandSpec(
                    name="set-interval",
                    help="Temporarily change the sampling interval.",
                    description="Set a temporary sampling interval with TTL; the collector restores the default afterwards (write; requires --execute).",
                    handler=_run_set_interval,
                    add_args=_add_set_interval_args,
                ),
                CommandSpec(
                    name="time-check",
                    help="Check DUT vs monitor-server clock offsets.",
                    description="Compare DUT and monitor-server epochs and report offsets (read-only).",
                    handler=_run_time_check,
                    add_args=_add_time_check_args,
                ),
                CommandSpec(
                    name="time-sync",
                    help="Synchronize DUT clocks to the monitor server (write).",
                    description=(
                        "Set skewed DUT clocks to the monitor-server reference time via "
                        "ptm-atomic system time-set (write; requires --execute). "
                        "time_sync.mode=off skips unless --force."
                    ),
                    handler=_run_time_sync,
                    add_args=_add_time_sync_args,
                ),
            ),
        ),
    )


# ── 参数 ──────────────────────────────────────────────────


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--env-file", required=True, help="环境文件路径（读取 monitor 段）")
    parser.add_argument(
        "--password-file",
        default=None,
        help="可选 dotenv 文件；仅当进程环境缺少 password_env 时读取",
    )


def _add_query_args(parser: argparse.ArgumentParser) -> None:
    _add_common_args(parser)
    parser.add_argument("--device", default=None, help="设备名；缺省取 env nodes 中的 DUT")
    parser.add_argument("--start", type=int, required=True, help="窗口起点 epoch 秒")
    parser.add_argument("--end", type=int, required=True, help="窗口终点 epoch 秒")
    parser.add_argument("--exec-id", default=None, help="限定采集任务")
    parser.add_argument("--thresholds-json", default="{}", help="判定阈值 JSON")
    parser.add_argument("--max-offset", type=float, default=None, help="允许时钟偏差秒")


def _add_export_args(parser: argparse.ArgumentParser) -> None:
    _add_common_args(parser)
    parser.add_argument("--device", default=None, help="设备名；缺省取 env nodes 中的 DUT")
    parser.add_argument("--start", type=int, required=True, help="窗口起点 epoch 秒")
    parser.add_argument("--end", type=int, required=True, help="窗口终点 epoch 秒")
    parser.add_argument("--exec-id", default=None, help="限定采集任务")
    parser.add_argument(
        "--export-format",
        choices=("csv", "json"),
        default="csv",
        help="导出格式（csv 默认；json 含 anomalies 全字段）",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="可选：把导出文件复制到本机该路径（缺省只在监控服务器生成）",
    )
    parser.add_argument("--thresholds-json", default="{}", help="判定阈值 JSON")
    parser.add_argument("--max-offset", type=float, default=None, help="允许时钟偏差秒")


def _add_start_args(parser: argparse.ArgumentParser) -> None:
    _add_common_args(parser)
    parser.add_argument("--device", default=None, help="设备名；缺省取 env nodes 中的 DUT")
    parser.add_argument("--exec-id", required=True, help="采集任务 id（通常为用例执行容器 id）")
    parser.add_argument("--interval", type=int, default=DEFAULT_INTERVAL, help="采样间隔秒（1-60）")
    parser.add_argument("--duration", type=int, default=DEFAULT_DURATION, help="采集总时长秒")


def _add_stop_args(parser: argparse.ArgumentParser) -> None:
    _add_common_args(parser)
    parser.add_argument("--device", required=True, help="设备名")
    parser.add_argument("--exec-id", default=None, help="仅当当前任务匹配时停止")


def _add_env_set_args(parser: argparse.ArgumentParser) -> None:
    _add_common_args(parser)
    parser.add_argument("--exec-id", required=True, help="采集任务 id")
    parser.add_argument("--previous-env-file", default=None, help="旧环境文件（用于停旧设备）")
    parser.add_argument("--interval", type=int, default=DEFAULT_INTERVAL)
    parser.add_argument("--duration", type=int, default=DEFAULT_DURATION)


def _add_set_interval_args(parser: argparse.ArgumentParser) -> None:
    _add_common_args(parser)
    parser.add_argument("--device", required=True, help="设备名")
    parser.add_argument("--interval", type=int, required=True, help="临时采样间隔秒（1-60）")
    parser.add_argument("--ttl", type=int, required=True, help="有效期秒（1-3600）")


def _add_time_check_args(parser: argparse.ArgumentParser) -> None:
    _add_common_args(parser)
    parser.add_argument("--device", default=None, help="设备名（逗号分隔）；缺省取 env nodes 中的 DUT")
    parser.add_argument("--max-offset", type=float, default=None, help="允许时钟偏差秒")


def _add_time_sync_args(parser: argparse.ArgumentParser) -> None:
    _add_common_args(parser)
    parser.add_argument("--device", default=None, help="设备名（逗号分隔）；缺省取 env nodes 中的 DUT")
    parser.add_argument("--max-offset", type=float, default=None, help="允许时钟偏差秒")
    parser.add_argument(
        "--force",
        action="store_true",
        help="即使 time_sync.mode=off 也执行校准（显式覆盖）",
    )


# ── 环境/配置 ─────────────────────────────────────────────


def _load_dotenv_if_needed(path: str | None) -> None:
    if not path:
        return
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _load_env_doc(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except OSError as exc:
        raise MonitorError(f"环境文件不可读: {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise MonitorError(f"环境文件不是合法 YAML: {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise MonitorError(f"环境文件顶层必须是映射: {path}")
    return data


def _monitor_cfg(env_doc: dict) -> dict | None:
    cfg = env_doc.get("monitor")
    if not isinstance(cfg, dict) or not cfg.get("host"):
        return None
    return cfg


def _server_work_dir(cfg: dict) -> str:
    return str(cfg.get("work_dir") or DEFAULT_WORK_DIR)


def _server_env_file(cfg: dict) -> str:
    return str(cfg.get("server_env_file") or DEFAULT_SERVER_ENV_FILE)


def _server_config(cfg: dict) -> str:
    return str(cfg.get("config") or DEFAULT_CONFIG)


def _max_offset(cfg: dict, override: float | None) -> float:
    if override is not None:
        return float(override)
    time_sync = cfg.get("time_sync")
    if isinstance(time_sync, dict) and isinstance(time_sync.get("max_offset_s"), (int, float)):
        return float(time_sync["max_offset_s"])
    return DEFAULT_MAX_OFFSET


def _time_sync_mode(cfg: dict) -> str:
    time_sync = cfg.get("time_sync")
    if isinstance(time_sync, dict) and time_sync.get("mode"):
        return str(time_sync["mode"]).strip().lower()
    return "off"


def _env_devices(env_doc: dict) -> list[str]:
    nodes = env_doc.get("nodes")
    if not isinstance(nodes, dict):
        return []
    devices: list[str] = []
    for key, node in nodes.items():
        if not isinstance(node, dict):
            continue
        if str(node.get("node_type") or "").upper() != "DUT":
            continue
        name = node.get("name") or node.get("device_name") or key
        devices.append(str(name).upper())
    return sorted(set(devices))


# ── SSH / 远程执行 ────────────────────────────────────────


def _ssh_auth(cfg: dict) -> tuple[str, str | None]:
    """返回 (password, key_file)。

    凭据优先级：password_env 指向的环境变量；未设置时允许 monitor.key_file
    （私钥路径不是明文凭据；实验室/CI 常用）。两者都缺失才报错。
    """
    password_env = str(cfg.get("password_env") or DEFAULT_PASSWORD_ENV)
    password = os.environ.get(password_env, "")
    key_file = cfg.get("key_file")
    key_path = os.path.expanduser(str(key_file)) if key_file else None
    if not password and not key_path:
        raise MonitorError(
            f"监控服务器凭据缺失：环境变量 {password_env} 未设置，且未配置 monitor.key_file"
            "（凭据只能经环境变量/--password-file 提供）"
        )
    return password, key_path


def _connect_client(cfg: dict, timeout: float):
    """建立监控服务器 SSH 连接（凭据只来自环境变量或 key_file）。"""
    password, key_path = _ssh_auth(cfg)
    try:
        import paramiko
    except ImportError as exc:  # pragma: no cover - 依赖缺失
        raise MonitorError("缺少 paramiko，无法连接监控服务器") from exc
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_kwargs: dict = {
        "port": int(cfg.get("port") or 22),
        "username": str(cfg.get("user") or "root"),
        "timeout": timeout,
        "banner_timeout": timeout,
        "auth_timeout": timeout,
        "allow_agent": False,
        "look_for_keys": False,
    }
    if key_path:
        connect_kwargs["key_filename"] = key_path
    if password:
        connect_kwargs["password"] = password
    client.connect(str(cfg["host"]), **connect_kwargs)
    return client


def _ssh_exec(cfg: dict, command: str, timeout: float) -> tuple[str, str, int]:
    client = None
    try:
        client = _connect_client(cfg, timeout)
        _stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        rc = stdout.channel.recv_exit_status()
        return out, err, rc
    except MonitorError:
        raise
    except Exception as exc:  # - 统一转为监控传输错误
        raise MonitorError(f"监控服务器不可达/执行失败: {type(exc).__name__}: {exc}") from exc
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001, S110 - 关闭失败不影响查询结果
                pass


def _ssh_read_file(cfg: dict, remote_path: str, timeout: float) -> bytes:
    """读取远程导出文件（原始字节）。

    该服务器 SFTP 存在 `Garbage packet received`（登录横幅污染协议流），
    改用 `cat` + 随机哨兵：哨兵之前的 shell 登录横幅全部丢弃，哨兵之后
    原样返回文件字节（保留 BOM/CRLF）。
    """
    token = f"__PM_EXPORT_{os.urandom(8).hex()}__"
    command = f"printf '{token}\\n'; cat {shlex.quote(remote_path)}"
    client = None
    try:
        client = _connect_client(cfg, timeout)
        _stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        raw = stdout.read()
        rc = stdout.channel.recv_exit_status()
        if rc != 0:
            err = stderr.read().decode("utf-8", "replace").strip()[:200]
            raise MonitorError(f"读取远程文件失败 rc={rc}: {err}")
        marker = token.encode("utf-8") + b"\n"
        index = raw.find(marker)
        if index < 0:
            raise MonitorError("读取远程文件失败：未找到内容标记")
        return raw[index + len(marker):]
    except MonitorError:
        raise
    except Exception as exc:  # - 统一转为监控传输错误
        raise MonitorError(f"读取远程文件失败: {type(exc).__name__}: {exc}") from exc
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001, S110 - 关闭失败不影响结果
                pass


_PROXY_ENV_KEYS = (
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
)


def _remote_command(
    cfg: dict,
    script: str,
    argv: list[str],
    *,
    uv_mode: str = "",
) -> str:
    work_dir = _server_work_dir(cfg)
    skill_dir = str(cfg.get("skill_dir") or DEFAULT_SKILL_DIR)
    python = str(cfg.get("python") or "python3")
    parts: list[str] = []
    if uv_mode in ("offline", "online"):
        if uv_mode == "offline":
            # 监控服务器上的代理可能不可达；uv 缓存已含依赖时用 --offline 最稳。
            parts.extend(["env"])
            for key in _PROXY_ENV_KEYS:
                parts.extend(["-u", key])
        parts.extend(["uv", "run"])
        if uv_mode == "offline":
            parts.append("--offline")
        parts.extend(
            [
                "--python",
                "3.12",
                "--with",
                "paramiko>=3.0,<4.0",
                "--with",
                "pyyaml>=6.0",
                "python",
            ]
        )
    else:
        parts.append(python)
    parts.append(f"{skill_dir}/scripts/{script}")
    parts.extend(argv)
    return f"cd {shlex.quote(work_dir)} && " + " ".join(shlex.quote(item) for item in parts)


def _parse_remote_json(stdout: str) -> dict:
    text = (stdout or "").strip()
    if not text:
        raise MonitorError("监控服务器返回空输出")
    try:
        payload = json.loads(text)
        if isinstance(payload, dict):
            return payload
    except json.JSONDecodeError:
        pass
    for line in reversed(text.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            return payload
    raise MonitorError(f"监控服务器返回不可解析: {text[:200]}")


def _remote_json(
    cfg: dict,
    script: str,
    argv: list[str],
    *,
    uv_mode: str = "",
    timeout: float | None = None,
) -> dict:
    limit = timeout or float(cfg.get("ssh_timeout_s") or DEFAULT_SSH_TIMEOUT)
    stdout, _stderr, rc = _ssh_exec(
        cfg, _remote_command(cfg, script, argv, uv_mode=uv_mode), limit
    )
    if rc != 0:
        raise MonitorError(f"监控服务器脚本返回 rc={rc}: {(stdout or '').strip()[:200]}")
    return _parse_remote_json(stdout)


# ── 输出 ──────────────────────────────────────────────────


def _emit(output_format: str, data: dict, envelope_status: str = "success") -> None:
    payload = {
        "status": envelope_status,
        "data": data,
        "error_type": "NONE",
        "diag_snapshot_ref": "",
    }
    _write_output(payload, output_format)


def _emit_error_status(
    output_format: str,
    *,
    device: str | None,
    cfg: dict | None,
    exc: Exception,
) -> None:
    data = {
        "status": "ERROR",
        "monitor_server": (cfg or {}).get("host"),
        "device": device,
        "error": str(exc),
    }
    _emit(output_format, data)


def _emit_no_monitor(output_format: str, *, device: str | None, env_file: str) -> None:
    _emit(
        output_format,
        {
            "status": "NO_MONITOR",
            "monitor_server": None,
            "device": device,
            "env_file": env_file,
            "summary": "环境文件未配置 monitor 段，监控查询跳过",
        },
    )


def _emit_skipped(output_format: str, *, device: str | None, env_file: str, action: str) -> None:
    _emit(
        output_format,
        {
            "status": "SKIPPED",
            "monitor_server": None,
            "device": device,
            "env_file": env_file,
            "action": action,
        },
    )


def _resolve_devices(args: argparse.Namespace, env_doc: dict) -> list[str]:
    value = getattr(args, "device", None)
    if value:
        return [item.strip() for item in str(value).split(",") if item.strip()]
    devices = _env_devices(env_doc)
    if not devices:
        raise MonitorError("环境文件 nodes 中没有 DUT；请显式 --device")
    return devices


# ── 子命令 ────────────────────────────────────────────────


def _run_query(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        _load_dotenv_if_needed(args.password_file)
        env_doc = _load_env_doc(args.env_file)
        cfg = _monitor_cfg(env_doc)
    except MonitorError as exc:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", str(exc), {"env_file": args.env_file}),
            output_format,
        )
    if cfg is None:
        _emit_no_monitor(output_format, device=args.device, env_file=args.env_file)
        return 0
    if args.end <= args.start:
        return write_error(
            CliError(
                "RUNNER_VALIDATION_FAILED",
                "--end 必须大于 --start",
                {"start": args.start, "end": args.end},
            ),
            output_format,
        )
    try:
        devices = _resolve_devices(args, env_doc)
        device = devices[0]
        argv = [
            "--device",
            device,
            "--start",
            str(args.start),
            "--end",
            str(args.end),
            "--thresholds-json",
            str(args.thresholds_json or "{}"),
            "--max-offset",
            str(_max_offset(cfg, args.max_offset)),
            "--monitor-server",
            str(cfg.get("host")),
        ]
        if args.exec_id:
            argv.extend(["--exec-id", str(args.exec_id)])
        result = _remote_json(cfg, "monitor_query.py", argv)
        result.setdefault("monitor_server", cfg.get("host"))
        result.setdefault("device", device)
        _emit(output_format, result)
        return 0
    except MonitorError as exc:
        _emit_error_status(output_format, device=args.device, cfg=cfg, exc=exc)
        return 0


def _run_export(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        env_doc = _load_env_doc(args.env_file)
        _load_dotenv_if_needed(args.password_file)
        cfg = _monitor_cfg(env_doc)
    except MonitorError as exc:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", str(exc), {"env_file": args.env_file}),
            output_format,
        )
    if cfg is None:
        _emit_no_monitor(output_format, device=args.device, env_file=args.env_file)
        return 0
    if args.end <= args.start:
        return write_error(
            CliError(
                "RUNNER_VALIDATION_FAILED",
                "--end 必须大于 --start",
                {"start": args.start, "end": args.end},
            ),
            output_format,
        )
    try:
        devices = _resolve_devices(args, env_doc)
        device = devices[0]
    except MonitorError as exc:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", str(exc), {"env_file": args.env_file}),
            output_format,
        )
    argv = [
        "--device",
        device,
        "--start",
        str(args.start),
        "--end",
        str(args.end),
        "--runs-root",
        "runs",
        "--export-format",
        str(args.export_format),
        "--thresholds-json",
        str(args.thresholds_json or "{}"),
        "--max-offset",
        str(_max_offset(cfg, args.max_offset)),
        "--monitor-server",
        str(cfg.get("host")),
    ]
    if args.exec_id:
        argv.extend(["--exec-id", str(args.exec_id)])
    try:
        result = _remote_json(
            cfg,
            "monitor_export.py",
            argv,
            timeout=max(180.0, DEFAULT_SSH_TIMEOUT),
        )
    except MonitorError as exc:
        _emit_error_status(output_format, device=device, cfg=cfg, exc=exc)
        return 0

    # 可选：把服务器上的导出文件复制到本机（--output）
    if args.output:
        remote_path = result.get("export_path")
        if not remote_path:
            result["local_copy_error"] = "监控服务器未返回 export_path"
        else:
            try:
                data = _ssh_read_file(
                    cfg,
                    str(remote_path),
                    timeout=max(120.0, DEFAULT_SSH_TIMEOUT),
                )
                local_path = os.path.abspath(os.path.expanduser(str(args.output)))
                parent = os.path.dirname(local_path)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(local_path, "wb") as handle:
                    handle.write(data)
                result["local_path"] = local_path
                result["local_bytes"] = len(data)
            except Exception as exc:  # noqa: BLE001 - 导出成功但本机复制失败要显式记录
                result["local_copy_error"] = f"{type(exc).__name__}: {exc}"

    result.setdefault("monitor_server", cfg.get("host"))
    result.setdefault("device", device)
    _emit(output_format, result)
    return 0


def _run_start(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        env_doc = _load_env_doc(args.env_file)
        _load_dotenv_if_needed(args.password_file)
        cfg = _monitor_cfg(env_doc)
    except MonitorError as exc:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", str(exc), {"env_file": args.env_file}),
            output_format,
        )
    if cfg is None:
        _emit_skipped(output_format, device=args.device, env_file=args.env_file, action="start")
        return 0
    if not (1 <= int(args.interval) <= 60):
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", "interval 超出范围 1-60s", {"interval": args.interval}),
            output_format,
        )
    try:
        devices = _resolve_devices(args, env_doc)
    except MonitorError as exc:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", str(exc), {"env_file": args.env_file}),
            output_format,
        )
    plan = {"devices": devices, "exec_id": args.exec_id, "interval": args.interval}
    if not ctx.get("execute"):
        _emit(output_format, {"status": "DRY_RUN", "plan": plan}, envelope_status="dry_run")
        return 0
    actions: list[dict] = []
    failed = False
    for device in devices:
        argv = [
            "--work-dir",
            _server_work_dir(cfg),
            "--device",
            device,
            "--exec-id",
            str(args.exec_id),
            "--interval",
            str(args.interval),
            "--duration",
            str(args.duration),
            "--env-file",
            _server_env_file(cfg),
            "--config",
            _server_config(cfg),
        ]
        try:
            result = _remote_json(cfg, "monitor_ctl.py", ["start", *argv])
        except MonitorError as exc:
            failed = True
            actions.append({"device": device, "status": "ERROR", "error": str(exc)})
            continue
        actions.append(result)
        if result.get("status") != "OK":
            failed = True
    _emit(
        output_format,
        {
            "status": "ERROR" if failed else "OK",
            "monitor_server": cfg.get("host"),
            "exec_id": args.exec_id,
            "actions": actions,
        },
    )
    return 0


def _run_stop(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        env_doc = _load_env_doc(args.env_file)
        _load_dotenv_if_needed(args.password_file)
        cfg = _monitor_cfg(env_doc)
    except MonitorError as exc:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", str(exc), {"env_file": args.env_file}),
            output_format,
        )
    if cfg is None:
        _emit_skipped(output_format, device=args.device, env_file=args.env_file, action="stop")
        return 0
    plan = {"device": args.device}
    if not ctx.get("execute"):
        _emit(output_format, {"status": "DRY_RUN", "plan": plan}, envelope_status="dry_run")
        return 0
    argv = ["--work-dir", _server_work_dir(cfg), "--device", args.device]
    if args.exec_id:
        argv.extend(["--exec-id", str(args.exec_id)])
    try:
        result = _remote_json(cfg, "monitor_ctl.py", ["stop", *argv])
    except MonitorError as exc:
        _emit_error_status(output_format, device=args.device, cfg=cfg, exc=exc)
        return 0
    _emit(output_format, result)
    return 0


def _run_env_set(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        env_doc = _load_env_doc(args.env_file)
        _load_dotenv_if_needed(args.password_file)
        cfg = _monitor_cfg(env_doc)
        new_devices = _env_devices(env_doc)
        previous_devices: list[str] = []
        if args.previous_env_file:
            previous_devices = _env_devices(_load_env_doc(args.previous_env_file))
    except MonitorError as exc:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", str(exc), {"env_file": args.env_file}),
            output_format,
        )
    if cfg is None:
        _emit_skipped(output_format, device=None, env_file=args.env_file, action="env-set")
        return 0
    if not new_devices:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", "环境文件 nodes 中没有 DUT", {"env_file": args.env_file}),
            output_format,
        )
    plan = {
        "exec_id": args.exec_id,
        "devices": new_devices,
        "previous_devices": previous_devices,
    }
    if not ctx.get("execute"):
        _emit(output_format, {"status": "DRY_RUN", "plan": plan}, envelope_status="dry_run")
        return 0
    argv = [
        "--work-dir",
        _server_work_dir(cfg),
        "--exec-id",
        str(args.exec_id),
        "--devices",
        ",".join(new_devices),
        "--interval",
        str(args.interval),
        "--duration",
        str(args.duration),
        "--env-file",
        _server_env_file(cfg),
        "--config",
        _server_config(cfg),
    ]
    if previous_devices:
        argv.extend(["--previous-devices", ",".join(previous_devices)])
    try:
        result = _remote_json(cfg, "monitor_ctl.py", ["env-set", *argv])
    except MonitorError as exc:
        _emit_error_status(output_format, device=None, cfg=cfg, exc=exc)
        return 0
    _emit(output_format, result)
    return 0


def _run_set_interval(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        env_doc = _load_env_doc(args.env_file)
        _load_dotenv_if_needed(args.password_file)
        cfg = _monitor_cfg(env_doc)
    except MonitorError as exc:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", str(exc), {"env_file": args.env_file}),
            output_format,
        )
    if cfg is None:
        _emit_skipped(output_format, device=args.device, env_file=args.env_file, action="set-interval")
        return 0
    if not (1 <= int(args.interval) <= 60):
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", "interval 超出范围 1-60s", {"interval": args.interval}),
            output_format,
        )
    if not (1 <= int(args.ttl) <= 3600):
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", "ttl 超出范围 1-3600s", {"ttl": args.ttl}),
            output_format,
        )
    plan = {"device": args.device, "interval": args.interval, "ttl": args.ttl}
    if not ctx.get("execute"):
        _emit(output_format, {"status": "DRY_RUN", "plan": plan}, envelope_status="dry_run")
        return 0
    argv = [
        "--work-dir",
        _server_work_dir(cfg),
        "--device",
        args.device,
        "--interval",
        str(args.interval),
        "--ttl",
        str(args.ttl),
    ]
    try:
        result = _remote_json(cfg, "monitor_ctl.py", ["set-interval", *argv])
    except MonitorError as exc:
        _emit_error_status(output_format, device=args.device, cfg=cfg, exc=exc)
        return 0
    _emit(output_format, result)
    return 0


def _remote_time_script(
    cfg: dict,
    script: str,
    argv: list[str],
    *,
    offline_timeout: float,
    online_timeout: float,
) -> dict:
    """时间脚本需要 pyyaml+paramiko：先离线 uv（剥代理），失败回退在线。"""
    try:
        return _remote_json(
            cfg, script, argv, uv_mode="offline", timeout=offline_timeout
        )
    except MonitorError:
        return _remote_json(cfg, script, argv, uv_mode="online", timeout=online_timeout)


def _time_script_argv(cfg: dict, devices: list[str], max_offset: float) -> list[str]:
    return [
        "--devices",
        ",".join(devices),
        "--work-dir",
        _server_work_dir(cfg),
        "--env-file",
        _server_env_file(cfg),
        "--max-offset",
        str(max_offset),
        "--monitor-server",
        str(cfg.get("host")),
    ]


def _run_time_check(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        env_doc = _load_env_doc(args.env_file)
        _load_dotenv_if_needed(args.password_file)
        cfg = _monitor_cfg(env_doc)
    except MonitorError as exc:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", str(exc), {"env_file": args.env_file}),
            output_format,
        )
    if cfg is None:
        _emit_no_monitor(output_format, device=args.device, env_file=args.env_file)
        return 0
    try:
        devices = _resolve_devices(args, env_doc)
    except MonitorError as exc:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", str(exc), {"env_file": args.env_file}),
            output_format,
        )
    argv = _time_script_argv(cfg, devices, _max_offset(cfg, args.max_offset))
    try:
        result = _remote_time_script(
            cfg,
            "monitor_timecheck.py",
            argv,
            offline_timeout=max(120.0, DEFAULT_SSH_TIMEOUT),
            online_timeout=max(180.0, DEFAULT_SSH_TIMEOUT),
        )
        result.setdefault("monitor_server", cfg.get("host"))
        _emit(output_format, result)
        return 0
    except MonitorError as exc:
        _emit_error_status(output_format, device=args.device, cfg=cfg, exc=exc)
        return 0


def _run_time_sync(args: argparse.Namespace) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        env_doc = _load_env_doc(args.env_file)
        _load_dotenv_if_needed(args.password_file)
        cfg = _monitor_cfg(env_doc)
    except MonitorError as exc:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", str(exc), {"env_file": args.env_file}),
            output_format,
        )
    if cfg is None:
        _emit_no_monitor(output_format, device=args.device, env_file=args.env_file)
        return 0
    mode = _time_sync_mode(cfg)
    if ctx.get("execute") and mode == "off" and not args.force:
        _emit(
            output_format,
            {
                "status": "SKIPPED",
                "monitor_server": cfg.get("host"),
                "device": args.device,
                "action": "time_sync_disabled",
                "summary": "time_sync.mode=off；如需强制校时请加 --force",
            },
        )
        return 0
    try:
        devices = _resolve_devices(args, env_doc)
    except MonitorError as exc:
        return write_error(
            CliError("RUNNER_VALIDATION_FAILED", str(exc), {"env_file": args.env_file}),
            output_format,
        )
    argv = _time_script_argv(cfg, devices, _max_offset(cfg, args.max_offset))
    if not ctx.get("execute"):
        argv.append("--dry-run")
    try:
        result = _remote_time_script(
            cfg,
            "monitor_timesync.py",
            argv,
            offline_timeout=max(180.0, DEFAULT_SSH_TIMEOUT),
            online_timeout=max(240.0, DEFAULT_SSH_TIMEOUT),
        )
        result.setdefault("monitor_server", cfg.get("host"))
        result["mode"] = mode
        _emit(
            output_format,
            result,
            envelope_status="success" if ctx.get("execute") else "dry_run",
        )
        return 0
    except MonitorError as exc:
        _emit_error_status(output_format, device=args.device, cfg=cfg, exc=exc)
        return 0
