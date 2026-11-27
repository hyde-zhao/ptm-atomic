"""SSH/Telnet/CLI runner for transport=ssh/telnet/cli atoms.

This module implements shell runners for atoms whose ``transport`` field is
ssh, telnet, or cli. Each operation exposes a single entry point that selects
the underlying transport (SSH via paramiko, or Telnet via telnetlib) based on
the runtime ``transport`` parameter, defaulting to the atom's declared transport.

Security invariants:
- Every {{param}} placeholder MUST be shell-escaped via shlex.quote.
- Credentials come only from the credential env var and the local session file.
- stdout/stderr MUST be written only to diag_snapshot_ref, never to the repo.
- destructive/irreversible commands require gate.required and manual_required rollback.
"""

from __future__ import annotations

import base64
import ipaddress
import logging
import os
import random
import re
import shlex
import socket
import struct
import time
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from atomic_ops.runner.errors import RunnerError, credential_missing_error
from atomic_ops.runner.session import read_session_file


VERSION_COMMAND = "cat /appdata/etc/version"
VERSION_SUCCESS_PATTERN = r"\S+"

# 非交互 SSH 的 PATH 不含 /opt/dbappsecurity/bin，且 127.0.0.1:2379 需要 etcd 用户名口令；
# 统一走全路径 + HTTPS(23790) + 客户端证书（与 IPLINK 校验同形态），console/ssh 均可执行。
_BVI_ETCD_PREFIX = (
    "ETCDCTL_API=3 /opt/dbappsecurity/bin/etcdctl --endpoints=https://127.0.0.1:23790 "
    "--cacert=/appdata/etc/etcdcerts/ca.pem --cert=/appdata/etc/etcdcerts/etcd-client.pem "
    "--key=/appdata/etc/etcdcerts/etcd-client-key.pem get --print-value-only "
)
BVI_CONFIG_COMMAND_TEMPLATE = (
    _BVI_ETCD_PREFIX + "/vnf-agent/vpp1/config/vpp/v2/interfaces/bvi{{id}}"
)
BVI_CONFIG_SUCCESS_PATTERN = r"\S+"
BRIDGE_DOMAIN_COMMAND = "/opt/dbappsecurity/bin/vppctl show bridge-domain"
BRIDGE_DOMAIN_SUCCESS_PATTERN = r"\S+"
# 指定 BD 的 scoped 形态（与 mac-age show 同命令形状）：只回该 BD 一个表项
BRIDGE_DOMAIN_SCOPED_COMMAND_TEMPLATE = (
    "/opt/dbappsecurity/bin/vppctl show bridge-domain {{bridge_domain_id}}"
)

NEIGHBOR_PROBE_COMMAND = "/opt/dbappsecurity/bin/vppctl show ip neighbor"
NEIGHBOR_PROBE_SUCCESS_PATTERN = r"Time\s+IP"
BRIDGE_DOMAIN_MAC_AGE_SET_TEMPLATE = (
    "/opt/dbappsecurity/bin/vppctl set bridge-domain mac-age {{bridge_domain_id}} {{age_minutes}}"
)
BRIDGE_DOMAIN_MAC_AGE_SHOW_TEMPLATE = (
    "/opt/dbappsecurity/bin/vppctl show bridge-domain {{bridge_domain_id}}"
)
# show 表头锚点；vppctl set 成功时 stdout 为空、参数错误打到 stderr 且非零退出
BRIDGE_DOMAIN_SHOW_SUCCESS_PATTERN = r"BD-ID"
# show 表头列 → 规范化字段，按表头出现顺序（仿 L2FIB_COLUMNS）
BRIDGE_DOMAIN_COLUMNS = (
    ("bd_id", "BD-ID"),
    ("index", "Index"),
    ("bsn", "BSN"),
    ("age_minutes", "Age(min)"),
    ("learning", "Learning"),
    ("u_forward", "U-Forwrd"),
    ("uu_flood", "UU-Flood"),
    ("flooding", "Flooding"),
    ("arp_term", "ARP-Term"),
    ("arp_ufwd", "arp-ufwd"),
    ("bvi_intf", "BVI-Intf"),
    ("ha_f", "HA-F"),
)
_MAC_AGE_SET_FAILURE_RE = re.compile(r"(?i)expecting|error|invalid|unknown")

# ── 串口/控制台登录横幅竞态治理 ──────────────────────────────
# 远端控制台（telnet 串口）登录后可能先回显登录横幅（"Last login: ... on
# ttyAMA0"）；该横幅若被当作命令 stdout，基于 stdout 正则的成功判定就会误判：
#   - 命中宽模式（如 \S+）→ 假成功（负向断言永不满足）；
#   - 挤占/截断真实输出致 stdout 为空或只剩横幅 → 假失败（正向断言恒不匹配）。
# 治理三板斧（均在 _run_telnet_command / _execute_shell_op 落地）：
#   ① 登录后先发无副作用哨兵命令并读到"哨兵 + 提示符"，排出横幅与首提示符；
#   ② 匹配前剥离横幅/裸提示符/哨兵等噪声行（防御性兜底）；
#   ③ 只读查询若 stdout 为空则重连重试（横幅挤占真实输出的最终兜底）。
_CONSOLE_NOISE_RE = re.compile(
    r"^\s*(Last login:|Using username|Welcome to "
    r"|DAS-[A-Za-z0-9_.-]* ?login:|Password:|Login incorrect)",
    re.IGNORECASE,
)
_PROMPT_ONLY_RE = re.compile(r"^\s*\S{0,40}[#>$]\s*$")
_SHELL_SYNC_TOKEN = "__PTM_SHELL_READY__"
_SHELL_READ_ATTEMPTS = 3
# 2026-10-23：控制台是共享串口 tty，前一会话若进入交互式 vppctl 会把整条线留在
# VPP-CLI（vpp#）。此后新连接拿不到登录提示，cli 族 op 的 etcdctl/vppctl 会被打进
# vpp# 得到 "unknown input ..."，登录阶段还会白等 password 提示直到 45s 超时。
# 治理：登录前先发回车让滞留提示符重现，识别 vpp# 后 quit 回 Linux shell。
_SYNC_WAIT_SEC = 8.0


def _prompt_is_vpp(buf: bytes) -> bool:
    """判断缓冲区末尾提示符是否为 VPP-CLI（vpp# / vpp>）。"""
    if not buf:
        return False
    lines = buf.decode("utf-8", "replace").strip().splitlines()
    if not lines:
        return False
    return bool(re.fullmatch(r"vpp[#>]", lines[-1].strip()))


def _read_until_prompt(tn: Any, timeout: float) -> bytes:
    """读任意 shell/VPP 提示符（短超时），返回读到的内容。"""
    try:
        buf = tn.read_until(b"#", timeout=min(timeout, 3)) or b""
        if not buf:
            buf = tn.read_until(b">", timeout=1) or b""
        if not buf:
            buf = tn.read_until(b"$", timeout=1) or b""
    except EOFError:
        return b""
    return buf


def _leave_vpp_cli(tn: Any, timeout: float, max_hops: int = 3) -> bool:
    """若控制台停在 VPP-CLI，发 quit 退回 Linux shell；返回是否退出过。"""
    left = False
    tn.write(b"\n")  # telnet-serial 不回放历史输出，回车让遗留提示符重现
    for _ in range(max_hops):
        buf = _read_until_prompt(tn, timeout)
        if not _prompt_is_vpp(buf):
            return left
        tn.write(b"quit\n")
        left = True
    return left


def _sync_console_shell(tn: Any, timeout: float) -> bool:
    """登录后同步：退出 VPP-CLI，发哨兵命令，读到哨兵与其后的提示符。

    把登录横幅、以及"已登录 shell 下乱登录"产生的 command-not-found 回显等
    全部排出，使后续 ``read_until(prompt)`` 从干净起点读取命令输出。

    Returns:
        是否随后读到了 shell 提示符（未读到说明登录/串口状态异常）。
    """
    _leave_vpp_cli(tn, timeout)
    token = _SHELL_SYNC_TOKEN.encode("utf-8")
    wait = min(timeout, _SYNC_WAIT_SEC)  # 哨兵等待不占满单请求超时
    tn.write(b"echo " + token + b"\n")
    tn.read_until(token, timeout=wait)  # 命令回显（终端有本地回显时）
    tn.read_until(token, timeout=2)  # 实际输出（无回显时容忍超时）
    for prompt in (b"#", b"$", b">"):
        if tn.read_until(prompt, timeout=2):
            return True
    return False


_LOGIN_PROMPT_PATTERNS = [
    rb"ogin:\s*$",        # "localhost login:"
    rb"login:",
    rb"[Pp]assword:\s*$",  # 上一会话异常中断时残留在口令提示
    rb"[#$>]\s*$",        # 已登录 shell / VPP-CLI
]


def _wait_shell_prompt(tn: Any, timeout: float) -> bool:
    """等待 shell 提示符（#/$）；仍停在 login:/Password: 视为登录失败。"""
    try:
        buf = tn.read_until(b"#", timeout=min(timeout, 10))
        if not buf:
            buf = tn.read_until(b"$", timeout=2)
    except EOFError:
        return False
    if not buf:
        return False
    return not re.search(rb"(?i)(login:\s*$|password:\s*$)", buf)


def _telnet_login(tn: Any, *, username: str, credential: str, timeout: float) -> bool:
    """控制台登录并**确认**拿到 shell 提示符（#/$）。

    2026-11-05（HA .32 实测）：串口控制台是共享 tty，上一会话异常中断会把它留在
    ``Password:`` 提示（getty 已收下用户名、只差口令）。旧实现只认 login:/提示符：
    - 停在 ``Password:`` 时被判为"未知状态"→盲发用户名当口令 → Login incorrect，
      随后读到的 ``localhost login:`` 被当作命令 stdout（读查询假成功、BD 查询假失败）；
    - 登录结果不做校验，中间态直接进入命令阶段。
    这里识别四种提示：登录页 / 口令页 / shell / VPP-CLI；口令页直接补口令，
    登录后必须读到 shell 提示符才算成功（由调用方重试）。

    Returns:
        是否已登录（拿到 shell/VPP-CLI 提示符）。
    """
    try:
        idx, _match, _buf = tn.expect(_LOGIN_PROMPT_PATTERNS, timeout=min(timeout, 4))
    except EOFError:
        return False
    if idx < 0:
        # 串口不回放历史输出时先回车让当前提示符重现（不要先写口令页，
        # 空行会被 getty 当口令提交）。
        tn.write(b"\r\n")
        try:
            idx, _match, _buf = tn.expect(_LOGIN_PROMPT_PATTERNS, timeout=min(timeout, 6))
        except EOFError:
            return False

    if idx == 3:
        return True  # 已登录（shell / vpp#）
    if idx == 2:
        tn.write(credential.encode("utf-8") + b"\n")
        return _wait_shell_prompt(tn, timeout)
    if idx in (0, 1):
        tn.write(username.encode("utf-8") + b"\n")
        try:
            got_pw = tn.read_until(b"assword:", timeout=min(timeout, 10))
        except EOFError:
            return False
        if not got_pw:
            return False
        tn.write(credential.encode("utf-8") + b"\n")
        return _wait_shell_prompt(tn, timeout)
    # idx < 0：4+6s 内无任何提示（慢速控制台）——按传统流程盲登一次，
    # 若其实已在 shell，口令提示等不到，直接复核提示符即可。
    tn.write(username.encode("utf-8") + b"\n")
    try:
        got_pw = tn.read_until(b"assword:", timeout=min(timeout, 6))
    except EOFError:
        return False
    if not got_pw:
        return _wait_shell_prompt(tn, timeout)
    tn.write(credential.encode("utf-8") + b"\n")
    return _wait_shell_prompt(tn, timeout)


def _strip_echoed_command(text: str, command: str) -> Optional[str]:
    """剥离串口回显的命令，容忍 tty 按终端宽度折行与 PS2 ``> `` 续行提示。

    2026-11-05（HA .32 实测）：串口 tty 会把超过终端宽度的输入回显折成多行
    （长命令如 pgrep/etcdctl 必然触发，折行处还会补一个空格）。旧实现按整行
    ``command in line`` 匹配，折行后回显匹配不上、被当成命令输出：
      - fw_verify_process_state 的 pid 变成整段回显 → kill -9 '<pgrep ...>' 失败；
      - fw_check_bvi_interface_config 的输出只剩回显 → 命中 \\S+ 假成功，
        expected_failure 反向断言恒不成立。

    这里逐字符消费命令（同时跳过文本与命令中的空白），折行处 bash 可能补
    PS2 提示符 ``> ``（只在该行行首、且已消费过命令字符时跳过），命令消费完
    后丢弃回显行余下内容，返回其后的真实输出。

    Returns:
        剩余输出文本；文本开头不是该命令的回显时返回 None（调用方回退原逻辑）。
    """
    if not command or not text:
        return None
    i = matched = 0
    n = len(command)
    while i < len(text) and matched < n:
        while matched < n and command[matched].isspace():
            matched += 1
        if matched >= n:
            break
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == ">" and matched > 0:
            # 折行处 bash 的 PS2 续行提示 "> "：仅当该字符位于行首时跳过
            j = i - 1
            while j >= 0 and text[j] in " \t":
                j -= 1
            if j < 0 or text[j] in "\r\n":
                i += 1
                while i < len(text) and text[i] in " \t":
                    i += 1
                continue
        if ch != command[matched]:
            return None
        i += 1
        matched += 1
    if command[matched:].strip():
        return None
    nl = text.find("\n", i)
    return text[nl + 1:] if nl != -1 else text[i:]


def _strip_console_noise(text: str) -> str:
    """剥离登录横幅/裸提示符/哨兵等控制台噪声行，仅保留真实命令输出。"""
    if not text:
        return ""
    kept = [
        line
        for line in text.splitlines()
        if line.strip()
        and not _CONSOLE_NOISE_RE.match(line)
        and not _PROMPT_ONLY_RE.match(line)
        and _SHELL_SYNC_TOKEN not in line
    ]
    return "\n".join(kept).strip()


# iplink / linkgroup 后端 etcd 校验（链路探测, houjialin 2026-10-19 上游化）
# 全路径 etcdctl + HTTPS endpoint(23790) + 客户端证书；非交互 SSH 的 PATH 不含 /opt/dbappsecurity/bin
_IPLINK_ETCD_PREFIX = (
    "ETCDCTL_API=3 /opt/dbappsecurity/bin/etcdctl --endpoints=https://127.0.0.1:23790 "
    "--cacert=/appdata/etc/etcdcerts/ca.pem --cert=/appdata/etc/etcdcerts/etcd-client.pem "
    "--key=/appdata/etc/etcdcerts/etcd-client-key.pem get --print-value-only "
)
IPLINK_ETCD_COMMAND_TEMPLATE = _IPLINK_ETCD_PREFIX + "/vnf-agent/vpp1/config/vpp/iplink/v1/iplink/{{name}}"
LINKGROUP_ETCD_COMMAND_TEMPLATE = _IPLINK_ETCD_PREFIX + "/vnf-agent/vpp1/config/vpp/iplink/v1/linkgroup/{{name}}"
_IPLINK_STATUS_PREFIX = (
    "ETCDCTL_API=3 /opt/dbappsecurity/bin/etcdctl --endpoints=https://127.0.0.1:23790 "
    "--cacert=/appdata/etc/etcdcerts/ca.pem --cert=/appdata/etc/etcdcerts/etcd-client.pem "
    "--key=/appdata/etc/etcdcerts/etcd-client-key.pem get "
)
IPLINK_STATUS_ETCD_TEMPLATE = _IPLINK_STATUS_PREFIX + "/vnf-agent/vpp1/config/vpp/iplink/v1/status/iplink/{name}/{state}"
LINKGROUP_STATUS_ETCD_TEMPLATE = _IPLINK_STATUS_PREFIX + "/vnf-agent/vpp1/config/vpp/iplink/v1/status/linkgroup/{name}/{state}"
ETCD_CONFIG_SUCCESS_PATTERN = r"\S+"

# 子接口 etcd 配置校验（子接口特性 2026-10-23，仿 iplink etcd 模式：同一 etcdctl 前缀，
# key 换成接口配置路径）。老用例口径：etcd 查询 /vnf-agent/vpp1/config/vpp/v2/interfaces/<接口名>
# 与下发一致。注意与 BVI 模板（interfaces/bvi{{id}}）的区别：此处 name 为完整接口名（如 GE2_1.2）。
SUBINTERFACE_ETCD_COMMAND_TEMPLATE = _IPLINK_ETCD_PREFIX + "/vnf-agent/vpp1/config/vpp/v2/interfaces/{{name}}"

# 子接口 VPP show 校验：vppctl show interface <name>（非交互 SSH 的 PATH 不含
# /opt/dbappsecurity/bin，与 bridge-domain/iplink 同用绝对路径）。
# ⚠️ 成功判定不能用 \S+：vppctl 对不存在的接口把 "show interface: unknown input"
# 打到 **stdout** 且 exit=0，\S+ 会误判成功；且真机实测 exit_code 在 SSH 通道下
# 不可靠（存在 → -1，不存在 → 0）。故 execute_verify_subinterface_vpp 改用
# _shell_output_succeeded：exit ∈ {0, -1} + 模式锚定「接口名出现在输出行首」。
SUBINTERFACE_VPP_SHOW_COMMAND_TEMPLATE = "/opt/dbappsecurity/bin/vppctl show interface {{name}}"
SUBINTERFACE_VPP_SUCCESS_PATTERN = r"\S+"


NAT_SNAT_ETCD_COMMAND_TEMPLATE = (
    _IPLINK_ETCD_PREFIX + "/vnf-agent/vpp1/config/vpp/nat/v2/snat44/{{id}}"
)
NAT_DNAT_ETCD_COMMAND_TEMPLATE = (
    _IPLINK_ETCD_PREFIX + "/vnf-agent/vpp1/config/vpp/nat/v2/iterate/dnat/{{id}}"
)
# 服务器负载（/api/v1/natdnat st_mappings）落 etcd 的 dnat44/<id> 节点（2026-10-23 实测）。
NAT_DNAT44_ETCD_COMMAND_TEMPLATE = (
    _IPLINK_ETCD_PREFIX + "/vnf-agent/vpp1/config/vpp/nat/v2/dnat44/{{id}}"
)
NAT_STATIC_ETCD_COMMAND_TEMPLATE = (
    _IPLINK_ETCD_PREFIX + "/vnf-agent/vpp1/config/vpp/nat/v2/staticnat44/{{id}}"
)
# NAT 地址池（type=5）只读校验：etcd 节点为 v1/ippool/<name>，VPP 为 show ippool name <name>。
NAT_IPPOOL_ETCD_COMMAND_TEMPLATE = (
    _IPLINK_ETCD_PREFIX + "/vnf-agent/vpp1/config/vpp/v1/ippool/{{name}}"
)
NAT_IPPOOL_VPP_SUCCESS_PATTERN = r"ippool name"
NAT_VPP_COMMAND_PREFIX = "/opt/dbappsecurity/bin/vppctl "
NAT_IPPOOL_VPP_COMMAND_TEMPLATE = NAT_VPP_COMMAND_PREFIX + "show ippool name {name}"

# IP-MAC 绑定后端查询（2026-11-10 用户口径：ETCD 走 etcdctl、VPP 走 vppctl，
# 与 ippool/nat 族同款 SSH 只读通道）。
# etcd 路径为用户实测：/vnf-agent/vpp1/config/vpp/v1/ipmacbilist（整表，无 name）。
# 2026-11-10 DUT3 实测：etcd 实际 key 为**逐条** `.../v1/ipmacbind/<name>`（value=JSON），
# 另有全局 `.../v1/l3ipmacglobal`；用例 10027 口径的整表 key `ipmacbilist` 在 DUT3 上
# 不存在（可能为 DUT1/DUT2 生产版本差异）。故 op 支持 --path 覆盖 + --prefix 前缀查询。
IPMAC_ETCD_DEFAULT_PATH = "/vnf-agent/vpp1/config/vpp/v1/ipmacbilist"
IPMAC_ETCD_PREFIX_PATH = "/vnf-agent/vpp1/config/vpp/v1/ipmac"
IPMAC_VPP_COMMAND_TEMPLATE = NAT_VPP_COMMAND_PREFIX + "show acl-plugin macip acl"
# 策略分析自动分析配置（2026-11-16 实测）：/api/v1/policy_analysis/autoconfig 落 etcd 单节点，
# value 为完整 JSON（timeObj/enable/limited_cpu/limited_mem/module_list）。
POLICY_ANALYSIS_ETCD_PATH = "/vnf-agent/vpp1/config/policyanalysis/v1/autopolicyanalysis"
POLICY_ANALYSIS_ETCD_COMMAND_TEMPLATE = _IPLINK_ETCD_PREFIX + POLICY_ANALYSIS_ETCD_PATH# 整表查询：**无绑定时 etcd key 不存在 / VPP 无 macip acl 条目，输出即为空**——
# 空输出是合法结果（DUT3 实测：无绑定时两命令均 RC=0 且 stdout 为空），
# 故 success_pattern 不能用 `\S+`（会把空表误判 STATE_MISMATCH），改匹配任意输出，
# 由 exit_code 与可选 expect_substring 判成败。
IPMAC_ETCD_SUCCESS_PATTERN = r"(?s).*"
IPMAC_VPP_SUCCESS_PATTERN = r"(?s).*"
NAT_SNAT_VPP_TABLE_COMMANDS = {
    "acl-rule": NAT_VPP_COMMAND_PREFIX + "show nat44 acl rule",
    "static-mappings": NAT_VPP_COMMAND_PREFIX + "show nat44 static mappings",
    "interfaces": NAT_VPP_COMMAND_PREFIX + "show nat44 interfaces",
    "addresses": NAT_VPP_COMMAND_PREFIX + "show nat44 addresses",
    "sessions": NAT_VPP_COMMAND_PREFIX + "show nat44 sessions",
    # 2026-11-10：DNAT44 iterate 规则在 VPP 的独立表；static-mappings 只含服务器负载/静态NAT。
    "dnat-rule": NAT_VPP_COMMAND_PREFIX + "show nat44 dnat rule",
}
NAT_SNAT_VPP_SUCCESS_PATTERN = r"NAT"


def _validate_status_args(name: str, state: str) -> None:
    """status key 路径的 name/state 直接拼接(不走 shlex.quote,引号会破坏 etcd key),须白名单校验。"""
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+", name):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "name contains characters not allowed in etcd key path.",
            {"name": name},
        )
    if state not in ("up", "down"):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "state must be 'up' or 'down'.",
            {"state": state},
        )


def _render_status_command(name: str, state: str, *, linkgroup: bool = False) -> str:
    """拼接 status key 查询命令(参数经白名单校验后直接拼,不 shell 转义)。"""
    _validate_status_args(name, state)
    if linkgroup:
        return LINKGROUP_STATUS_ETCD_TEMPLATE.format(name=name, state=state)
    return IPLINK_STATUS_ETCD_TEMPLATE.format(name=name, state=state)


SSH_DEFAULT_PORT = 22
TELNET_DEFAULT_PORT = 23


@dataclass
class ShellCommandResult:
    stdout: str
    stderr: str
    exit_code: int


def render_command(template: str, params: dict[str, Any]) -> str:
    """Substitute {{param}} placeholders with shell-escaped values.

    The profile MUST NOT pre-encode metacharacters; the runner owns escaping.
    """
    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in params:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                f"Missing shell command parameter: {key}",
                {"missing_param": key},
                retryable=False,
            )
        return shlex.quote(str(params[key]))

    return re.sub(r"\{\{([a-z][a-z0-9_]*)\}\}", _replace, template)


def evaluate_success(result: ShellCommandResult, success_pattern: str) -> bool:
    """Return True only when exit_code is 0 AND success_pattern matches stdout.

    Matching against stderr is intentionally avoided so that transport-level
    errors surfaced on stderr (e.g. "Permission denied", "Connection refused")
    cannot accidentally satisfy the success pattern.
    """
    if result.exit_code != 0:
        return False
    pattern = re.compile(success_pattern)
    return bool(pattern.search(result.stdout))


def _shell_output_succeeded(
    result: ShellCommandResult,
    success_pattern: str,
    *,
    acceptable_exit_codes: set[int],
) -> bool:
    """Return True when the exit code is acceptable AND stdout matches the pattern."""
    if result.exit_code not in acceptable_exit_codes:
        return False
    pattern = re.compile(success_pattern)
    return bool(pattern.search(result.stdout))


def _load_dotenv() -> None:
    """Load KEY=VALUE pairs from a .env file in the working directory.

    Mirrors the ptm-te-manaul topology/.env convention so credentials shared
    with web login (FW_WEB_PASSWORD / FW_SSH_PASSWORD / FW_TELNET_PASSWORD)
    are available without an explicit export. Existing environment variables
    take precedence; the file is ignored when absent.
    """
    env_path = Path.cwd() / ".env"
    if not env_path.is_file():
        return
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _read_credential_env(env_name: str) -> str:
    _load_dotenv()
    value = os.environ.get(env_name)
    if value is None or not value:
        # STORY-S6-02：.env 已自动加载仍缺失，属环境变量未注入；与认证失败分层，
        # 消息点名环境变量并附注入指引，不回显凭据值
        raise credential_missing_error(env_name)
    return value


def _host_from_base_url(base_url: str) -> str:
    parsed = urlparse(base_url)
    host = parsed.hostname
    if not host:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "base_url does not contain a usable host.",
            {"base_url": base_url},
        )
    return host


def _resolve_host(*, explicit_host: str | None, base_url: str) -> str:
    """Return explicit_host if provided, otherwise parse host from base_url."""
    if explicit_host:
        return explicit_host
    return _host_from_base_url(base_url)


def _username_from_session(session_payload: dict[str, Any], *, default: str = "root") -> str:
    username = session_payload.get("username")
    if isinstance(username, str) and username.strip():
        return username
    return default


def _username_preview(session_file: Path, *, default: str = "admin") -> str:
    """Resolve the username for a dry-run request preview without requiring a session file."""
    try:
        session_payload = read_session_file(session_file)
    except RunnerError:
        return default
    return _username_from_session(session_payload)


def _default_port(transport: str) -> int:
    return TELNET_DEFAULT_PORT if transport == "telnet" else SSH_DEFAULT_PORT


# ── Transport primitives ─────────────────────────────────


def upload_file_over_ssh(
    *,
    host: str,
    port: int,
    username: str,
    credential: str,
    local_path: Path,
    remote_path: str,
    timeout: float,
) -> dict[str, Any]:
    """把本地文件经 SFTP 放到设备指定路径（目录不存在则先创建）。

    2026-11-11：IPv4 路由数据导入要求文件在设备
    ``/userdata/userfile/policyfile/<module_type>/`` 下，而需求侧没有提供上传 HTTP
    接口；设备又不固定，不能预置，因此由 runner 在执行期用 SFTP 投放。
    """
    try:
        import paramiko  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            "paramiko is required for SSH transport but is not installed.",
            {"host": host, "port": port, "missing_dependency": "paramiko"},
            retryable=False,
        ) from exc

    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_kwargs: dict[str, Any] = {
        "hostname": host, "port": port, "username": username,
        "timeout": timeout, "allow_agent": True, "look_for_keys": True,
    }
    if credential:
        connect_kwargs["password"] = credential
    try:
        client.connect(**connect_kwargs)
    except paramiko.AuthenticationException as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            f"SSH authentication failed for user {username!r}.",
            {"host": host, "port": port, "username": username}, retryable=False,
        ) from exc
    except (paramiko.SSHException, socket.error, OSError) as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            f"SSH connection to {host}:{port} failed.",
            {"host": host, "port": port, "error": str(exc)}, retryable=True,
        ) from exc

    remote_dir = str(Path(remote_path).parent)
    try:
        # 目标目录权限是 d-wxr----x（不可读），mkdir -p 幂等且不会因已存在失败
        client.exec_command(f"mkdir -p {remote_dir}", timeout=timeout)
        sftp = client.open_sftp()
        try:
            sftp.put(str(local_path), remote_path)
            sftp.chmod(remote_path, 0o644)
        finally:
            sftp.close()
    except (paramiko.SSHException, socket.error, OSError) as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            "SFTP upload to device failed.",
            {"host": host, "port": port, "remote_path": remote_path, "error": str(exc)},
            retryable=True,
        ) from exc
    finally:
        client.close()

    return {"host": host, "remote_path": remote_path,
            "local_path": str(local_path), "file_size": local_path.stat().st_size}



def _run_ssh_command(
    *,
    host: str,
    port: int,
    username: str,
    credential: str,
    command: str,
    timeout: float,
) -> ShellCommandResult:
    """Execute a remote command over SSH.

    Uses paramiko (pure-Python SSH) as the primary transport so that password
    authentication works cross-platform without sshpass. When the credential is
    empty, key-based auth (SSH agent or default identity files) is attempted.
    """
    try:
        import paramiko  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            "paramiko is required for SSH transport but is not installed.",
            {"host": host, "port": port, "missing_dependency": "paramiko"},
            retryable=False,
        ) from exc

    logging.getLogger("paramiko").setLevel(logging.CRITICAL)

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    connect_kwargs: dict[str, Any] = {
        "hostname": host,
        "port": port,
        "username": username,
        "timeout": timeout,
        "allow_agent": True,
        "look_for_keys": True,
    }
    if credential:
        connect_kwargs["password"] = credential

    try:
        client.connect(**connect_kwargs)
    except paramiko.AuthenticationException as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            f"SSH authentication failed for user {username!r}.",
            {"host": host, "port": port, "username": username},
            retryable=False,
        ) from exc
    except (paramiko.SSHException, socket.error, OSError) as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            f"SSH connection to {host}:{port} failed.",
            {"host": host, "port": port, "error": str(exc)},
            retryable=True,
        ) from exc

    try:
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        stdout_bytes = stdout.read()
        stderr_bytes = stderr.read()
        exit_code = stdout.channel.recv_exit_status()
        # stdin.close() 必须在 recv_exit_status() 之后：设备 SSH 服务端在 stdin
        # 提前关闭时会先关通道、不发 exit-status，recv_exit_status() 返回 -1，
        # 导致 evaluate_success 把「输出完整但退出码丢失」误判 STATE_MISMATCH
        # （2026-10-23 实测：bridge-domain 查询 stdout 完整、rc=-1）。
        stdin.close()
    except socket.timeout as exc:
        raise RunnerError(
            "RUNNER_SHELL_COMMAND_TIMEOUT",
            "SSH command did not complete within the timeout.",
            {"host": host, "port": port, "timeout_s": timeout, "command": command},
            retryable=True,
        ) from exc
    finally:
        client.close()

    return ShellCommandResult(
        stdout=stdout_bytes.decode("utf-8", errors="replace") if stdout_bytes else "",
        stderr=stderr_bytes.decode("utf-8", errors="replace") if stderr_bytes else "",
        exit_code=exit_code,
    )


def _run_telnet_command(
    *,
    host: str,
    port: int,
    username: str,
    credential: str,
    command: str,
    timeout: float,
) -> ShellCommandResult:
    """Connect via Telnet, perform login, run command, return output.

    Uses telnetlib (Python stdlib, deprecated in 3.11, removed in 3.13).
    """
    # 2026-11-16：Python 3.13+ 移除标准库 telnetlib，uv tool 环境为 3.14 →
    # 回退到 socket 兼容层 _telnet_compat（最小 telnetlib.Telnet 子集）。
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            import telnetlib
    except ImportError:
        from atomic_ops.runner import _telnet_compat as telnetlib  # type: ignore[no-redef]

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            tn = telnetlib.Telnet(host, port, timeout=timeout)
    except (OSError, ConnectionRefusedError, socket.timeout) as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            f"Telnet connection to {host}:{port} failed.",
            {"host": host, "port": port, "error": str(exc)},
            retryable=True,
        ) from exc

    try:
        # 2026-10-23：telnet-serial 不回放历史输出，控制台可能已被占用（停在
        # vpp# 或已登录 shell）。登录必须确认拿到 shell 提示符（2026-11-05）：
        # getty 重生竞态会停在 login: 中间态，旧实现会把 "localhost login:"
        # 当命令输出返回（读查询假成功/BD 查询假失败）。失败时在连接内重试一次。
        logged_in = _telnet_login(
            tn, username=username, credential=credential, timeout=timeout
        )
        if not logged_in:
            try:
                tn.read_very_eager()  # 排空残留提示符/横幅后再试一次
            except EOFError:
                pass
            logged_in = _telnet_login(
                tn, username=username, credential=credential, timeout=timeout
            )
        if not logged_in:
            raise RunnerError(
                "RUNNER_SHELL_CONNECT_FAILED",
                "Console login did not reach a shell prompt.",
                {"host": host, "port": port, "username": username},
                retryable=True,
            )

        # 登录后先同步（退出 VPP-CLI、排出登录横幅与首提示符），再下发真正的命令 ——
        # 否则横幅会被 read_until(prompt) 当作本命令的 stdout（横幅竞态）。
        if not _sync_console_shell(tn, timeout):
            raise RunnerError(
                "RUNNER_SHELL_CONNECT_FAILED",
                "Console shell did not answer the sync sentinel.",
                {"host": host, "port": port},
                retryable=True,
            )

        tn.write(command.encode("utf-8") + b"\n")

        raw_output = tn.read_until(b"#", timeout=timeout)
        if not raw_output:
            raw_output = tn.read_until(b"$", timeout=1)
        if not raw_output:
            raw_output = tn.read_until(b">", timeout=1)

        # 收尾：绝不把共享串口留在 VPP-CLI（会污染后续用例的控制台会话）。
        if _prompt_is_vpp(raw_output):
            tn.write(b"quit\n")
            _read_until_prompt(tn, timeout)
        tn.write(b"exit\n")
    except EOFError as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            "Telnet session closed unexpectedly during command execution.",
            {"host": host, "port": port},
            retryable=False,
        ) from exc
    except socket.timeout as exc:
        raise RunnerError(
            "RUNNER_SHELL_COMMAND_TIMEOUT",
            "Telnet command did not complete within the timeout.",
            {"host": host, "port": port, "timeout_s": timeout, "command": command},
            retryable=True,
        ) from exc
    finally:
        tn.close()

    text = raw_output.decode("utf-8", errors="replace")
    # 先按字符剥离回显（容忍 tty 折行/PS2 续行提示）；匹配不上再退回整行匹配。
    un_echoed = _strip_echoed_command(text, command)
    if un_echoed is not None:
        text = un_echoed
    else:
        lines = text.splitlines()
        stdout_lines: list[str] = []
        found_echo = False
        for line in lines:
            if not found_echo and command in line:
                found_echo = True
                continue
            stdout_lines.append(line)
        text = "\n".join(stdout_lines)
    stdout_lines = text.splitlines()
    if stdout_lines and re.search(r"[#>$]\s*$", stdout_lines[-1].strip()):
        stdout_lines.pop()
    stdout = _strip_console_noise("\n".join(stdout_lines))

    return ShellCommandResult(stdout=stdout, stderr="", exit_code=0)


def _run_shell_command(
    *,
    transport: str,
    host: str,
    port: int,
    username: str,
    credential: str,
    command: str,
    timeout: float,
) -> ShellCommandResult:
    """Route to the transport-specific executor based on the transport value."""
    if transport == "ssh":
        return _run_ssh_command(
            host=host, port=port, username=username, credential=credential,
            command=command, timeout=timeout,
        )
    if transport == "telnet":
        return _run_telnet_command(
            host=host, port=port, username=username, credential=credential,
            command=command, timeout=timeout,
        )
    raise RunnerError(
        "RUNNER_UNSUPPORTED_OP",
        f"Unsupported shell transport: {transport!r}. Supported: ssh, telnet.",
        {"transport": transport, "supported": ["ssh", "telnet"]},
        retryable=False,
    )


# ── Unified query executor ───────────────────────────────

# 只读查询的失败特征：telnet 通道恒 exit_code=0（拿不到真实退出码），etcd/命令错误
# 会以文本形式出现在 stdout，若只按 `\S+` 判成功会被误判（2026-11-05 CFG-03-11：
# `context deadline exceeded` 命中了 BVI_CONFIG_SUCCESS_PATTERN 导致 expected_failure 假失败）。
_SHELL_FAILURE_MARKER_RE = re.compile(
    r"(context deadline exceeded|retrying of unary invoker|rpc error:|etcdserver:"
    r"|command not found|localhost login:|Permission denied)",
    re.IGNORECASE,
)


def _shell_output_failed(result: ShellCommandResult) -> bool:
    """只读查询结果是否携带失败特征（SSH 靠退出码，telnet 靠输出特征）。"""
    if result.exit_code not in (0, -1):
        return True
    text = f"{result.stdout or ''}\n{result.stderr or ''}"
    return bool(_SHELL_FAILURE_MARKER_RE.search(text))


def _execute_shell_op(
    *,
    op_id: str,
    transport: str,
    command: str,
    success_pattern: str,
    result_key: str,
    stdout_ref_label: str,
    base_url: str,
    session_file: Path,
    host: str | None,
    port: int | None,
    credential_env: str,
    timeout: float,
    username: str | None = None,
    acceptable_exit_codes: set[int] | None = None,
    success_pattern_override: str | None = None,
) -> dict[str, Any]:
    """Shared shell executor for read-only atoms over SSH or Telnet.

    Selects the transport primitive based on ``transport`` (ssh/telnet),
    asserts the success pattern against stdout, and returns the raw output
    under ``result[result_key]`` —— 与 dry-run 构造同形的**顶层**键。
    ``username`` overrides the session-file username (e.g. root for vppctl);
    None falls back to the session file.
    ``acceptable_exit_codes`` 放宽退出码判定（默认 {0}）；``-1`` 是 paramiko
    通道未回传退出状态的常态（如 vppctl 真实查询），此时以 stdout 模式为准。
    ``success_pattern_override`` 允许调用方按参数构造模式（如按接口名锚定）。

    注意：调用方 run_cli 出口 ``_to_run_envelope`` 会把 payload 剩余字段整体
    包进 ``envelope["data"]``，本函数若再自建一层 ``"data"``，对外就变成
    ``envelope.data.data.<key>``，而 atom 的 ``returns`` 声明的是单层
    ``data.<key>`` → ``${STEP.n.<key>}`` 恒解析失败。故此处一律平铺。
    """
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    credential = _read_credential_env(credential_env)

    # 串口横幅/登录竞态兜底（只读查询安全重试）：
    #   ① 连接/登录/哨兵失败（retryable）直接重连重试 —— 2026-11-05 HA .32 实测
    #      getty 重生竞态会让登录停在 login: 中间态，宁可重试也不能把 "localhost
    #      login:" 当输出（假成功/假失败）；
    #   ② 首读 stdout 为空说明横幅/空读挤占了真实输出，同样重连重试；有内容则不
    #      重试（含合法的空期望场景）。
    attempts = 1
    while True:
        try:
            result = _run_shell_command(
                transport=transport,
                host=target_host,
                port=target_port,
                username=effective_username,
                credential=credential,
                command=command,
                timeout=timeout,
            )
            break
        except RunnerError as exc:
            if not getattr(exc, "retryable", False) or attempts >= _SHELL_READ_ATTEMPTS:
                raise
            time.sleep(0.5)
            attempts += 1

    pattern = success_pattern_override if success_pattern_override else success_pattern
    while attempts < _SHELL_READ_ATTEMPTS and (
        not result.stdout.strip() or _shell_output_failed(result)
    ):
        time.sleep(1.0 if _shell_output_failed(result) else 0.5)
        result = _run_shell_command(
            transport=transport,
            host=target_host,
            port=target_port,
            username=effective_username,
            credential=credential,
            command=command,
            timeout=timeout,
        )
        attempts += 1

    if _shell_output_failed(result):
        raise RunnerError(
            "STATE_MISMATCH",
            f"Shell command reported a failure signature for {op_id}.",
            {
                "op_id": op_id,
                "transport": transport,
                "exit_code": result.exit_code,
                "stdout_preview": (result.stdout[:200] if result.stdout else ""),
                "stderr_preview": (result.stderr[:200] if result.stderr else ""),
            },
        )

    success = (
        _shell_output_succeeded(
            result,
            pattern,
            acceptable_exit_codes=acceptable_exit_codes,
        )
        if acceptable_exit_codes is not None
        else evaluate_success(result, pattern)
    )
    if not success:
        raise RunnerError(
            "STATE_MISMATCH",
            f"Shell command output did not match the success pattern for {op_id}.",
            {
                "op_id": op_id,
                "transport": transport,
                "exit_code": result.exit_code,
                "stdout_preview": (result.stdout[:200] if result.stdout else ""),
                "stderr_preview": (result.stderr[:200] if result.stderr else ""),
            },
        )

    return {
        "op_id": op_id,
        "status": "success",
        "transport": transport,
        result_key: result.stdout.strip(),
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
        },
        "response": {
            "exit_code": result.exit_code,
            "stdout_ref": stdout_ref_label,
            "stderr_ref": "<diag-snapshot-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


# ── fw_verify_system_version ──────────────────────────────


def build_verify_system_version_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    expected_version: str | None,
    timeout: float,
) -> dict[str, Any]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    username = "root"
    return {
        "op_id": "fw_verify_system_version",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": VERSION_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": username,
            "success_pattern": VERSION_SUCCESS_PATTERN,
        },
        "expected_version": expected_version,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_system_version(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    expected_version: str | None,
    timeout: float,
) -> dict[str, Any]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    username = "root"
    credential = _read_credential_env(credential_env)

    result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=username,
        credential=credential,
        command=VERSION_COMMAND,
        timeout=timeout,
    )

    if not evaluate_success(result, VERSION_SUCCESS_PATTERN):
        raise RunnerError(
            "STATE_MISMATCH",
            "Version file output did not match the success pattern.",
            {
                "op_id": "fw_verify_system_version",
                "transport": transport,
                "exit_code": result.exit_code,
                "stdout_preview": (result.stdout[:200] if result.stdout else ""),
                "stderr_preview": (result.stderr[:200] if result.stderr else ""),
            },
        )

    version_raw = result.stdout.strip()
    matches_expected = True
    if expected_version:
        matches_expected = expected_version in version_raw

    return {
        "op_id": "fw_verify_system_version",
        "status": "success",
        "transport": transport,
        "version_raw": version_raw,
        "matches_expected": matches_expected,
        "request": {
            "command": VERSION_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": username,
        },
        "response": {
            "exit_code": result.exit_code,
            "stdout_ref": "<version-raw-ref>",
            "stderr_ref": "<diag-snapshot-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


# ── fw_check_bvi_interface_config ────────────────────────


def build_check_bvi_interface_config_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    bvi_id: str,
    timeout: float,
) -> dict[str, Any]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    username = "root"
    command = render_command(BVI_CONFIG_COMMAND_TEMPLATE, {"id": bvi_id})
    return {
        "op_id": "fw_check_bvi_interface_config",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": username,
            "success_pattern": BVI_CONFIG_SUCCESS_PATTERN,
        },
        "bvi_id": bvi_id,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_check_bvi_interface_config(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    bvi_id: str,
    timeout: float,
) -> dict[str, Any]:
    command = render_command(BVI_CONFIG_COMMAND_TEMPLATE, {"id": bvi_id})
    return _execute_shell_op(
        op_id="fw_check_bvi_interface_config",
        transport=transport,
        command=command,
        success_pattern=BVI_CONFIG_SUCCESS_PATTERN,
        result_key="config_raw",
        stdout_ref_label="<config-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        credential_env=credential_env,
        timeout=timeout,
    )


# ── fw_check_bridge_domain ────────────────────────────────


def _bridge_domain_query(*, bridge_domain_id: int | None) -> tuple[str, str]:
    """返回 (command, success_pattern)。

    不给 ``bridge_domain_id`` 时查全表，沿用 ``\\S+`` 宽松成功模式；给了则只查该
    BD，并用表头锚点 ``BD-ID`` 判定 —— 目标 BD 不存在时 vppctl 没有表头行，
    判 STATE_MISMATCH 而不是被 ``\\S+`` 放过。
    """
    if bridge_domain_id is None:
        return BRIDGE_DOMAIN_COMMAND, BRIDGE_DOMAIN_SUCCESS_PATTERN
    _validate_bridge_domain_id(bridge_domain_id)
    return (
        render_command(
            BRIDGE_DOMAIN_SCOPED_COMMAND_TEMPLATE,
            {"bridge_domain_id": bridge_domain_id},
        ),
        BRIDGE_DOMAIN_SHOW_SUCCESS_PATTERN,
    )


def build_check_bridge_domain_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    timeout: float,
    bridge_domain_id: int | None = None,
) -> dict[str, Any]:
    command, success_pattern = _bridge_domain_query(bridge_domain_id=bridge_domain_id)
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    username = "root"
    return {
        "op_id": "fw_check_bridge_domain",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": username,
            "success_pattern": success_pattern,
        },
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_check_bridge_domain(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    timeout: float,
    bridge_domain_id: int | None = None,
) -> dict[str, Any]:
    command, success_pattern = _bridge_domain_query(bridge_domain_id=bridge_domain_id)
    return _execute_shell_op(
        op_id="fw_check_bridge_domain",
        transport=transport,
        command=command,
        success_pattern=success_pattern,
        result_key="bridge_domain_raw",
        stdout_ref_label="<bridge-domain-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        credential_env=credential_env,
        timeout=timeout,
    )


# ── tgfw-cli interactive session (fw_verify_l2fib) ───────


TGFW_CLI_PROMPT = "DAS-TGFW>"
L2FIB_COMMAND = "show l2fib all"
# TCP MSS 钳制（子接口特性 2026-10-26）：
# - 配置通道 = TGFW CLI（admin SSH 登录即落 DAS-TGFW>）：`set tcp-mss <100-1460>|disable`
#   （CLI 参数校验原话「必须在100到1460之间或disable」；vppctl 侧无任何 set 命令，实测）
# - 查询通道 = root vppctl `show tcp mss`（输出 "mss disabled" / 使能后的状态行）
TCP_MSS_SHOW_COMMAND = "/opt/dbappsecurity/bin/vppctl show tcp mss"
# frr 动态路由（子接口特性 2026-10-26 RIP/BGP）：
# 守护进程开关 = /appdata/etc/frr/daemons（ripd=no 等）+ frrinit.sh restart（破坏性：
# zebra/staticd 同重启、路由表重建瞬断）；vtysh 配置仅写 running（不 write memory，
# daemon 关闭/重启即自然清空）。实测 ripd/bgpd 二进制在 /opt/dbappsecurity/bin/。
FRR_BIN = "/opt/dbappsecurity/bin"
FRR_DAEMONS_FILE = "/appdata/etc/frr/daemons"
FRR_INIT = "/opt/dbappsecurity/bin/frrinit.sh"
FRR_VTYSH = "/opt/dbappsecurity/bin/vtysh"
FRR_ERROR_MARKERS = ("Unknown command", "No such command", "% ", "Configuration file empty")
TCP_MSS_SHOW_SUCCESS_PATTERN = r"(?m)^mss"
TCP_MSS_ERROR_MARKERS = ("输入参数无效", "Could not find", "command not found", "unknown input")
L2FIB_SUCCESS_PATTERN = r"(L2FIB total/learned entries|no l2fib entries)"

# L2FIB 表头列名到结构化字段名的映射，按表头出现顺序排列。
L2FIB_COLUMNS = (
    ("mac_address", "Mac-Address"),
    ("bd_idx", "BD-Idx"),
    ("if_idx", "If-Idx"),
    ("bsn_isn", "BSN-ISN"),
    ("age", "Age(min)"),
    ("static", "static"),
    ("filter", "filter"),
    ("bvi", "bvi"),
    ("sync", "SYNC"),
    ("interface_name", "Interface-Name"),
)


def _recv_until(
    channel: Any,
    needle: bytes,
    timeout: float,
    *,
    host: str,
    port: int,
) -> bytes:
    """Read from the channel until needle appears; return everything read so far.

    Raises RUNNER_SHELL_COMMAND_TIMEOUT on deadline exhaustion and
    RUNNER_SHELL_CONNECT_FAILED when the remote side closes the session early.
    """
    deadline = time.monotonic() + timeout
    data = b""
    while needle not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RunnerError(
                "RUNNER_SHELL_COMMAND_TIMEOUT",
                "Interactive CLI session did not produce the expected prompt within the timeout.",
                {
                    "host": host,
                    "port": port,
                    "timeout_s": timeout,
                    "collected_tail": repr(data[-200:]),
                },
                retryable=True,
            )
        try:
            chunk = channel.recv(4096)
        except socket.timeout as exc:
            raise RunnerError(
                "RUNNER_SHELL_COMMAND_TIMEOUT",
                "Interactive CLI session did not produce the expected prompt within the timeout.",
                {
                    "host": host,
                    "port": port,
                    "timeout_s": timeout,
                    "collected_tail": repr(data[-200:]),
                },
                retryable=True,
            ) from exc
        if not chunk:
            raise RunnerError(
                "RUNNER_SHELL_CONNECT_FAILED",
                "Interactive CLI session closed before the expected prompt was seen.",
                {"host": host, "port": port},
                retryable=False,
            )
        data += chunk
    return data


_GRAY_SEGMENT_RE = re.compile(r"\x1b\[90m[^\x1b]*\x1b\[0m")


def _cli_output_is_echo(data: bytes, command: str, prompt: str) -> bool:
    """Return True when every non-empty line of the captured block is a command echo frame.

    Interactive shells echo ``DAS-TGFW> show l2fib all`` back before producing
    output; the prompt inside the echo line would otherwise satisfy
    _recv_until early and truncate the real table output. The check is
    all-lines: the block must not contain any real output line (for example
    ``no l2fib entries``), otherwise the trailing prompt frame after the
    command output would keep the caller waiting for data that never arrives.

    The device re-renders the input line on every keystroke; each frame shows
    the typed characters in the default color and the completion candidate in
    gray (``\\x1b[90m``). Gray segments are dropped so that only the typed
    prefix remains, which must be a prefix of the command being echoed.
    """
    lines: list[str] = []
    for line in data.decode("utf-8", errors="replace").splitlines():
        line = _GRAY_SEGMENT_RE.sub("", line)
        line = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", line).strip()
        if line:
            lines.append(line)
    if not lines:
        return False
    for line in lines:
        if not line.startswith(prompt):
            return False
        tail = line[len(prompt) :].lstrip()
        if not tail or not command.startswith(tail):
            return False
    return True


def _run_ssh_cli_session(
    *,
    host: str,
    port: int,
    username: str,
    credential: str,
    command: str,
    prompt: str,
    timeout: float,
) -> ShellCommandResult:
    """Run one command inside an interactive tgfw-cli session over SSH.

    The device lands directly in the tgfw-cli prompt after login (no extra
    entry command). A PTY with a wide terminal is requested so that aligned
    tables are returned without line wrapping.
    """
    try:
        import paramiko  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            "paramiko is required for SSH transport but is not installed.",
            {"host": host, "port": port, "missing_dependency": "paramiko"},
            retryable=False,
        ) from exc

    logging.getLogger("paramiko").setLevel(logging.CRITICAL)

    # 用 Transport 层直接认证：auth_password 优先，失败后回退 keyboard-interactive，
    # 兼容只提供 keyboard-interactive 的设备（SSHClient.connect 不暴露该回退）
    def _interactive_handler(title: str, instructions: str, prompt_list: list[Any]) -> list[str]:
        return [credential] * len(prompt_list)

    sock: socket.socket | None = None
    transport: Any = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        transport = paramiko.Transport(sock)
        transport.banner_timeout = timeout
        transport.auth_timeout = timeout
        transport.connect()

        try:
            if credential:
                transport.auth_password(username, credential)
            else:
                transport.auth_interactive(username, _interactive_handler)
        except paramiko.AuthenticationException:
            try:
                transport.auth_interactive(username, _interactive_handler)
            except paramiko.AuthenticationException as exc:
                raise RunnerError(
                    "RUNNER_SHELL_CONNECT_FAILED",
                    f"SSH authentication failed for user {username!r}.",
                    {"host": host, "port": port, "username": username},
                    retryable=False,
                ) from exc

        channel = transport.open_session()
        channel.get_pty(width=200, height=50)
        channel.invoke_shell()
        channel.settimeout(timeout)
    except RunnerError:
        raise
    except (paramiko.SSHException, socket.error, OSError) as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            f"SSH connection to {host}:{port} failed.",
            {"host": host, "port": port, "error": str(exc)},
            retryable=True,
        ) from exc

    try:
        # SSH 认证已在 transport 层完成（auth_password / keyboard-interactive），
        # invoke_shell 直接进入设备 shell，登录后直接进入 tgfw-cli，等待 CLI 提示符即可
        _recv_until(channel, prompt.encode("utf-8"), timeout, host=host, port=port)

        # 发送查询命令，收集输出直到提示符再次出现；
        # 该 CLI 以 \r 作为行提交符（\n 不会被提交执行）；
        # 跳过命令回显帧（逐字符补全重绘，含 prompt 的回显会使 _recv_until 提前返回）
        channel.send(command.encode("utf-8") + b"\r")
        raw_output = _recv_until(channel, prompt.encode("utf-8"), timeout, host=host, port=port)
        while _cli_output_is_echo(raw_output, command, prompt):
            raw_output += _recv_until(channel, prompt.encode("utf-8"), timeout, host=host, port=port)

        # 退出 tgfw-cli：等待设备关闭会话（EOF）后再断开，避免设备侧残留会话占满并发配额
        channel.send(b"exit\r")
        channel.settimeout(5.0)
        try:
            while channel.recv(4096):
                pass
        except (socket.timeout, EOFError):
            pass
        channel.settimeout(timeout)
    except EOFError as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            "SSH CLI session closed unexpectedly during command execution.",
            {"host": host, "port": port},
            retryable=False,
        ) from exc
    except socket.timeout as exc:
        raise RunnerError(
            "RUNNER_SHELL_COMMAND_TIMEOUT",
            "SSH CLI session did not complete within the timeout.",
            {"host": host, "port": port, "timeout_s": timeout, "command": command},
            retryable=True,
        ) from exc
    finally:
        if transport is not None:
            transport.close()
        if sock is not None:
            sock.close()

    stdout = _extract_cli_command_output(raw_output, command, prompt)
    return ShellCommandResult(stdout=stdout, stderr="", exit_code=0)


def _run_telnet_cli_session(
    *,
    host: str,
    port: int,
    username: str,
    credential: str,
    command: str,
    prompt: str,
    timeout: float,
) -> ShellCommandResult:
    """Run one command inside an interactive tgfw-cli session over Telnet."""
    # 2026-11-16：Python 3.13+ 移除标准库 telnetlib，uv tool 环境为 3.14 →
    # 回退到 socket 兼容层 _telnet_compat（最小 telnetlib.Telnet 子集）。
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            import telnetlib
    except ImportError:
        from atomic_ops.runner import _telnet_compat as telnetlib  # type: ignore[no-redef]

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            tn = telnetlib.Telnet(host, port, timeout=timeout)
    except (OSError, ConnectionRefusedError, socket.timeout) as exc:
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            f"Telnet connection to {host}:{port} failed.",
            {"host": host, "port": port, "error": str(exc)},
            retryable=True,
        ) from exc

    try:
        # 累计各阶段返回内容，EOF 时用于诊断登录失败原因
        session_dump = b""
        session_dump += tn.read_until(b"ogin:", timeout=timeout)
        tn.write(username.encode("utf-8") + b"\r")
        session_dump += tn.read_until(b"assword:", timeout=timeout)
        tn.write(credential.encode("utf-8") + b"\r")

        # 登录后直接进入 tgfw-cli，等待 CLI 提示符
        session_dump += tn.read_until(prompt.encode("utf-8"), timeout=timeout)

        tn.write(command.encode("utf-8") + b"\r")
        raw_output = tn.read_until(prompt.encode("utf-8"), timeout=timeout)
        while _cli_output_is_echo(raw_output, command, prompt):
            raw_output += tn.read_until(prompt.encode("utf-8"), timeout=timeout)

        tn.write(b"exit\r")
        time.sleep(1.0)
    except EOFError as exc:
        tail = session_dump.decode("utf-8", errors="replace")[-300:]
        raise RunnerError(
            "RUNNER_SHELL_CONNECT_FAILED",
            "Telnet CLI session closed unexpectedly during command execution.",
            {"host": host, "port": port, "session_tail": tail},
            retryable=False,
        ) from exc
    except socket.timeout as exc:
        raise RunnerError(
            "RUNNER_SHELL_COMMAND_TIMEOUT",
            "Telnet CLI session did not complete within the timeout.",
            {"host": host, "port": port, "timeout_s": timeout, "command": command},
            retryable=True,
        ) from exc
    finally:
        tn.close()

    stdout = _extract_cli_command_output(raw_output, command, prompt)
    return ShellCommandResult(stdout=stdout, stderr="", exit_code=0)


def _extract_cli_command_output(raw_output: bytes, command: str, prompt: str) -> str:
    """Strip ANSI escapes, input redraw frames, and the trailing prompt from CLI output.

    The tgfw-cli re-renders the input line with ANSI control sequences on every
    keystroke (each frame contains the prompt), so any line containing the prompt
    is an input-area frame and is discarded; only the actual command output remains.
    """
    text = raw_output.decode("utf-8", errors="replace")
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text)  # 剥离 ANSI 转义（颜色/清行/光标）
    lines = text.splitlines()
    stdout_lines: list[str] = []
    for line in lines:
        if prompt in line:
            continue
        stdout_lines.append(line)
    return "\n".join(stdout_lines).strip()


def _run_cli_session_command(
    *,
    transport: str,
    host: str,
    port: int,
    username: str,
    credential: str,
    command: str,
    prompt: str,
    timeout: float,
) -> ShellCommandResult:
    """Route an interactive CLI session command to the transport executor."""
    if transport == "ssh":
        return _run_ssh_cli_session(
            host=host, port=port, username=username, credential=credential,
            command=command, prompt=prompt, timeout=timeout,
        )
    if transport == "telnet":
        return _run_telnet_cli_session(
            host=host, port=port, username=username, credential=credential,
            command=command, prompt=prompt, timeout=timeout,
        )
    raise RunnerError(
        "RUNNER_UNSUPPORTED_OP",
        f"Unsupported shell transport: {transport!r}. Supported: ssh, telnet.",
        {"transport": transport, "supported": ["ssh", "telnet"]},
        retryable=False,
    )


def parse_l2fib_table(raw: str) -> dict[str, Any]:
    """Parse the 'show l2fib all' table into a structured dictionary.

    Data rows are first split on whitespace runs (every column is separated by
    multiple spaces and no field contains an internal space). If a row does not
    yield exactly the expected number of columns, it falls back to fixed-width
    slicing anchored at the header line.
    """
    lines = raw.splitlines()
    # 1. 定位表头行（含 Mac-Address 与 Interface-Name 的列标题行）
    header_index = None
    for i, line in enumerate(lines):
        if "Mac-Address" in line and "Interface-Name" in line:
            header_index = i
            break
    entries: list[dict[str, str]] = []
    if header_index is not None:
        header = lines[header_index]
        # 表头各列起始位置，仅作为列宽兜底
        starts: list[tuple[str, int]] = []
        for field, label in L2FIB_COLUMNS:
            starts.append((field, header.find(label)))
        field_names = [field for field, _ in L2FIB_COLUMNS]
        # 2. 数据行：表头之后直到摘要行
        for line in lines[header_index + 1 :]:
            if not line.strip() or "L2FIB total" in line:
                break
            parts = line.split()
            if len(parts) == len(field_names):
                row = dict(zip(field_names, parts))
            else:
                # 兜底：按表头列边界切分
                row = {}
                for j, (field, start) in enumerate(starts):
                    if start < 0:
                        row[field] = ""
                        continue
                    end = starts[j + 1][1] if j + 1 < len(starts) else len(line)
                    row[field] = line[start:end].strip()
            entries.append(row)
    # 3. 摘要统计
    total = learned = limit = 0
    m = re.search(r"L2FIB total/learned entries:\s*(\d+)/(\d+)", raw)
    if m:
        total, learned = int(m.group(1)), int(m.group(2))
    m = re.search(r"Learn limit:\s*(\d+)", raw)
    if m:
        limit = int(m.group(1))
    return {
        "l2fib_entries": entries,
        "entry_count": len(entries),
        "total_entries": total,
        "learned_entries": learned,
        "learn_limit": limit,
    }


# ── fw_verify_l2fib ───────────────────────────────────────


def build_verify_l2fib_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    timeout: float,
) -> dict[str, Any]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    username = "root"
    return {
        "op_id": "fw_verify_l2fib",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": L2FIB_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": username,
            "prompt": TGFW_CLI_PROMPT,
            "success_pattern": L2FIB_SUCCESS_PATTERN,
            "session_flow": [
                "login as admin",
                "wait for DAS-TGFW> prompt",
                "send 'show l2fib all'",
                "capture output until prompt returns",
                "exit tgfw-cli",
            ],
        },
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_l2fib(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    timeout: float,
) -> dict[str, Any]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    # 2026-10-23：l2fib 是 TGFW CLI 命令（show l2fib all），必须 admin 身份
    # （root 落 Linux shell，提示符不匹配 → 超时）。
    username = _username_from_session(session_payload, default="admin")
    credential = _read_credential_env(credential_env)

    result = _run_cli_session_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=username,
        credential=credential,
        command=L2FIB_COMMAND,
        prompt=TGFW_CLI_PROMPT,
        timeout=timeout,
    )

    if not evaluate_success(result, L2FIB_SUCCESS_PATTERN):
        raise RunnerError(
            "STATE_MISMATCH",
            "L2FIB table output did not match the success pattern.",
            {
                "op_id": "fw_verify_l2fib",
                "transport": transport,
                "exit_code": result.exit_code,
                "stdout_preview": repr(result.stdout[:2000]) if result.stdout else "",
                "stderr_preview": (result.stderr[:2000] if result.stderr else ""),
            },
        )

    parsed = parse_l2fib_table(result.stdout)
    return {
        "op_id": "fw_verify_l2fib",
        "status": "success",
        "transport": transport,
        "l2fib_raw": result.stdout,
        "l2fib_entries": parsed["l2fib_entries"],
        "entry_count": parsed["entry_count"],
        "total_entries": parsed["total_entries"],
        "learned_entries": parsed["learned_entries"],
        "learn_limit": parsed["learn_limit"],
        "request": {
            "command": L2FIB_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": username,
            "prompt": TGFW_CLI_PROMPT,
        },
        "response": {
            "exit_code": result.exit_code,
            "stdout_ref": "<l2fib-raw-ref>",
            "stderr_ref": "<diag-snapshot-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }




# ── fw_config_tcp_mss / fw_verify_tcp_mss（子接口特性 2026-10-26）──


def build_config_tcp_mss_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    mss_value: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    command = f"set tcp-mss {mss_value}"
    return {
        "op_id": "fw_config_tcp_mss",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "channel": "tgfw-cli (admin 登录即落 DAS-TGFW>)",
            "success_check": "输出不含错误标记（输入参数无效/unknown input 等）",
        },
        "mss_value": mss_value,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_config_tcp_mss(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    mss_value: str,
    timeout: float,
) -> dict[str, Any]:
    """TGFW CLI 配置 TCP MSS：admin 登录即落 DAS-TGFW>，发 `set tcp-mss <值>`。

    成功判定：命令输出不含错误标记（CLI 对非法参数回显「输入参数无效: ...」，
    对未知命令回显「Could not find the command」）。"""
    command = f"set tcp-mss {mss_value}"
    result = _run_cli_session_command(
        transport=transport,
        host=_resolve_host(explicit_host=host, base_url=base_url),
        port=port if port is not None else _default_port(transport),
        username=_username_from_session(read_session_file(session_file, expect_base_url=base_url)),
        credential=_read_credential_env(credential_env),
        command=command,
        prompt=TGFW_CLI_PROMPT,
        timeout=timeout,
    )
    hits = [mk for mk in TCP_MSS_ERROR_MARKERS if mk in (result.stdout or "")]
    if hits:
        raise RunnerError(
            "STATE_MISMATCH",
            f"TGFW CLI set tcp-mss output contains error markers: {hits}.",
            {
                "op_id": "fw_config_tcp_mss",
                "transport": transport,
                "command": command,
                "stdout_preview": repr((result.stdout or "")[:300]),
            },
        )
    return {
        "op_id": "fw_config_tcp_mss",
        "status": "success",
        "transport": transport,
        "cli_raw": result.stdout,
        "request": {"command": command, "channel": "tgfw-cli"},
        "response": {"exit_code": result.exit_code, "stdout_ref": "<cli-raw-ref>"},
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


def build_verify_tcp_mss_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    expect: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    pattern = _tcp_mss_pattern(expect)
    return {
        "op_id": "fw_verify_tcp_mss",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": TCP_MSS_SHOW_COMMAND,
            "host": target_host,
            "port": target_port,
            "success_pattern": pattern,
            "acceptable_exit_codes": [0, -1],
        },
        "expect": expect,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def _tcp_mss_pattern(expect: str | None) -> str:
    if expect == "disabled":
        return r"(?m)^mss disabled"
    if expect == "enabled":
        return r"(?m)^mss\s+(?!disabled)"
    return TCP_MSS_SHOW_SUCCESS_PATTERN


def execute_verify_tcp_mss(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    expect: str | None,
    timeout: float,
) -> dict[str, Any]:
    """root vppctl 查询 MSS 钳制状态（show tcp mss -> "mss disabled"/使能态）。"""
    return _execute_shell_op(
        op_id="fw_verify_tcp_mss",
        transport=transport,
        command=TCP_MSS_SHOW_COMMAND,
        success_pattern=TCP_MSS_SHOW_SUCCESS_PATTERN,
        result_key="show_raw",
        stdout_ref_label="<show-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
        acceptable_exit_codes={0, -1},
        success_pattern_override=_tcp_mss_pattern(expect),
    )


# ── frr 动态路由三 op（RIP/BGP）──────────────────────────


def _frr_daemon_chain(daemon: str, enable: bool) -> str:
    """sed daemons 开关 + frr 重启 + show daemons（单命令链，输出供成员判定）。"""
    flag = "yes" if enable else "no"
    return (
        f"sed -i 's/^{daemon}=.*/{daemon}={flag}/' {FRR_DAEMONS_FILE} "
        f"&& {FRR_INIT} restart >/dev/null 2>&1; sleep 3; "
        f"{FRR_VTYSH} -c 'show daemons'"
    )


def build_config_frr_daemon_dry_run(
    *, base_url: str, session_file: Path, transport: str, host: str | None,
    port: int | None, daemon: str, enable: bool, timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    command = _frr_daemon_chain(daemon, enable)
    return {
        "op_id": "fw_config_frr_daemon", "status": "dry_run", "execute_required": True,
        "transport": transport,
        "request": {"command": command, "host": target_host, "port": target_port,
                    "username": "root",
                    "success_check": f"show daemons 输出 {'含' if enable else '不含'} {daemon}"},
        "daemon": daemon, "enable": enable,
        "session_file": str(session_file), "timeout": timeout,
    }


def execute_config_frr_daemon(
    *, base_url: str, session_file: Path, transport: str, host: str | None,
    port: int | None, username: str | None, credential_env: str,
    daemon: str, enable: bool, timeout: float,
) -> dict[str, Any]:
    """root：改 daemons 开关 + 重启 frr + show daemons 成员判定。

    成功判定：show daemons 输出（空格分隔守护进程名单）含/不含目标 daemon。
    ⚠ destructive：frr 全量重启、路由表重建瞬断；daemons 为持久文件（重启后仍生效）。"""
    command = _frr_daemon_chain(daemon, enable)
    result = _run_shell_command(
        transport=transport, host=_resolve_host(explicit_host=host, base_url=base_url),
        port=port if port is not None else _default_port(transport),
        username=username or "root", credential=_read_credential_env(credential_env),
        command=command, timeout=timeout,
    )
    tokens = set((result.stdout or "").split())
    hit = daemon in tokens
    if hit != bool(enable):
        raise RunnerError(
            "STATE_MISMATCH",
            f"frr show daemons {'missing' if enable else 'still contains'} {daemon!r} after restart.",
            {"op_id": "fw_config_frr_daemon", "transport": transport,
             "stdout_preview": repr((result.stdout or "")[:200]),
             "stderr_preview": repr((result.stderr or "")[:200])},
        )
    hits = [mk for mk in FRR_ERROR_MARKERS if mk in (result.stdout or "")]
    if hits:
        raise RunnerError(
            "STATE_MISMATCH",
            f"frr daemon chain output contains error markers: {hits}.",
            {"op_id": "fw_config_frr_daemon", "command": command,
             "stdout_preview": repr((result.stdout or "")[:300])},
        )
    return {
        "op_id": "fw_config_frr_daemon", "status": "success", "transport": transport,
        "show_raw": result.stdout,
        "request": {"command": command, "host": _resolve_host(explicit_host=host, base_url=base_url)},
        "response": {"exit_code": result.exit_code, "stdout_ref": "<show-raw-ref>"},
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


def build_config_frr_command_dry_run(
    *, base_url: str, session_file: Path, transport: str, host: str | None,
    port: int | None, commands: str, timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    argv = " ".join(f"-c {shlex.quote(c)}" for c in commands.split(";") if c.strip())
    return {
        "op_id": "fw_config_frr_command", "status": "dry_run", "execute_required": True,
        "transport": transport,
        "request": {"command": f"{FRR_VTYSH} {argv}", "host": target_host,
                    "port": target_port, "username": "root",
                    "success_check": "输出不含 frr 错误标记（Unknown command 等）"},
        "commands": commands, "session_file": str(session_file), "timeout": timeout,
    }


def execute_config_frr_command(
    *, base_url: str, session_file: Path, transport: str, host: str | None,
    port: int | None, username: str | None, credential_env: str,
    commands: str, timeout: float,
) -> dict[str, Any]:
    """root vtysh 一次性配置/查询通道：commands 以分号分隔，逐段转义为 -c 参数。

    仅写 running config（不 write memory）——daemon 关闭/重启即自然清空。"""
    argv = " ".join(f"-c {shlex.quote(c)}" for c in commands.split(";") if c.strip())
    command = f"{FRR_VTYSH} {argv}"
    result = _run_shell_command(
        transport=transport, host=_resolve_host(explicit_host=host, base_url=base_url),
        port=port if port is not None else _default_port(transport),
        username=username or "root", credential=_read_credential_env(credential_env),
        command=command, timeout=timeout,
    )
    hits = [mk for mk in FRR_ERROR_MARKERS if mk in (result.stdout or "") + (result.stderr or "")]
    if hits:
        raise RunnerError(
            "STATE_MISMATCH",
            f"frr vtysh output contains error markers: {hits}.",
            {"op_id": "fw_config_frr_command", "command": command,
             "stdout_preview": repr((result.stdout or "")[:300])},
        )
    return {
        "op_id": "fw_config_frr_command", "status": "success", "transport": transport,
        "show_raw": result.stdout,
        "request": {"command": command, "host": _resolve_host(explicit_host=host, base_url=base_url)},
        "response": {"exit_code": result.exit_code, "stdout_ref": "<show-raw-ref>"},
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


def _frr_route_present(stdout: str, network: str) -> bool:
    """zebra show ip route 输出行首协议码（R/B/O 等）+ 目的网段判存在。"""
    pat = re.compile(r"(?m)^[A-Z]>\*?\s+" + re.escape(network) + r"")
    return bool(pat.search(stdout or ""))


def build_verify_frr_route_dry_run(
    *, base_url: str, session_file: Path, transport: str, host: str | None,
    port: int | None, network: str, expect: str, timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    command = f"{FRR_VTYSH} -c 'show ip route {network}'"
    return {
        "op_id": "fw_verify_frr_route", "status": "dry_run", "execute_required": True,
        "transport": transport,
        "request": {"command": command, "host": target_host, "port": target_port,
                    "username": "root",
                    "success_check": f"路由表 {'含' if expect == 'present' else '不含'} {network}"},
        "network": network, "expect": expect,
        "session_file": str(session_file), "timeout": timeout,
    }


def execute_verify_frr_route(
    *, base_url: str, session_file: Path, transport: str, host: str | None,
    port: int | None, username: str | None, credential_env: str,
    network: str, expect: str, timeout: float,
) -> dict[str, Any]:
    """root vtysh 查 zebra 路由表：show ip route <network>，presence/absent 判定。"""
    command = f"{FRR_VTYSH} -c 'show ip route {network}'"
    result = _run_shell_command(
        transport=transport, host=_resolve_host(explicit_host=host, base_url=base_url),
        port=port if port is not None else _default_port(transport),
        username=username or "root", credential=_read_credential_env(credential_env),
        command=command, timeout=timeout,
    )
    present = _frr_route_present(result.stdout, network)
    if present != (expect == "present"):
        raise RunnerError(
            "STATE_MISMATCH",
            f"zebra route {network!r} {'not found' if expect == 'present' else 'still present'}.",
            {"op_id": "fw_verify_frr_route", "transport": transport,
             "stdout_preview": repr((result.stdout or "")[:300])},
        )
    return {
        "op_id": "fw_verify_frr_route", "status": "success", "transport": transport,
        "show_raw": result.stdout,
        "request": {"command": command, "host": _resolve_host(explicit_host=host, base_url=base_url)},
        "response": {"exit_code": result.exit_code, "stdout_ref": "<show-raw-ref>"},
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }



# ── bridge-domain MAC ageing (fw_config/fw_verify_bridge_domain_mac_age) ──


def parse_bridge_domain_table(raw: str) -> list[dict[str, str]]:
    """Parse the 'vppctl show bridge-domain [id]' table into structured rows.

    表头行定位后按各列起始位置做固定宽度切片（BVI-Intf/HA-F 等列间距不稳定，
    不能按空白切分）；数据行判定：BD-ID 列切片为纯数字（跳过空行与 banner）。
    """
    lines = raw.splitlines()
    header_index = None
    for i, line in enumerate(lines):
        if "BD-ID" in line and "Age(min)" in line:
            header_index = i
            break
    entries: list[dict[str, str]] = []
    if header_index is None:
        return entries
    header = lines[header_index]
    starts: list[tuple[str, int]] = [
        (field, header.find(label)) for field, label in BRIDGE_DOMAIN_COLUMNS
    ]
    for line in lines[header_index + 1 :]:
        if not line.strip():
            continue
        first_start = starts[0][1]
        second_start = starts[1][1]
        first_cell = line[first_start:second_start].strip()
        if not first_cell.isdigit():
            continue
        row: dict[str, str] = {}
        for j, (field, start) in enumerate(starts):
            if start < 0:
                row[field] = ""
                continue
            end = starts[j + 1][1] if j + 1 < len(starts) else len(line)
            row[field] = line[start:end].strip()
        entries.append(row)
    return entries


def _validate_bridge_domain_id(value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 4094:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "bridge_domain_id must be an integer in 1..4094.",
            {"field": "bridge_domain_id", "value": value},
            retryable=False,
        )
    return value


def _validate_age_minutes(value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "age_minutes must be a non-negative integer (0 disables ageing).",
            {"field": "age_minutes", "value": value},
            retryable=False,
        )
    return value


def _show_output_valid(result: ShellCommandResult) -> bool:
    """show 输出有效性判定：exit 0 或 -1 且 stdout 含表头。

    设备偶发不返回 exec 通道的 exit status（``recv_exit_status`` 得 -1）但
    命令实际已执行、stdout 已完整捕获；此时以输出内容为准。exit 非 0 或
    stdout 无表头则视为无效。
    """
    if result.exit_code not in (0, -1):
        return False
    return bool(re.search(BRIDGE_DOMAIN_SHOW_SUCCESS_PATTERN, result.stdout))


def build_verify_bridge_domain_mac_age_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str,
    bridge_domain_id: int,
    timeout: float,
) -> dict[str, Any]:
    _validate_bridge_domain_id(bridge_domain_id)
    command = render_command(
        BRIDGE_DOMAIN_MAC_AGE_SHOW_TEMPLATE, {"bridge_domain_id": bridge_domain_id}
    )
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    return {
        "op_id": "fw_verify_bridge_domain_mac_age",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": BRIDGE_DOMAIN_SHOW_SUCCESS_PATTERN,
        },
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_bridge_domain_mac_age(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str,
    credential_env: str,
    bridge_domain_id: int,
    timeout: float,
) -> dict[str, Any]:
    _validate_bridge_domain_id(bridge_domain_id)
    command = render_command(
        BRIDGE_DOMAIN_MAC_AGE_SHOW_TEMPLATE, {"bridge_domain_id": bridge_domain_id}
    )
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    credential = _read_credential_env(credential_env)

    result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=effective_username,
        credential=credential,
        command=command,
        timeout=timeout,
    )

    # 串口横幅竞态兜底（只读 show 安全重试）：输出为空/无表头时重连重试。
    attempts = 1
    while attempts < _SHELL_READ_ATTEMPTS and not _show_output_valid(result):
        time.sleep(0.5)
        result = _run_shell_command(
            transport=transport,
            host=target_host,
            port=target_port,
            username=effective_username,
            credential=credential,
            command=command,
            timeout=timeout,
        )
        attempts += 1

    if not _show_output_valid(result):
        raise RunnerError(
            "STATE_MISMATCH",
            "Bridge-domain show output did not match the success pattern.",
            {
                "op_id": "fw_verify_bridge_domain_mac_age",
                "transport": transport,
                "bridge_domain_id": bridge_domain_id,
                "exit_code": result.exit_code,
                "stdout_preview": (result.stdout[:2000] if result.stdout else ""),
                "stderr_preview": (result.stderr[:2000] if result.stderr else ""),
            },
        )

    rows = parse_bridge_domain_table(result.stdout)
    if not rows:
        raise RunnerError(
            "STATE_MISMATCH",
            "Bridge-domain table contained no data row for the requested domain.",
            {
                "op_id": "fw_verify_bridge_domain_mac_age",
                "bridge_domain_id": bridge_domain_id,
                "stdout_preview": (result.stdout[:2000] if result.stdout else ""),
            },
        )
    return {
        "op_id": "fw_verify_bridge_domain_mac_age",
        "status": "success",
        "transport": transport,
        "bridge_domain_id": bridge_domain_id,
        "age_minutes": rows[0].get("age_minutes", ""),
        "bridge_domain_raw": result.stdout,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": BRIDGE_DOMAIN_SHOW_SUCCESS_PATTERN,
        },
        "response": {
            "exit_code": result.exit_code,
            "stdout_ref": "<bridge-domain-raw-ref>",
            "stderr_ref": "<diag-snapshot-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


def build_config_bridge_domain_mac_age_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str,
    bridge_domain_id: int,
    age_minutes: int,
    timeout: float,
) -> dict[str, Any]:
    _validate_bridge_domain_id(bridge_domain_id)
    _validate_age_minutes(age_minutes)
    set_command = render_command(
        BRIDGE_DOMAIN_MAC_AGE_SET_TEMPLATE,
        {"bridge_domain_id": bridge_domain_id, "age_minutes": age_minutes},
    )
    show_command = render_command(
        BRIDGE_DOMAIN_MAC_AGE_SHOW_TEMPLATE, {"bridge_domain_id": bridge_domain_id}
    )
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    return {
        "op_id": "fw_config_bridge_domain_mac_age",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": set_command,
            "verify_command": show_command,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": "exit_code==0 and stderr free of expecting/error/invalid",
        },
        "session_file": str(session_file),
        "timeout": timeout,
    }


def _mac_age_set_failed(result: ShellCommandResult) -> bool:
    """vppctl set 明确失败判定：stderr 有报错文本，或退出码非 0 且非 -1。

    vppctl 参数错误（如只传 BD-ID）会把 ``expecting ...`` 打到 stderr 并以非零
    退出；成功时 stdout 为空，不能用 stdout pattern 判定。设备偶发在命令执行
    后不返回 exit status（``recv_exit_status`` 返回 -1 且通道全空），此时以
    回读验证为最终真相，不在此判定失败。
    """
    if result.exit_code not in (0, -1):
        return True
    if _MAC_AGE_SET_FAILURE_RE.search(result.stderr):
        return True
    return False


def execute_config_bridge_domain_mac_age(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str,
    credential_env: str,
    bridge_domain_id: int,
    age_minutes: int,
    timeout: float,
) -> dict[str, Any]:
    _validate_bridge_domain_id(bridge_domain_id)
    _validate_age_minutes(age_minutes)
    set_command = render_command(
        BRIDGE_DOMAIN_MAC_AGE_SET_TEMPLATE,
        {"bridge_domain_id": bridge_domain_id, "age_minutes": age_minutes},
    )
    show_command = render_command(
        BRIDGE_DOMAIN_MAC_AGE_SHOW_TEMPLATE, {"bridge_domain_id": bridge_domain_id}
    )
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    credential = _read_credential_env(credential_env)

    set_result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=effective_username,
        credential=credential,
        command=set_command,
        timeout=timeout,
    )
    if _mac_age_set_failed(set_result):
        raise RunnerError(
            "STATE_MISMATCH",
            "vppctl set bridge-domain mac-age did not succeed.",
            {
                "op_id": "fw_config_bridge_domain_mac_age",
                "bridge_domain_id": bridge_domain_id,
                "age_minutes": age_minutes,
                "exit_code": set_result.exit_code,
                "stdout_preview": (set_result.stdout[:2000] if set_result.stdout else ""),
                "stderr_preview": (set_result.stderr[:2000] if set_result.stderr else ""),
            },
        )

    # 回读验证：同一凭据再次连接执行 show，解析 Age(min) 确认配置生效。
    # 设备偶发不返回 set 的 exit status（recv_exit_status 得 -1），回读是最终真相。
    show_result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=effective_username,
        credential=credential,
        command=show_command,
        timeout=timeout,
    )
    rows = (
        parse_bridge_domain_table(show_result.stdout)
        if _show_output_valid(show_result)
        else []
    )
    age_minutes_actual = rows[0].get("age_minutes", "") if rows else ""
    verify_match = age_minutes_actual == str(age_minutes)
    if not verify_match:
        raise RunnerError(
            "STATE_MISMATCH",
            "Read-back Age(min) does not match the requested value.",
            {
                "op_id": "fw_config_bridge_domain_mac_age",
                "bridge_domain_id": bridge_domain_id,
                "age_minutes": age_minutes,
                "age_minutes_actual": age_minutes_actual,
                "show_exit_code": show_result.exit_code,
                "stdout_preview": (show_result.stdout[:2000] if show_result.stdout else ""),
                "stderr_preview": (show_result.stderr[:2000] if show_result.stderr else ""),
            },
        )
    return {
        "op_id": "fw_config_bridge_domain_mac_age",
        "status": "success",
        "transport": transport,
        "bridge_domain_id": bridge_domain_id,
        "age_minutes": age_minutes,
        "age_minutes_actual": age_minutes_actual,
        "verify_match": verify_match,
        "bridge_domain_raw": show_result.stdout,
        "request": {
            "command": set_command,
            "verify_command": show_command,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
        },
        "response": {
            "exit_code": set_result.exit_code,
            "stdout_ref": "<bridge-domain-raw-ref>",
            "stderr_ref": "<diag-snapshot-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


# ── ABF policy 生效状态（fw_verify_abf_policy） ───────────


ABF_POLICY_COMMAND = "/opt/dbappsecurity/bin/vppctl show abf policy"
# 表空时输出仅剩计数行（add_counts/del_counts 恒在），有表项时首行是 ``abf:[<i>]: policy-id:<id>``。
ABF_POLICY_SUCCESS_PATTERN = r"add_counts|abf:\["
# 表项行形如 ``abf:[98]: policy-id:10001 acl:10001, action 1, priority:1, sign:...``，
# 其后的缩进行是 path-list / path 明细（不含 policy-id），故按行首锚定。
_ABF_POLICY_ROW_RE = re.compile(r"\s*abf:\[(\d+)\]:\s*policy-id:(\d+)\s*(.*)$")
_ABF_RULES_COUNT_RE = re.compile(r"ip4 rules count:\s*(\d+)\s+ip6 rules count:\s*(\d+)")
ABF_POLICY_TYPES = ("ipv4", "ipv6")
# 用户口径（2026-09-21）：VPP ABF 表里 ipv6 策略路由的 policy-id 是 10000 + 业务 id
# （实测 ``policy-id:10001`` 对应 id=1 的 ipv6 策略路由），ipv4 直用业务 id。
ABF_IPV6_ID_OFFSET = 10000


def parse_abf_policy_table(raw: str) -> dict[str, Any]:
    """解析 ``vppctl show abf policy`` 输出为结构化表项与计数。

    只提取行首表项行的 ``policy-id``（缩进的 path 明细行一律跳过），另抓尾部的
    ``ip4 rules count: N ip6 rules count: M`` 便于诊断。
    """
    policies: list[dict[str, Any]] = []
    for line in raw.splitlines():
        match = _ABF_POLICY_ROW_RE.match(line)
        if not match:
            continue
        entry: dict[str, Any] = {
            "abf_index": int(match.group(1)),
            "policy_id": int(match.group(2)),
        }
        rest = match.group(3)
        acl = re.search(r"acl:(\d+)", rest)
        if acl:
            entry["acl"] = int(acl.group(1))
        priority = re.search(r"priority:(\d+)", rest)
        if priority:
            entry["priority"] = int(priority.group(1))
        policies.append(entry)
    parsed: dict[str, Any] = {
        "policies": policies,
        "policy_ids": [item["policy_id"] for item in policies],
    }
    counts = _ABF_RULES_COUNT_RE.search(raw)
    if counts:
        parsed["ip4_rules_count"] = int(counts.group(1))
        parsed["ip6_rules_count"] = int(counts.group(2))
    return parsed


def resolve_abf_policy_id(policy_route_id: int, policy_type: str) -> int:
    """业务策略路由 id → VPP ABF 表 policy-id。ipv4 直用；ipv6 加 10000。"""
    if policy_type not in ABF_POLICY_TYPES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ABF policy type is unsupported.",
            {"field": "policy_type", "actual": policy_type, "allowed": list(ABF_POLICY_TYPES)},
        )
    if policy_route_id < 0:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ABF policy route id must be a non-negative integer.",
            {"field": "policy_route_id", "actual": policy_route_id},
        )
    return policy_route_id + ABF_IPV6_ID_OFFSET if policy_type == "ipv6" else policy_route_id


def build_verify_abf_policy_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    policy_route_id: int,
    policy_type: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    return {
        "op_id": "fw_verify_abf_policy",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": ABF_POLICY_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": ABF_POLICY_SUCCESS_PATTERN,
        },
        "policy_route_id": policy_route_id,
        "policy_type": policy_type,
        "abf_policy_id": resolve_abf_policy_id(policy_route_id, policy_type),
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_abf_policy(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    username: str | None = None,
    policy_route_id: int,
    policy_type: str,
    timeout: float,
) -> dict[str, Any]:
    """查 VPP ABF 表并断言目标 policy-id 在表内。

    判据（用户口径 2026-09-21）：**能查到 policy-id ⇒ 策略路由生效；查不到 ⇒ 不生效**
    （时间对象不在生效范围时设备不下发该 policy）。查不到按 ``STATE_MISMATCH`` 报错，
    负例用例用 ``expected_failure: true`` 表达「预期不生效」。
    """
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_user = username or "root"
    credential = _read_credential_env(credential_env)
    abf_policy_id = resolve_abf_policy_id(policy_route_id, policy_type)

    result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=resolved_user,
        credential=credential,
        command=ABF_POLICY_COMMAND,
        timeout=timeout,
    )
    # 与 fw_verify_neighbor_probe 同一现象：vppctl 在该设备上不经 paramiko exec 通道
    # 回传标准退出码（实测恒 exit_code=-1 而 stdout 完整），故 -1 且带表头/计数行即算命令成功。
    if not _shell_output_succeeded(
        result, ABF_POLICY_SUCCESS_PATTERN, acceptable_exit_codes={0, -1}
    ):
        raise RunnerError(
            "STATE_MISMATCH",
            "Shell command output did not match the ABF policy success pattern.",
            {
                "op_id": "fw_verify_abf_policy",
                "transport": transport,
                "exit_code": result.exit_code,
                "stdout_preview": (result.stdout[:200] if result.stdout else ""),
                "stderr_preview": (result.stderr[:200] if result.stderr else ""),
            },
        )

    parsed = parse_abf_policy_table(result.stdout)
    if abf_policy_id not in parsed["policy_ids"]:
        raise RunnerError(
            "STATE_MISMATCH",
            "ABF policy id is absent from the VPP ABF policy table; the policy route is not in effect.",
            {
                "op_id": "fw_verify_abf_policy",
                "policy_route_id": policy_route_id,
                "abf_policy_id": abf_policy_id,
                "policy_type": policy_type,
                "policy_ids": parsed["policy_ids"],
                "stdout_preview": result.stdout[:2000],
            },
        )
    return {
        "op_id": "fw_verify_abf_policy",
        "status": "success",
        "transport": transport,
        "abf_policy_raw": result.stdout.strip(),
        "policy_route_id": policy_route_id,
        "policy_type": policy_type,
        "abf_policy_id": abf_policy_id,
        "found": True,
        "policy_ids": parsed["policy_ids"],
        "abf_policies": parsed["policies"],
        "request": {
            "command": ABF_POLICY_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": resolved_user,
        },
        "response": {
            "exit_code": result.exit_code,
            "stdout_ref": "<abf-policy-raw-ref>",
            "stderr_ref": "<diag-snapshot-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


# ── fw_verify_process_state ───────────────────────────────


PROCESS_COMMANDS = {
    "vpp": 'pgrep -f "^/opt/dbappsecurity/bin/vpp -c /appdata/etc/vpp/startup.conf"',
    "dnsmasq": 'pgrep -f "^/opt/dbappsecurity/bin/dnsmasq -k -C /appdata/etc/dns/dnsmasq.conf"',
    "agent": 'pgrep -f "^/opt/dbappsecurity/bin/vpp-agent -config-dir=/appdata/etc/agentcfg"',
    # 2026-11-10：IPv4 路由相关用例要验的守护进程是 FRR 的 watchfrr/zebra/staticd，
    # 原来枚举只有 vpp/dnsmasq/agent，用例传 "watchfrr" 直接被 argparse 拒掉。
    # 命令行取自真机 `ps -eo pid,args`（PREFIX 匹配到命令行开头，与上面三条同口径）。
    "watchfrr": 'pgrep -f "^/opt/dbappsecurity/bin/watchfrr"',
    "zebra": 'pgrep -f "^/opt/dbappsecurity/bin/zebra"',
    "staticd": 'pgrep -f "^/opt/dbappsecurity/bin/staticd"',
    # 2026-11-13 ROB-DEV-003：strongSwan charon 由 IPsec 特性拉起，进程名即 charon；
    # 该进程是否被 supervisor 拉起需真机确认（用例内先 verify-process-state 再 kill）。
    "charon": "pgrep -x charon",
}
PROCESS_SUCCESS_PATTERN = r"\d+"


def _process_command(process: str) -> str:
    try:
        return PROCESS_COMMANDS[process]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unsupported process name for process state verification.",
            {"process": process, "supported": sorted(PROCESS_COMMANDS)},
        ) from exc


def build_verify_process_state_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    process: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or _username_preview(session_file)
    command = _process_command(process)
    return {
        "op_id": "fw_verify_process_state",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": PROCESS_SUCCESS_PATTERN,
        },
        "process": process,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_process_state(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    process: str,
    timeout: float,
    wait_seconds: float = 0,
) -> dict[str, Any]:
    command = _process_command(process)
    # 2026-11-11：支持「等待进程出现」——验证守护进程被杀后自动拉起时，pgrep 单次
    # 探测抓不到重启窗口（DFX-008-001 现场：watchfrr 实际已重启，但首次查询在窗口内）。
    deadline = time.time() + max(0.0, float(wait_seconds))
    attempts = 0
    while True:
        attempts += 1
        try:
            result = _execute_shell_op(
                op_id="fw_verify_process_state",
                transport=transport,
                command=command,
                success_pattern=PROCESS_SUCCESS_PATTERN,
                result_key="pid",
                stdout_ref_label="<process-state-ref>",
                base_url=base_url,
                session_file=session_file,
                host=host,
                port=port,
                credential_env=credential_env,
                timeout=timeout,
                username=username,
            )
            break
        except Exception:  # noqa: BLE001 —— 进程未出现时继续等，超时后原样抛出最后一次结果
            if time.time() >= deadline:
                raise
            time.sleep(1.0)
    pid = result["pid"]
    result["running"] = bool(re.search(r"\d+", pid))
    result["process"] = process
    return result


# ── fw_kill_process ───────────────────────────────────────


KILL_COMMAND_TEMPLATE = "kill -9 {{pid}}"
# pid=auto 时按进程名解析实际 pid：设备上的可执行文件名与 --process 取值不完全一致
# （agent 进程实际是 vpp-agent，且 pgrep -x 在该 busybox 上不可靠，2026-11-20 实测）。
PROCESS_BINARY_MAP = {
    "vpp": "vpp",
    "dnsmasq": "dnsmasq",
    "charon": "charon",
    "agent": "vpp-agent",
}
# `\z`（串尾）是 PCRE 写法，Python `re` 直到 3.14 才支持，本仓库 requires-python >=3.11，
# 故用 `\A\Z` 表达同一语义：stdout 必须为空串（kill 成功无输出）。
KILL_SUCCESS_PATTERN = r"\A\Z"


def build_kill_process_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    process: str,
    pid: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or _username_preview(session_file)
    command = render_command(KILL_COMMAND_TEMPLATE, {"pid": pid})
    return {
        "op_id": "fw_kill_process",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": KILL_SUCCESS_PATTERN,
        },
        "process": process,
        "pid": pid,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_kill_process(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    process: str,
    pid: str,
    timeout: float,
) -> dict[str, Any]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or _username_preview(session_file)
    credential = _read_credential_env(credential_env)
    resolved_pid = str(pid).strip()
    # 2026-11-20（ROB-DEV-004 TE 化）：--pid auto/0 时按进程名先解析实际 pid。
    # verify-process-state 目前只回 running=true 不回 pid，用例无法写死动态 pid；
    # 这里用 pgrep 解析，避免为「杀进程后自愈」用例新增第二条 SSH op。
    if resolved_pid.lower() in ("auto", "0", ""):
        if process not in ("vpp", "dnsmasq", "agent", "charon"):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "pid=auto requires a known --process value.",
                {"process": process},
            )
        probe = _run_shell_command(
            transport=transport,
            host=target_host,
            port=target_port,
            username=effective_username,
            credential=credential,
            command=f"pidof {PROCESS_BINARY_MAP.get(process, process)} | head -1",
            timeout=timeout,
        )
        candidates = [line.strip() for line in (probe.stdout or "").splitlines() if line.strip().isdigit()]
        if not candidates:
            # pidof 缺失时回退 pgrep -f（只取第一个数字行，避免把命令行回显当 pid）
            probe = _run_shell_command(
                transport=transport,
                host=target_host,
                port=target_port,
                username=effective_username,
                credential=credential,
                command=f"pgrep -f '/bin/{PROCESS_BINARY_MAP.get(process, process)}' | head -1",
                timeout=timeout,
            )
            candidates = [line.strip() for line in (probe.stdout or "").splitlines() if line.strip().isdigit()]
        if not candidates:
            raise RunnerError(
                "STATE_MISMATCH",
                "pgrep could not resolve a pid for the target process.",
                {"op_id": "fw_kill_process", "process": process, "stdout_preview": (probe.stdout or "")[:200]},
            )
        resolved_pid = candidates[0]
    command = render_command(KILL_COMMAND_TEMPLATE, {"pid": resolved_pid})

    result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=effective_username,
        credential=credential,
        command=command,
        timeout=timeout,
    )
    if not evaluate_success(result, KILL_SUCCESS_PATTERN):
        raise RunnerError(
            "STATE_MISMATCH",
            "kill command did not complete successfully for the target process.",
            {
                "op_id": "fw_kill_process",
                "process": process,
                "pid": resolved_pid,
                "exit_code": result.exit_code,
                "stdout_preview": (result.stdout[:200] if result.stdout else ""),
                "stderr_preview": (result.stderr[:200] if result.stderr else ""),
            },
        )
    return {
        "op_id": "fw_kill_process",
        "status": "success",
        "transport": transport,
        "killed": True,
        "process": process,
        "pid": resolved_pid,
        "auto_restart": True,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": username,
        },
        "response": {
            "exit_code": result.exit_code,
            "stdout_ref": "<kill-result-ref>",
            "stderr_ref": "<diag-snapshot-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


# ── fw_vpp_trace ─────────────────────────────────────────
#
# 2026-11-20（MTU TE 化）：设备物理口由 VPP DPDK 接管，Linux tcpdump 看不到报文；
# VPP 本机 trace 是唯一可观测通道。`trace add dpdk-input <count> [l3_ip <ip>]` 后
# `show trace` 会逐包打印节点路径与 L2/L3 头解码（含 flags DONT_FRAGMENT、protocol
# IPSEC_ESP），据此可断言外层 ESP 的 DF 位与分片标志。
VPPCTL = "/opt/dbappsecurity/bin/vppctl"
VPP_TRACE_NODES = ("dpdk-input", "af-packet-input")
# 形如 "01:52:12:197669 (2026/11/20 14:16:48:555): GE0_1-output"
_TRACE_NODE_LINE_RE = re.compile(r"^[\d:]+ \(.*?\): (\S+)\s*$", re.MULTILINE)
# VPP show trace 的 hex dump：每行 16 字节，形如 "00000020: 01012ee500500000..."
_TRACE_HEX_DUMP_RE = re.compile(r"^([0-9a-fA-F]{8}):\s*((?:[0-9a-fA-F]{2})+)\s*$")


def _trace_hex_dumps(text: str) -> list[dict[int, bytes]]:
    """把 trace 输出里连续的 hex dump 行分组，返回 [{offset: bytes}, ...]。

    VPP 的 hex dump 行之间通常夹一个空行；空行不切断分组，遇到非 hex 的非空行
    或偏移不连续（新报文的 dump 从 0 重新开始）才切分。
    """
    dumps: list[dict[int, bytes]] = []
    cur: dict[int, bytes] = {}
    last_off = -16

    def flush() -> None:
        nonlocal cur, last_off
        if cur:
            dumps.append(cur)
        cur = {}
        last_off = -16

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        m = _TRACE_HEX_DUMP_RE.match(stripped)
        if not m:
            flush()
            continue
        offset = int(m.group(1), 16)
        try:
            row = bytes.fromhex(m.group(2))
        except ValueError:
            continue
        # VPP 每行宽度不固定（32 字节/行），按上一行长度判断偏移是否连续。
        if cur and (offset in cur or offset != last_off + len(cur[last_off])):
            flush()
        cur[offset] = row
        last_off = offset
    flush()
    return dumps


def _tcp_mss_from_bytes(buf: bytes) -> int | None:
    """从 Ethernet+IPv4(+VLAN)+TCP 报文中解析 SYN 的 MSS 选项（kind=2,len=4）。"""
    off = 14
    if len(buf) < off + 20:
        return None
    eth_type = int.from_bytes(buf[12:14], "big")
    if eth_type in (0x8100, 0x88A8):
        if len(buf) < 18:
            return None
        eth_type = int.from_bytes(buf[16:18], "big")
        off = 18
    if eth_type != 0x0800 or len(buf) < off + 20:
        return None
    version_ihl = buf[off]
    if (version_ihl >> 4) != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if buf[off + 9] != 6:  # TCP
        return None
    tcp_off = off + ihl
    if len(buf) < tcp_off + 20:
        return None
    data_off = (buf[tcp_off + 12] >> 4) * 4
    if data_off < 20:
        return None
    end = min(len(buf), tcp_off + data_off)
    i = tcp_off + 20
    while i < end:
        kind = buf[i]
        if kind == 0:  # EOL
            break
        if kind == 1:  # NOP
            i += 1
            continue
        if i + 1 >= end:
            break
        length = buf[i + 1]
        if length < 2 or i + length > end:
            break
        if kind == 2 and length == 4:
            return int.from_bytes(buf[i + 2:i + 4], "big")
        i += length
    return None


def _extract_tcp_mss_values(text: str) -> list[int]:
    """解析 trace 中所有可识别的 TCP MSS 选项值（按出现顺序，可能重复）。"""
    values: list[int] = []
    for dump in _trace_hex_dumps(text):
        buf = b"".join(dump[offset] for offset in sorted(dump))
        mss = _tcp_mss_from_bytes(buf)
        if mss is not None:
            values.append(mss)
    return values


def _trace_section_has(text: str, node: str, needle: str) -> bool:
    """判断某个 trace 节点的输出段内是否出现 needle（到下一个节点行/包分隔行为止）。"""
    matches = list(_TRACE_NODE_LINE_RE.finditer(text))
    for idx, m in enumerate(matches):
        if m.group(1) != node:
            continue
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        if needle in text[m.end():end]:
            return True
    return False


def build_vpp_trace_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    node: str,
    count: int,
    filter_ip: str,
    network: str,
    wait_seconds: int,
    max_packets: int,
    expect_substring: str,
    expect_absent_substring: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or _username_preview(session_file)
    add_cmd = f"{VPPCTL} trace add {node} {count}"
    if filter_ip:
        add_cmd += f" l3_ip {filter_ip}"
    if network:
        add_cmd += f" l3_ip {network}"
    return {
        "op_id": "fw_vpp_trace",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "commands": [
                f"{VPPCTL} clear trace",
                add_cmd,
                f"{VPPCTL} show trace max {max_packets}",
                f"{VPPCTL} clear trace",
            ],
            "host": target_host,
            "port": target_port,
            "username": effective_username,
        },
        "node": node,
        "count": count,
        "filter_ip": filter_ip,
        "network": network,
        "wait_seconds": wait_seconds,
        "max_packets": max_packets,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_vpp_trace(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    node: str,
    count: int,
    filter_ip: str,
    network: str,
    wait_seconds: int,
    max_packets: int,
    expect_substring: str,
    expect_absent_substring: str,
    timeout: float,
) -> dict[str, Any]:
    if node not in VPP_TRACE_NODES:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unsupported VPP trace node.",
            {"node": node, "supported": list(VPP_TRACE_NODES)},
        )
    if filter_ip and not re.match(r"^[0-9A-Fa-f:.]+$", filter_ip):
        raise RunnerError("RUNNER_VALIDATION_FAILED", "filter_ip must be a plain IP address.", {"filter_ip": filter_ip})
    if network and not re.match(r"^[0-9A-Fa-f:.]+/\d{1,3}$", network):
        raise RunnerError("RUNNER_VALIDATION_FAILED", "network must be CIDR.", {"network": network})

    read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    credential = _read_credential_env(credential_env)

    def _sh(cmd: str) -> ShellCommandResult:
        return _run_shell_command(
            transport=transport, host=target_host, port=target_port,
            username=effective_username, credential=credential,
            command=cmd, timeout=timeout,
        )

    add_cmd = f"{VPPCTL} trace add {node} {count}"
    if filter_ip:
        add_cmd += f" l3_ip {filter_ip}"
    if network:
        add_cmd += f" l3_ip {network}"

    _sh(f"{VPPCTL} clear trace")
    added = _sh(add_cmd)
    if added.exit_code != 0:
        raise RunnerError(
            "SHELL_COMMAND_FAILED",
            "VPP trace add failed.",
            {"command": add_cmd, "exit_code": added.exit_code,
             "stdout_preview": (added.stdout or "")[:200], "stderr_preview": (added.stderr or "")[:200]},
        )
    if wait_seconds > 0:
        time.sleep(wait_seconds)
    shown = _sh(f"{VPPCTL} show trace max {max_packets}")
    trace_output = (shown.stdout or "") + (shown.stderr or "")
    # 读完即清缓冲，避免影响后续用例/设备性能（trace 保持开启由设备侧负责）。
    _sh(f"{VPPCTL} clear trace")

    inner_df = "DONT_FRAGMENT" in trace_output
    esp = "IPSEC_ESP" in trace_output
    # 外层节点以 "GE0_x-output" 命名：只统计其中已加密（IPSEC_ESP）的输出段，
    # 避免把明文转发/ARP 段落误算成外层；段内无 DONT_FRAGMENT 即外层 DF=0。
    outer_esp_sections = 0
    outer_df_sections = 0
    for m in _TRACE_NODE_LINE_RE.finditer(trace_output):
        if not re.fullmatch(r"GE0_\d+-output", m.group(1)):
            continue
        nxt = _TRACE_NODE_LINE_RE.search(trace_output, m.end())
        end = nxt.start() if nxt else len(trace_output)
        section = trace_output[m.end():end]
        if "IPSEC_ESP" not in section:
            continue
        outer_esp_sections += 1
        if "DONT_FRAGMENT" in section:
            outer_df_sections += 1
    outer_df = outer_df_sections > 0
    if inner_df and not outer_df:
        df_behavior = "clear"
    elif inner_df and outer_df:
        df_behavior = "copy"
    elif not inner_df and not outer_df:
        df_behavior = "preserve_clear"
    else:
        df_behavior = "set"
    matched = True
    if expect_substring:
        matched = expect_substring in trace_output
    absent_ok = True
    if expect_absent_substring:
        absent_ok = expect_absent_substring not in trace_output
    matched = matched and absent_ok

    tcp_mss_values = _extract_tcp_mss_values(trace_output)

    return {
        "op_id": "fw_vpp_trace",
        "status": "success",
        "transport": transport,
        "node": node,
        "filter_ip": filter_ip,
        "network": network,
        "trace_output": trace_output,
        "trace_length": len(trace_output),
        "packet_count": trace_output.count("Packet "),
        "inner_df_present": inner_df,
        "outer_df_present": outer_df,
        "outer_esp_sections": outer_esp_sections,
        "df_behavior": df_behavior,
        "esp_present": esp,
        "tcp_mss_list": sorted(set(tcp_mss_values)),
        "tcp_mss_int": tcp_mss_values[0] if tcp_mss_values else 0,
        "tcp_mss_min": min(tcp_mss_values) if tcp_mss_values else 0,
        "tcp_mss_max": max(tcp_mss_values) if tcp_mss_values else 0,
        "tcp_mss_count": len(tcp_mss_values),
        "matched": matched,
        "matched_int": 1 if matched else 0,
        "request": {
            "commands": [f"{VPPCTL} clear trace", add_cmd, f"{VPPCTL} show trace max {max_packets}"],
            "host": target_host,
            "port": target_port,
            "username": effective_username,
        },
        "response": {
            "exit_code": shown.exit_code,
            "stdout_ref": "<vpp-trace-output-ref>",
            "stderr_ref": "<diag-snapshot-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


# ── fw_install_ca_files ──────────────────────────────────
#
# 2026-11-21（证书认证 TE 化）：本版本 CA 导入接口（funcType=localCA/CAcert）
# 报“密钥类型与上传CA证书类型不匹配”，但设备策略/charon 只按文件名从
# /appdata/etc/cert/demoCA/CAcert 与 demoCA/localCA 读取 CA 材料。为保证证书认证
# 用例可自动化，提供 SSH 落盘 op 作为测试手段（产品修复导入后应退役）。
CA_CERT_DIR = "/appdata/etc/cert/demoCA/CAcert"
CA_LOCAL_DIR = "/appdata/etc/cert/demoCA/localCA"


def execute_install_ca_files(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    cert_file: str,
    key_file: str,
    name: str,
    remove: bool,
    timeout: float,
) -> dict[str, Any]:
    read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    credential = _read_credential_env(credential_env)
    if transport != "ssh":
        raise RunnerError("RUNNER_VALIDATION_FAILED", "install-ca-files only supports ssh transport.", {"transport": transport})
    try:
        import paramiko  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RunnerError("RUNNER_SHELL_CONNECT_FAILED", "paramiko is required for SSH transport.",
                          {"missing_dependency": "paramiko"}, retryable=False) from exc

    cert_name = name or (Path(cert_file).name if cert_file else "")
    key_name = Path(key_file).name if key_file else ""
    cert_targets = [f"{CA_LOCAL_DIR}/{cert_name}", f"{CA_CERT_DIR}/{cert_name}"]
    key_target = f"{CA_LOCAL_DIR}/{key_name}" if key_name else ""

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    connect_kwargs: dict[str, Any] = {
        "hostname": target_host, "port": target_port, "username": effective_username,
        "timeout": timeout, "allow_agent": False, "look_for_keys": False,
    }
    if credential:
        connect_kwargs["password"] = credential
    try:
        client.connect(**connect_kwargs)
    except Exception as exc:
        raise RunnerError("RUNNER_SHELL_CONNECT_FAILED", f"SSH connection to {target_host}:{target_port} failed.",
                          {"error": str(exc)}, retryable=True) from exc

    installed: list[str] = []
    removed: list[str] = []
    try:
        if remove:
            stem = Path(cert_name).stem
            paths = cert_targets + [
                f"{CA_LOCAL_DIR}/{stem}.key",
                f"{CA_LOCAL_DIR}/{stem}.srl",
            ]
            if key_target:
                paths.append(key_target)
            cmd = "rm -f " + " ".join(shlex.quote(p) for p in paths)
            _i, o, e = client.exec_command(cmd, timeout=timeout)
            o.read(); e.read()
            removed = paths
        else:
            if not cert_file or not Path(cert_file).is_file():
                raise RunnerError("RUNNER_VALIDATION_FAILED", "CA certificate file not found.", {"cert_file": cert_file})
            sftp = client.open_sftp()
            try:
                for target in cert_targets:
                    sftp.put(cert_file, target)
                    installed.append(target)
                if key_file:
                    if not Path(key_file).is_file():
                        raise RunnerError("RUNNER_VALIDATION_FAILED", "CA key file not found.", {"key_file": key_file})
                    sftp.put(key_file, key_target)
                    installed.append(key_target)
            finally:
                sftp.close()
            chmod_cert = " ".join(shlex.quote(p) for p in cert_targets)
            client.exec_command(f"chmod 644 {chmod_cert}", timeout=timeout)[1].read()
            if key_target:
                client.exec_command(f"chmod 600 {shlex.quote(key_target)}", timeout=timeout)[1].read()
    finally:
        client.close()

    return {
        "op_id": "fw_install_ca_files",
        "status": "success",
        "transport": transport,
        "name": cert_name,
        "key_name": key_name,
        "installed": installed,
        "removed": removed,
        "request": {"host": target_host, "port": target_port, "username": effective_username},
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


# ── fw_verify_ip_route ───────────────────────────────────
#
# 2026-11-20（ROUTE-008 TE 化）：OSPF 学到 / RRI 写入的路由只在内核路由表可见
# （VPP FIB 只反映数据面），`ip route show <prefix>` 能同时给出 proto/metric/dev，
# 用于断言「OSPF 路由 ↔ IPsec RRI 路由」的共存与回落行为。
IP_ROUTE_SUCCESS_PATTERN = r"\A[\s\S]*\Z"
IP_ROUTE_PREFIX_RE = re.compile(r"^[0-9a-fA-F:.]+/\d{1,3}$")


def build_verify_ip_route_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    prefix: str,
    expect_substring: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    return {
        "op_id": "fw_verify_ip_route",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": f"ip route show {prefix}",
            "host": target_host,
            "port": target_port,
            "username": username or _username_preview(session_file),
        },
        "prefix": prefix,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_ip_route(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    prefix: str,
    expect_substring: str,
    timeout: float,
) -> dict[str, Any]:
    if not IP_ROUTE_PREFIX_RE.match(prefix or ""):
        raise RunnerError("RUNNER_VALIDATION_FAILED", "prefix must be IPv4/IPv6 CIDR.", {"prefix": prefix})
    read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    credential = _read_credential_env(credential_env)
    command = f"ip route show {prefix}"
    result = _run_shell_command(
        transport=transport, host=target_host, port=target_port,
        username=effective_username, credential=credential,
        command=command, timeout=timeout,
    )
    output = (result.stdout or "") + (result.stderr or "")
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    first = lines[0] if lines else ""
    def _grab(key: str) -> str:
        m = re.search(rf"\b{key} (\S+)", first)
        return m.group(1) if m else ""
    meta = {
        "route_output": output,
        "route_present": bool(lines),
        "route_present_int": 1 if lines else 0,
        "via": _grab("via"),
        "dev": _grab("dev"),
        "proto": _grab("proto"),
        "metric": _grab("metric"),
    }
    matched = True
    if expect_substring:
        matched = expect_substring in output
    meta["matched"] = matched
    meta["matched_int"] = 1 if matched else 0
    return {
        "op_id": "fw_verify_ip_route",
        "status": "success",
        "transport": transport,
        "prefix": prefix,
        **meta,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
        },
        "response": {
            "exit_code": result.exit_code,
            "stdout_ref": "<ip-route-output-ref>",
            "stderr_ref": "<diag-snapshot-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


# ── fw_verify_vpp_route ──────────────────────────────────

# 2026-11-13 路由断言：/api/v1/route 不暴露黑洞路由（blackHoleRouter）且无逐条字段，
# VPP `show ip fib <prefix>` 能看到实际转发条目、pref 与 dpo-drop（黑洞）形态。
VPP_ROUTE_SUCCESS_PATTERN = r"\A[\s\S]*\Z"
VPP_ROUTE_PREFIX_RE = re.compile(r"^[0-9A-Fa-f:.]+/\d{1,3}$")


def _vpp_route_command(prefix: str | None) -> str:
    command = "/opt/dbappsecurity/bin/vppctl show ip fib"
    if prefix:
        if not VPP_ROUTE_PREFIX_RE.match(prefix):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "VPP route prefix must be CIDR notation (e.g. 198.18.1.1/32).",
                {"field": "prefix", "value": prefix},
            )
        command = f"{command} {shlex.quote(prefix)}"
    return command


def build_verify_vpp_route_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    prefix: str | None,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = _username_preview(session_file)
    return {
        "op_id": "fw_verify_vpp_route",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": _vpp_route_command(prefix),
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": VPP_ROUTE_SUCCESS_PATTERN,
        },
        "prefix": prefix,
        "expect_substring": expect_substring,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_vpp_route(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    prefix: str | None,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    command = _vpp_route_command(prefix)
    result = _execute_shell_op(
        op_id="fw_verify_vpp_route",
        transport=transport,
        command=command,
        success_pattern=VPP_ROUTE_SUCCESS_PATTERN,
        result_key="route_output",
        stdout_ref_label="<vpp-route-output-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        credential_env=credential_env,
        timeout=timeout,
        username=username or "root",
    )
    output = str(result.get("route_output") or "")
    # `show ip fib <prefix>` 命中时首行必定回显该前缀；只输出 VRF 头说明未命中。
    route_present = (prefix in output) if prefix else bool(output.strip())
    result["prefix"] = prefix
    result["expect_substring"] = expect_substring
    result["route_present"] = route_present
    # success_condition 的数值比较排除 bool（True/False 按字符串比不中 "true"），
    # 故同时提供 0/1 整型字段供用例断言。
    result["route_present_int"] = 1 if route_present else 0
    result["matched"] = (expect_substring in output) if expect_substring else route_present
    # 只有请求的前缀存在时，dpo-drop 才能归因于该前缀；前缀不存在时 vppctl 会
    # 回落到默认路由 0.0.0.0/0（同样是 dpo-drop），不能据此判黑洞。
    result["blackhole"] = route_present and "dpo-drop" in output
    result["blackhole_int"] = 1 if result["blackhole"] else 0
    if expect_substring and expect_substring not in output:
        raise RunnerError(
            "STATE_MISMATCH",
            "VPP route output does not contain the expected substring.",
            {"op_id": "fw_verify_vpp_route", "prefix": prefix, "expect_substring": expect_substring},
        )
    return result


# ── fw_verify_vpp_adj_mtu ────────────────────────────────
#
# 2026-11-24（PMTUD TE 化）：VPP FIB 明细里单播 adjacency 带 `mtu:<N>`
# （形如 `[@0]: ipv4 via 198.18.2.1 GE0_1: mtu:1500 ...`），是 PMTUD 是否下调
# PMTU 的唯一可观测通道；设备无 PMTUD 配置/状态 API。

def _vpp_adj_mtu_command(prefix: str | None) -> str:
    if not prefix:
        return f"{VPPCTL} show ip fib detail"
    if not re.match(r"^[0-9.]+/\d{1,2}$", prefix):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Adjacency MTU prefix must be IPv4 CIDR (e.g. 198.18.1.1/32).",
            {"field": "prefix", "value": prefix},
        )
    return f"{VPPCTL} show ip fib {shlex.quote(prefix)} detail"


def build_verify_vpp_adj_mtu_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    prefix: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    return {
        "op_id": "fw_verify_vpp_adj_mtu",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": _vpp_adj_mtu_command(prefix),
            "host": target_host,
            "port": target_port,
            "username": _username_preview(session_file),
            "success_pattern": VPP_ROUTE_SUCCESS_PATTERN,
        },
        "prefix": prefix,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_vpp_adj_mtu(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    prefix: str | None,
    timeout: float,
) -> dict[str, Any]:
    command = _vpp_adj_mtu_command(prefix)
    result = _execute_shell_op(
        op_id="fw_verify_vpp_adj_mtu",
        transport=transport,
        command=command,
        success_pattern=VPP_ROUTE_SUCCESS_PATTERN,
        result_key="adj_mtu_output",
        stdout_ref_label="<vpp-adj-mtu-output-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        credential_env=credential_env,
        timeout=timeout,
        username=username or "root",
    )
    output = str(result.get("adj_mtu_output") or "")
    mtu_values = [int(v) for v in re.findall(r"mtu:(\d+)", output)]
    result["prefix"] = prefix
    result["prefix_present"] = (prefix in output) if prefix else bool(output.strip())
    result["prefix_present_int"] = 1 if result["prefix_present"] else 0
    result["adj_mtu_list"] = sorted(set(mtu_values))
    result["adj_mtu_min"] = min(mtu_values) if mtu_values else 0
    result["adj_mtu_max"] = max(mtu_values) if mtu_values else 0
    result["adj_mtu_int"] = mtu_values[0] if mtu_values else 0
    result["adj_mtu_count"] = len(mtu_values)
    result["adj_mtu_output"] = output[:6000]
    return result


# ── fw_verify_ipsec_sa_detail ────────────────────────────

# 2026-11-13 MNT-STAT-005/007：/api/v1/ipsec/ipsecsa 行不返回 SPI 与 protocol，
# 但 strongSwan charon（本机 5.9.0）的 swanctl 文本输出包含每个 Child SA 的
# SPI、ESP/AH 协议与 bytes_i/bytes_o。该 op 只读执行 swanctl，供用例断言
# “SPI 非空/协议为 ESP/逐条字节数”。
IPSEC_SA_DETAIL_COMMANDS = {
    "list-sas": "/opt/dbappsecurity/bin/swanctl --list-sas",
    "stats": "/opt/dbappsecurity/bin/swanctl --stats",
}
IPSEC_SA_DETAIL_SUCCESS_PATTERN = r"\A[\s\S]*\Z"


def _ipsec_sa_detail_command(mode: str, ike: str | None, child: str | None) -> str:
    try:
        base = IPSEC_SA_DETAIL_COMMANDS[mode]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unsupported IPsec SA detail mode.",
            {"mode": mode, "supported": sorted(IPSEC_SA_DETAIL_COMMANDS)},
        ) from exc
    parts = [base]
    if mode == "list-sas":
        if ike:
            parts.extend(["--ike", shlex.quote(ike)])
        if child:
            parts.extend(["--child", shlex.quote(child)])
    return " ".join(parts)


def build_verify_ipsec_sa_detail_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    mode: str,
    ike: str | None,
    child: str | None,
    keywords: list[str] | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = _username_preview(session_file)
    return {
        "op_id": "fw_verify_ipsec_sa_detail",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": _ipsec_sa_detail_command(mode, ike, child),
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": IPSEC_SA_DETAIL_SUCCESS_PATTERN,
        },
        "mode": mode,
        "ike": ike,
        "child": child,
        "keywords": list(keywords) if keywords else [],
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_ipsec_sa_detail(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    mode: str,
    ike: str | None,
    child: str | None,
    keywords: list[str] | None,
    timeout: float,
) -> dict[str, Any]:
    command = _ipsec_sa_detail_command(mode, ike, child)
    result = _execute_shell_op(
        op_id="fw_verify_ipsec_sa_detail",
        transport=transport,
        command=command,
        success_pattern=IPSEC_SA_DETAIL_SUCCESS_PATTERN,
        result_key="sa_detail_output",
        stdout_ref_label="<ipsec-sa-detail-output-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        credential_env=credential_env,
        timeout=timeout,
        username=username or "root",
    )
    output = str(result.get("sa_detail_output") or "")
    expected = [word for word in (keywords or []) if word]
    missing = [word for word in expected if word not in output]
    result["mode"] = mode
    result["ike"] = ike
    result["child"] = child
    result["keywords"] = expected
    result["matched"] = not missing
    result["missing_keywords"] = missing
    # 2026-11-13 MNT-STAT-005/007 + BIZ-FWD-008：swanctl 文本里包含每条 Child SA
    # 的 SPI、ESP/AH 协议与 in/out 字节/报文数，解析成可直接断言的整型字段。
    spis = re.findall(r"\b(?:in|out)\s+([0-9a-fA-F]{8})", output)
    result["spi_count"] = len(spis)
    result["contains_esp_int"] = 1 if "ESP:" in output else 0
    result["contains_ah_int"] = 1 if "AH:" in output else 0
    result["contains_installed_int"] = 1 if "INSTALLED" in output else 0
    # 2026-11-18 NAT 穿越：swanctl 对 ESP-in-UDP(NAT-T) 显示 "TUNNEL-in-UDP"，
    # 无 NAT 时为 "TUNNEL, ESP"。提升为整型标志，用例可断言 ==1/==0。
    result["contains_natt_int"] = 1 if "TUNNEL-in-UDP" in output else 0
    bytes_in = bytes_out = packets_in = packets_out = 0
    for direction, _spi, byte_text, packet_text in re.findall(
        r"\b(in|out)\s+([0-9a-fA-F]{8}),\s*(\d+)\s*bytes,\s*(\d+)\s*packets", output
    ):
        if direction == "in":
            bytes_in += int(byte_text)
            packets_in += int(packet_text)
        else:
            bytes_out += int(byte_text)
            packets_out += int(packet_text)
    result["sa_bytes_in_total"] = bytes_in
    result["sa_bytes_out_total"] = bytes_out
    result["sa_packets_in_total"] = packets_in
    result["sa_packets_out_total"] = packets_out
    # 2026-11-13 生命周期类：swanctl 文本里的 established/installed/expires 秒数，
    # 用于断言软过期重协商（installed 归零）与硬过期删除（计数/过期时间）。
    established = [int(v) for v in re.findall(r"established (\d+)s ago", output)]
    installed = [int(v) for v in re.findall(r"installed (\d+)s ago", output)]
    expires = [int(v) for v in re.findall(r"expires in (\d+)s", output)]
    result["ike_sa_count"] = len(re.findall(r"ESTABLISHED, IKE", output))
    result["child_sa_count"] = len(re.findall(r"INSTALLED, TUNNEL", output))
    result["ike_established_seconds"] = min(established) if established else None
    result["child_min_installed_seconds"] = min(installed) if installed else None
    result["child_max_installed_seconds"] = max(installed) if installed else None
    result["child_min_expires_seconds"] = min(expires) if expires else None
    result["first_child_spi"] = spis[0] if spis else None
    if missing:
        raise RunnerError(
            "STATE_MISMATCH",
            "IPsec SA detail output is missing expected keywords.",
            {"op_id": "fw_verify_ipsec_sa_detail", "missing": missing},
        )
    return result


# ── fw_terminate_ipsec_sa ────────────────────────────────

# 2026-11-23 手动删 SA：设备存在 strongSwan swanctl（5.9.0），支持
# `--terminate --ike <名>` / `--terminate --child <名>`。IKE SA 名为策略名，
# Child SA 名为 `<策略名>-<序号>`（单选择器时为 `<策略名>-0`）。
IPSEC_TERMINATE_COMMAND = "/opt/dbappsecurity/bin/swanctl --terminate"
IPSEC_TERMINATE_SUCCESS_PATTERN = r"terminate completed successfully"


def _ipsec_terminate_command(ike: str | None, child: str | None) -> str:
    if bool(ike) == bool(child):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Exactly one of ike or child must be provided for SA termination.",
            {"ike": ike, "child": child},
        )
    if ike:
        return f"{IPSEC_TERMINATE_COMMAND} --ike {shlex.quote(ike)}"
    return f"{IPSEC_TERMINATE_COMMAND} --child {shlex.quote(child)}"


def build_terminate_ipsec_sa_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    ike: str | None,
    child: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = _username_preview(session_file)
    return {
        "op_id": "fw_terminate_ipsec_sa",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": _ipsec_terminate_command(ike, child),
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": IPSEC_TERMINATE_SUCCESS_PATTERN,
        },
        "ike": ike,
        "child": child,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_terminate_ipsec_sa(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    ike: str | None,
    child: str | None,
    timeout: float,
) -> dict[str, Any]:
    command = _ipsec_terminate_command(ike, child)
    result = _execute_shell_op(
        op_id="fw_terminate_ipsec_sa",
        transport=transport,
        command=command,
        success_pattern=IPSEC_TERMINATE_SUCCESS_PATTERN,
        result_key="terminate_output",
        stdout_ref_label="<ipsec-terminate-output-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        credential_env=credential_env,
        timeout=timeout,
        username=username or "root",
    )
    output = str(result.get("terminate_output") or "")
    result["ike"] = ike
    result["child"] = child
    result["matched"] = IPSEC_TERMINATE_SUCCESS_PATTERN in output
    result["terminate_completed_int"] = 1 if result["matched"] else 0
    # swanctl 在关闭时打印被删的 SA 名/SPI，便于证据留痕。
    result["closed_ike_count"] = len(re.findall(r"deleting IKE_SA", output))
    result["closed_child_count"] = len(re.findall(r"closing CHILD_SA", output))
    if not result["matched"]:
        raise RunnerError(
            "STATE_MISMATCH",
            "swanctl terminate did not confirm completion.",
            {"op_id": "fw_terminate_ipsec_sa", "ike": ike, "child": child},
        )
    return result


# ── fw_verify_etcd_key ───────────────────────────────────

# 2026-11-13 CFG-LIFE-014：IPsec 策略落 etcd 的一致性此前只能人工 SSH。
# 该 op 只读查询一个 vnf-agent 键，键名限制在 /vnf-agent/ 前缀与安全字符集内。
ETCD_KEY_ALLOWED = re.compile(r"^/vnf-agent/[A-Za-z0-9_./=\-]+$")
ETCD_GET_TEMPLATE = (
    "ETCDCTL_API=3 /opt/dbappsecurity/bin/etcdctl "
    "--endpoints=https://127.0.0.1:23790 "
    "--cacert=/appdata/etc/etcdcerts/ca.pem "
    "--cert=/appdata/etc/etcdcerts/etcd-client.pem "
    "--key=/appdata/etc/etcdcerts/etcd-client-key.pem "
    "get --print-value-only {key}"
)
ETCD_GET_SUCCESS_PATTERN = r"\A[\s\S]*\Z"


def _etcd_key_command(key: str) -> str:
    if not ETCD_KEY_ALLOWED.match(key or ""):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "etcd key must start with /vnf-agent/ and contain only safe path characters.",
            {"field": "key", "value": key},
        )
    return ETCD_GET_TEMPLATE.format(key=shlex.quote(key))


def build_verify_etcd_key_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    key: str,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = _username_preview(session_file)
    return {
        "op_id": "fw_verify_etcd_key",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": _etcd_key_command(key),
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": ETCD_GET_SUCCESS_PATTERN,
        },
        "key": key,
        "expect_substring": expect_substring,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_etcd_key(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    key: str,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    command = _etcd_key_command(key)
    result = _execute_shell_op(
        op_id="fw_verify_etcd_key",
        transport=transport,
        command=command,
        success_pattern=ETCD_GET_SUCCESS_PATTERN,
        result_key="etcd_value",
        stdout_ref_label="<etcd-value-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        credential_env=credential_env,
        timeout=timeout,
        username=username or "root",
    )
    value = str(result.get("etcd_value") or "")
    result["key"] = key
    result["expect_substring"] = expect_substring
    result["value_present"] = bool(value.strip())
    result["value_present_int"] = 1 if result["value_present"] else 0
    result["matched"] = (expect_substring in value) if expect_substring else result["value_present"]
    result["matched_int"] = 1 if result["matched"] else 0
    if expect_substring and expect_substring not in value:
        raise RunnerError(
            "STATE_MISMATCH",
            "etcd value does not contain the expected substring.",
            {"op_id": "fw_verify_etcd_key", "key": key, "expect_substring": expect_substring},
        )
    return result


# ── fw_config_dns_diag ────────────────────────────────────


DNS_DIAG_COMMANDS = {
    "ping": "ping -c 3 {{domain}}",
    "traceroute": "traceroute {{domain}}",
}
DNS_DIAG_SUCCESS_PATTERNS = {
    "ping": r"\d+ bytes from",
    "traceroute": r"\d+ hops max",
}


def _diag_command(mode: str, domain: str) -> str:
    try:
        template = DNS_DIAG_COMMANDS[mode]
    except KeyError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unsupported DNS diagnostic mode.",
            {"mode": mode, "supported": sorted(DNS_DIAG_COMMANDS)},
        ) from exc
    return render_command(template, {"domain": domain})


def build_dns_diag_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    domain: str,
    mode: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    username = _username_preview(session_file)
    command = _diag_command(mode, domain)
    return {
        "op_id": "fw_config_dns_diag",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": username,
            "success_pattern": DNS_DIAG_SUCCESS_PATTERNS[mode],
        },
        "mode": mode,
        "domain": domain,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_dns_diag(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    domain: str,
    mode: str,
    timeout: float,
) -> dict[str, Any]:
    command = _diag_command(mode, domain)
    result = _execute_shell_op(
        op_id="fw_config_dns_diag",
        transport=transport,
        command=command,
        success_pattern=DNS_DIAG_SUCCESS_PATTERNS[mode],
        result_key="diag_output",
        stdout_ref_label="<dns-diag-output-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        credential_env=credential_env,
        timeout=timeout,
    )
    # CR-060/C-1：补齐 atom `returns.data` 声明但 execute 从未产出的三个键
    # （dry-run 只给 mode/domain，diag_output 只在 execute 侧 —— 两半合起来才是
    # 完整契约）。`resolution_ok` 与成功模式同义：`_execute_shell_op` 内已按
    # success_pattern 断言，能走到这里即代表域名解析并拿到回包。
    result["mode"] = mode
    result["domain"] = domain
    result["resolution_ok"] = True
    return result


# ── fw_verify_neighbor_probe ──────────────────────────────


def parse_neighbor_probe_output(stdout: str) -> list[dict[str, Any]]:
    """Parse `vppctl show ip neighbor` stdout into structured neighbor rows.

    Each data row renders the Probes column as two tokens ("0 /3"), so a row is
    10 whitespace-separated tokens:
    Time, IP, Flags, Ethernet, Interface, Phase, ProbesNum, ProbesDen, NextProbe(S), Age(S).
    The header row is skipped because its first token ("Time") is not numeric.
    A 9-token row (Probes rendered as a single token) is accepted for robustness.
    """
    rows: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        tokens = line.split()
        if len(tokens) not in (9, 10):
            continue
        try:
            float(tokens[0])
        except ValueError:
            continue  # header row
        if len(tokens) == 10:
            probes = f"{tokens[6]}/{tokens[7].lstrip('/')}"
            next_probe_s, age_s = tokens[8], tokens[9]
        else:
            probes = tokens[6]
            next_probe_s, age_s = tokens[7], tokens[8]
        rows.append(
            {
                "time": tokens[0],
                "ip": tokens[1],
                "flags": tokens[2],
                "mac": tokens[3],
                "interface": tokens[4],
                "phase": tokens[5],
                "probes": probes,
                "next_probe_s": next_probe_s,
                "age_s": age_s,
            }
        )
    return rows


def build_verify_neighbor_probe_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    expected_ip: str | None,
    expected_interface: str | None,
    expected_phase: str | None,
    timeout: float,
    username: str | None = None,
) -> dict[str, Any]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_user = username or "root"
    return {
        "op_id": "fw_verify_neighbor_probe",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": NEIGHBOR_PROBE_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": resolved_user,
            "success_pattern": NEIGHBOR_PROBE_SUCCESS_PATTERN,
            "expected_ip": expected_ip or None,
            "expected_interface": expected_interface or None,
            "expected_phase": expected_phase or None,
        },
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_neighbor_probe(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    expected_ip: str | None,
    expected_interface: str | None,
    expected_phase: str | None,
    timeout: float,
    username: str | None = None,
) -> dict[str, Any]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_user = username or "root"
    credential = _read_credential_env(credential_env)

    result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=resolved_user,
        credential=credential,
        command=NEIGHBOR_PROBE_COMMAND,
        timeout=timeout,
    )
    # vppctl does not propagate a standard exit status through the paramiko exec
    # channel on this device (observed exit_code=-1 while stdout is populated).
    # Treat exit_code -1 as success when the neighbor-table header is present.
    if not _shell_output_succeeded(
        result, NEIGHBOR_PROBE_SUCCESS_PATTERN, acceptable_exit_codes={0, -1}
    ):
        raise RunnerError(
            "STATE_MISMATCH",
            "Shell command output did not match the neighbor probe success pattern.",
            {
                "op_id": "fw_verify_neighbor_probe",
                "transport": transport,
                "exit_code": result.exit_code,
                "stdout_preview": (result.stdout[:200] if result.stdout else ""),
                "stderr_preview": (result.stderr[:200] if result.stderr else ""),
            },
        )

    neighbors = parse_neighbor_probe_output(result.stdout)
    matches_expected = _match_neighbor_expectations(neighbors, expected_ip, expected_interface, expected_phase)
    return {
        "op_id": "fw_verify_neighbor_probe",
        "status": "success",
        "transport": transport,
        "neighbor_probe_raw": result.stdout.strip(),
        "neighbors": neighbors,
        "matches_expected": matches_expected,
        "request": {
            "command": NEIGHBOR_PROBE_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": resolved_user,
        },
        "response": {
            "exit_code": result.exit_code,
            "stdout_ref": "<neighbor-probe-raw-ref>",
            "stderr_ref": "<diag-snapshot-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


def _match_neighbor_expectations(
    neighbors: list[dict[str, Any]],
    expected_ip: str | None,
    expected_interface: str | None,
    expected_phase: str | None,
) -> bool:
    """Return True when every provided expectation is satisfied by some row.

    With no expectations, every query matches (observation only).
    """
    for row in neighbors:
        if expected_ip and row["ip"] != expected_ip:
            continue
        if expected_interface and row["interface"] != expected_interface:
            continue
        if expected_phase and row["phase"].lower() != str(expected_phase).lower():
            continue
        return True
    return False


def build_verify_iplink_etcd_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    name: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    command = render_command(IPLINK_ETCD_COMMAND_TEMPLATE, {"name": name})
    return {
        "op_id": "fw_verify_iplink_etcd",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": ETCD_CONFIG_SUCCESS_PATTERN,
        },
        "name": name,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_iplink_etcd(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    name: str,
    timeout: float,
) -> dict[str, Any]:
    command = render_command(IPLINK_ETCD_COMMAND_TEMPLATE, {"name": name})
    return _execute_shell_op(
        op_id="fw_verify_iplink_etcd",
        transport=transport,
        command=command,
        success_pattern=ETCD_CONFIG_SUCCESS_PATTERN,
        result_key="config_raw",
        stdout_ref_label="<config-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )


# ── fw_check_subinterface_config ──────────────────────────


def build_check_subinterface_config_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    name: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    command = render_command(SUBINTERFACE_ETCD_COMMAND_TEMPLATE, {"name": name})
    return {
        "op_id": "fw_check_subinterface_config",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": ETCD_CONFIG_SUCCESS_PATTERN,
        },
        "name": name,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_check_subinterface_config(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    name: str,
    timeout: float,
) -> dict[str, Any]:
    command = render_command(SUBINTERFACE_ETCD_COMMAND_TEMPLATE, {"name": name})
    return _execute_shell_op(
        op_id="fw_check_subinterface_config",
        transport=transport,
        command=command,
        success_pattern=ETCD_CONFIG_SUCCESS_PATTERN,
        result_key="config_raw",
        stdout_ref_label="<config-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )


# ── fw_verify_subinterface_vpp ──────────────────────────


def build_verify_subinterface_vpp_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    name: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    command = render_command(SUBINTERFACE_VPP_SHOW_COMMAND_TEMPLATE, {"name": name})
    return {
        "op_id": "fw_verify_subinterface_vpp",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": r"(?m)^\s*" + re.escape(name) + r"\s",
            "acceptable_exit_codes": [0, -1],
        },
        "name": name,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_subinterface_vpp(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    name: str,
    timeout: float,
) -> dict[str, Any]:
    command = render_command(SUBINTERFACE_VPP_SHOW_COMMAND_TEMPLATE, {"name": name})
    # 成功判定锚定「接口名出现在输出行首」：vppctl 对不存在的接口把 unknown input
    # 错误打到 stdout 且 exit=0（2026-10-26 dut1 实测），\S+ 会误判成功；而真实查询
    # 的 exit_code 经 paramiko 通道常为 -1（未回传）。故 exit 放宽到 {0, -1}，
    # 模式用 (?m)^\s*<name>\b 锚定表行（错误行以 "show interface:" 开头，不会误中）。
    name_pattern = r"(?m)^\s*" + re.escape(name) + r"\s"
    return _execute_shell_op(
        op_id="fw_verify_subinterface_vpp",
        transport=transport,
        command=command,
        success_pattern=SUBINTERFACE_VPP_SUCCESS_PATTERN,
        result_key="show_raw",
        stdout_ref_label="<show-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
        acceptable_exit_codes={0, -1},
        success_pattern_override=name_pattern,
    )


# ── fw_verify_iplink_group_etcd ──────────────────────────


def build_verify_iplink_group_etcd_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    name: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    command = render_command(LINKGROUP_ETCD_COMMAND_TEMPLATE, {"name": name})
    return {
        "op_id": "fw_verify_iplink_group_etcd",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": ETCD_CONFIG_SUCCESS_PATTERN,
        },
        "name": name,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_iplink_group_etcd(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    name: str,
    timeout: float,
) -> dict[str, Any]:
    command = render_command(LINKGROUP_ETCD_COMMAND_TEMPLATE, {"name": name})
    return _execute_shell_op(
        op_id="fw_verify_iplink_group_etcd",
        transport=transport,
        command=command,
        success_pattern=ETCD_CONFIG_SUCCESS_PATTERN,
        result_key="config_raw",
        stdout_ref_label="<config-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )


# ── fw_verify_iplink_status_etcd ──────────────────────────


def build_verify_iplink_status_etcd_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    name: str,
    state: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    command = _render_status_command(name, state)
    return {
        "op_id": "fw_verify_iplink_status_etcd",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": ETCD_CONFIG_SUCCESS_PATTERN,
        },
        "name": name,
        "state": state,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_iplink_status_etcd(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    name: str,
    state: str,
    timeout: float,
) -> dict[str, Any]:
    command = _render_status_command(name, state)
    return _execute_shell_op(
        op_id="fw_verify_iplink_status_etcd",
        transport=transport,
        command=command,
        success_pattern=ETCD_CONFIG_SUCCESS_PATTERN,
        result_key="config_raw",
        stdout_ref_label="<config-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )


# ── fw_verify_iplink_group_status_etcd ────────────────────


def build_verify_iplink_group_status_etcd_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    name: str,
    state: str,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    command = _render_status_command(name, state, linkgroup=True)
    return {
        "op_id": "fw_verify_iplink_group_status_etcd",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": ETCD_CONFIG_SUCCESS_PATTERN,
        },
        "name": name,
        "state": state,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_iplink_group_status_etcd(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    name: str,
    state: str,
    timeout: float,
) -> dict[str, Any]:
    command = _render_status_command(name, state, linkgroup=True)
    return _execute_shell_op(
        op_id="fw_verify_iplink_group_status_etcd",
        transport=transport,
        command=command,
        success_pattern=ETCD_CONFIG_SUCCESS_PATTERN,
        result_key="config_raw",
        stdout_ref_label="<config-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )


# ── 公共进程重启 / 资源 / 存储 / 系统日志检测 ──────────────
# 用户决策：AO-002 进程重启检测、AO-003 资源检查、AO-004 抓包存储检查、
# AO-008 系统日志读取。所有命令均为只读；输出原样写入 data，解析结果
# 作为附加字段返回，解析失败时不臆造值。

# 进程映射表：后续新增进程类型只需扩展此表。
# snort -> 单个进程；vpp -> vpp-agent-init / vpp-agent / vpp 多个进程。
def _validate_nat_rule_id(rule_id: str) -> str:
    value = str(rule_id or "").strip()
    if not re.fullmatch(r"[0-9]+", value):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "NAT rule id must be a non-negative integer.",
            {"id": rule_id},
        )
    return value


def _nat_snat_vpp_command(table: str) -> str:
    command = NAT_SNAT_VPP_TABLE_COMMANDS.get(table)
    if command is None:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unsupported NAT SNAT VPP table.",
            {"table": table, "allowed": sorted(NAT_SNAT_VPP_TABLE_COMMANDS)},
        )
    return command


def _apply_expect_substring(
    result: dict[str, Any],
    *,
    result_key: str,
    op_id: str,
    expect_substring: str | None,
) -> dict[str, Any]:
    if not expect_substring:
        result["matched"] = None
        return result
    stdout = str(result.get(result_key) or "")
    if expect_substring not in stdout:
        raise RunnerError(
            "STATE_MISMATCH",
            f"Expected substring was not found in {op_id} output.",
            {
                "op_id": op_id,
                "expect_substring": expect_substring,
                "stdout_preview": stdout[:300],
            },
        )
    result["matched"] = True
    return result


def build_verify_nat_snat_etcd_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    rule_id: str,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    normalized_id = _validate_nat_rule_id(rule_id)
    command = render_command(NAT_SNAT_ETCD_COMMAND_TEMPLATE, {"id": normalized_id})
    return {
        "op_id": "fw_verify_nat_snat_etcd",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": ETCD_CONFIG_SUCCESS_PATTERN,
        },
        "id": normalized_id,
        "expect_substring": expect_substring or None,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_nat_snat_etcd(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    rule_id: str,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    normalized_id = _validate_nat_rule_id(rule_id)
    command = render_command(NAT_SNAT_ETCD_COMMAND_TEMPLATE, {"id": normalized_id})
    result = _execute_shell_op(
        op_id="fw_verify_nat_snat_etcd",
        transport=transport,
        command=command,
        success_pattern=ETCD_CONFIG_SUCCESS_PATTERN,
        result_key="config_raw",
        stdout_ref_label="<nat-snat-etcd-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )
    result["id"] = normalized_id
    return _apply_expect_substring(
        result,
        result_key="config_raw",
        op_id="fw_verify_nat_snat_etcd",
        expect_substring=expect_substring,
    )


def build_verify_nat_snat_vpp_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    table: str,
    expect_substring: str | None,
    expect_absent_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    command = _nat_snat_vpp_command(table)
    return {
        "op_id": "fw_verify_nat_snat_vpp",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": NAT_SNAT_VPP_SUCCESS_PATTERN,
        },
        "table": table,
        "expect_substring": expect_substring or None,
        "expect_absent_substring": expect_absent_substring or None,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_nat_snat_vpp(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    table: str,
    expect_substring: str | None,
    expect_absent_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    command = _nat_snat_vpp_command(table)
    result = _execute_shell_op(
        op_id="fw_verify_nat_snat_vpp",
        transport=transport,
        command=command,
        success_pattern=NAT_SNAT_VPP_SUCCESS_PATTERN,
        result_key="output_raw",
        stdout_ref_label="<nat-snat-vpp-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
        acceptable_exit_codes={0, -1},
    )
    result["table"] = table
    result = _apply_expect_substring(
        result,
        result_key="output_raw",
        op_id="fw_verify_nat_snat_vpp",
        expect_substring=expect_substring,
    )
    # 2026-10-26 服务器负载 P2：删除/禁用后需断言 VPP 静态映射已消失。
    if expect_absent_substring:
        haystack = str(result.get("output_raw") or "")
        if expect_absent_substring in haystack:
            raise RunnerError(
                "STATE_MISMATCH",
                "VPP output contains the substring that was expected to be absent.",
                {
                    "op_id": "fw_verify_nat_snat_vpp",
                    "table": table,
                    "expect_absent_substring": expect_absent_substring,
                    "response_excerpt": haystack[:2000],
                },
            )
        result["expect_absent_substring"] = expect_absent_substring
        result["absent_matched"] = True
    return result


# ── NAT44 DNAT / STATIC etcd 只读校验 ───────────────────


def _build_nat_etcd_dry_run(
    *,
    op_id: str,
    command_template: str,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    rule_id: str,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    normalized_id = _validate_nat_rule_id(rule_id)
    command = render_command(command_template, {"id": normalized_id})
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": ETCD_CONFIG_SUCCESS_PATTERN,
        },
        "id": normalized_id,
        "expect_substring": expect_substring or None,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def _execute_nat_etcd(
    *,
    op_id: str,
    command_template: str,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    rule_id: str,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    normalized_id = _validate_nat_rule_id(rule_id)
    command = render_command(command_template, {"id": normalized_id})
    result = _execute_shell_op(
        op_id=op_id,
        transport=transport,
        command=command,
        success_pattern=ETCD_CONFIG_SUCCESS_PATTERN,
        result_key="config_raw",
        stdout_ref_label="<nat-etcd-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )
    result["id"] = normalized_id
    return _apply_expect_substring(
        result,
        result_key="config_raw",
        op_id=op_id,
        expect_substring=expect_substring,
    )


def build_verify_nat_dnat_etcd_dry_run(**kwargs: Any) -> dict[str, Any]:
    return _build_nat_etcd_dry_run(
        op_id="fw_verify_nat_dnat_etcd",
        command_template=NAT_DNAT_ETCD_COMMAND_TEMPLATE,
        **kwargs,
    )


def execute_verify_nat_dnat_etcd(**kwargs: Any) -> dict[str, Any]:
    return _execute_nat_etcd(
        op_id="fw_verify_nat_dnat_etcd",
        command_template=NAT_DNAT_ETCD_COMMAND_TEMPLATE,
        **kwargs,
    )


def build_verify_nat_dnat44_etcd_dry_run(**kwargs: Any) -> dict[str, Any]:
    return _build_nat_etcd_dry_run(
        op_id="fw_verify_nat_dnat44_etcd",
        command_template=NAT_DNAT44_ETCD_COMMAND_TEMPLATE,
        **kwargs,
    )


def execute_verify_nat_dnat44_etcd(**kwargs: Any) -> dict[str, Any]:
    return _execute_nat_etcd(
        op_id="fw_verify_nat_dnat44_etcd",
        command_template=NAT_DNAT44_ETCD_COMMAND_TEMPLATE,
        **kwargs,
    )


def build_verify_nat_static_etcd_dry_run(**kwargs: Any) -> dict[str, Any]:
    return _build_nat_etcd_dry_run(
        op_id="fw_verify_nat_static_etcd",
        command_template=NAT_STATIC_ETCD_COMMAND_TEMPLATE,
        **kwargs,
    )


def execute_verify_nat_static_etcd(**kwargs: Any) -> dict[str, Any]:
    return _execute_nat_etcd(
        op_id="fw_verify_nat_static_etcd",
        command_template=NAT_STATIC_ETCD_COMMAND_TEMPLATE,
        **kwargs,
    )


# ── NAT 地址池（type=5）只读校验（etcd / vppctl）────────


def _validate_ippool_name_for_ssh(name: str) -> str:
    value = str(name or "").strip()
    # 与 runner/ippool.py 的名称规则保持一致；同时保证可安全拼接进 shell 命令。
    if not re.fullmatch(r"[A-Za-z0-9一-鿿._-]{1,31}", value) or value in {".", ".."}:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "NAT address-pool name must be 1-31 chars of letters, digits, Chinese, hyphen, underscore or dot.",
            {"name": name},
        )
    return value


def _build_nat_ippool_etcd_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    name: str,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    normalized_name = _validate_ippool_name_for_ssh(name)
    command = render_command(NAT_IPPOOL_ETCD_COMMAND_TEMPLATE, {"name": normalized_name})
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": ETCD_CONFIG_SUCCESS_PATTERN,
        },
        "name": normalized_name,
        "expect_substring": expect_substring or None,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def _execute_nat_ippool_etcd(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    name: str,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    normalized_name = _validate_ippool_name_for_ssh(name)
    command = render_command(NAT_IPPOOL_ETCD_COMMAND_TEMPLATE, {"name": normalized_name})
    result = _execute_shell_op(
        op_id=op_id,
        transport=transport,
        command=command,
        success_pattern=ETCD_CONFIG_SUCCESS_PATTERN,
        result_key="config_raw",
        stdout_ref_label="<nat-ippool-etcd-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )
    result["name"] = normalized_name
    return _apply_expect_substring(
        result,
        result_key="config_raw",
        op_id=op_id,
        expect_substring=expect_substring,
    )


def build_verify_ippool_etcd_dry_run(**kwargs: Any) -> dict[str, Any]:
    return _build_nat_ippool_etcd_dry_run(op_id="fw_verify_ippool_etcd", **kwargs)


def execute_verify_ippool_etcd(**kwargs: Any) -> dict[str, Any]:
    return _execute_nat_ippool_etcd(op_id="fw_verify_ippool_etcd", **kwargs)


# ── 策略分析 autoconfig etcd 校验（2026-11-16） ─────────────
def _parse_policy_analysis_config(raw: str) -> dict[str, Any] | None:
    import json
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def build_verify_policy_analysis_etcd_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    return {
        "op_id": "fw_verify_policy_analysis_etcd",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": POLICY_ANALYSIS_ETCD_COMMAND_TEMPLATE,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": ETCD_CONFIG_SUCCESS_PATTERN,
        },
        "expect_substring": expect_substring or None,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_policy_analysis_etcd(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    result = _execute_shell_op(
        op_id="fw_verify_policy_analysis_etcd",
        transport=transport,
        command=POLICY_ANALYSIS_ETCD_COMMAND_TEMPLATE,
        success_pattern=ETCD_CONFIG_SUCCESS_PATTERN,
        result_key="config_raw",
        stdout_ref_label="<policy-analysis-etcd-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )
    parsed = _parse_policy_analysis_config(str(result.get("config_raw") or ""))
    if parsed is not None:
        result["config"] = parsed
    return _apply_expect_substring(
        result,
        result_key="config_raw",
        op_id="fw_verify_policy_analysis_etcd",
        expect_substring=expect_substring,
    )


def build_verify_ippool_vpp_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    name: str,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    normalized_name = _validate_ippool_name_for_ssh(name)
    command = render_command(NAT_IPPOOL_VPP_COMMAND_TEMPLATE, {"name": normalized_name})
    return {
        "op_id": "fw_verify_ippool_vpp",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": NAT_IPPOOL_VPP_SUCCESS_PATTERN,
        },
        "name": normalized_name,
        "expect_substring": expect_substring or None,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_ippool_vpp(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    name: str,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    normalized_name = _validate_ippool_name_for_ssh(name)
    command = render_command(NAT_IPPOOL_VPP_COMMAND_TEMPLATE, {"name": normalized_name})
    result = _execute_shell_op(
        op_id="fw_verify_ippool_vpp",
        transport=transport,
        command=command,
        success_pattern=NAT_IPPOOL_VPP_SUCCESS_PATTERN,
        result_key="output_raw",
        stdout_ref_label="<nat-ippool-vpp-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
        acceptable_exit_codes={0, -1},
    )
    result["name"] = normalized_name
    return _apply_expect_substring(
        result,
        result_key="output_raw",
        op_id="fw_verify_ippool_vpp",
        expect_substring=expect_substring,
    )
PROCESS_RESTART_MAP: dict[str, dict[str, Any]] = {
    "snort": {
        "patterns": ("snort",),
        "core_patterns": ("snort",),
        "die_log": "/trace/log/snort_die.log",
    },
    "vpp": {
        "patterns": ("vpp-agent-init", "vpp-agent", "vpp"),
        "core_patterns": ("vpp",),
        "die_log": None,
    },
}
PROCESS_RESTART_SUCCESS_PATTERN = r"===PS_BEFORE==="
COREDUMP_DIR = "/trace/coredump"
SNORT_DIE_LOG = "/trace/log/snort_die.log"

SYSTEM_RESOURCE_SUCCESS_PATTERN = r"===MEM==="
CAPTURE_STORAGE_SUCCESS_PATTERN = r"===DF_USERDATA==="
SYSTEM_LOG_SUCCESS_PATTERN = r"===SOURCE:"
IPV4_POLICY_KEYWORD = "后台加载IPv4控制策略成功(system:0)"
IPV6_POLICY_KEYWORD = "后台加载IPv6控制策略成功(system:0)"
SYSTEM_LOG_KEYWORDS = (IPV4_POLICY_KEYWORD, IPV6_POLICY_KEYWORD)


# ── ISP 后端只读校验：etcd / FRR FIB / VPP FIB / 内核路由（2026-11-18）────
# 用户补充口径：ISP 地址库配置保存在 etcd 的
# /vnf-agent/vpp1/config/vpp/v1/ippool/<name>（另有 .../refcnt/ippool/<name>
# 引用计数键）；ISP 路由配置保存在 v2/isproute 下（ispetcd.txt 实机抓包）：
# /vnf-agent/vpp1/config/vpp/v2/isproute/name/<name>/gw/<nh>Preference/<pref>
# 或 .../name/<name>/if/<ifname>/Preference/<pref>，另有
# /vnf-agent/vpp1/config/linux/l3/v2/rest/isproutes/id/<id> 索引键。
# 生效路由分别从 FRR（vtysh "show ip fib"）、VPP（vppctl show ip fib <prefix>）
# 和内核（ip r）观察。
# 非交互 SSH 的 PATH 不含 /opt/dbappsecurity/bin，且 127.0.0.1:2379 需要 etcd
# 用户名口令，故 etcd 查询沿用 iplink/NAT 族的全路径 + HTTPS(23790) + 客户端证书。
# 2026-11-18 实测于 10.113.55.63 (V6R01C03SPC200B001)：etcd 键列表与 ChinaMobile
# 值（type=ISP, config_source=18, ranges 为整数起止）与用户补充完全一致；
# vtysh -c "show ip fib" 与 ip r 均返回路由表。2026-11-18 又在 10.113.55.102
# 实测 v2/isproute 键（gw/ 与 if/ 两种后缀）和 vppctl show ip fib <prefix>。
_ISP_ETCD_PREFIX = (
    "ETCDCTL_API=3 /opt/dbappsecurity/bin/etcdctl --endpoints=https://127.0.0.1:23790 "
    "--cacert=/appdata/etc/etcdcerts/ca.pem --cert=/appdata/etc/etcdcerts/etcd-client.pem "
    "--key=/appdata/etc/etcdcerts/etcd-client-key.pem get "
)
ISP_ETCD_KEYS_COMMAND = _ISP_ETCD_PREFIX + "--keys-only --prefix / | grep ippool"
ISP_ETCD_VALUE_COMMAND_TEMPLATE = (
    _ISP_ETCD_PREFIX + "--print-value-only /vnf-agent/vpp1/config/vpp/v1/ippool/{{name}}"
)
ISP_ETCD_VALUE_MARKER = "===ISP_POOL_VALUE==="
ISP_ETCD_SUCCESS_PATTERN = r"ippool"
ISP_ROUTE_FRR_COMMAND = '/opt/dbappsecurity/bin/vtysh -c "show ip fib"'
ISP_ROUTE_FRR_SUCCESS_PATTERN = r"(?s).*"
ISP_ROUTE_STATS_COMMAND = "ip r"
ISP_ROUTE_STATS_SUCCESS_PATTERN = r"(?s).*"
ISP_ROUTE_ETCD_KEYS_COMMAND = (
    _ISP_ETCD_PREFIX + "--keys-only --prefix /vnf-agent/vpp1/config/vpp/v2/isproute/"
)
ISP_ROUTE_ETCD_KEY_MARKER = "===ISP_ROUTE_KEYS==="
ISP_ROUTE_ETCD_FAMILY_PREFIXES = ("IPV4_ISP", "IPV6_ISP")
ISP_ROUTE_ETCD_VALUE_MARKER_TEMPLATE = "===ISP_ROUTE_VALUE:{{key_name}}==="
ISP_ROUTE_ETCD_SUCCESS_PATTERN = r"===ISP_ROUTE_KEYS==="
ISP_ROUTE_VPP_COMMAND_TEMPLATE = "/opt/dbappsecurity/bin/vppctl show ip fib {{prefix}}"
ISP_ROUTE_VPP6_COMMAND_TEMPLATE = "/opt/dbappsecurity/bin/vppctl show ip6 fib {{prefix}}"
ISP_ROUTE_VPP_SUCCESS_PATTERN = r"(?s).*"


def _validate_isp_pool_name_for_ssh(name: str) -> str:
    value = str(name or "").strip()
    # 与 runner/isp_pool.py 的池名规则保持一致；同时保证可安全拼接进 etcd key。
    if not re.fullmatch(r"[A-Za-z0-9一-鿿._-]{1,31}", value) or value in {".", ".."}:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "ISP address-pool name must be 1-31 chars of letters, digits, Chinese, hyphen, underscore or dot.",
            {"name": name},
        )
    return value


def _normalize_optional_isp_name(name: str | None) -> str | None:
    """空串/纯空白视为未指定；非空值按池名规则校验。"""
    if name is None:
        return None
    value = str(name).strip()
    return _validate_isp_pool_name_for_ssh(value) if value else None


def _isp_etcd_command(name: str | None) -> str:
    """列出 ippool 键；给了 name 时再追加该地址库的 etcd 值查询。"""
    if not name:
        return ISP_ETCD_KEYS_COMMAND
    normalized = _validate_isp_pool_name_for_ssh(name)
    value_command = render_command(ISP_ETCD_VALUE_COMMAND_TEMPLATE, {"name": normalized})
    return f"{ISP_ETCD_KEYS_COMMAND}; echo '{ISP_ETCD_VALUE_MARKER}'; {value_command}"


def _isp_route_key_names(name: str | None) -> list[str]:
    """把裸名或 IPV4_ISP/IPV6_ISP 前缀名展开成 etcd 里可能出现的候选 key 名。

    设备既可能用裸名（如 ChinaMobile）也可能用带族前缀的对象名
    （如 IPV4_ISPgouhonglin）落库，故按三种写法逐一查询，输出处用 marker
    区分是哪一个候选命中。
    """
    if not name:
        return []
    value = str(name).strip()
    base = value
    for prefix in ISP_ROUTE_ETCD_FAMILY_PREFIXES:
        if base.startswith(prefix) and len(base) > len(prefix):
            base = base[len(prefix):]
            break
    base = _validate_isp_pool_name_for_ssh(base)
    candidates = [f"{prefix}{base}" for prefix in ISP_ROUTE_ETCD_FAMILY_PREFIXES]
    candidates.append(base)
    if value not in candidates:
        candidates.append(value)
    return list(dict.fromkeys(candidates))


def _isp_route_etcd_command(name: str | None) -> str:
    """列出 v2/isproute 键；给了 name 时再按候选 key 名查询该路由的值。"""
    parts = [f"echo '{ISP_ROUTE_ETCD_KEY_MARKER}'", ISP_ROUTE_ETCD_KEYS_COMMAND]
    for key_name in _isp_route_key_names(name):
        marker = render_command(
            ISP_ROUTE_ETCD_VALUE_MARKER_TEMPLATE,
            {"key_name": key_name},
        )
        parts.append(f"echo '{marker}'")
        parts.append(
            _ISP_ETCD_PREFIX
            + f"--print-value-only --prefix /vnf-agent/vpp1/config/vpp/v2/isproute/name/{key_name}/"
        )
    return "; ".join(parts)


def _normalize_optional_isp_route_name(name: str | None) -> str | None:
    """路由名允许裸名或带 IPV4_ISP/IPV6_ISP 前缀；空白视为未指定。"""
    if name is None:
        return None
    value = str(name).strip()
    if not value:
        return None
    base = value
    for prefix in ISP_ROUTE_ETCD_FAMILY_PREFIXES:
        if base.startswith(prefix) and len(base) > len(prefix):
            base = base[len(prefix):]
            break
    _validate_isp_pool_name_for_ssh(base)
    return value


def _validate_isp_fib_prefix(prefix: str | None) -> str:
    """校验并规范化 VPP FIB 查询前缀（裸 IP 会补全为 /32 或 /128）。"""
    value = str(prefix or "").strip()
    if not value:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "An IP address or CIDR prefix is required for VPP FIB verification.",
            {"prefix": prefix},
        )
    try:
        interface = ipaddress.ip_interface(value)
    except ValueError as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "prefix must be a valid IPv4 or IPv6 address or CIDR.",
            {"prefix": prefix},
        ) from exc
    return f"{interface.ip}/{interface.network.prefixlen}"


def _isp_fib_command(prefix: str) -> str:
    """IPv6 前缀必须走 show ip6 fib：show ip fib 对 IPv6 输入会静默转储整张 IPv4 表。"""
    template = (
        ISP_ROUTE_VPP6_COMMAND_TEMPLATE
        if ":" in prefix
        else ISP_ROUTE_VPP_COMMAND_TEMPLATE
    )
    return render_command(template, {"prefix": prefix})


def _build_isp_shell_dry_run(
    *,
    op_id: str,
    command: str,
    success_pattern: str,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    expect_substring: str | None = None,
    timeout: float,
    name: str | None = None,
    acceptable_exit_codes: set[int] | None = None,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file, default="root")
    payload: dict[str, Any] = {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": success_pattern,
        },
        "expect_substring": expect_substring or None,
        "session_file": str(session_file),
        "timeout": timeout,
    }
    if name is not None:
        payload["name"] = name
    if acceptable_exit_codes is not None:
        payload["request"]["acceptable_exit_codes"] = sorted(acceptable_exit_codes)
    return payload


def _execute_isp_shell(
    *,
    op_id: str,
    command: str,
    success_pattern: str,
    stdout_ref_label: str,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    expect_substring: str | None = None,
    timeout: float,
    name: str | None = None,
    acceptable_exit_codes: set[int] | None = None,
) -> dict[str, Any]:
    result = _execute_shell_op(
        op_id=op_id,
        transport=transport,
        command=command,
        success_pattern=success_pattern,
        result_key="output_raw",
        stdout_ref_label=stdout_ref_label,
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        acceptable_exit_codes=acceptable_exit_codes,
        timeout=timeout,
    )
    if name is not None:
        result["name"] = _validate_isp_pool_name_for_ssh(name)
    return _apply_expect_substring(
        result,
        result_key="output_raw",
        op_id=op_id,
        expect_substring=expect_substring,
    )


def build_verify_isp_route_fib_dry_run(**kwargs: Any) -> dict[str, Any]:
    kwargs["name"] = _normalize_optional_isp_name(kwargs.get("name"))
    command = _isp_etcd_command(kwargs["name"])
    return _build_isp_shell_dry_run(
        op_id="fw_verify_isp_route_fib",
        command=command,
        success_pattern=ISP_ETCD_SUCCESS_PATTERN,
        **kwargs,
    )


def execute_verify_isp_route_fib(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    name: str | None = None,
    expect_substring: str | None = None,
    timeout: float,
) -> dict[str, Any]:
    name = _normalize_optional_isp_name(name)
    command = _isp_etcd_command(name)
    return _execute_isp_shell(
        op_id="fw_verify_isp_route_fib",
        command=command,
        success_pattern=ISP_ETCD_SUCCESS_PATTERN,
        stdout_ref_label="<isp-etcd-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        transport=transport,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        expect_substring=expect_substring,
        timeout=timeout,
        name=name,
    )


def build_verify_isp_route_frr_dry_run(**kwargs: Any) -> dict[str, Any]:
    return _build_isp_shell_dry_run(
        op_id="fw_verify_isp_route_frr",
        command=ISP_ROUTE_FRR_COMMAND,
        success_pattern=ISP_ROUTE_FRR_SUCCESS_PATTERN,
        **kwargs,
    )


def execute_verify_isp_route_frr(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    expect_substring: str | None = None,
    timeout: float,
) -> dict[str, Any]:
    return _execute_isp_shell(
        op_id="fw_verify_isp_route_frr",
        command=ISP_ROUTE_FRR_COMMAND,
        success_pattern=ISP_ROUTE_FRR_SUCCESS_PATTERN,
        stdout_ref_label="<isp-frr-fib-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        transport=transport,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        expect_substring=expect_substring,
        timeout=timeout,
    )


def build_verify_isp_route_stats_dry_run(**kwargs: Any) -> dict[str, Any]:
    return _build_isp_shell_dry_run(
        op_id="fw_verify_isp_route_stats",
        command=ISP_ROUTE_STATS_COMMAND,
        success_pattern=ISP_ROUTE_STATS_SUCCESS_PATTERN,
        **kwargs,
    )


def execute_verify_isp_route_stats(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    expect_substring: str | None = None,
    timeout: float,
) -> dict[str, Any]:
    return _execute_isp_shell(
        op_id="fw_verify_isp_route_stats",
        command=ISP_ROUTE_STATS_COMMAND,
        success_pattern=ISP_ROUTE_STATS_SUCCESS_PATTERN,
        stdout_ref_label="<isp-kernel-route-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        transport=transport,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        expect_substring=expect_substring,
        timeout=timeout,
    )


def build_verify_isp_route_etcd_dry_run(**kwargs: Any) -> dict[str, Any]:
    kwargs["name"] = _normalize_optional_isp_route_name(kwargs.get("name"))
    command = _isp_route_etcd_command(kwargs["name"])
    return _build_isp_shell_dry_run(
        op_id="fw_verify_isp_route_etcd",
        command=command,
        success_pattern=ISP_ROUTE_ETCD_SUCCESS_PATTERN,
        **kwargs,
    )


def execute_verify_isp_route_etcd(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    name: str | None = None,
    expect_substring: str | None = None,
    timeout: float,
) -> dict[str, Any]:
    normalized_name = _normalize_optional_isp_route_name(name)
    command = _isp_route_etcd_command(normalized_name)
    result = _execute_isp_shell(
        op_id="fw_verify_isp_route_etcd",
        command=command,
        success_pattern=ISP_ROUTE_ETCD_SUCCESS_PATTERN,
        stdout_ref_label="<isp-route-etcd-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        transport=transport,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        expect_substring=expect_substring,
        timeout=timeout,
    )
    result["name"] = normalized_name
    return result


def build_verify_isp_route_vpp_dry_run(**kwargs: Any) -> dict[str, Any]:
    prefix = _validate_isp_fib_prefix(kwargs.pop("prefix", None))
    command = _isp_fib_command(prefix)
    payload = _build_isp_shell_dry_run(
        op_id="fw_verify_isp_route_vpp",
        command=command,
        success_pattern=ISP_ROUTE_VPP_SUCCESS_PATTERN,
        acceptable_exit_codes={0, -1},
        **kwargs,
    )
    payload["prefix"] = prefix
    return payload


def execute_verify_isp_route_vpp(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    credential_env: str,
    prefix: str,
    expect_substring: str | None = None,
    timeout: float,
) -> dict[str, Any]:
    normalized_prefix = _validate_isp_fib_prefix(prefix)
    command = _isp_fib_command(normalized_prefix)
    result = _execute_isp_shell(
        op_id="fw_verify_isp_route_vpp",
        command=command,
        success_pattern=ISP_ROUTE_VPP_SUCCESS_PATTERN,
        stdout_ref_label="<isp-route-vpp-fib-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        transport=transport,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        expect_substring=expect_substring,
        timeout=timeout,
        acceptable_exit_codes={0, -1},
    )
    result["prefix"] = normalized_prefix
    return result


# ── IP-MAC 绑定实测查询（2026-11-10）────────────────────────────────────────


_ETCD_BASE = _IPLINK_ETCD_PREFIX[: -len("get --print-value-only ")]


def _build_ipmac_etcd_command(path: str | None, prefix: bool, keys_only: bool) -> str:
    """构建 etcd 查询命令。

    2026-11-10 DUT1（DAS-OS）与 DUT3 双机实测：实际 key 为**逐条**
    ``/vnf-agent/vpp1/config/vpp/v1/ipmacbind/<name>``（value=JSON）+ 全局
    ``.../v1/l3ipmacglobal``；用例 10027 口径的整表 key ``ipmacbilist`` **不存在**。
    故**默认即前缀查询**（.../v1/ipmac）：无参数返回全部绑定值，--keys-only 列 key，
    --path 查单个 key。
    """
    use_prefix = prefix or keys_only or path is None
    if path is None:
        path = IPMAC_ETCD_PREFIX_PATH
    if keys_only:
        flags = "get --keys-only --prefix"
    elif use_prefix:
        flags = "get --print-value-only --prefix"
    else:
        flags = "get --print-value-only"
    return f"{_ETCD_BASE}{flags} {path}"


def build_verify_ipmac_etcd_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    expect_substring: str | None,
    timeout: float,
    path: str | None = None,
    prefix: bool = False,
    keys_only: bool = False,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    command = _build_ipmac_etcd_command(path, prefix, keys_only)
    return {
        "op_id": "fw_verify_ipmac_etcd",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": IPMAC_ETCD_SUCCESS_PATTERN,
        },
        "expect_substring": expect_substring or None,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_ipmac_etcd(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    expect_substring: str | None,
    timeout: float,
    path: str | None = None,
    prefix: bool = False,
    keys_only: bool = False,
) -> dict[str, Any]:
    command = _build_ipmac_etcd_command(path, prefix, keys_only)
    result = _execute_shell_op(
        op_id="fw_verify_ipmac_etcd",
        transport=transport,
        command=command,
        success_pattern=IPMAC_ETCD_SUCCESS_PATTERN,
        result_key="config_raw",
        stdout_ref_label="<ipmac-etcd-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )
    return _apply_expect_substring(
        result, result_key="config_raw", op_id="fw_verify_ipmac_etcd",
        expect_substring=expect_substring,
    )


def build_verify_ipmac_vpp_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    command = render_command(IPMAC_VPP_COMMAND_TEMPLATE, {})
    return {
        "op_id": "fw_verify_ipmac_vpp",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": IPMAC_VPP_SUCCESS_PATTERN,
        },
        "expect_substring": expect_substring or None,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_ipmac_vpp(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    expect_substring: str | None,
    timeout: float,
) -> dict[str, Any]:
    command = render_command(IPMAC_VPP_COMMAND_TEMPLATE, {})
    result = _execute_shell_op(
        op_id="fw_verify_ipmac_vpp",
        transport=transport,
        command=command,
        success_pattern=IPMAC_VPP_SUCCESS_PATTERN,
        result_key="output_raw",
        stdout_ref_label="<ipmac-vpp-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )
    return _apply_expect_substring(
        result, result_key="output_raw", op_id="fw_verify_ipmac_vpp",
        expect_substring=expect_substring,
    )


# ── VPP trace 取证（2026-11-10 用户口径，DUT3 实测）──────────────────────────

# VPP drop-counter evidence (2026-11-24): IP-MAC strict binding deny criterion.

VPP_DROP_COMMAND_DEFAULT = "show node counters"
VPP_DROP_SUCCESS_PATTERN = r"(?s).*"
# vppctl show node counters 行格式：`<count>  <node>  <reason>`；兼容 `<name>  <count>`。
VPP_COUNTER_LINE_COUNT_FIRST_RE = re.compile(r"^\s*(?P<count>\d+)\s+(?P<name>.+?)\s*$")
VPP_COUNTER_LINE_COUNT_LAST_RE = re.compile(r"^(?P<name>.+?)\s+(?P<count>\d+)\s*$")


def _render_vpp_drop_command(command: str | None) -> str:
    return NAT_VPP_COMMAND_PREFIX + (command or VPP_DROP_COMMAND_DEFAULT)


def _parse_counter_value(stdout: str, expect_substring: str) -> tuple[int, str]:
    """Locate the counter line containing expect_substring and return (value, line)."""
    needle = (expect_substring or "").lower()
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        match = (VPP_COUNTER_LINE_COUNT_FIRST_RE.match(line)
                 or VPP_COUNTER_LINE_COUNT_LAST_RE.match(line))
        if match and needle and needle in match.group("name").lower():
            return int(match.group("count")), line
    raise RunnerError(
        "STATE_MISMATCH",
        f"Counter line containing {expect_substring!r} was not found in VPP output.",
        {"expect_substring": expect_substring, "stdout_preview": (stdout or "")[:300]},
    )


def _sample_vpp_counter(
    *,
    op_id: str,
    command: str,
    expect_substring: str,
    transport: str,
    base_url: str,
    session_file: Path,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    timeout: float,
) -> tuple[int, str]:
    result = _execute_shell_op(
        op_id=op_id,
        transport=transport,
        command=command,
        success_pattern=VPP_DROP_SUCCESS_PATTERN,
        result_key="output_raw",
        stdout_ref_label="<vpp-counter-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )
    raw = str(result.get("output_raw") or "")
    return _parse_counter_value(raw, expect_substring)


def build_capture_vpp_drop_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    command: str | None,
    expect_substring: str,
    delta_gt: int,
    delta_window_ms: int,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    resolved_username = username if username else _username_preview(session_file)
    return {
        "op_id": "fw_capture_vpp_drop",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": _render_vpp_drop_command(command),
            "host": target_host,
            "port": target_port,
            "username": resolved_username,
            "success_pattern": VPP_DROP_SUCCESS_PATTERN,
        },
        "samples": 2,
        "delta_window_ms": delta_window_ms,
        "delta_gt": delta_gt,
        "expect_substring": expect_substring,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_capture_vpp_drop(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    command: str | None,
    expect_substring: str,
    delta_gt: int,
    delta_window_ms: int,
    timeout: float,
) -> dict[str, Any]:
    common = dict(
        op_id="fw_capture_vpp_drop",
        command=_render_vpp_drop_command(command),
        expect_substring=expect_substring,
        transport=transport,
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env,
        timeout=timeout,
    )
    before, counter_line = _sample_vpp_counter(**common)
    time.sleep(max(int(delta_window_ms), 0) / 1000.0)
    after, _ = _sample_vpp_counter(**common)
    delta = after - before
    if delta <= delta_gt:
        raise RunnerError(
            "STATE_MISMATCH",
            f"VPP counter {expect_substring!r} did not increase beyond {delta_gt} "
            f"(before={before}, after={after}, delta={delta}).",
            {
                "op_id": "fw_capture_vpp_drop",
                "expect_substring": expect_substring,
                "sample_before": before,
                "sample_after": after,
                "delta": delta,
                "delta_gt": delta_gt,
                "counter_line": counter_line,
            },
        )
    return {
        "op_id": "fw_capture_vpp_drop",
        "status": "success",
        "data": {
            "output_raw": "<vpp-counter-raw-ref>",
            "matched": True,
            "counter_line": counter_line,
            "sample_before": before,
            "sample_after": after,
            "delta": delta,
            "delta_window_ms": delta_window_ms,
            "delta_gt": delta_gt,
        },
    }


TRACE_COMMAND_PREFIX = NAT_VPP_COMMAND_PREFIX
TRACE_SUCCESS_PATTERN = r"(?s).*"  # add/clear 无输出、show 输出文本；成败看 exit_code


def _build_trace_add_command(
    *,
    node: str,
    count: int,
    intf: str | None = None,
    l2_mac: str | None = None,
    l3_proto: str | None = None,
    l3_ip: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    l4_port: str | None = None,
    src_port: str | None = None,
    dst_port: str | None = None,
    pkt_len: str | None = None,
) -> str:
    parts = ["trace", "add", node, str(count)]
    for flag, value in (
        ("intf", intf), ("l2_mac", l2_mac), ("l3_proto", l3_proto),
        ("l3_ip", l3_ip), ("src_ip", src_ip), ("dst_ip", dst_ip),
        ("l4_port", l4_port), ("src_port", src_port), ("dst_port", dst_port),
    ):
        if value:
            parts += [flag, str(value)]
    if pkt_len:
        parts += ["pkt_len", str(pkt_len)]
    return TRACE_COMMAND_PREFIX + " ".join(parts)


def _trace_op_common(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str | None,
    command: str,
    timeout: float,
    dry_run: bool,
    result_key: str = "output_raw",
    stdout_ref_label: str,
    expect_substring: str | None = None,
    not_expect_substring: str | None = None,
) -> dict[str, Any]:
    if dry_run:
        target_host = _resolve_host(explicit_host=host, base_url=base_url)
        target_port = port if port is not None else _default_port(transport)
        resolved_username = username if username else _username_preview(session_file)
        return {
            "op_id": op_id,
            "status": "dry_run",
            "execute_required": True,
            "transport": transport,
            "request": {
                "command": command,
                "host": target_host,
                "port": target_port,
                "username": resolved_username,
                "success_pattern": TRACE_SUCCESS_PATTERN,
            },
            "session_file": str(session_file),
            "timeout": timeout,
        }
    result = _execute_shell_op(
        op_id=op_id,
        transport=transport,
        command=command,
        success_pattern=TRACE_SUCCESS_PATTERN,
        result_key=result_key,
        stdout_ref_label=stdout_ref_label,
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        username=username,
        credential_env=credential_env or "FW_SSH_PASSWORD",
        timeout=timeout,
    )
    if expect_substring:
        result = _apply_expect_substring(
            result, result_key=result_key, op_id=op_id,
            expect_substring=expect_substring,
        )
    if not_expect_substring:
        # 2026-11-11：负向断言（如 IPMAC 优先级用例：报文必须在 ip4-inacl 就被丢弃，
        # trace 中不得出现 fwsession/policy 节点）。出现在输出中即 STATE_MISMATCH。
        stdout = str(result.get(result_key) or "")
        if not_expect_substring in stdout:
            raise RunnerError(
                "STATE_MISMATCH",
                f"Forbidden substring was found in {op_id} output.",
                {
                    "op_id": op_id,
                    "not_expect_substring": not_expect_substring,
                    "stdout_preview": stdout[:300],
                },
            )
        result["not_matched"] = True
    return result


def build_trace_clear_dry_run(**kwargs: Any) -> dict[str, Any]:
    return _trace_op_common(
        op_id="fw_cli_trace_clear",
        command=TRACE_COMMAND_PREFIX + "clear trace",
        dry_run=True, stdout_ref_label="<trace-clear-ref>", **kwargs,
    )


def execute_trace_clear(**kwargs: Any) -> dict[str, Any]:
    return _trace_op_common(
        op_id="fw_cli_trace_clear",
        command=TRACE_COMMAND_PREFIX + "clear trace",
        dry_run=False, stdout_ref_label="<trace-clear-ref>", **kwargs,
    )


def build_trace_show_dry_run(**kwargs: Any) -> dict[str, Any]:
    return _trace_op_common(
        op_id="fw_cli_trace_show",
        command=TRACE_COMMAND_PREFIX + "show trace",
        dry_run=True, result_key="trace_raw", stdout_ref_label="<trace-show-ref>", **kwargs,
    )


def execute_trace_show(**kwargs: Any) -> dict[str, Any]:
    return _trace_op_common(
        op_id="fw_cli_trace_show",
        command=TRACE_COMMAND_PREFIX + "show trace",
        dry_run=False, result_key="trace_raw", stdout_ref_label="<trace-show-ref>", **kwargs,
    )


def build_trace_add_dry_run(**kwargs: Any) -> dict[str, Any]:
    add_kwargs = _pop_trace_add_kwargs(kwargs)
    return _trace_op_common(
        op_id="fw_cli_trace_add",
        command=_build_trace_add_command(**add_kwargs),
        dry_run=True, stdout_ref_label="<trace-add-ref>", **kwargs,
    )


def execute_trace_add(**kwargs: Any) -> dict[str, Any]:
    add_kwargs = _pop_trace_add_kwargs(kwargs)
    return _trace_op_common(
        op_id="fw_cli_trace_add",
        command=_build_trace_add_command(**add_kwargs),
        dry_run=False, stdout_ref_label="<trace-add-ref>", **kwargs,
    )


def _pop_trace_add_kwargs(kwargs: dict[str, Any]) -> dict[str, Any]:
    keys = ("node", "count", "intf", "l2_mac", "l3_proto", "l3_ip", "src_ip",
            "dst_ip", "l4_port", "src_port", "dst_port", "pkt_len")
    return {k: kwargs.pop(k, None) for k in keys if k in kwargs} or {
        "node": "dpdk-input", "count": 1000,
    }

def _validate_process_restart_type(process_type: str) -> dict[str, Any]:
    key = str(process_type).strip().lower()
    if key not in PROCESS_RESTART_MAP:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "Unsupported process type for restart detection.",
            {"process_type": process_type, "supported": sorted(PROCESS_RESTART_MAP)},
        )
    return PROCESS_RESTART_MAP[key]


def _process_restart_command(process_type: str, wait_seconds: int) -> str:
    mapping = _validate_process_restart_type(process_type)
    wait_seconds = _validate_wait_seconds(wait_seconds)
    pattern = "|".join(re.escape(item) for item in mapping["patterns"])
    if mapping.get("die_log"):
        die_log = f"ls -l {shlex.quote(str(mapping['die_log']))} 2>/dev/null || true"
    else:
        die_log = "true"
    return (
        "echo '===PS_BEFORE==='; "
        f"ps -ef | grep -E '{pattern}' | grep -v grep || true; "
        f"sleep {wait_seconds}; "
        "echo '===PS_AFTER==='; "
        f"ps -ef | grep -E '{pattern}' | grep -v grep || true; "
        f"echo '===COREDUMP==='; ls -1 {COREDUMP_DIR} 2>/dev/null || true; "
        f"echo '===DIELOG==='; {die_log}"
    )


def build_verify_process_restart_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    process_type: str,
    pid_before: list[int] | None,
    wait_seconds: int,
    timeout: float,
) -> dict[str, Any]:
    mapping = _validate_process_restart_type(process_type)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or _username_preview(session_file)
    return {
        "op_id": "fw_verify_process_restart",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": _process_restart_command(process_type, wait_seconds),
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": PROCESS_RESTART_SUCCESS_PATTERN,
        },
        "process_type": process_type,
        "process_patterns": list(mapping["patterns"]),
        "pid_before": _normalize_pid_before(pid_before),
        "wait_seconds": wait_seconds,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_process_restart(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    process_type: str,
    pid_before: list[int] | None,
    wait_seconds: int,
    timeout: float,
) -> dict[str, Any]:
    mapping = _validate_process_restart_type(process_type)
    command = _process_restart_command(process_type, wait_seconds)
    # 2026-10-23：命令内含 sleep(wait_seconds)（默认 300s），CLI 默认 timeout 10s
    # 必然超时；有效超时按采样窗口放大。
    effective_timeout = max(float(timeout), float(wait_seconds) + 30.0)
    requested_pid_before = _normalize_pid_before(pid_before)
    result = _execute_shell_op(
        op_id="fw_verify_process_restart",
        transport=transport,
        command=command,
        success_pattern=PROCESS_RESTART_SUCCESS_PATTERN,
        result_key="raw_output",
        stdout_ref_label="<process-restart-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        credential_env=credential_env,
        timeout=effective_timeout,
        username=username,
    )
    sections = _parse_sections(result["raw_output"])
    parsed_before = _parse_pids(sections.get("PS_BEFORE", []))
    parsed_after = _parse_pids(sections.get("PS_AFTER", []))
    effective_before = requested_pid_before if requested_pid_before is not None else parsed_before
    core_files = _parse_core_files(
        sections.get("COREDUMP", []), mapping["core_patterns"]
    )
    die_log = _parse_die_log(sections.get("DIELOG", []))
    pid_changed = bool(effective_before) and bool(parsed_after) and set(effective_before) != set(parsed_after)
    evidence: list[str] = []
    if pid_changed:
        evidence.append("pid_changed")
    if core_files:
        evidence.append("core_file")
    if die_log:
        evidence.append("die_log")
    result.update(
        {
            "process_type": process_type,
            "process_patterns": list(mapping["patterns"]),
            "pid_before": effective_before,
            "pid_after": parsed_after,
            "pid_changed": pid_changed,
            "restarted": pid_changed,
            "core_file": core_files[0] if core_files else None,
            "core_files": core_files,
            "die_log": die_log,
            "restart_evidence": evidence,
            "wait_seconds": wait_seconds,
        }
    )
    return result


def _parse_sections(raw_output: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in raw_output.splitlines():
        match = re.fullmatch(r"===(PS_BEFORE|PS_AFTER|COREDUMP|DIELOG|MEM|MEM2|LOAD|CPU|DISK|DISK2|DF_USERDATA|DU_USERDATA|MOUNTS|LS|DF_ALL)===.*", line.strip())
        if match:
            current = match.group(1)
            sections.setdefault(current, [])
            continue
        if current is not None:
            sections[current].append(line)
    return sections


def _parse_pids(lines: list[str]) -> list[int]:
    pids: set[int] = set()
    for line in lines:
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            pids.add(int(parts[1]))
    return sorted(pids)


def _parse_core_files(lines: list[str], patterns: tuple[str, ...]) -> list[str]:
    files: list[str] = []
    for line in lines:
        name = line.strip()
        if not name:
            continue
        lowered = name.lower()
        if any(pattern.lower() in lowered for pattern in patterns):
            files.append(name)
    return files


def _parse_die_log(lines: list[str]) -> str | None:
    for line in lines:
        text = line.strip()
        if text and "snort_die.log" in text:
            return text
    return None


# ── 系统资源检查 ──────────────────────────────────────────


def _system_resource_command(sample_interval_seconds: int) -> str:
    first = (
        "echo '===MEM==='; free -m 2>/dev/null || cat /proc/meminfo; "
        "echo '===LOAD==='; cat /proc/loadavg 2>/dev/null || true; "
        "echo '===CPU==='; top -bn1 2>/dev/null | grep -E '%Cpu|Cpu\\(s\\)' || true; "
        "echo '===DISK==='; df -P -k 2>/dev/null || true"
    )
    if sample_interval_seconds <= 0:
        return first
    return (
        first
        + f"; sleep {sample_interval_seconds}; "
        + "echo '===MEM2==='; free -m 2>/dev/null || cat /proc/meminfo; "
        + "echo '===DISK2==='; df -P -k 2>/dev/null || true"
    )


def build_verify_system_resource_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    sample_interval_seconds: int,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or _username_preview(session_file)
    return {
        "op_id": "fw_verify_system_resource",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": _system_resource_command(sample_interval_seconds),
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": SYSTEM_RESOURCE_SUCCESS_PATTERN,
        },
        "sample_interval_seconds": sample_interval_seconds,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_system_resource(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    sample_interval_seconds: int,
    timeout: float,
) -> dict[str, Any]:
    command = _system_resource_command(sample_interval_seconds)
    # 2026-10-23：命令内含 sleep(sample_interval)（默认 60s），按采样窗口放大有效超时。
    effective_timeout = max(float(timeout), float(sample_interval_seconds) + 30.0)
    result = _execute_shell_op(
        op_id="fw_verify_system_resource",
        transport=transport,
        command=command,
        success_pattern=SYSTEM_RESOURCE_SUCCESS_PATTERN,
        result_key="raw_output",
        stdout_ref_label="<system-resource-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        credential_env=credential_env,
        timeout=effective_timeout,
        username=username,
    )
    sections = _parse_sections(result["raw_output"])
    memory = _parse_memory(sections.get("MEM", []))
    memory2 = _parse_memory(sections.get("MEM2", []))
    disks = _parse_disks(sections.get("DISK", []))
    disks2 = _parse_disks(sections.get("DISK2", []))
    result.update(
        {
            "memory": memory,
            "memory_used_delta_mb": _delta(memory, memory2, "used_mb"),
            "load": _parse_load(sections.get("LOAD", [])),
            "cpu_usage_percent": _parse_cpu_usage(sections.get("CPU", [])),
            "disks": disks,
            "disk_used_delta_kb": _disk_used_delta(disks, disks2),
            "sample_interval_seconds": sample_interval_seconds,
        }
    )
    return result


def _parse_memory(lines: list[str]) -> dict[str, Any]:
    for line in lines:
        text = line.strip()
        if text.startswith("Mem:"):
            parts = text.split()
            if len(parts) >= 4:
                return {
                    "total_mb": _int_or_none(parts[1]),
                    "used_mb": _int_or_none(parts[2]),
                    "free_mb": _int_or_none(parts[3]),
                    "available_mb": _int_or_none(parts[-1]),
                }
    # /proc/meminfo fallback
    values: dict[str, int] = {}
    for line in lines:
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            value = _int_or_none(parts[1])
            if value is not None:
                values[parts[0].rstrip(":")] = value
    if "MemTotal" in values:
        total_kb = values["MemTotal"]
        available_kb = values.get("MemAvailable", values.get("MemFree", 0))
        used_kb = max(total_kb - available_kb, 0)
        return {
            "total_mb": round(total_kb / 1024),
            "used_mb": round(used_kb / 1024),
            "free_mb": round(values.get("MemFree", 0) / 1024),
            "available_mb": round(available_kb / 1024),
        }
    return {}


def _parse_load(lines: list[str]) -> dict[str, float]:
    for line in lines:
        parts = line.split()
        if len(parts) >= 3:
            try:
                return {
                    "load_1m": float(parts[0]),
                    "load_5m": float(parts[1]),
                    "load_15m": float(parts[2]),
                }
            except ValueError:
                continue
    return {}


def _parse_cpu_usage(lines: list[str]) -> float | None:
    for line in lines:
        match = re.search(r"(\d+(?:\.\d+)?)\s*id", line)
        if match:
            try:
                return round(max(0.0, 100.0 - float(match.group(1))), 2)
            except ValueError:
                continue
    return None


def _parse_disks(lines: list[str]) -> list[dict[str, Any]]:
    disks: list[dict[str, Any]] = []
    for line in lines:
        parts = line.split(maxsplit=5)
        if len(parts) < 6 or parts[0] == "Filesystem":
            continue
        if not parts[1].isdigit():
            continue
        disks.append(
            {
                "filesystem": parts[0],
                "size_kb": _int_or_none(parts[1]),
                "used_kb": _int_or_none(parts[2]),
                "available_kb": _int_or_none(parts[3]),
                "use_percent": parts[4],
                "mount": parts[5],
            }
        )
    return disks


def _delta(first: dict[str, Any], second: dict[str, Any], key: str) -> int | None:
    a = first.get(key) if isinstance(first, dict) else None
    b = second.get(key) if isinstance(second, dict) else None
    if isinstance(a, int) and isinstance(b, int):
        return b - a
    return None


def _disk_used_delta(first: list[dict[str, Any]], second: list[dict[str, Any]]) -> int | None:
    def root_used(disks: list[dict[str, Any]]) -> int | None:
        for disk in disks:
            if disk.get("mount") == "/":
                value = disk.get("used_kb")
                return value if isinstance(value, int) else None
        return None

    a = root_used(first)
    b = root_used(second)
    if isinstance(a, int) and isinstance(b, int):
        return b - a
    return None


# ── 抓包存储检查 ──────────────────────────────────────────


CAPTURE_STORAGE_COMMAND = (
    "echo '===DF_USERDATA==='; df -P -k /userdata 2>/dev/null || true; "
    "echo '===DU_USERDATA==='; du -sk /userdata 2>/dev/null || true; "
    "echo '===MOUNTS==='; mount 2>/dev/null | grep -E 'userdata|exdisk' || true; "
    "echo '===LS==='; ls -ld /userdata /exdisk 2>/dev/null || true; "
    "echo '===DF_ALL==='; df -P -k 2>/dev/null || true"
)


def build_verify_capture_storage_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or _username_preview(session_file)
    return {
        "op_id": "fw_verify_capture_storage",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": CAPTURE_STORAGE_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": CAPTURE_STORAGE_SUCCESS_PATTERN,
        },
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_capture_storage(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    timeout: float,
) -> dict[str, Any]:
    result = _execute_shell_op(
        op_id="fw_verify_capture_storage",
        transport=transport,
        command=CAPTURE_STORAGE_COMMAND,
        success_pattern=CAPTURE_STORAGE_SUCCESS_PATTERN,
        result_key="raw_output",
        stdout_ref_label="<capture-storage-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        credential_env=credential_env,
        timeout=timeout,
        username=username,
    )
    sections = _parse_sections(result["raw_output"])
    userdata_disks = _parse_disks(sections.get("DF_USERDATA", []))
    all_disks = _parse_disks(sections.get("DF_ALL", []))
    userdata_size_kb = _parse_du_size(sections.get("DU_USERDATA", []))
    mount_lines = sections.get("MOUNTS", [])
    ls_lines = sections.get("LS", [])
    mount_text = "\n".join(mount_lines)
    exdisk_present = "/exdisk" in mount_text or any("/exdisk" in line for line in ls_lines)
    mount_source = _userdata_mount_source(mount_lines)
    userdata_disk = userdata_disks[0] if userdata_disks else _find_mount_disk(all_disks, "/userdata")
    device_form = _capture_device_form(
        exdisk_present=exdisk_present,
        mount_source=mount_source,
        userdata_disk=userdata_disk,
        mount_text=mount_text,
    )
    result.update(
        {
            "userdata_size_kb": userdata_size_kb,
            "userdata_disk": userdata_disk,
            "disk_total_kb": userdata_disk.get("size_kb") if userdata_disk else None,
            "disk_used_kb": userdata_disk.get("used_kb") if userdata_disk else None,
            "disk_available_kb": userdata_disk.get("available_kb") if userdata_disk else None,
            "disk_use_percent": userdata_disk.get("use_percent") if userdata_disk else None,
            "device_form": device_form,
            "userdata_mount_source": mount_source,
            "exdisk_present": exdisk_present,
        }
    )
    return result


def _parse_du_size(lines: list[str]) -> int | None:
    for line in lines:
        parts = line.split()
        if parts and parts[0].isdigit():
            return int(parts[0])
    return None


def _userdata_mount_source(lines: list[str]) -> str | None:
    for line in lines:
        if "/userdata" in line:
            parts = line.split()
            if parts:
                return parts[0]
    return None


def _find_mount_disk(disks: list[dict[str, Any]], mount: str) -> dict[str, Any] | None:
    for disk in disks:
        if disk.get("mount") == mount:
            return disk
    return None


def _capture_device_form(
    *,
    exdisk_present: bool,
    mount_source: str | None,
    userdata_disk: dict[str, Any] | None,
    mount_text: str,
) -> str:
    if exdisk_present:
        return "exdisk"
    candidates = [mount_source or "", (userdata_disk or {}).get("filesystem") or ""]
    if any(re.search(r"^(tmpfs|ramfs|rootfs)$", item) for item in candidates):
        return "no_disk"
    if "userdata" in mount_text and re.search(r"\b(tmpfs|ramfs|rootfs)\b", mount_text):
        return "no_disk"
    if userdata_disk is not None:
        return "with_disk"
    return "unknown"


# ── 系统日志读取 ──────────────────────────────────────────


def _system_log_command(lines: int, log_path: str | None) -> str:
    lines = _validate_line_count(lines)
    if log_path:
        if not (
            log_path.startswith("/var/log/")
            or log_path.startswith("/trace/log/")
            or log_path.startswith("/trace/memlog/")
        ):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "System log path must be under /var/log/, /trace/log/ or /trace/memlog/.",
                {"field": "log_path", "value": log_path},
            )
        quoted = shlex.quote(log_path)
        return (
            f"echo '===SOURCE:{log_path}==='; "
            f"tail -n {lines} {quoted} 2>/dev/null || true"
        )
    return (
        "if [ -f /var/log/messages ]; then "
        "echo '===SOURCE:/var/log/messages==='; "
        f"tail -n {lines} /var/log/messages 2>/dev/null; "
        "elif [ -f /var/log/syslog ]; then "
        "echo '===SOURCE:/var/log/syslog==='; "
        f"tail -n {lines} /var/log/syslog 2>/dev/null; "
        "elif command -v journalctl >/dev/null 2>&1; then "
        "echo '===SOURCE:journalctl==='; "
        f"journalctl -n {lines} --no-pager 2>/dev/null; "
        "else echo '===SOURCE:none==='; fi"
    )


def build_capture_system_log_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    lines: int,
    log_path: str | None,
    keywords: list[str] | None,
    timeout: float,
) -> dict[str, Any]:
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or _username_preview(session_file)
    return {
        "op_id": "fw_capture_system_log",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": _system_log_command(lines, log_path),
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": SYSTEM_LOG_SUCCESS_PATTERN,
        },
        "lines": lines,
        "log_path": log_path,
        "keywords": list(keywords) if keywords else list(SYSTEM_LOG_KEYWORDS),
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_capture_system_log(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None,
    credential_env: str,
    lines: int,
    log_path: str | None,
    keywords: list[str] | None,
    timeout: float,
) -> dict[str, Any]:
    result = _execute_shell_op(
        op_id="fw_capture_system_log",
        transport=transport,
        command=_system_log_command(lines, log_path),
        success_pattern=SYSTEM_LOG_SUCCESS_PATTERN,
        result_key="raw_output",
        stdout_ref_label="<system-log-raw-ref>",
        base_url=base_url,
        session_file=session_file,
        host=host,
        port=port,
        credential_env=credential_env,
        timeout=timeout,
        username=username,
    )
    raw_output = result["raw_output"]
    source, raw_log = _split_system_log(raw_output)
    expected = list(keywords) if keywords else list(SYSTEM_LOG_KEYWORDS)
    matched = [keyword for keyword in expected if keyword in raw_log]
    last_event = _parse_last_policy_load_event(raw_log)
    result.update(
        {
            "log_source": source,
            "line_count": len(raw_log.splitlines()),
            "raw_log": raw_log,
            "expected_keywords": expected,
            "matched_keywords": matched,
            "matched_keyword_count": len(matched),
            # VPP 策略加载取证（/trace/memlog/vpp.log）：单树一行 allip4policy；
            # >=131072 规则切三树后为 allip4policy_sip/_dip/_srv 三行。
            "single_policy_file_loaded": 1 if re.search(r"allip4policy(?!_sip|_dip|_srv)", raw_log) else 0,
            "three_tree_file_count": sum(
                1
                for name in ("allip4policy_sip", "allip4policy_dip", "allip4policy_srv")
                if name in raw_log
            ),
            # 最后一次加载事件（避免 tail 窗口混入上一次事件）：单文件 vs 三树文件数。
            "last_event_single_file": last_event["single"],
            "last_event_tree_files": last_event["tree"],
            "ipv4_policy_loaded": IPV4_POLICY_KEYWORD in raw_log,
            "ipv6_policy_loaded": IPV6_POLICY_KEYWORD in raw_log,
        }
    )
    return result


def _parse_last_policy_load_event(raw_log: str) -> dict[str, int]:
    """Parse the *last* VPP policy-load event from a log tail.

    The load block is ``Loading rules from .../allip4policy[_sip|_dip|_srv]``
    followed by ``N rules loaded`` lines. Scan backwards from the last
    ``Loading rules from`` line over a small window; a single-tree event has
    only the plain ``allip4policy`` file, a three-tree event has all three
    ``_sip/_dip/_srv`` files. The window (7 lines) cannot span two events when
    config changes are >1s apart (each block adds >=2 lines, plus log noise).
    """
    lines = raw_log.splitlines()
    indexes = [i for i, line in enumerate(lines) if "Loading rules from" in line]
    if not indexes:
        return {"single": 0, "tree": 0}
    window: list[str] = []
    for index in range(indexes[-1], max(-1, indexes[-1] - 13), -1):
        line = lines[index]
        if "后台加载" in line:  # 上一事件的成功行即边界
            break
        window.append(line)
    names: set[str] = set()
    for line in window:
        if "allip4policy_sip" in line:
            names.add("sip")
        elif "allip4policy_dip" in line:
            names.add("dip")
        elif "allip4policy_srv" in line:
            names.add("srv")
        elif "allip4policy" in line:
            names.add("plain")
    tree = 3 if {"sip", "dip", "srv"} <= names else len(names - {"plain"})
    return {"single": 1 if "plain" in names else 0, "tree": tree}


def _split_system_log(raw_output: str) -> tuple[str | None, str]:
    source: str | None = None
    body: list[str] = []
    for line in raw_output.splitlines():
        match = re.fullmatch(r"===SOURCE:(.*?)===", line.strip())
        if match:
            source = match.group(1)
            continue
        if source is not None:
            body.append(line)
    return source, "\n".join(body)


def _normalize_pid_before(value: list[int] | None) -> list[int] | None:
    if value is None:
        return None
    if isinstance(value, str):
        items: list[Any] = value.replace(",", " ").split()
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "pid_before must be a list of positive integers.",
            {"field": "pid_before", "value": value},
        )
    pids: list[int] = []
    for item in items:
        if isinstance(item, bool):
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "pid_before must contain positive integers.",
                {"field": "pid_before", "value": item},
            )
        try:
            pid = int(item)
        except (TypeError, ValueError) as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "pid_before must contain positive integers.",
                {"field": "pid_before", "value": item},
            ) from exc
        if pid < 1:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "pid_before must contain positive integers.",
                {"field": "pid_before", "value": item},
            )
        pids.append(pid)
    unique = sorted(set(pids))
    return unique or None


def _validate_wait_seconds(value: int) -> int:
    if isinstance(value, bool):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "wait_seconds must be an integer from 0 to 300.",
            {"field": "wait_seconds", "value": value},
        )
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "wait_seconds must be an integer from 0 to 300.",
            {"field": "wait_seconds", "value": value},
        ) from exc
    if parsed < 0 or parsed > 300:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "wait_seconds must be an integer from 0 to 300.",
            {"field": "wait_seconds", "value": value},
        )
    return parsed


def _validate_line_count(value: int) -> int:
    if isinstance(value, bool):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "lines must be an integer from 1 to 5000.",
            {"field": "lines", "value": value},
        )
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "lines must be an integer from 1 to 5000.",
            {"field": "lines", "value": value},
        ) from exc
    if parsed < 1 or parsed > 5000:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "lines must be an integer from 1 to 5000.",
            {"field": "lines", "value": value},
        )
    return parsed


def _int_or_none(value: str) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None

# ── fw_verify_dns_resolution ──────────────────────────────


DNS_RESOLUTION_QTYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR")
DNS_RESOLUTION_DEFAULT_QTYPE = "A"
DNS_RESOLUTION_DEFAULT_QUERY_TIMEOUT = 3
DNS_RESOLUTION_QUERY_TIMEOUT_MAX = 30
DNS_RESOLUTION_SSH_TIMEOUT_MARGIN = 15
DNS_RESOLUTION_STATIC_TTL_THRESHOLD = 1000
DNS_RESOLUTION_FAIL_EXPECTATIONS = ("0.0.0.0", "fail")
DNS_RESOLUTION_SPECIAL_EXPECTATIONS = ("any", "not-static", "responsive") + DNS_RESOLUTION_FAIL_EXPECTATIONS
DNS_RESOLUTION_QTYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}
DNS_RESOLUTION_RECORD_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
    15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 257: "CAA",
}
DNS_RESOLUTION_RCODE_NAMES = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP",
    5: "REFUSED", 6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE",
}
# 装置为 Ubuntu 精简镜像，无 dig/nslookup/host/dnspython；仅 /usr/bin/python3 可用。
DNS_RESOLUTION_PYTHON = "/usr/bin/python3"
DNS_RESOLUTION_RESPONSE_MARKER = "DNS_RESPONSE:"
DNS_RESOLUTION_TIMEOUT_MARKER = "DNS_TIMEOUT"
DNS_RESOLUTION_ERROR_MARKER = "DNS_ERROR:"
DNS_RESOLUTION_NO_NAMESERVER_MARKER = "DNS_NO_NAMESERVER"
# 标记必须位于行首：telnet 回显的命令文本里含 print("DNS_TIMEOUT") 等字面量，
# 行首锚定可避免把回显误判成真实结果。
DNS_RESOLUTION_OUTCOME_PATTERN = (
    rf"^{re.escape(DNS_RESOLUTION_RESPONSE_MARKER)}[A-Za-z0-9+/=]+"
    rf"|^{re.escape(DNS_RESOLUTION_TIMEOUT_MARKER)}"
    rf"|^{re.escape(DNS_RESOLUTION_ERROR_MARKER)}"
    rf"|^{re.escape(DNS_RESOLUTION_NO_NAMESERVER_MARKER)}"
)
DNS_RESOLUTION_QUERY_SCRIPT = """\
import base64, socket, sys
server = sys.argv[1]
query = base64.b64decode(sys.argv[2])
timeout = float(sys.argv[3])
def resolve_target():
    if server:
        return server
    try:
        with open("/etc/resolv.conf") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) > 1 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return ""
target = resolve_target()
if not target:
    print("DNS_NO_NAMESERVER")
    sys.exit(3)
family = socket.AF_INET6 if ":" in target else socket.AF_INET
sock = socket.socket(family, socket.SOCK_DGRAM)
sock.settimeout(timeout)
try:
    sock.sendto(query, (target, 53))
    data, _ = sock.recvfrom(4096)
except socket.timeout:
    print("DNS_TIMEOUT")
    sys.exit(9)
except OSError as exc:
    print("DNS_ERROR:" + str(exc))
    sys.exit(9)
print("DNS_RESPONSE:" + base64.b64encode(data).decode("ascii"))
"""

_DNS_RESOLUTION_DOMAIN_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$")
_DNS_RESOLUTION_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _validation_error(message: str, details: dict[str, Any]) -> RunnerError:
    return RunnerError("RUNNER_VALIDATION_FAILED", message, details)


def validate_dns_resolution_inputs(
    *,
    domain: str,
    server: str | None,
    qtype: str,
    query_timeout: int,
    expected_ip: list[str] | None = None,
    expect_rcode: str | None = None,
) -> tuple[str, list[str], str | None]:
    """Validate and normalize the DNS query inputs; returns (qtype, expected, expect_rcode)."""
    if not isinstance(domain, str) or not _DNS_RESOLUTION_DOMAIN_RE.match(domain):
        raise _validation_error(
            "Domain must be 1-253 characters of letters, digits, dots, and hyphens.",
            {"domain": domain},
        )
    if server is not None and not _DNS_RESOLUTION_IPV4_RE.match(server):
        raise _validation_error(
            "DNS server must be an IPv4 address.",
            {"server": server},
        )
    qtype_normalized = str(qtype).upper()
    if qtype_normalized not in DNS_RESOLUTION_QTYPES:
        raise _validation_error(
            "Unsupported DNS query type.",
            {"qtype": qtype, "supported": list(DNS_RESOLUTION_QTYPES)},
        )
    try:
        timeout_value = int(query_timeout)
    except (TypeError, ValueError) as exc:
        raise _validation_error(
            "Query timeout must be an integer number of seconds.",
            {"query_timeout": query_timeout},
        ) from exc
    if not 1 <= timeout_value <= DNS_RESOLUTION_QUERY_TIMEOUT_MAX:
        raise _validation_error(
            "Query timeout must be between 1 and 30 seconds.",
            {"query_timeout": query_timeout, "max": DNS_RESOLUTION_QUERY_TIMEOUT_MAX},
        )
    expected = [entry.strip().lower() for entry in (expected_ip or []) if entry.strip()]
    for entry in expected:
        if entry in DNS_RESOLUTION_SPECIAL_EXPECTATIONS:
            continue
        if not _DNS_RESOLUTION_IPV4_RE.match(entry):
            raise _validation_error(
                "Each expected value must be an IPv4 address or one of any/fail/0.0.0.0/not-static/responsive.",
                {"expected_ip": entry, "supported": list(DNS_RESOLUTION_SPECIAL_EXPECTATIONS)},
            )
    if len([entry for entry in expected if entry in DNS_RESOLUTION_SPECIAL_EXPECTATIONS]) and len(expected) > 1:
        raise _validation_error(
            "Special expectation keywords cannot be combined with other values.",
            {"expected_ip": expected},
        )
    expect_rcode_normalized: str | None = None
    if expect_rcode:
        expect_rcode_normalized = str(expect_rcode).upper()
        if not re.match(r"^[A-Z]+$", expect_rcode_normalized):
            raise _validation_error(
                "Expected rcode must be an uppercase DNS rcode name.",
                {"expect_rcode": expect_rcode},
            )
    return qtype_normalized, expected, expect_rcode_normalized


def build_dns_query(*, domain: str, qtype: str, query_id: int | None = None) -> bytes:
    """Build a minimal recursive DNS query packet: header plus one question."""
    qname = b""
    for label in domain.rstrip(".").split("."):
        encoded = label.encode("ascii")
        if not 1 <= len(encoded) <= 63:
            raise ValueError(f"DNS label out of range: {label!r}")
        qname += bytes([len(encoded)]) + encoded
    qname += b"\x00"
    if query_id is None:
        query_id = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", query_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    question = struct.pack("!HH", DNS_RESOLUTION_QTYPE_CODES[str(qtype).upper()], 1)
    return header + qname + question


def build_dns_resolution_command(
    *,
    domain: str,
    server: str | None,
    qtype: str,
    query_timeout: int,
    query_id: int | None = None,
) -> str:
    query = build_dns_query(domain=domain, qtype=qtype, query_id=query_id)
    arguments = [
        DNS_RESOLUTION_PYTHON,
        "-c",
        DNS_RESOLUTION_QUERY_SCRIPT,
        server or "",
        base64.b64encode(query).decode("ascii"),
        str(int(query_timeout)),
    ]
    return " ".join(shlex.quote(argument) for argument in arguments)


def _dns_decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a (possibly compressed) DNS name; returns the dotted name and next offset."""
    labels: list[str] = []
    next_offset: int | None = None
    jumps = 0
    while True:
        if offset >= len(data):
            raise ValueError("DNS name runs past packet end")
        length = data[offset]
        if length == 0:
            offset += 1
            if next_offset is None:
                next_offset = offset
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated DNS compression pointer")
            if next_offset is None:
                next_offset = offset + 2
            jumps += 1
            if jumps > 32:
                raise ValueError("DNS compression pointer loop")
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            continue
        if length & 0xC0:
            raise ValueError("unsupported DNS label type")
        offset += 1
        if offset + length > len(data):
            raise ValueError("DNS label runs past packet end")
        labels.append(data[offset:offset + length].decode("latin-1"))
        offset += length
    return (".".join(labels) + "." if labels else "."), next_offset


def _decode_dns_rdata(data: bytes, rtype: int, offset: int, rdlength: int) -> str:
    rdata = data[offset:offset + rdlength]
    if rtype == 1 and rdlength == 4:
        return socket.inet_ntoa(rdata)
    if rtype == 28 and rdlength == 16:
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (2, 5, 12):
        name, _ = _dns_decode_name(data, offset)
        return name
    if rtype == 15 and rdlength >= 3:
        preference = struct.unpack("!H", rdata[:2])[0]
        name, _ = _dns_decode_name(data, offset + 2)
        return f"{preference} {name}"
    if rtype == 16:
        strings: list[str] = []
        cursor = 0
        while cursor < len(rdata):
            chunk_length = rdata[cursor]
            cursor += 1
            if cursor + chunk_length > len(rdata):
                raise ValueError("truncated TXT character-string")
            strings.append('"' + rdata[cursor:cursor + chunk_length].decode("latin-1") + '"')
            cursor += chunk_length
        return " ".join(strings)
    return rdata.hex()


def parse_dns_response(data: bytes) -> tuple[str | None, list[dict[str, Any]]]:
    """Parse a raw DNS response packet into (rcode name, answer records)."""
    if len(data) < 12:
        raise ValueError("DNS response header truncated")
    _, flags, question_count, answer_count, _, _ = struct.unpack("!HHHHHH", data[:12])
    rcode_value = flags & 0x000F
    rcode = DNS_RESOLUTION_RCODE_NAMES.get(rcode_value, f"RCODE{rcode_value}")
    offset = 12
    for _ in range(question_count):
        _, offset = _dns_decode_name(data, offset)
        offset += 4
        if offset > len(data):
            raise ValueError("DNS question section truncated")
    answers: list[dict[str, Any]] = []
    for _ in range(answer_count):
        name, offset = _dns_decode_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("DNS answer record header truncated")
        rtype, _, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        if offset + rdlength > len(data):
            raise ValueError("DNS answer rdata truncated")
        answers.append({
            "name": name,
            "ttl": ttl,
            "type": DNS_RESOLUTION_RECORD_TYPES.get(rtype, f"TYPE{rtype}"),
            "value": _decode_dns_rdata(data, rtype, offset, rdlength),
        })
        offset += rdlength
    return rcode, answers


def dns_resolution_verdict(
    *,
    rcode: str | None,
    answers: list[dict[str, Any]],
    timed_out: bool,
    expected: list[str],
    expect_rcode: str | None,
) -> tuple[str, str]:
    """Map a DNS query outcome to a verdict in the fw_verify_dns_resolution vocabulary."""
    if expected == ["responsive"]:
        if timed_out:
            return "DNS_TIMEOUT", "no reply from server"
        return "PASS", f"service responded (rcode {rcode})"
    if expected == ["not-static"]:
        if timed_out:
            return "DNS_TIMEOUT", "no reply from server"
        if rcode != "NOERROR":
            return "PASS", f"non-NOERROR rcode {rcode} - no static answer"
        if not answers:
            return "PASS", "NOERROR without answer (NODATA) - no static answer"
        ttls = [answer["ttl"] for answer in answers]
        if max(ttls) < DNS_RESOLUTION_STATIC_TTL_THRESHOLD:
            return "PASS", f"answer ttl {ttls} below static threshold {DNS_RESOLUTION_STATIC_TTL_THRESHOLD}"
        return "RESOLUTION_MISMATCH", f"static-authored answer still present (ttl {ttls})"
    if expected and expected[0] in DNS_RESOLUTION_FAIL_EXPECTATIONS:
        if timed_out or rcode != "NOERROR" or not answers:
            return "PASS", "expected resolution failure satisfied (no usable answer)"
        return "RESOLUTION_MISMATCH", f"expected no resolution, got {[answer['value'] for answer in answers]}"
    if timed_out:
        return "DNS_TIMEOUT", "no reply from server"
    if expect_rcode and rcode != expect_rcode:
        return f"DNS_RCODE_{rcode}", f"expected rcode {expect_rcode}"
    if expected == ["any"]:
        if rcode == "NOERROR" and answers:
            return "PASS", "any-answer satisfied"
        if rcode != "NOERROR":
            return f"DNS_RCODE_{rcode}", "non-NOERROR rcode"
        return "NO_ANSWER", "NOERROR with empty answer (NODATA)"
    if expected:
        values = [answer["value"] for answer in answers]
        hit = [value for value in expected if value in values]
        if hit:
            return "PASS", f"expected {hit} present in answer"
        if rcode != "NOERROR":
            return f"DNS_RCODE_{rcode}", "non-NOERROR rcode"
        if not answers:
            return "NO_ANSWER", "NOERROR with empty answer (NODATA)"
        return "RESOLUTION_MISMATCH", f"got {values}"
    if expect_rcode:
        return "PASS", f"rcode as expected ({rcode})"
    if rcode == "NOERROR" and answers:
        return "PASS", "NOERROR with answer"
    if rcode and rcode != "NOERROR":
        return f"DNS_RCODE_{rcode}", "non-NOERROR rcode"
    return "NO_ANSWER", "NOERROR with empty answer (NODATA)"


def build_dns_resolution_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str | None = None,
    domain: str,
    server: str | None,
    qtype: str,
    expected_ip: list[str] | None,
    expect_rcode: str | None,
    query_timeout: int,
    timeout: float,
) -> dict[str, Any]:
    qtype_normalized, expected, expect_rcode_normalized = validate_dns_resolution_inputs(
        domain=domain, server=server, qtype=qtype, query_timeout=query_timeout,
        expected_ip=expected_ip, expect_rcode=expect_rcode,
    )
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    command = build_dns_resolution_command(
        domain=domain, server=server, qtype=qtype_normalized, query_timeout=int(query_timeout)
    )
    return {
        "op_id": "fw_verify_dns_resolution",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
            "success_pattern": DNS_RESOLUTION_OUTCOME_PATTERN,
        },
        "domain": domain,
        "server": server or "",
        "qtype": qtype_normalized,
        "expected": expected,
        "expect_rcode": expect_rcode_normalized or "",
        "query_timeout": int(query_timeout),
        "session_file": str(session_file),
        "timeout": max(timeout, int(query_timeout) + DNS_RESOLUTION_SSH_TIMEOUT_MARGIN),
    }


def execute_dns_resolution(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    username: str | None = None,
    domain: str,
    server: str | None,
    qtype: str,
    expected_ip: list[str] | None,
    expect_rcode: str | None,
    query_timeout: int,
    timeout: float,
) -> dict[str, Any]:
    qtype_normalized, expected, expect_rcode_normalized = validate_dns_resolution_inputs(
        domain=domain, server=server, qtype=qtype, query_timeout=query_timeout,
        expected_ip=expected_ip, expect_rcode=expect_rcode,
    )
    session_payload = read_session_file(session_file)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    credential = _read_credential_env(credential_env)
    command = build_dns_resolution_command(
        domain=domain, server=server, qtype=qtype_normalized, query_timeout=int(query_timeout)
    )
    ssh_timeout = max(timeout, int(query_timeout) + DNS_RESOLUTION_SSH_TIMEOUT_MARGIN)

    started = time.monotonic()
    result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=effective_username,
        credential=credential,
        command=command,
        timeout=ssh_timeout,
    )
    elapsed_ms = int((time.monotonic() - started) * 1000)

    stdout = result.stdout or ""
    error_details: dict[str, Any] = {
        "op_id": "fw_verify_dns_resolution",
        "transport": transport,
        "exit_code": result.exit_code,
        "stdout_preview": stdout[:200],
        "stderr_preview": (result.stderr[:200] if result.stderr else ""),
    }
    response_match = re.search(
        rf"^{re.escape(DNS_RESOLUTION_RESPONSE_MARKER)}([A-Za-z0-9+/=]+)", stdout, re.MULTILINE
    )
    if response_match:
        try:
            rcode, answers = parse_dns_response(
                base64.b64decode(response_match.group(1), validate=True)
            )
        except ValueError as exc:
            raise RunnerError(
                "STATE_MISMATCH",
                "DNS response packet could not be parsed for fw_verify_dns_resolution.",
                {**error_details, "parse_error": str(exc)},
            ) from exc
        timed_out = False
    elif re.search(
        rf"^{re.escape(DNS_RESOLUTION_TIMEOUT_MARKER)}|^{re.escape(DNS_RESOLUTION_ERROR_MARKER)}",
        stdout, re.MULTILINE,
    ):
        # 无应答/网络不可达与 dig 退出码 9 同义：达到明确结局，交给 verdict 判定。
        rcode, answers, timed_out = None, [], True
    elif re.search(rf"^{re.escape(DNS_RESOLUTION_NO_NAMESERVER_MARKER)}", stdout, re.MULTILINE):
        raise RunnerError(
            "STATE_MISMATCH",
            "No DNS nameserver is configured on the device and no --server was given.",
            error_details,
        )
    else:
        raise RunnerError(
            "STATE_MISMATCH",
            "DNS query did not produce a parsable response for fw_verify_dns_resolution.",
            error_details,
        )
    verdict, reason = dns_resolution_verdict(
        rcode=rcode, answers=answers, timed_out=timed_out,
        expected=expected, expect_rcode=expect_rcode_normalized,
    )
    return {
        "op_id": "fw_verify_dns_resolution",
        "status": "success",
        "transport": transport,
        "data": {
            "domain": domain,
            "server": server or "",
            "qtype": qtype_normalized,
            "expected": expected,
            "expect_rcode": expect_rcode_normalized or "",
            "rcode": rcode,
            "answers": answers,
            "timed_out": timed_out,
            "verdict": verdict,
            "matched": verdict == "PASS",
            "reason": reason,
            "elapsed_ms": elapsed_ms,
        },
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
        },
        "response": {
            "exit_code": result.exit_code,
            "stdout_ref": "<dns-query-output-ref>",
            "stderr_ref": "<diag-snapshot-ref>",
        },
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }

def parse_vpp_fib(raw: str, prefix: str) -> dict[str, Any]:
    """判定前缀是否已下发到 VPP 转发面（依据 2026-11-10 真机样本）。

    生效（30.1.1.0/24）:
        ``30.1.1.0/24 fib:0 index:37 locks:2``  —— 前缀以表项头行出现，
        后续 forwarding 段为 ``ipv4-glean`` / ``ipv4 via <nh> <if>``
    不生效（80.1.1.0/24）:
        输出里根本没有该前缀，只有默认路由 ``0.0.0.0/0 ... dpo-drop``

    故判据为「存在以该前缀开头的表项行」，且该表项不是 ``dpo-drop``（黑洞）。
    """
    lines = raw.splitlines()
    header_index = None
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith(prefix + " fib:") or s.startswith(prefix + " "):
            header_index = i
            break

    header_found = header_index is not None
    block = chr(10).join(lines[header_index:]) if header_found else ""
    drop = "dpo-drop" in block
    installed = header_found and not drop

    next_hop: str | None = None
    interface: str | None = None
    if installed:
        m = re.search(r"ipv4 via (\d+\.\d+\.\d+\.\d+)\s+([\w./-]+)", block)
        if m:
            next_hop, interface = m.group(1), m.group(2)
        if interface is None:
            m = re.search(r"(?:ipv4-glean|dpo-receive): ([\w./-]+)", block)
            if m:
                interface = m.group(1)
        if interface is None:
            m = re.search(r"^\s+([A-Z]{2}[\w./-]*)\s*$", block, re.M)
            if m:
                interface = m.group(1)

    return {
        "prefix": prefix,
        "installed": installed,
        "drop": drop,
        "next_hop": next_hop,
        "interface": interface,
        "raw": raw,
    }


def parse_frr_route(raw: str, prefix: str) -> dict[str, Any]:
    """判定前缀是否存在于 FRR 路由表（依据 2026-11-10 真机样本）。

    生效（30.1.1.0/24）:
        ``Routing entry for 30.1.1.0/24`` + ``Known via "connected", distance 0, metric 0, best``
        + ``* directly connected, GE5_3`` 或 ``* 30.1.1.2, via GE5_3, weight 1``
    不生效（80.1.1.0/24）:
        整段输出只有 ``% Network not in table``
    """
    installed = ("Routing entry for" in raw) and ("% Network not in table" not in raw)

    protocol = distance = metric = None
    next_hop: str | None = None
    interface: str | None = None

    if installed:
        m = re.search(r'Known via "([^"]+)",\s*distance (\d+),\s*metric (\d+)', raw)
        if m:
            protocol, distance, metric = m.group(1), m.group(2), m.group(3)
        m = re.search(r"\*\s*(\d+\.\d+\.\d+\.\d+),\s*via\s+([\w./-]+)", raw)
        if m:
            next_hop, interface = m.group(1), m.group(2)
        else:
            m = re.search(r"\*\s*directly connected,\s*([\w./-]+)", raw)
            if m:
                interface = m.group(1)

    return {
        "prefix": prefix,
        "installed": installed,
        "protocol": protocol,
        "distance": distance,
        "metric": metric,
        "next_hop": next_hop,
        "interface": interface,
        "raw": raw,
    }


# 只读查询类 dry-run 的成功判据：命令有非空输出即视为通道可用
_ROUTE_QUERY_SUCCESS_PATTERN = r"\S"


def _build_route_query_dry_run(
    *,
    op_id: str,
    command: str,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    timeout: float,
) -> dict[str, Any]:
    read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": "root",
            "success_pattern": _ROUTE_QUERY_SUCCESS_PATTERN,
        },
        "session_file": str(session_file),
        "timeout": timeout,
    }


def _execute_route_query(
    *,
    op_id: str,
    command: str,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    timeout: float,
    parser,
    prefix: str,
) -> dict[str, Any]:
    read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    credential = _read_credential_env(credential_env)
    result = _run_ssh_command(
        host=target_host,
        port=target_port,
        username="root",
        credential=credential,
        command=command,
        timeout=timeout,
    )
    # vppctl 经非交互通道执行时 channel 可能无退出码（paramiko 返回 -1），
    # 此时以输出判定为准，不因退出码报错。
    if result.exit_code not in (0, None, -1):
        raise RunnerError(
            "RUNNER_SHELL_COMMAND_FAILED",
            f"{op_id} command exited non-zero.",
            {
                "op_id": op_id,
                "exit_code": result.exit_code,
                "command": command,
                "stderr_preview": (result.stderr[:2000] if result.stderr else ""),
            },
        )
    parsed = parser(result.stdout or "", prefix)
    return {
        "op_id": op_id,
        "status": "success",
        "transport": transport,
        "prefix": parsed["prefix"],
        "installed": parsed["installed"],
        "next_hop": parsed["next_hop"],
        "interface": parsed["interface"],
        "detail": {k: v for k, v in parsed.items()
                   if k not in ("prefix", "installed", "next_hop", "interface", "raw")},
        "raw": parsed["raw"],
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": "root",
        },
        "response": {"exit_code": result.exit_code},
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


def build_verify_fib_route_dry_run(*, prefix: str, **kw: Any) -> dict[str, Any]:
    command = render_command(VPP_FIB_COMMAND_TEMPLATE, {"prefix": prefix})
    return _build_route_query_dry_run(op_id="fw_verify_static_route_vpp",
                                     command=command, **kw)


def execute_verify_fib_route(*, prefix: str, **kw: Any) -> dict[str, Any]:
    command = render_command(VPP_FIB_COMMAND_TEMPLATE, {"prefix": prefix})
    return _execute_route_query(op_id="fw_verify_static_route_vpp", command=command,
                                parser=parse_vpp_fib, prefix=prefix, **kw)


# ── 链路负载分担策略实时速率（VPP LB policy）──────────────────────────────
# 实测命令（2026-11-10，10.113.55.122，打流中采样）：
#   vppctl: /opt/dbappsecurity/bin/vppctl show lb-policy all
# 样例回显：
#   id 0, name LB-V4ROUTE, vrf 0
#       mode WEIGHT, session-hold 0, overload-protection 0
#       interface info (2):
#           [ 0]sw_if_index 15, ..., weight 1 priority 1, health-check OFF||1, rate 788576
#           [ 1]sw_if_index 16, ..., weight 2 priority 1, health-check OFF||1, rate 1573658
# rate 是**实时平滑速率（bit/s）**：停流后回落为 0，
# 因此采样必须与打流同时进行，停流之后再读只会拿到 0。
LB_POLICY_COMMAND_TEMPLATE = "/opt/dbappsecurity/bin/vppctl show lb-policy all"
_LB_POLICY_HEADER_RE = re.compile(r"^id\s+(\d+),\s*name\s+(\S+?),\s*vrf\s+(\d+)\s*$")
_LB_POLICY_MODE_RE = re.compile(
    r"^\s*mode\s+(\S+),\s*session-hold\s+(\d+),\s*overload-protection\s+(\d+)\s*$")
_LB_POLICY_IFACE_RE = re.compile(
    r"\[\s*(\d+)\]\s*sw_if_index\s+(\d+),.*?"
    r"bandwidth\s+(\d+),\s*threshold\s+(\d+),.*?"
    r"weight\s+(\d+)\s+priority\s+(\d+),\s*health-check\s+(\S+?)(?:,)?\s*rate\s+(\d+)")


def parse_lb_policy_rates(raw: str, policy_name: str = "") -> dict[str, Any]:
    """解析 `vppctl show lb-policy all`，提取每条出口的实时速率与分担占比。

    Args:
        raw: 命令原始回显。
        policy_name: 只看该策略名；空串表示全部策略。

    Returns:
        {"policies": [...], "matched": bool, "total_rate": int, "raw": raw}

    每条 interface 额外给出：
      - ``share``：rate / 本策略所有出口 rate 之和（保留 4 位小数）；
        所有出口都为 0（无流量）时统一记 0.0，不臆造比例。
      - ``rate_ratio``：与本策略首个非零出口的整数比值描述，如 ``"1:2"``；
        无流量时为 ``""``。
    """
    policies: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    for line in (raw or "").splitlines():
        stripped = line.strip()
        m = _LB_POLICY_HEADER_RE.match(stripped)
        if m:
            current = {
                "id": int(m.group(1)),
                "name": m.group(2),
                "vrf": int(m.group(3)),
                "mode": "",
                "session_hold": 0,
                "overload_protection": 0,
                "interfaces": [],
            }
            policies.append(current)
            continue
        if current is None:
            continue
        m = _LB_POLICY_MODE_RE.match(line)
        if m:
            current["mode"] = m.group(1)
            current["session_hold"] = int(m.group(2))
            current["overload_protection"] = int(m.group(3))
            continue
        m = _LB_POLICY_IFACE_RE.search(line)
        if m:
            current["interfaces"].append({
                "index": int(m.group(1)),
                "sw_if_index": int(m.group(2)),
                "bandwidth": int(m.group(3)),
                "threshold": int(m.group(4)),
                "weight": int(m.group(5)),
                "priority": int(m.group(6)),
                "health_check": m.group(7),
                "rate": int(m.group(8)),
            })

    if policy_name:
        policies = [p for p in policies if p["name"] == policy_name]

    for policy in policies:
        total = sum(i["rate"] for i in policy["interfaces"])
        policy["total_rate"] = total
        for iface in policy["interfaces"]:
            iface["share"] = round(iface["rate"] / total, 4) if total else 0.0
        # 策略级比值：以最小非零速率为 1，四舍五入到整数（差值 <0.1 视为整数倍）。
        # 实测速率有抖动（791131 / 1571745），逐对求 gcd 会得到无意义的长串，
        # 因此比值只在策略级给出，且容差内归整。
        nonzero = [i["rate"] for i in policy["interfaces"] if i["rate"] > 0]
        if nonzero:
            base = min(nonzero)
            parts = []
            for iface in policy["interfaces"]:
                ratio = iface["rate"] / base
                parts.append(str(int(round(ratio)))
                             if abs(ratio - round(ratio)) < 0.1 else f"{ratio:.2f}")
            policy["rate_ratio"] = ":".join(parts)
        else:
            policy["rate_ratio"] = ""

    return {
        "policies": policies,
        "matched": bool(policies),
        "total_rate": sum(p["total_rate"] for p in policies),
        "raw": raw or "",
    }


def build_verify_interface_statistics_dry_run(**kw: Any) -> dict[str, Any]:
    return _build_route_query_dry_run(
        op_id="fw_verify_interface_statistics",
        command=LB_POLICY_COMMAND_TEMPLATE,
        **kw,
    )


def execute_verify_interface_statistics(
    *,
    policy_name: str = "",
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    timeout: float,
) -> dict[str, Any]:
    read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    credential = _read_credential_env(credential_env)
    result = _run_ssh_command(
        host=target_host,
        port=target_port,
        username="root",
        credential=credential,
        command=LB_POLICY_COMMAND_TEMPLATE,
        timeout=timeout,
    )
    # vppctl 经非交互通道执行时 channel 可能无退出码（paramiko 返回 -1），
    # 此时以输出判定为准，不因退出码报错。
    if result.exit_code not in (0, None, -1):
        raise RunnerError(
            "RUNNER_SHELL_COMMAND_FAILED",
            "fw_verify_interface_statistics command exited non-zero.",
            {
                "op_id": "fw_verify_interface_statistics",
                "exit_code": result.exit_code,
                "command": LB_POLICY_COMMAND_TEMPLATE,
                "stderr_preview": (result.stderr[:2000] if result.stderr else ""),
            },
        )
    parsed = parse_lb_policy_rates(result.stdout or "", policy_name)
    return {
        "op_id": "fw_verify_interface_statistics",
        "status": "success",
        "transport": transport,
        "policy_name": policy_name,
        "matched": parsed["matched"],
        "total_rate": parsed["total_rate"],
        "policies": parsed["policies"],
        "raw": parsed["raw"],
        "request": {
            "command": LB_POLICY_COMMAND_TEMPLATE,
            "host": target_host,
            "port": target_port,
            "username": "root",
        },
        "response": {"exit_code": result.exit_code},
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


# ── bond 观测（成员/协商态、分担计数）────────────────────────────────────────
# 一次 SSH 调用取三段输出：bond 成员关系、LACP 协商态、接口状态与计数。
BOND_STATE_COMMAND_TEMPLATE = (
    "/opt/dbappsecurity/bin/vppctl show bond; echo '===LACP==='; "
    "/opt/dbappsecurity/bin/vppctl show lacp; echo '===INTF==='; "
    "/opt/dbappsecurity/bin/vppctl show interface"
)

_PHYS_IFACE_RE = re.compile(
    r"\b((?:GigabitEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet"
    r"|HundredGigE|BondEthernet)\S*)")


def parse_bond_state(raw: str, bond_name: str = "") -> dict[str, Any]:
    """把 vppctl 三段输出解析成成员列表 + 计数。

    输出格式随 VPP 版本变化，这里按结构宽松解析；解析不到的字段保留
    unknown/0，由调用方结合 raw 判定，不臆造成员。
    """
    parts = raw.split("===LACP===")
    bond_sec = parts[0]
    lacp_sec, intf_sec = "", ""
    if len(parts) > 1:
        rest = parts[1].split("===INTF===")
        lacp_sec = rest[0]
        intf_sec = rest[1] if len(rest) > 1 else ""

    # 1) 成员口：优先取 bond 段出现的物理口名；解析不到再退回接口段
    members: list[str] = []
    for line in bond_sec.splitlines():
        for m in _PHYS_IFACE_RE.finditer(line):
            name = m.group(1).rstrip(",:")
            if name.startswith("BondEthernet"):
                continue
            if name not in members:
                members.append(name)
    if not members and intf_sec:
        for line in intf_sec.splitlines():
            m = re.match(r"^((?:Gigabit|TenGigabit|TwentyFiveGigE|FortyGigabit|HundredGigE)\S+)\s+(\d+)", line)
            if m and m.group(1) not in members:
                members.append(m.group(1))

    # 2) 接口状态与计数
    intf: dict[str, dict[str, Any]] = {}
    cur = None
    for line in intf_sec.splitlines():
        m = re.match(r"^(\S+)\s+(\d+)\s+(up|down|disabled)\b", line)
        if m:
            cur = m.group(1)
            intf[cur] = {"sw_if_index": int(m.group(2)), "link_state": m.group(3),
                         "rx_packets": 0, "tx_packets": 0, "rx_bytes": 0, "tx_bytes": 0}
            continue
        if cur:
            for key, pat in (("rx_packets", r"rx packets\s+(\d+)"),
                             ("tx_packets", r"tx packets\s+(\d+)"),
                             ("rx_bytes", r"rx bytes\s+(\d+)"),
                             ("tx_bytes", r"tx bytes\s+(\d+)")):
                mm = re.search(pat, line)
                if mm:
                    intf[cur][key] = int(mm.group(1))

    # 3) LACP 协商态
    lacp: dict[str, str] = {}
    low = lacp_sec.lower()
    for name in members:
        idx = lacp_sec.find(name)
        if idx == -1:
            lacp[name] = "unknown"
            continue
        seg = low[idx: idx + 400]
        if "bundle" in seg or "distributing" in seg or "collecting" in seg:
            lacp[name] = "bundle"
        elif "defaulted" in seg or "expired" in seg or "down" in seg:
            lacp[name] = "no-bundle"
        else:
            lacp[name] = "unknown"

    rows = []
    for name in members:
        d = intf.get(name, {})
        rows.append({
            "name": name,
            "sw_if_index": d.get("sw_if_index"),
            "link_state": d.get("link_state", "unknown"),
            "lacp_state": lacp.get(name, "unknown"),
            "rx_packets": d.get("rx_packets", 0),
            "tx_packets": d.get("tx_packets", 0),
            "rx_bytes": d.get("rx_bytes", 0),
            "tx_bytes": d.get("tx_bytes", 0),
        })

    total_tx = sum(r["tx_packets"] for r in rows)
    for r in rows:
        r["share"] = round(r["tx_packets"] / total_tx, 4) if total_tx else 0.0

    return {
        "bond_name": bond_name,
        "members": rows,
        "member_count": len(rows),
        "matched": bool(rows),
        "total_tx_packets": total_tx,
        "sections": {"bond": bool(bond_sec.strip()),
                     "lacp": bool(lacp_sec.strip()),
                     "interface": bool(intf_sec.strip())},
        "raw": raw,
    }


def build_bond_query_dry_run(*, op_id: str, bond_name: str, base_url: str,
                             session_file: Path, transport: str, host: str | None,
                             port: int | None, timeout: float) -> dict[str, Any]:
    dry = _build_route_query_dry_run(
        op_id=op_id, command=BOND_STATE_COMMAND_TEMPLATE, base_url=base_url,
        session_file=session_file, transport=transport, host=host, port=port, timeout=timeout)
    dry["bond_name"] = bond_name
    return dry


def _execute_bond_query(*, op_id: str, bond_name: str, base_url: str, session_file: Path,
                        transport: str, host: str | None, port: int | None,
                        credential_env: str, timeout: float) -> dict[str, Any]:
    read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    credential = _read_credential_env(credential_env)
    result = _run_ssh_command(
        host=target_host, port=target_port, username="root", credential=credential,
        command=BOND_STATE_COMMAND_TEMPLATE, timeout=timeout)
    if result.exit_code not in (0, None, -1):
        raise RunnerError(
            "RUNNER_SHELL_COMMAND_FAILED",
            f"{op_id} command exited non-zero.",
            {"op_id": op_id, "exit_code": result.exit_code,
             "command": BOND_STATE_COMMAND_TEMPLATE,
             "stderr_preview": (result.stderr[:2000] if result.stderr else "")})
    parsed = parse_bond_state(result.stdout or "", bond_name)
    return {
        "op_id": op_id,
        "status": "success",
        "transport": transport,
        "bond_name": bond_name,
        "matched": parsed["matched"],
        "member_count": parsed["member_count"],
        "members": parsed["members"],
        "sections": parsed["sections"],
        "raw": parsed["raw"],
        "request": {"command": BOND_STATE_COMMAND_TEMPLATE,
                    "host": target_host, "port": target_port, "username": "root"},
        "response": {"exit_code": result.exit_code},
        "diag_snapshot_ref": "<diag-snapshot-ref>",
    }


def build_verify_bond_member_dry_run(**kw: Any) -> dict[str, Any]:
    return build_bond_query_dry_run(op_id="fw_verify_bond_member", **kw)


def execute_verify_bond_member(*, bond_name: str, **kw: Any) -> dict[str, Any]:
    if not (bond_name or "").strip():
        raise RunnerError("VALIDATION_FAILED", "bond_name must not be empty.",
                          {"op_id": "fw_verify_bond_member"})
    out = _execute_bond_query(op_id="fw_verify_bond_member", bond_name=bond_name, **kw)
    out["members"] = [
        {"name": m["name"], "sw_if_index": m["sw_if_index"],
         "link_state": m["link_state"], "lacp_state": m["lacp_state"]}
        for m in out["members"]]
    return out


def build_verify_bond_distribution_dry_run(**kw: Any) -> dict[str, Any]:
    return build_bond_query_dry_run(op_id="fw_verify_bond_distribution", **kw)


def execute_verify_bond_distribution(*, bond_name: str, **kw: Any) -> dict[str, Any]:
    if not (bond_name or "").strip():
        raise RunnerError("VALIDATION_FAILED", "bond_name must not be empty.",
                          {"op_id": "fw_verify_bond_distribution"})
    out = _execute_bond_query(op_id="fw_verify_bond_distribution", bond_name=bond_name, **kw)
    out["total_tx_packets"] = sum(m["tx_packets"] for m in out["members"])
    out["members"] = [
        {"name": m["name"], "link_state": m["link_state"],
         "rx_packets": m["rx_packets"], "tx_packets": m["tx_packets"],
         "rx_bytes": m["rx_bytes"], "tx_bytes": m["tx_bytes"], "share": m["share"]}
        for m in out["members"]]
    return out
# ===== 2026-11-18 策略匹配模式（AND/OR）与 clear policy-any =====
POLICY_MATCH_MODE_SET_TEMPLATE = (
    "/opt/dbappsecurity/bin/bash-cli/app/set/policy-match-mode {{mode}}"
)
POLICY_MATCH_MODE_GET_COMMAND = (
    '/opt/dbappsecurity/bin/etcdctl --user="root:$(cat /appdata/etc/etcdpwd)" '
    "get --print-value-only /vnf-agent/vpp1/config/ip46policy/v1/policy-global-conf"
)
CLEAR_POLICY_ANY_TEMPLATE = (
    "echo y | /opt/dbappsecurity/bin/bash-cli/app/clear/policy-any ip4 {{scope}}"
)
_POLICY_MATCH_MODE_RE = re.compile(r'"match_mode"\s*:\s*([01])')
_POLICY_MATCH_MODE_ALREADY = {
    "and": "当前已经处于AND模式",
    "or": "当前已经处于OR模式",
}


def parse_policy_match_mode(text: str) -> int | None:
    """Extract match_mode (0=AND, 1=OR) from etcd policy-global-conf JSON text."""
    match = _POLICY_MATCH_MODE_RE.search(text or "")
    return int(match.group(1)) if match else None


def _policy_match_mode_name(value: int) -> str:
    return "and" if value == 0 else "or"


def build_config_policy_match_mode_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str,
    mode: str,
    timeout: float,
) -> dict[str, Any]:
    if mode not in ("and", "or"):
        raise RunnerError(
            "VALIDATION_FAILED",
            "policy match mode must be 'and' or 'or'.",
            {"field": "mode", "actual": mode},
        )
    set_command = render_command(POLICY_MATCH_MODE_SET_TEMPLATE, {"mode": mode})
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    return {
        "op_id": "fw_config_policy_match_mode",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "mode": mode,
        "request": {
            "command": set_command,
            "verify_command": POLICY_MATCH_MODE_GET_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": username or "root",
            "success_pattern": "stdout contains 配置成功 or 当前已经处于<MODE>模式",
        },
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_config_policy_match_mode(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str,
    credential_env: str,
    mode: str,
    timeout: float,
) -> dict[str, Any]:
    if mode not in ("and", "or"):
        raise RunnerError(
            "VALIDATION_FAILED",
            "policy match mode must be 'and' or 'or'.",
            {"field": "mode", "actual": mode},
        )
    expected = 0 if mode == "and" else 1
    set_command = render_command(POLICY_MATCH_MODE_SET_TEMPLATE, {"mode": mode})
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    credential = _read_credential_env(credential_env)

    set_result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=effective_username,
        credential=credential,
        command=set_command,
        timeout=timeout,
    )
    combined = "\n".join(
        part for part in (set_result.stdout or "", set_result.stderr or "") if part
    )
    already = _POLICY_MATCH_MODE_ALREADY[mode] in combined
    if not already and "配置成功" not in combined:
        raise RunnerError(
            "STATE_MISMATCH",
            "set policy-match-mode did not report success.",
            {
                "op_id": "fw_config_policy_match_mode",
                "mode": mode,
                "exit_code": set_result.exit_code,
                "stdout_preview": (set_result.stdout or "")[:2000],
                "stderr_preview": (set_result.stderr or "")[:2000],
            },
        )

    get_result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=effective_username,
        credential=credential,
        command=POLICY_MATCH_MODE_GET_COMMAND,
        timeout=timeout,
    )
    actual = parse_policy_match_mode(get_result.stdout or "")
    if actual is None:
        raise RunnerError(
            "STATE_MISMATCH",
            "policy match mode read-back returned no match_mode.",
            {
                "op_id": "fw_config_policy_match_mode",
                "mode": mode,
                "get_exit_code": get_result.exit_code,
                "stdout_preview": (get_result.stdout or "")[:2000],
                "stderr_preview": (get_result.stderr or "")[:2000],
            },
        )
    if actual != expected:
        raise RunnerError(
            "STATE_MISMATCH",
            "policy match mode read-back mismatch.",
            {
                "op_id": "fw_config_policy_match_mode",
                "mode": mode,
                "match_mode": actual,
                "expected": expected,
            },
        )
    return {
        "op_id": "fw_config_policy_match_mode",
        "status": "success",
        "transport": transport,
        "mode": mode,
        "match_mode": actual,
        "already_in_mode": already,
        "request": {
            "command": set_command,
            "verify_command": POLICY_MATCH_MODE_GET_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
        },
        "response": {"set_exit_code": set_result.exit_code, "get_exit_code": get_result.exit_code},
    }


def build_verify_policy_match_mode_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str,
    timeout: float,
) -> dict[str, Any]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    return {
        "op_id": "fw_verify_policy_match_mode",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": POLICY_MATCH_MODE_GET_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": username or "root",
        },
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_verify_policy_match_mode(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str,
    credential_env: str,
    timeout: float,
) -> dict[str, Any]:
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    credential = _read_credential_env(credential_env)
    result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=effective_username,
        credential=credential,
        command=POLICY_MATCH_MODE_GET_COMMAND,
        timeout=timeout,
    )
    if result.exit_code not in (0, -1):
        raise RunnerError(
            "RUNNER_SHELL_COMMAND_FAILED",
            "policy match mode read-back exited non-zero.",
            {
                "op_id": "fw_verify_policy_match_mode",
                "exit_code": result.exit_code,
                "stdout_preview": (result.stdout or "")[:2000],
                "stderr_preview": (result.stderr or "")[:2000],
            },
        )
    actual = parse_policy_match_mode(result.stdout or "")
    defaulted = actual is None
    if actual is None:
        # 设备缺省（etcd 无该键）等价于 AND（脚本按 {} 处理 match_mode != 1）。
        actual = 0
    return {
        "op_id": "fw_verify_policy_match_mode",
        "status": "success",
        "transport": transport,
        "match_mode": actual,
        "mode": _policy_match_mode_name(actual),
        "defaulted": defaulted,
        "request": {
            "command": POLICY_MATCH_MODE_GET_COMMAND,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
        },
        "response": {"exit_code": result.exit_code, "raw_preview": (result.stdout or "")[:2000]},
    }


def build_clear_policy_any_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str,
    scope: str,
    timeout: float,
) -> dict[str, Any]:
    if scope not in ("all", "id"):
        raise RunnerError(
            "VALIDATION_FAILED",
            "clear policy-any scope must be 'all' or an existing policy id.",
            {"field": "scope", "actual": scope},
        )
    command = render_command(CLEAR_POLICY_ANY_TEMPLATE, {"scope": scope})
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    return {
        "op_id": "fw_clear_policy_any",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "scope": scope,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": username or "root",
        },
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_clear_policy_any(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    username: str,
    credential_env: str,
    scope: str,
    timeout: float,
) -> dict[str, Any]:
    if not scope or (scope not in ("all",) and not str(scope).isdigit()):
        raise RunnerError(
            "VALIDATION_FAILED",
            "clear policy-any scope must be 'all' or a numeric policy id.",
            {"field": "scope", "actual": scope},
        )
    command = render_command(CLEAR_POLICY_ANY_TEMPLATE, {"scope": scope})
    session_payload = read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    effective_username = username or "root"
    credential = _read_credential_env(credential_env)
    result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username=effective_username,
        credential=credential,
        command=command,
        timeout=timeout,
    )
    output = "\n".join(
        part.strip() for part in (result.stdout or "", result.stderr or "") if part.strip()
    )
    return {
        "op_id": "fw_clear_policy_any",
        "status": "success",
        "transport": transport,
        "scope": scope,
        "command_ok": result.exit_code == 0,
        "exit_code": result.exit_code,
        "output": output,
        "request": {
            "command": command,
            "host": target_host,
            "port": target_port,
            "username": effective_username,
        },
        "response": {"exit_code": result.exit_code, "output_preview": output[:4000]},
    }

