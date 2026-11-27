"""charon.log IKE 重传间隔解析（SSH 读取 /trace/log/charon.log）。

2026-11-17：仅在 debugconf 打开时设备才写该日志。日志行形如：

    Nov 17 14:26:25 16[CFG] <ike-dbg|57> initiating IKE_SA ike-dbg[57] to 198.18.2.1
    Nov 17 14:26:25 16[NET] <ike-dbg|57> sending packet: from 198.18.2.254[500] to 198.18.2.1[500]
    Nov 17 14:26:29 11[IKE] <ike-dbg|57> retransmit 1 of request with message ID 0        ← IKEv2
    Nov 17 14:26:51 17[IKE] <1|58> sending retransmit 1 of request message ID 0, seq 1    ← IKEv1
    Nov 17 14:27:13 14[IKE] <ike-dbg|57> giving up after 3 retransmits
    Nov 17 14:27:13 14[IKE] <ike-dbg|57> peer not responding, trying again (2/3)
    Nov 17 14:23:08 17[IKE] <1|55> establishing IKE_SA failed, peer (null) not responding

解析口径：
- 以 `<policy|sid>` 过滤；`initiating` / `trying again` 开启新一轮；
- 每轮内取初始 `sending packet` 与 retransmit 1/2/3 的时间，得到间隔；
- `giving up` / `establishing IKE_SA failed` 单独计数。
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.session import read_session_file
from atomic_ops.runner.ssh import (
    _default_port,
    _read_credential_env,
    _resolve_host,
    _run_shell_command,
)

CHARON_LOG_PATH = "/trace/log/charon.log"
LINE_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\d+\[(?P<subsys>[A-Z]+)\]\s+<(?P<name>[^|>]+)\|(?P<sid>\d+)>\s+(?P<msg>.*)$"
)
RETRANSMIT_RE = re.compile(r"(?:sending )?retransmit (\d+) of request")
GIVEUP_RE = re.compile(r"giving up after (\d+) retransmits")
RETRY_RE = re.compile(r"trying again \((\d+)/(\d+)\)")
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def _command(max_lines: int) -> str:
    return f'date "+%Y-%m-%d %H:%M:%S"; tail -n {int(max_lines)} {CHARON_LOG_PATH}'


def _parse_time(mon: str, day: str, clock: str, year: int) -> datetime | None:
    try:
        return datetime.strptime(f"{year}-{MONTHS[mon]:02d}-{int(day):02d} {clock}", "%Y-%m-%d %H:%M:%S")
    except (KeyError, ValueError):
        return None


def parse_charon_retransmit(
    raw: str,
    *,
    policy_name: str,
    since_seconds: int,
) -> dict[str, Any]:
    lines = raw.splitlines()
    # 第一行是设备 `date` 输出
    device_now: datetime | None = None
    start = 0
    if lines:
        try:
            device_now = datetime.strptime(lines[0].strip()[:19], "%Y-%m-%d %H:%M:%S")
            start = 1
        except ValueError:
            device_now = None
    year = device_now.year if device_now else datetime.now().year
    cutoff = (device_now - timedelta(seconds=int(since_seconds))) if device_now else None

    rounds: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    total_retransmits = 0
    giveups = 0
    attempts = 0
    failed = 0
    matched = 0

    for line in lines[start:]:
        m = LINE_RE.match(line.strip())
        if not m:
            continue
        if m.group("name") != policy_name:
            continue
        ts = _parse_time(m.group("mon"), m.group("day"), m.group("time"), year)
        if ts is None:
            continue
        if cutoff is not None and ts < cutoff:
            continue
        msg = m.group("msg")
        matched += 1
        if "initiating" in msg:
            cur = {"start": ts, "initial": None, "rets": [], "giveup": None}
            rounds.append(cur)
            continue
        retry = RETRY_RE.search(msg)
        if retry:
            # "trying again" 之后紧跟 "initiating"，由后者建轮，避免空轮污染首轮
            attempts += 1
            continue
        if cur is None:
            continue
        if msg.startswith("sending packet"):
            if cur["initial"] is None:
                cur["initial"] = ts
            continue
        r = RETRANSMIT_RE.search(msg)
        if r:
            cur["rets"].append(ts)
            total_retransmits += 1
            continue
        g = GIVEUP_RE.search(msg)
        if g:
            giveups += 1
            cur["giveup"] = ts
            continue
        if "establishing IKE_SA failed" in msg:
            failed = 1

    complete = [r for r in rounds if r["initial"] is not None and r["rets"]]
    # 优先取 3 次重传都齐全的轮（日志可能从轮中截断/或早期轮不完整）
    first = next((r for r in complete if len(r["rets"]) >= 3), complete[0] if complete else None)
    intervals: list[int] = []
    if first and first["initial"] is not None:
        prev = first["initial"]
        for ts in first["rets"]:
            intervals.append(int((ts - prev).total_seconds() * 1000))
            prev = ts

    def _get(i: int) -> int:
        return intervals[i] if i < len(intervals) else 0

    growth_ok = 0
    if len(intervals) >= 3 and intervals[1] > intervals[0] and intervals[2] > intervals[1]:
        growth_ok = 1
    max_interval = max(intervals) if intervals else 0
    giveup_gap = 0
    giveup_round = next((r for r in complete if r["giveup"] is not None), None)
    if giveup_round is not None:
        giveup_gap = int((giveup_round["giveup"] - giveup_round["rets"][-1]).total_seconds() * 1000)

    return {
        "op_id": "fw_verify_charon_retransmit",
        "policy_name": policy_name,
        "matched_lines": matched,
        "round_count": len(rounds),
        "retransmit_count": total_retransmits,
        "retry_count": attempts,
        "gave_up": 1 if giveups else 0,
        "giveup_count": giveups,
        "establish_failed": failed,
        "first_interval_ms": _get(0),
        "interval_1_ms": _get(0),
        "interval_2_ms": _get(1),
        "interval_3_ms": _get(2),
        "max_interval_ms": max_interval,
        "giveup_gap_ms": giveup_gap,
        "growth_ok": growth_ok,
        "intervals_csv": ",".join(str(x) for x in intervals),
    }


def build_charon_retransmit_dry_run(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    policy_name: str,
    max_lines: int,
    since_seconds: int,
    timeout: float,
) -> dict[str, Any]:
    read_session_file(session_file, expect_base_url=base_url)
    return {
        "op_id": "fw_verify_charon_retransmit",
        "status": "dry_run",
        "execute_required": True,
        "transport": transport,
        "request": {
            "command": _command(max_lines),
            "host": _resolve_host(explicit_host=host, base_url=base_url),
            "port": port if port is not None else _default_port(transport),
            "username": "root",
        },
        "policy_name": policy_name,
        "since_seconds": since_seconds,
        "session_file": str(session_file),
        "timeout": timeout,
    }


def execute_charon_retransmit(
    *,
    base_url: str,
    session_file: Path,
    transport: str,
    host: str | None,
    port: int | None,
    credential_env: str,
    policy_name: str,
    max_lines: int,
    since_seconds: int,
    timeout: float,
) -> dict[str, Any]:
    read_session_file(session_file, expect_base_url=base_url)
    target_host = _resolve_host(explicit_host=host, base_url=base_url)
    target_port = port if port is not None else _default_port(transport)
    credential = _read_credential_env(credential_env)
    result = _run_shell_command(
        transport=transport,
        host=target_host,
        port=target_port,
        username="root",
        credential=credential,
        command=_command(max_lines),
        timeout=timeout,
    )
    if result.exit_code not in (0, None) and not (result.stdout or "").strip():
        raise RunnerError(
            "RUNNER_SHELL_COMMAND_FAILED",
            "Failed to read charon.log over SSH.",
            {"host": target_host, "exit_code": result.exit_code, "stderr": result.stderr[:400]},
        )
    return parse_charon_retransmit(
        result.stdout,
        policy_name=policy_name,
        since_seconds=since_seconds,
    )
