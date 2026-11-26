"""聚合口成员流量分担判定（DUT 物理口统计口径）。

为什么不用 TG 抓包：trex-api 的抓包缓冲在真机上取不到包（count 流 rx_flow 恒 0、
独立 rx 抓包 packet_count 恒 0），只能回退端口统计；而「哪个成员口扛了多少」本来
就有更权威的来源 —— DUT 物理口自身的 rx/tx 计数。

``GET /api/v1/intf?intfStats=true`` 中每个物理口条目带 ``stat.rx_packets`` /
``stat.tx_packets``，成员口计数彼此独立；打流前后各取一次快照做差，即得该成员
本轮承载的包数与其占聚合口的份额。

实测基准（2026-11-24，bond1 = GE5_3 + GE5_4，5000 包，lb=1）：
DUT1 出口 GE5_3 +2500 / GE5_4 +2500，bond1 条目自身只报总量 +5000。
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.interface import execute_interface
from atomic_ops.runner.ngfw_login import normalize_base_url

OP_ID = "fw_verify_bond_traffic_split"
_SPLIT_DIRECTIONS = {"both", "rx", "tx"}


def _validate(direction: str, sample_seconds: float, min_member_share: float) -> None:
    if direction not in _SPLIT_DIRECTIONS:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "direction must be one of both/rx/tx.",
            {"field": "direction", "value": direction},
        )
    if sample_seconds < 0 or sample_seconds > 300:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "sample_seconds must be within 0..300.",
            {"field": "sample_seconds", "value": sample_seconds},
        )
    if min_member_share < 0 or min_member_share > 100:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "min_member_share must be a percentage within 0..100.",
            {"field": "min_member_share", "value": min_member_share},
        )


def _weight(rx: int, tx: int, direction: str) -> int:
    if direction == "rx":
        return rx
    if direction == "tx":
        return tx
    return rx + tx


def _bond_member_counters(
    vals: Any, bond_name: str
) -> tuple[list[str], dict[str, tuple[int, int]]]:
    """从 GET /api/v1/intf 的 vals 解析聚合口成员及其物理口计数。"""
    by_name: dict[str, dict[str, Any]] = {}
    bond: dict[str, Any] | None = None
    for item in vals or []:
        if not isinstance(item, dict):
            continue
        val = item.get("val") if isinstance(item.get("val"), dict) else item
        name = val.get("name") or item.get("id")
        if not name:
            continue
        by_name[str(name)] = val
        if val.get("type") == 10 and str(name) == bond_name:
            bond = val
    if bond is None:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            f"Bond {bond_name} was not found on the device.",
            {"bond_name": bond_name, "interface_count": len(by_name)},
            suggestion="Run 'ptm-atomic run interface verify' to list the interfaces.",
        )
    members = [
        str(member["name"])
        for member in ((bond.get("bond") or {}).get("bonded_interfaces") or [])
        if isinstance(member, dict) and member.get("name")
    ]
    if not members:
        raise RunnerError(
            "STATE_MISMATCH",
            f"Bond {bond_name} has no member interfaces.",
            {"bond_name": bond_name},
        )
    counters: dict[str, tuple[int, int]] = {}
    for name in members:
        stat = by_name.get(name, {}).get("stat")
        if not isinstance(stat, dict):
            raise RunnerError(
                "RUNNER_RESPONSE_INVALID",
                f"Member {name} has no stat block in the device response.",
                {"bond_name": bond_name, "member": name},
                suggestion=(
                    "GET /api/v1/intf must be called with intfStats=true; report this "
                    "if the counter block is still absent."
                ),
            )
        counters[name] = (
            int(stat.get("rx_packets") or 0),
            int(stat.get("tx_packets") or 0),
        )
    return members, counters


def build_dry_run(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    bond_name: str,
    members: list[str] | None,
    direction: str,
    sample_seconds: float,
    min_member_share: float,
    verify_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    if not (bond_name or "").strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "bond_name must not be empty.",
            {"field": "bond_name", "op_id": op_id},
        )
    _validate(direction, sample_seconds, min_member_share)
    return {
        "op_id": op_id,
        "status": "dry_run",
        "execute_required": True,
        "request": {
            "method": "GET",
            "url": f"{normalize_base_url(base_url)}/api/v1/intf",
            "auth": {"name": auth_header, "value": "<session-ref>"},
            "content_type": "application/json",
            "payload": None,
            "query": {"intfStats": "true"},
        },
        "read_plan": {
            "sample_rounds": 2 if sample_seconds > 0 else 1,
            "note": (
                "Read every interface's stat block, resolve the bond's bonded_interfaces, "
                "then diff each member's rx_packets/tx_packets between the two snapshots "
                f"({sample_seconds}s apart) and report its share of the bond total."
            ),
        },
        "bond_name": bond_name,
        "members": members or "<auto: bond.bonded_interfaces>",
        "direction": direction,
        "sample_seconds": sample_seconds,
        "min_member_share": min_member_share,
        "session_file": str(session_file),
        "verify_tls": verify_tls,
        "timeout": timeout,
    }


def execute(
    *,
    op_id: str,
    base_url: str,
    session_file: Path,
    auth_header: str,
    bond_name: str,
    members: list[str] | None = None,
    direction: str = "both",
    sample_seconds: float = 0.0,
    min_member_share: float = 0.0,
    verify_tls: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """读成员物理口计数并计算流量分担；给 min_member_share 时做真实断言。"""
    if not (bond_name or "").strip():
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED",
            "bond_name must not be empty.",
            {"field": "bond_name", "op_id": op_id},
        )
    _validate(direction, sample_seconds, min_member_share)

    def _snapshot() -> tuple[list[str], dict[str, tuple[int, int]]]:
        # 底层用状态查询 op 取 stat 块（intfStats=true 的既有实现），
        # 本 op 只负责分口聚合计与份额判定。
        result = execute_interface(
            op_id="fw_verify_interface_status",
            base_url=base_url,
            session_file=session_file,
            auth_header=auth_header,
            payload=None,
            query={"intfStats": "true"},
            verify_tls=verify_tls,
            timeout=timeout,
        )
        response = result.get("response")
        vals = response.get("vals") if isinstance(response, dict) else None
        if not isinstance(vals, list):
            raise RunnerError(
                "RUNNER_RESPONSE_INVALID",
                "Bond traffic split lookup failed: device response has no vals list.",
                {"op_id": op_id},
            )
        return _bond_member_counters(vals, bond_name)

    names, before = _snapshot()
    if members:
        unknown = [name for name in members if name not in before]
        if unknown:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED",
                "Requested member is not part of the bond.",
                {
                    "bond_name": bond_name,
                    "unknown_members": unknown,
                    "bond_members": names,
                },
            )
        names = list(dict.fromkeys(members))

    if sample_seconds > 0:
        time.sleep(sample_seconds)
        _, after = _snapshot()
    else:
        after = dict(before)

    rows: list[dict[str, Any]] = []
    total = 0
    for name in names:
        rx_b, tx_b = before[name]
        rx_a, tx_a = after[name]
        delta = (max(rx_a - rx_b, 0), max(tx_a - tx_b, 0))
        weight = _weight(delta[0], delta[1], direction)
        total += weight
        rows.append(
            {
                "name": name,
                "rx_packets": rx_a,
                "tx_packets": tx_a,
                "rx_delta": delta[0],
                "tx_delta": delta[1],
                "weight": weight,
                "share": 0.0,
            }
        )
    for row in rows:
        row["share"] = round(row["weight"] * 100.0 / total, 2) if total > 0 else 0.0

    data: dict[str, Any] = {
        "op_id": op_id,
        "status": "success",
        "bond_name": bond_name,
        "direction": direction,
        "sample_seconds": sample_seconds,
        "min_member_share": min_member_share,
        "members": rows,
        "total_weight": total,
        "passed": True,
    }

    if min_member_share > 0:
        if total <= 0:
            raise RunnerError(
                "STATE_MISMATCH",
                "No traffic was observed on any bond member during the sampling window.",
                {
                    **data,
                    "reason": "no_traffic",
                    "suggestion": (
                        "Start the traffic stream before sampling (continuous mode), or "
                        "increase --sample-seconds to cover the burst."
                    ),
                },
            )
        thin = [row for row in rows if row["share"] < min_member_share]
        if thin:
            raise RunnerError(
                "STATE_MISMATCH",
                "A bond member carried less traffic than the minimum share.",
                {
                    **data,
                    "passed": False,
                    "reason": "member_share_below_threshold",
                    "offending_members": [
                        {"name": row["name"], "share": row["share"]} for row in thin
                    ],
                },
            )
    return data
