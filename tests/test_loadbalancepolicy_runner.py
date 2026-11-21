"""Loadbalancepolicy runner 单测（2026-11-16，录制契约实现）。"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from atomic_ops.runner import loadbalancepolicy as lb
from atomic_ops.runner.errors import RunnerError


def _iface(name: str, *, weight: int = 1, priority: int = 1) -> dict:
    return {"name": name, "bandwidth": 100, "weight": weight, "priority": priority, "threshold": 90}


def test_build_payload_mode_mapping_and_interfaces() -> None:
    payload = lb.build_loadbalancepolicy_payload(
        name="lb1",
        mode="band",
        interfaces=[_iface("GE1_1", priority=1), _iface("GE1_2", priority=2)],
    )
    val = payload["val"]
    assert val["mode"] == 1  # band
    assert val["enable"] is True
    assert [i["name"] for i in val["interfaces"]] == ["GE1_1", "GE1_2"]
    assert val["interfaces"][1]["priority"] == 2

    weight_payload = lb.build_loadbalancepolicy_payload(
        name="lb2", mode="weight", interfaces=[_iface("GE1_3")]
    )
    assert weight_payload["val"]["mode"] == 2

    # 2026-11-16 用户口径：mode=4 为**主备模式**（mode=2 是权重模式）
    backup_payload = lb.build_loadbalancepolicy_payload(
        name="lb3", mode="backup", interfaces=[_iface("GE1_3"), _iface("GE1_4", priority=2)]
    )
    assert backup_payload["val"]["mode"] == 4


def test_build_payload_requires_interfaces_and_valid_mode() -> None:
    with pytest.raises(RunnerError) as ei:
        lb.build_loadbalancepolicy_payload(name="x", interfaces=[])
    assert ei.value.error_code == "RUNNER_VALIDATION_FAILED"

    with pytest.raises(RunnerError):
        lb.build_loadbalancepolicy_payload(
            name="x", mode="roundrobin", interfaces=[_iface("GE1_1")]
        )


def test_validate_payload_rejects_duplicate_interfaces() -> None:
    with pytest.raises(RunnerError) as ei:
        lb.validate_loadbalancepolicy_payload(
            {"val": {"name": "x", "interfaces": [{"name": "GE1_1"}, {"name": "GE1_1"}]}}
        )
    assert ei.value.error_code == "RUNNER_VALIDATION_FAILED"


def test_dry_run_urls_for_get_and_delete(tmp_path: Path) -> None:
    session_file = tmp_path / "s.json"
    session_file.write_text("{}", encoding="utf-8")
    base = dict(
        base_url="https://10.0.0.1",
        session_file=session_file,
        auth_header="Authorization",
        verify_tls=False,
        timeout=10.0,
    )
    verify = lb.build_loadbalancepolicy_dry_run(
        op_id="fw_verify_loadbalancepolicy", payload=None, page=1, size=40, **base
    )
    assert "/api/v1/loadbalancepolicy?page=1&size=40" in verify["request"]["url"]
    assert verify["request"]["method"] == "GET"

    delete = lb.build_loadbalancepolicy_dry_run(
        op_id="fw_delete_loadbalancepolicy", payload={"id": "3"}, page=1, size=40, **base
    )
    assert "id=3" in delete["request"]["url"]
    assert delete["request"]["payload"] is None


def test_consistency_gate_pass_and_mismatch(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(lb, "read_session_file", lambda *a, **k: {"session_value": "s"})

    def fake_ok(method, url, **kwargs):
        return 200, {
            "vals": [
                {
                    "id": 1,
                    "forwarding_paths": [
                        {"outgoing_interface": "GE1_1"},
                        {"outgoing_interface": "GE1_2"},
                    ],
                }
            ]
        }, ""

    monkeypatch.setattr(lb, "request_json", fake_ok)
    common = dict(
        base_url="https://10.0.0.1",
        session_file=tmp_path / "s.json",
        auth_header="Authorization",
        verify_tls=False,
        timeout=10.0,
        policy_route_id=1,
        policy_route_type="ipv4",
    )
    gate = lb.check_policy_route_interface_consistency(
        loadbalance_interfaces=["GE1_1", "GE1_2"], **common
    )
    assert gate["checked"] is True
    assert gate["interfaces"] == ["GE1_1", "GE1_2"]

    with pytest.raises(RunnerError) as ei:
        lb.check_policy_route_interface_consistency(
            loadbalance_interfaces=["GE1_1", "GE1_3"], **common
        )
    assert ei.value.error_code == "RUNNER_VALIDATION_FAILED"
    assert "完全相同" in str(ei.value.details.get("hint"))


def test_consistency_gate_unverifiable_when_only_next_hop(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(lb, "read_session_file", lambda *a, **k: {"session_value": "s"})
    monkeypatch.setattr(
        lb,
        "request_json",
        lambda *a, **k: (
            200,
            {"vals": [{"id": 2, "forwarding_paths": [{"next_hop_ip": "60.0.0.2"}]}]},
            "",
        ),
    )
    gate = lb.check_policy_route_interface_consistency(
        base_url="https://10.0.0.1",
        session_file=tmp_path / "s.json",
        auth_header="Authorization",
        verify_tls=False,
        timeout=10.0,
        policy_route_id=2,
        policy_route_type="ipv4",
        loadbalance_interfaces=["GE1_1"],
    )
    assert gate["checked"] is False
    assert "无法完整校验" in gate["warning"]


def test_execute_success_and_rejection(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(lb, "read_session_file", lambda *a, **k: {"session_value": "s"})
    payload = lb.build_loadbalancepolicy_payload(
        name="lb1", interfaces=[_iface("GE1_1"), _iface("GE1_2")]
    )
    monkeypatch.setattr(lb, "request_json", lambda *a, **k: (200, {"msg": "success"}, ""))
    result = lb.execute_loadbalancepolicy(
        op_id="fw_config_loadbalancepolicy",
        base_url="https://10.0.0.1",
        session_file=tmp_path / "s.json",
        auth_header="Authorization",
        payload=payload,
        page=1,
        size=40,
        verify_tls=False,
        timeout=10.0,
    )
    assert result["status"] == "success"
    assert result["loadbalancepolicy_name"] == "lb1"

    monkeypatch.setattr(
        lb, "request_json", lambda *a, **k: (400, {"errCode": "eObjCreateExist", "errMsg": "存在"}, "")
    )
    with pytest.raises(RunnerError) as ei:
        lb.execute_loadbalancepolicy(
            op_id="fw_config_loadbalancepolicy",
            base_url="https://10.0.0.1",
            session_file=tmp_path / "s.json",
            auth_header="Authorization",
            payload=payload,
            page=1,
            size=40,
            verify_tls=False,
            timeout=10.0,
        )
    assert ei.value.error_code == "RUNNER_CONFIG_REJECTED"


def test_delete_by_name_resolves_id(monkeypatch, tmp_path: Path) -> None:
    """设备创建响应不返回 id：delete --name 先查询列表解析 id 再删除。"""
    monkeypatch.setattr(lb, "read_session_file", lambda *a, **k: {"session_value": "s"})
    calls: list[tuple[str, str]] = []

    def fake(method, url, **kwargs):
        calls.append((method, url))
        if method == "GET":
            return 200, {"vals": [{"id": 7, "name": "lb1"}]}, ""
        return 200, {"msg": "success"}, ""

    monkeypatch.setattr(lb, "request_json", fake)
    result = lb.execute_loadbalancepolicy(
        op_id="fw_delete_loadbalancepolicy",
        base_url="https://10.0.0.1",
        session_file=tmp_path / "s.json",
        auth_header="Authorization",
        payload={"name": "lb1"},
        page=1,
        size=40,
        verify_tls=False,
        timeout=10.0,
    )
    assert result["status"] == "success"
    delete_urls = [u for m, u in calls if m == "DELETE"]
    assert delete_urls and "id=7" in delete_urls[0]


def test_update_by_name_resolves_id(monkeypatch, tmp_path: Path) -> None:
    """update 仅给 name 时同样先查询解析 id（回切触发需要 disable→enable 两次 update）。"""
    monkeypatch.setattr(lb, "read_session_file", lambda *a, **k: {"session_value": "s"})
    calls: list[tuple[str, str, dict | None]] = []

    def fake(method, url, **kwargs):
        calls.append((method, url, kwargs.get("json_payload")))
        if method == "GET":
            return 200, {"vals": [{"id": 9, "name": "lb1"}]}, ""
        return 200, {"msg": "success"}, ""

    monkeypatch.setattr(lb, "request_json", fake)
    payload = lb.build_loadbalancepolicy_payload(
        name="lb1", mode="backup", interfaces=[_iface("GE1_1"), _iface("GE1_2")]
    )
    assert "id" not in payload
    result = lb.execute_loadbalancepolicy(
        op_id="fw_update_loadbalancepolicy",
        base_url="https://10.0.0.1",
        session_file=tmp_path / "s.json",
        auth_header="Authorization",
        payload=payload,
        page=1,
        size=40,
        verify_tls=False,
        timeout=10.0,
    )
    assert result["status"] == "success"
    puts = [c for c in calls if c[0] == "PUT"]
    assert puts and str(puts[0][2]["id"]) == "9"
    assert str(puts[0][2]["val"]["id"]) == "9"
    assert puts[0][2]["val"]["name"] == "lb1"


def test_load_payload_from_structured_args() -> None:
    args = SimpleNamespace(
        payload_json=None,
        payload_file=None,
        interfaces_json=json.dumps([_iface("GE1_1"), _iface("GE1_2")]),
        name="lb1",
        enable=True,
        mode="weight",
        overload_protection=False,
        session_hold=False,
        link_detection_parameter=1,
        link_detection_interval=1,
        link_detection_pkt=1,
    )
    payload = lb.load_payload(args)
    assert payload["val"]["name"] == "lb1"
    assert len(payload["val"]["interfaces"]) == 2
