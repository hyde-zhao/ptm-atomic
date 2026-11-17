import pytest

from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.local_policy import (
    _extract_device_error,
    build_local_policy_config_payload,
    build_local_policy_delete_payload,
    build_local_policy_dry_run,
    build_local_policy_priority_payload,
    build_local_policy_update_payload,
)


def test_config_payload_matches_captured_body():
    payload = build_local_policy_config_payload(
        policy_type="ipv4",
        name="V6策略",
        action=0,
        log_enable=False,
    )
    assert payload == {
        "val": {
            "enable": True,
            "name": "V6策略",
            "desc": "",
            "szone": "any",
            "sintf": ["any"],
            "saddr": [{"name": "any", "is_group": False}],
            "dzone": "any",
            "dintf": ["any"],
            "daddr": [{"name": "any", "is_group": False}],
            "service": [{"name": "any", "is_group": False}],
            "action": 0,
            "log_enable": False,
        }
    }


def test_config_payload_accepts_structured_fields():
    payload = build_local_policy_config_payload(
        policy_type="ipv6",
        name="LP-1",
        action=1,
        log_enable=True,
        szone="A1",
        sintf=["GE0_1"],
        saddr=[{"name": "OBJ-1", "is_group": False}],
        service=[{"name": "DNS", "is_group": False}],
    )
    val = payload["val"]
    assert val["szone"] == "A1"
    assert val["sintf"] == ["GE0_1"]
    assert val["saddr"] == [{"name": "OBJ-1", "is_group": False}]
    assert val["service"] == [{"name": "DNS", "is_group": False}]
    assert val["action"] == 1
    assert val["log_enable"] is True


def test_update_merges_overrides_and_preserves_other_fields():
    current = {
        "enable": True,
        "name": "LP-1",
        "desc": "keep",
        "szone": "A1",
        "sintf": ["GE0_1"],
        "saddr": [{"name": "OBJ-1", "is_group": False}],
        "dzone": "any",
        "dintf": ["any"],
        "daddr": [{"name": "any", "is_group": False}],
        "service": [{"name": "DNS", "is_group": False}],
        "action": 0,
        "log_enable": False,
        "hitcount": 7,
        "id": 1000,
    }
    payload = build_local_policy_update_payload(
        name="LP-1",
        current=current,
        overrides={"action": 1, "log_enable": True},
    )
    assert payload["id"] == "LP-1"
    val = payload["val"]
    assert val["action"] == 1
    assert val["log_enable"] is True
    assert val["szone"] == "A1"
    assert val["service"] == [{"name": "DNS", "is_group": False}]
    assert "hitcount" not in val
    assert "id" not in val


def test_priority_payload_first_and_before():
    assert build_local_policy_priority_payload(s_name="LP-1", mode="first") == {
        "val": {"s_name": "LP-1", "mode": "first"}
    }
    assert build_local_policy_priority_payload(
        s_name="LP-2", mode="before", d_name="LP-1"
    ) == {"val": {"s_name": "LP-2", "mode": "before", "d_name": "LP-1"}}


def test_priority_before_requires_target():
    with pytest.raises(RunnerError):
        build_local_policy_priority_payload(s_name="LP-2", mode="before")


def test_delete_payload_uses_name_as_id():
    assert build_local_policy_delete_payload(name="V6策略") == {"id": "V6策略"}


def test_extract_captured_duplicate_error():
    code, message = _extract_device_error(
        {"error": {"code": "eObjCreateExist", "message": "要创建的对象已经存在"}}
    )
    assert code == "eObjCreateExist"
    assert message == "要创建的对象已经存在"


def test_dry_run_ipv4_and_ipv6_paths():
    v4 = build_local_policy_dry_run(
        op_id="fw_verify_local_policy", base_url="https://10.113.55.43",
        policy_type="ipv4", name="LP-1", page=1, size=10,
    )
    v6 = build_local_policy_dry_run(
        op_id="fw_verify_local_policy", base_url="https://10.113.55.43",
        policy_type="ipv6", name="LP-1", page=1, size=10,
    )
    assert v4["request"]["url"].endswith("/api/v1/localpolicy/ip4policy")
    assert v6["request"]["url"].endswith("/api/v1/localpolicy/ip6policy")
    assert v4["request"]["params"] == {"page": 1, "size": 10, "name": "LP-1"}


def test_invalid_policy_type_rejected():
    with pytest.raises(RunnerError):
        build_local_policy_config_payload(policy_type="ipx", name="LP-1")
