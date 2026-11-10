"""tg_*stateful* 的 scenario 计划参数契约。"""

from __future__ import annotations

import argparse

import pytest

from atomic_ops.commands import run_trex
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.trex import (
    build_composite_stateful_payloads,
    build_trex_payload,
    validate_trex_payload,
)


def _args(**overrides) -> argparse.Namespace:
    base = {
        "user_id": "default",
        "template": "http-simple",
        "tunables": None,
        "scenario": None,
        "mult": 1,
        "duration": 30,
        "settle_ms": 1500,
        "payload_file": None,
        "payload_json": None,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def _nat() -> dict:
    return {
        "mode": "nat",
        "nat": {"type": "dnat", "vip": "82.0.0.2", "backend": "100.0.0.11"},
    }


def test_params_parse_scenario_object_for_apply() -> None:
    params = run_trex._params_from_args(
        _args(scenario='{"mode":"routed"}'), "tg_apply_stateful_template"
    )
    assert params["scenario"] == {"mode": "routed"}


def test_apply_payload_carries_scenario_separate_from_tunables() -> None:
    payload = build_trex_payload(
        "tg_apply_stateful_template",
        {"template": "http-simple", "tunables": {"nflows": 5}, "scenario": _nat()},
    )
    assert payload["scenario"] == _nat()
    assert payload["tunables"] == {"nflows": 5}


def test_switch_payload_carries_scenario() -> None:
    payload = build_trex_payload(
        "tg_switch_stateful_profile",
        {
            "template": "http-attack",
            "tunables": {},
            "scenario": _nat(),
            "mult": 1,
            "duration": 30,
            "settle_ms": 1500,
        },
    )
    assert payload["scenario"] == _nat()


def test_custom_l7_payload_carries_scenario() -> None:
    payload = build_trex_payload(
        "tg_start_custom_l7_stream",
        {"template": "http-attack", "tunables": {}, "scenario": _nat(), "mult": 1, "duration": 30},
    )
    assert payload["scenario"] == _nat()


@pytest.mark.parametrize("bad", [
    {"mode": "unknown"},
    {"mode": "nat"},
    {"mode": "routed", "nat": {"type": "dnat", "vip": "82.0.0.2", "backend": "100.0.0.11"}},
])
def test_invalid_scenario_rejected(bad) -> None:
    with pytest.raises(RunnerError) as exc:
        validate_trex_payload("tg_apply_stateful_template", {"template": "http-simple", "scenario": bad})
    assert exc.value.error_code == "RUNNER_VALIDATION_FAILED"


def test_composite_payload_forwards_scenario_to_apply() -> None:
    for op_id, params in (
        ("tg_start_custom_l7_stream", {"template": "http-attack", "tunables": {}, "scenario": _nat(), "mult": 1, "duration": 30}),
        ("tg_switch_stateful_profile", {"template": "http-simple", "tunables": {}, "scenario": _nat(), "mult": 1, "duration": 30, "settle_ms": 1500}),
    ):
        apply_payload, _start = build_composite_stateful_payloads(op_id, params)
        assert apply_payload["scenario"] == _nat()
