"""New ASTF virtual-interface / gateway-resolution ops (2026-11-02)."""

from __future__ import annotations

import pytest

from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.trex import (
    TREX_OPS,
    build_trex_payload,
    validate_trex_payload,
)


def test_ops_registered() -> None:
    for op_id in (
        "tg_config_stateful_virtual_interfaces",
        "tg_delete_stateful_virtual_interfaces",
        "tg_verify_stateful_virtual_interfaces",
        "tg_resolve_stateful_gateway",
    ):
        assert op_id in TREX_OPS


def test_build_config_virtual_payload() -> None:
    payload = build_trex_payload(
        "tg_config_stateful_virtual_interfaces",
        {
            "user_id": "default",
            "interfaces": [
                {"port": "TE2_3", "mac": "02:00:00:00:83:21", "ip": "83.0.0.21", "gateway": "83.0.0.1"},
            ],
        },
    )
    assert payload["user_id"] == "default"
    assert payload["interfaces"][0]["mac"] == "02:00:00:00:83:21"


def test_validate_config_virtual_requires_ip_or_ipv6() -> None:
    with pytest.raises(RunnerError) as exc:
        validate_trex_payload(
            "tg_config_stateful_virtual_interfaces",
            {"interfaces": [{"port": "TE2_3", "mac": "02:00:00:00:83:21"}]},
        )
    assert exc.value.error_code == "RUNNER_VALIDATION_FAILED"


def test_build_delete_virtual_payload() -> None:
    payload = build_trex_payload(
        "tg_delete_stateful_virtual_interfaces",
        {"interfaces": [{"port": "TE2_3", "mac": "02:00:00:00:83:21"}]},
    )
    assert payload["user_id"] == "default"
    assert payload["interfaces"][0]["mac"] == "02:00:00:00:83:21"


def test_validate_resolve_target_requires_gateway() -> None:
    with pytest.raises(RunnerError) as exc:
        validate_trex_payload(
            "tg_resolve_stateful_gateway",
            {"targets": [{"family": "ipv4", "port": "TE2_3", "src_ip": "83.0.0.21"}]},
        )
    assert exc.value.error_code == "RUNNER_VALIDATION_FAILED"


def test_build_resolve_payload() -> None:
    payload = build_trex_payload(
        "tg_resolve_stateful_gateway",
        {
            "targets": [
                {
                    "family": "ipv4",
                    "port": "TE2_3",
                    "src_ip": "83.0.0.21",
                    "gateway": "83.0.0.1",
                }
            ]
        },
    )
    assert payload["user_id"] == "default"
    assert payload["targets"][0]["gateway"] == "83.0.0.1"
