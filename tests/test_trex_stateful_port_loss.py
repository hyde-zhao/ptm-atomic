"""tg_verify_stateful_metrics 端口级丢包（port_max_loss）契约测试。

2026-10-30：trex-api 修复 `metrics.ports` 恒 0（端口统计键是整数 0/1，解析器
此前用字符串键），并新增端口级双向对账判定。本测试固化 ptm-atomic 侧：

  - build：port_max_loss 透传（缺省不下发，保持旧行为）
  - validate：0~100 数值门（bool/越界拒绝）
  - CLI：--port-max-loss 解析
  - 防静默空过：请求了阈值但响应没有 port_loss 判定面（旧服务端静默忽略未知
    字段）→ RUNNER_RESPONSE_INVALID，不假绿
"""

from __future__ import annotations

import argparse
import unittest
from unittest.mock import patch

from atomic_ops.commands import run_trex
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.trex import (
    build_trex_dry_run,
    build_trex_payload,
    execute_trex,
    validate_trex_payload,
)


def _args(**overrides) -> argparse.Namespace:
    base = {
        "user_id": "default",
        "max_loss": None,
        "port_max_loss": None,
        "payload_file": None,
        "payload_json": None,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


class BuildPayloadTests(unittest.TestCase):
    def test_port_max_loss_forwarded(self) -> None:
        payload = build_trex_payload(
            "tg_verify_stateful_metrics",
            run_trex._params_from_args(
                _args(port_max_loss=0.5), "tg_verify_stateful_metrics"
            ),
        )
        self.assertEqual(payload["port_max_loss"], 0.5)

    def test_omitted_keeps_legacy_payload(self) -> None:
        payload = build_trex_payload(
            "tg_verify_stateful_metrics",
            run_trex._params_from_args(_args(), "tg_verify_stateful_metrics"),
        )
        self.assertEqual(payload, {})

    def test_both_thresholds_forwarded(self) -> None:
        payload = build_trex_payload(
            "tg_verify_stateful_metrics",
            run_trex._params_from_args(
                _args(max_loss=0.01, port_max_loss=0), "tg_verify_stateful_metrics"
            ),
        )
        self.assertEqual(payload["max_loss"], 0.01)
        self.assertEqual(payload["port_max_loss"], 0.0)


class ValidateTests(unittest.TestCase):
    def test_accepts_range(self) -> None:
        for value in (0, 1, 0.5, 100):
            payload = validate_trex_payload(
                "tg_verify_stateful_metrics", {"port_max_loss": value}
            )
            self.assertEqual(payload["port_max_loss"], float(value))

    def test_rejects_out_of_range_and_bool(self) -> None:
        for bad in (-0.1, 100.1, 150, True, False, "1"):
            with self.assertRaises(RunnerError) as ctx:
                validate_trex_payload(
                    "tg_verify_stateful_metrics", {"port_max_loss": bad}
                )
            self.assertEqual(ctx.exception.details["field"], "port_max_loss")

    def test_max_loss_left_untouched(self) -> None:
        """max_loss 维持原样透传：本次只为 port_max_loss 加本地数值门。"""
        payload = validate_trex_payload(
            "tg_verify_stateful_metrics", {"max_loss": 150}
        )
        self.assertEqual(payload["max_loss"], 150)


class DryRunTests(unittest.TestCase):
    def test_dry_run_shows_port_max_loss(self) -> None:
        result = build_trex_dry_run(
            op_id="tg_verify_stateful_metrics",
            base_url="http://10.113.55.175:8001",
            payload={"user_id": "default", "port_max_loss": 0.5},
            verify_tls=False,
            timeout=5.0,
        )
        self.assertEqual(result["status"], "dry_run")
        self.assertEqual(
            result["request"]["payload"],
            {"user_id": "default", "port_max_loss": 0.5},
        )


class EchoGuardTests(unittest.TestCase):
    SUCCESS_WITH_PORT_LOSS = (
        200,
        {
            "status": "success",
            "data": {
                "user_id": "default",
                "port_loss": {"loss_bytes": 0, "loss_ratio": 0.0},
                "port_max_loss": 0.5,
                "port_passed": True,
                "passed": True,
            },
        },
        "",
    )
    SUCCESS_WITHOUT_PORT_LOSS = (
        200,
        {
            "status": "success",
            # 旧版 trex-api：port_max_loss 被 pydantic 静默忽略
            "data": {"user_id": "default", "passed": True},
        },
        "",
    )

    def test_echo_present_passes(self) -> None:
        with patch(
            "atomic_ops.runner.trex.request_json",
            return_value=self.SUCCESS_WITH_PORT_LOSS,
        ):
            result = execute_trex(
                op_id="tg_verify_stateful_metrics",
                base_url="http://10.113.55.175:8001",
                payload={"port_max_loss": 0.5},
                verify_tls=False,
                timeout=5.0,
            )
        self.assertEqual(result["status"], "success")
        self.assertTrue(result["response"]["port_passed"])

    def test_missing_echo_raises_instead_of_false_green(self) -> None:
        with patch(
            "atomic_ops.runner.trex.request_json",
            return_value=self.SUCCESS_WITHOUT_PORT_LOSS,
        ):
            with self.assertRaises(RunnerError) as ctx:
                execute_trex(
                    op_id="tg_verify_stateful_metrics",
                    base_url="http://10.113.55.175:8001",
                    payload={"port_max_loss": 0.5},
                    verify_tls=False,
                    timeout=5.0,
                )
        self.assertEqual(ctx.exception.error_code, "RUNNER_RESPONSE_INVALID")
        self.assertIn("port_max_loss", ctx.exception.message)

    def test_no_threshold_skips_echo_check(self) -> None:
        """未请求阈值：旧服务端仍可只做诊断（不因缺 port_loss 报错）。"""
        with patch(
            "atomic_ops.runner.trex.request_json",
            return_value=self.SUCCESS_WITHOUT_PORT_LOSS,
        ):
            result = execute_trex(
                op_id="tg_verify_stateful_metrics",
                base_url="http://10.113.55.175:8001",
                payload={},
                verify_tls=False,
                timeout=5.0,
            )
        self.assertEqual(result["status"], "success")


if __name__ == "__main__":
    unittest.main()
