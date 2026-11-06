"""tg_verify_health 契约测试（2026-10-30）。

trex-api 的 `/api/v1/health/detail` 是 GET 裸端点（非 OperationEnvelope）：
HTTP 2xx 即请求成功，语义判定由 runner 本地做（require_ok=true 时 status 必须
为 ok）。本测试固化：

  - op 走 GET 表（TREX_OPS），不是 /api/v1/ops/{op_id} 调度
  - CLI：--allow-degraded → require_ok=false
  - validate：require_ok 必须是 bool
  - execute：ok 通过；degraded/down 在 require_ok=true 时失败（details 带快照）；
    require_ok=false 时只读取
"""

from __future__ import annotations

import argparse
import unittest
from unittest.mock import patch

from atomic_ops.commands import run_trex
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.trex import (
    TREX_OPS,
    build_trex_dry_run,
    build_trex_payload,
    execute_trex,
    validate_trex_payload,
)


def _args(**overrides) -> argparse.Namespace:
    base = {"allow_degraded": False, "payload_file": None, "payload_json": None}
    base.update(overrides)
    return argparse.Namespace(**base)


def _ok_snapshot() -> dict:
    return {
        "status": "ok",
        "astf": {"instances": [{"id": "te", "reachable": True}], "streams": {}},
        "stl": {"clients": 4, "probe": None},
    }


class RegistryTests(unittest.TestCase):
    def test_health_uses_get_endpoint(self) -> None:
        self.assertEqual(TREX_OPS["tg_verify_health"], ("GET", "/api/v1/health/detail"))


class ParamsTests(unittest.TestCase):
    def test_default_requires_ok(self) -> None:
        params = run_trex._params_from_args(_args(), "tg_verify_health")
        self.assertEqual(params, {"require_ok": True})

    def test_allow_degraded_sets_require_ok_false(self) -> None:
        params = run_trex._params_from_args(
            _args(allow_degraded=True), "tg_verify_health"
        )
        self.assertEqual(params, {"require_ok": False})

    def test_build_and_validate(self) -> None:
        payload = build_trex_payload("tg_verify_health", {"require_ok": False})
        self.assertEqual(payload["require_ok"], False)
        for bad in ("yes", 1, None):
            with self.assertRaises(RunnerError) as ctx:
                validate_trex_payload("tg_verify_health", {"require_ok": bad})
            self.assertEqual(ctx.exception.details["field"], "require_ok")


class DryRunTests(unittest.TestCase):
    def test_dry_run_shows_get_request(self) -> None:
        result = build_trex_dry_run(
            op_id="tg_verify_health",
            base_url="http://10.113.55.175:8001",
            payload={"require_ok": True},
            verify_tls=False,
            timeout=15.0,
        )
        self.assertEqual(result["status"], "dry_run")
        self.assertEqual(result["request"]["method"], "GET")
        self.assertTrue(result["request"]["url"].endswith("/api/v1/health/detail"))


class ExecuteTests(unittest.TestCase):
    def _run(self, snapshot: dict, payload=None):
        with patch(
            "atomic_ops.runner.trex.request_json",
            return_value=(200, snapshot, ""),
        ):
            return execute_trex(
                op_id="tg_verify_health",
                base_url="http://10.113.55.175:8001",
                payload=payload if payload is not None else {"require_ok": True},
                verify_tls=False,
                timeout=15.0,
            )

    def test_ok_snapshot_succeeds(self) -> None:
        result = self._run(_ok_snapshot())
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["response"]["status"], "ok")

    def test_degraded_fails_when_required(self) -> None:
        snapshot = _ok_snapshot()
        snapshot["status"] = "degraded"
        with self.assertRaises(RunnerError) as ctx:
            self._run(snapshot)
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")
        self.assertEqual(ctx.exception.details["health_status"], "degraded")
        self.assertEqual(ctx.exception.details["health"]["status"], "degraded")

    def test_down_fails_when_required(self) -> None:
        snapshot = _ok_snapshot()
        snapshot["status"] = "down"
        with self.assertRaises(RunnerError):
            self._run(snapshot)

    def test_allow_degraded_returns_snapshot(self) -> None:
        snapshot = _ok_snapshot()
        snapshot["status"] = "down"
        result = self._run(snapshot, payload={"require_ok": False})
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["response"]["status"], "down")


if __name__ == "__main__":
    unittest.main()
