"""接口联动组原子操作回归测试（离线：构造 + 校验 + dry-run + mock 设备响应）。

契约来源：2026-11-13 web-capture 会话 ``fwcg`` 在 10.113.55.33 上的真实 Web 操作。
覆盖：
- create/update/delete 载荷构造（数值 id、2-8 接口、名称/描述长度）；
- 扁平列表记录（{"id","name","desc","all_intfs"}）快照重放；
- GET 列表的客户端 name/id 过滤；
- CLI ``run collab-group *`` dry-run 路径。
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from atomic_ops.cli import main as cli_main
from atomic_ops.runner.collab_group import (
    build_collaboration_group_dry_run,
    build_collaboration_group_filters,
    build_collaboration_group_payload,
    build_collaboration_group_update_payload,
    execute_collaboration_group,
    validate_collaboration_group_payload,
)
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.session import write_session_file

BASE_URL = "https://192.0.2.1"


def _make_session(temp_dir: str) -> Path:
    session_file = Path(temp_dir) / "session.json"
    write_session_file(
        session_file,
        base_url=BASE_URL,
        username="admin",
        session_value="abc123",
        source_op_id="fw_login_web_management",
    )
    return session_file


class _CliHarness(unittest.TestCase):
    def _cli(self, argv: list[str]) -> tuple[int, dict | None, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", BASE_URL, *argv])
        raw = stdout.getvalue().strip() or stderr.getvalue().strip()
        payload = json.loads(raw.splitlines()[-1]) if raw else None
        return exit_code, payload, stderr.getvalue()


class CollaborationGroupPayloadTests(unittest.TestCase):
    def test_create_payload_uses_val_envelope(self) -> None:
        payload = build_collaboration_group_payload(
            name="cg-te1",
            desc="web-capture test",
            intfs=["GE0_1", "GE0_2"],
        )
        self.assertEqual(
            payload,
            {
                "val": {
                    "name": "cg-te1",
                    "desc": "web-capture test",
                    "all_intfs": ["GE0_1", "GE0_2"],
                }
            },
        )

    def test_update_payload_carries_numeric_id(self) -> None:
        payload = build_collaboration_group_update_payload(
            entry_id="1",
            name="cg-te1",
            desc="updated",
            intfs=["GE0_1", "GE0_2", "GE0_3"],
        )
        self.assertEqual(payload["id"], 1)
        self.assertEqual(payload["val"]["desc"], "updated")
        self.assertEqual(len(payload["val"]["all_intfs"]), 3)

    def test_interface_count_is_bounded(self) -> None:
        with self.assertRaises(RunnerError):
            build_collaboration_group_payload(name="cg", intfs=["GE0_1"])
        with self.assertRaises(RunnerError):
            build_collaboration_group_payload(
                name="cg", intfs=[f"GE0_{i}" for i in range(1, 10)]
            )

    def test_duplicate_interfaces_rejected(self) -> None:
        with self.assertRaises(RunnerError):
            build_collaboration_group_payload(name="cg", intfs=["GE0_1", "GE0_1"])

    def test_name_and_desc_lengths_are_bounded(self) -> None:
        with self.assertRaises(RunnerError):
            build_collaboration_group_payload(name="x" * 32, intfs=["GE0_1", "GE0_2"])
        with self.assertRaises(RunnerError):
            build_collaboration_group_payload(
                name="cg", desc="d" * 128, intfs=["GE0_1", "GE0_2"]
            )


class CollaborationGroupValidationTests(unittest.TestCase):
    def test_flat_record_replays_as_update_payload(self) -> None:
        payload = validate_collaboration_group_payload(
            {"id": 1, "name": "cg-te1", "desc": "x", "all_intfs": ["GE0_1", "GE0_2"]},
            op_id="fw_update_collaboration_group",
        )
        self.assertEqual(payload["id"], 1)
        self.assertEqual(payload["val"]["name"], "cg-te1")

    def test_create_rejects_top_level_id(self) -> None:
        with self.assertRaises(RunnerError):
            validate_collaboration_group_payload(
                {"id": 1, "val": {"name": "cg", "desc": "", "all_intfs": ["GE0_1", "GE0_2"]}},
                op_id="fw_config_collaboration_group",
            )

    def test_update_requires_numeric_id(self) -> None:
        with self.assertRaises(RunnerError):
            validate_collaboration_group_payload(
                {"id": "abc", "val": {"name": "cg", "desc": "", "all_intfs": ["GE0_1", "GE0_2"]}},
                op_id="fw_update_collaboration_group",
            )

    def test_unknown_val_field_rejected(self) -> None:
        with self.assertRaises(RunnerError):
            validate_collaboration_group_payload(
                {"val": {"name": "cg", "desc": "", "all_intfs": ["GE0_1", "GE0_2"], "bogus": 1}},
                op_id="fw_config_collaboration_group",
            )

    def test_delete_accepts_flat_id(self) -> None:
        payload = validate_collaboration_group_payload(
            {"id": 7}, op_id="fw_delete_collaboration_group"
        )
        self.assertEqual(payload, {"id": 7})

    def test_filters(self) -> None:
        self.assertEqual(
            build_collaboration_group_filters(name="cg-te1", entry_id="1"),
            {"name": "cg-te1", "id": "1"},
        )
        with self.assertRaises(RunnerError):
            build_collaboration_group_filters(entry_id="nope")


class CollaborationGroupDryRunTests(unittest.TestCase):
    def test_delete_dry_run_uses_query_id_and_no_body(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = build_collaboration_group_dry_run(
                op_id="fw_delete_collaboration_group",
                base_url=BASE_URL,
                session_file=_make_session(temp_dir),
                auth_header="Authorization",
                payload={"id": 1},
                filters=None,
                verify_tls=True,
                timeout=10.0,
            )
        self.assertEqual(result["request"]["method"], "DELETE")
        self.assertTrue(result["request"]["url"].endswith("/api/v1/collaboration_group?id=1"))
        self.assertIsNone(result["request"]["payload"])

    def test_update_dry_run_carries_body(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            payload = build_collaboration_group_update_payload(
                entry_id=1, name="cg", intfs=["GE0_1", "GE0_2"]
            )
            result = build_collaboration_group_dry_run(
                op_id="fw_update_collaboration_group",
                base_url=BASE_URL,
                session_file=_make_session(temp_dir),
                auth_header="Authorization",
                payload=payload,
                filters=None,
                verify_tls=True,
                timeout=10.0,
            )
        self.assertEqual(result["request"]["method"], "PUT")
        self.assertEqual(result["request"]["payload"]["id"], 1)


class CollaborationGroupVerifyTests(unittest.TestCase):
    def test_verify_filters_entries_client_side(self) -> None:
        response = {
            "vals": [
                {"id": 1, "name": "cg-te1", "desc": "", "all_intfs": ["GE0_1", "GE0_2"]},
                {"id": 2, "name": "cg-te2", "desc": "", "all_intfs": ["GE0_3", "GE0_4"]},
            ]
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = _make_session(temp_dir)
            with patch(
                "atomic_ops.runner.collab_group.request_json",
                return_value=(200, response, ""),
            ):
                result = execute_collaboration_group(
                    op_id="fw_verify_collaboration_group",
                    base_url=BASE_URL,
                    session_file=session_file,
                    auth_header="Authorization",
                    payload=None,
                    filters={"name": "cg-te1"},
                    verify_tls=True,
                    timeout=10.0,
                )
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["vals"][0]["id"], 1)
        self.assertTrue(result["filtered"])
        # op_mapper 的 id_source=query 解析依赖 data.response.vals
        self.assertEqual(result["response"]["vals"][0]["name"], "cg-te1")


class CollaborationGroupCliTests(_CliHarness):
    def test_cli_config_dry_run(self) -> None:
        exit_code, payload, stderr = self._cli(
            ["collab-group", "config", "--name", "cg-te1", "--intf", "GE0_1", "--intf", "GE0_2"]
        )
        self.assertEqual(exit_code, 0, stderr)
        self.assertEqual(payload["status"], "dry_run")
        self.assertEqual(payload["data"]["request"]["method"], "POST")

    def test_cli_delete_dry_run(self) -> None:
        exit_code, payload, stderr = self._cli(["collab-group", "delete", "--id", "1"])
        self.assertEqual(exit_code, 0, stderr)
        self.assertTrue(payload["data"]["request"]["url"].endswith("?id=1"))

    def test_cli_verify_dry_run_applies_filter(self) -> None:
        exit_code, payload, stderr = self._cli(
            ["collab-group", "verify", "--name", "cg-te1"]
        )
        self.assertEqual(exit_code, 0, stderr)
        self.assertEqual(payload["data"]["request"]["filters"], {"name": "cg-te1"})

    def test_cli_config_requires_two_interfaces(self) -> None:
        exit_code, payload, _stderr = self._cli(
            ["collab-group", "config", "--name", "cg-te1", "--intf", "GE0_1"]
        )
        self.assertNotEqual(exit_code, 0)
        self.assertEqual(payload["error_code"], "RUNNER_VALIDATION_FAILED")


if __name__ == "__main__":
    unittest.main()
