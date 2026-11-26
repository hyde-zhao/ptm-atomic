# -*- coding: utf-8 -*-
"""fw_capture_vpp_drop 单测：计数器解析 + 增量判据 + 不命中处理。"""
import unittest
from pathlib import Path
from unittest import mock

from atomic_ops.runner import ssh
from atomic_ops.runner.errors import RunnerError

VPP_OUTPUT_TEMPLATE = """\
Count                     Node                              Reason
     1000          ip4-input                         no error
{mark}          acl-plugin-in-ip4-fa              input ACL session deny drops
        7          ip4-output                        no error
"""


def _payload(value: int) -> dict:
    text = VPP_OUTPUT_TEMPLATE.replace("{mark}", f"{value:>9}")
    return {"op_id": "fw_capture_vpp_drop", "status": "success", "output_raw": text}


class CaptureVppDropTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(ssh, "_username_preview", return_value="root")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.kwargs = dict(
            base_url="https://10.0.0.1",
            session_file=Path("session.json"),
            transport="ssh",
            host="10.0.0.1",
            port=None,
            username=None,
            credential_env="FW_SSH_PASSWORD",
            command=None,
            expect_substring="input ACL session deny drops",
            delta_gt=0,
            delta_window_ms=0,
            timeout=10.0,
        )

    def _dry_run_kwargs(self):
        kwargs = dict(self.kwargs)
        kwargs.pop('credential_env', None)
        return kwargs

    def test_parse_counter_line(self):
        value, line = ssh._parse_counter_value(VPP_OUTPUT_TEMPLATE.replace("{mark}", "       42"),
                                               "input ACL session deny drops")
        self.assertEqual(value, 42)
        self.assertIn("acl-plugin-in-ip4-fa", line)

    def test_parse_is_case_insensitive(self):
        out = VPP_OUTPUT_TEMPLATE.replace("{mark}", "       42")
        value, _ = ssh._parse_counter_value(out, "INPUT acl session DENY drops")
        self.assertEqual(value, 42)

    def test_parse_missing_counter_raises(self):
        out = VPP_OUTPUT_TEMPLATE.replace("{mark}", "       42")
        with self.assertRaises(RunnerError) as ctx:
            ssh._parse_counter_value(out, "ip4-fa session permit drops")
        self.assertEqual(ctx.exception.error_code, "STATE_MISMATCH")

    def test_delta_above_threshold_passes(self):
        with mock.patch.object(ssh, "_execute_shell_op", side_effect=[_payload(42), _payload(57)]):
            result = ssh.execute_capture_vpp_drop(**self.kwargs)
        self.assertEqual(result["data"]["sample_before"], 42)
        self.assertEqual(result["data"]["sample_after"], 57)
        self.assertEqual(result["data"]["delta"], 15)
        self.assertTrue(result["data"]["matched"])

    def test_zero_delta_fails(self):
        with mock.patch.object(ssh, "_execute_shell_op", side_effect=[_payload(42), _payload(42)]):
            with self.assertRaises(RunnerError) as ctx:
                ssh.execute_capture_vpp_drop(**self.kwargs)
        self.assertEqual(ctx.exception.error_code, "STATE_MISMATCH")
        self.assertIn("did not increase", ctx.exception.message)

    def test_delta_gt_threshold_is_strict(self):
        kwargs = dict(self.kwargs, delta_gt=5)
        with mock.patch.object(ssh, "_execute_shell_op", side_effect=[_payload(42), _payload(47)]):
            with self.assertRaises(RunnerError):
                ssh.execute_capture_vpp_drop(**kwargs)
        with mock.patch.object(ssh, "_execute_shell_op", side_effect=[_payload(42), _payload(48)]):
            result = ssh.execute_capture_vpp_drop(**kwargs)
        self.assertEqual(result["data"]["delta"], 6)

    def test_dry_run_contains_two_samples_and_command(self):
        plan = ssh.build_capture_vpp_drop_dry_run(**self._dry_run_kwargs())
        self.assertEqual(plan["samples"], 2)
        self.assertIn("show node counters", plan["request"]["command"])
        self.assertEqual(plan["expect_substring"], "input ACL session deny drops")

    def test_custom_command_is_used(self):
        kwargs = dict(self._dry_run_kwargs(), command="show errors")
        plan = ssh.build_capture_vpp_drop_dry_run(**kwargs)
        self.assertTrue(plan["request"]["command"].endswith("show errors"))


if __name__ == "__main__":
    unittest.main()
