#!/usr/bin/env python3
"""monitor 族命令单测（2026-11-12）。"""
from __future__ import annotations

import argparse
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from atomic_ops.commands import run_monitor


def _env_file(content: str) -> str:
    fd, path = tempfile.mkstemp(suffix=".yml")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    return path


ENV_NO_MONITOR = """
metadata:
  topology_id: TEST
nodes:
  dut1:
    node_type: DUT
    host: 10.0.0.1
"""

ENV_MONITOR = """
metadata:
  topology_id: TEST
nodes:
  dut1:
    node_type: DUT
    host: 10.0.0.1
monitor:
  host: 10.9.9.9
  port: 22
  user: root
  password_env: MONITOR_SSH_PASSWORD
  time_sync:
    max_offset_s: 3
    mode: auto
"""


def _args(**overrides) -> argparse.Namespace:
    base = {
        "base_url": "https://10.0.0.1",
        "session_file": None,
        "timeout": 10.0,
        "verify_tls": False,
        "output_format": "json",
        "execute": False,
        "auth_header": "Authorization",
        "env_file": None,
        "password_file": None,
        "device": None,
        "exec_id": None,
        "start": None,
        "end": None,
        "thresholds_json": "{}",
        "max_offset": None,
        "interval": 30,
        "ttl": 300,
        "duration": 600,
        "previous_env_file": None,
        "force": False,
        "export_format": "csv",
        "output": None,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def _capture(handler, args) -> tuple[int, dict]:
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        rc = handler(args)
    text = buffer.getvalue().strip()
    payload = json.loads(text.splitlines()[-1]) if text else {}
    return rc, payload


class MonitorCommandTests(unittest.TestCase):
    def test_env_devices_derive_names(self):
        env = {"nodes": {"dut1": {"node_type": "DUT"}, "tg1": {"node_type": "TG"}}}
        self.assertEqual(run_monitor._env_devices(env), ["DUT1"])

    def test_no_monitor_section(self):
        env = {"metadata": {"topology_id": "x"}, "nodes": {}}
        self.assertIsNone(run_monitor._monitor_cfg(env))

    def test_query_no_monitor_returns_no_monitor(self):
        rc, payload = _capture(
            run_monitor._run_query,
            _args(env_file=_env_file(ENV_NO_MONITOR), start=100, end=200),
        )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["data"]["status"], "NO_MONITOR")

    def test_query_passes_through_remote_result(self):
        remote = {
            "status": "OK",
            "samples": 5,
            "anomalies": [],
            "summary": "ok",
        }
        args = _args(env_file=_env_file(ENV_MONITOR), start=100, end=200)
        with patch.object(run_monitor, "_remote_json", return_value=dict(remote)) as mocked:
            rc, payload = _capture(run_monitor._run_query, args)
        self.assertEqual(rc, 0)
        self.assertEqual(payload["data"]["status"], "OK")
        self.assertEqual(payload["data"]["device"], "DUT1")
        self.assertEqual(payload["data"]["monitor_server"], "10.9.9.9")
        self.assertEqual(mocked.call_args[0][1], "monitor_query.py")

    def test_query_remote_error_returns_error_status(self):
        args = _args(env_file=_env_file(ENV_MONITOR), start=100, end=200)
        with patch.object(
            run_monitor, "_remote_json", side_effect=run_monitor.MonitorError("boom")
        ):
            rc, payload = _capture(run_monitor._run_query, args)
        self.assertEqual(rc, 0)
        self.assertEqual(payload["data"]["status"], "ERROR")
        self.assertIn("boom", payload["data"]["error"])

    def test_start_dry_run(self):
        rc, payload = _capture(
            run_monitor._run_start,
            _args(env_file=_env_file(ENV_MONITOR), exec_id="exec-x", interval=30, duration=600),
        )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["status"], "dry_run")
        self.assertEqual(payload["data"]["plan"]["devices"], ["DUT1"])

    def test_start_execute_calls_ctl(self):
        args = _args(
            env_file=_env_file(ENV_MONITOR),
            exec_id="exec-x",
            interval=5,
            duration=600,
            execute=True,
        )
        with patch.object(
            run_monitor,
            "_remote_json",
            return_value={"status": "OK", "action": "started", "device": "DUT1", "pid": 1},
        ) as mocked:
            rc, payload = _capture(run_monitor._run_start, args)
        self.assertEqual(rc, 0)
        self.assertEqual(payload["data"]["status"], "OK")
        self.assertEqual(payload["data"]["actions"][0]["action"], "started")
        self.assertEqual(mocked.call_args[0][1], "monitor_ctl.py")

    def test_set_interval_ttl_range_validation(self):
        rc, payload = _capture(
            run_monitor._run_set_interval,
            _args(env_file=_env_file(ENV_MONITOR), device="DUT1", interval=5, ttl=9999, execute=True),
        )
        self.assertEqual(rc, 49)
        self.assertEqual(payload["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_time_check_uses_uv_offline_first(self):
        args = _args(env_file=_env_file(ENV_MONITOR))
        with patch.object(
            run_monitor,
            "_remote_json",
            return_value={"status": "OK", "devices": [], "consistent": True},
        ) as mocked:
            rc, payload = _capture(run_monitor._run_time_check, args)
        self.assertEqual(rc, 0)
        self.assertEqual(payload["data"]["status"], "OK")
        self.assertEqual(mocked.call_args.kwargs["uv_mode"], "offline")

    def test_time_sync_no_monitor(self):
        rc, payload = _capture(
            run_monitor._run_time_sync,
            _args(env_file=_env_file(ENV_NO_MONITOR)),
        )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["data"]["status"], "NO_MONITOR")

    def test_time_sync_skips_when_mode_off(self):
        content = ENV_MONITOR.replace("mode: auto", "mode: off")
        args = _args(env_file=_env_file(content), execute=True)
        rc, payload = _capture(run_monitor._run_time_sync, args)
        self.assertEqual(rc, 0)
        self.assertEqual(payload["data"]["status"], "SKIPPED")
        self.assertEqual(payload["data"]["action"], "time_sync_disabled")

    def test_time_sync_dry_run_passes_dry_run_flag(self):
        args = _args(env_file=_env_file(ENV_MONITOR))
        with patch.object(
            run_monitor,
            "_remote_json",
            return_value={
                "status": "OK",
                "devices": [
                    {"device": "DUT1", "status": "OK", "action": "would_sync",
                     "before_offset_s": -5.0, "consistent": False}
                ],
                "consistent": False,
            },
        ) as mocked:
            rc, payload = _capture(run_monitor._run_time_sync, args)
        self.assertEqual(rc, 0)
        self.assertEqual(payload["status"], "dry_run")
        argv = mocked.call_args[0][2]
        self.assertIn("--dry-run", argv)
        self.assertIn("monitor_timesync.py", mocked.call_args[0][1])

    def test_time_sync_execute_runs_sync(self):
        args = _args(env_file=_env_file(ENV_MONITOR), execute=True)
        with patch.object(
            run_monitor,
            "_remote_json",
            return_value={
                "status": "OK",
                "devices": [
                    {"device": "DUT1", "status": "OK", "action": "synced",
                     "before_offset_s": -5.0, "after_offset_s": 0.1}
                ],
                "consistent": True,
            },
        ) as mocked:
            rc, payload = _capture(run_monitor._run_time_sync, args)
        self.assertEqual(rc, 0)
        self.assertEqual(payload["status"], "success")
        self.assertEqual(payload["data"]["devices"][0]["action"], "synced")
        argv = mocked.call_args[0][2]
        self.assertNotIn("--dry-run", argv)
        self.assertIn("DUT1", argv)

    def test_time_sync_remote_error(self):
        args = _args(env_file=_env_file(ENV_MONITOR), execute=True)
        with patch.object(
            run_monitor, "_remote_json", side_effect=run_monitor.MonitorError("boom")
        ):
            rc, payload = _capture(run_monitor._run_time_sync, args)
        self.assertEqual(rc, 0)
        self.assertEqual(payload["data"]["status"], "ERROR")

    def test_export_no_monitor(self):
        rc, payload = _capture(
            run_monitor._run_export,
            _args(env_file=_env_file(ENV_NO_MONITOR), start=100, end=200),
        )
        self.assertEqual(rc, 0)
        self.assertEqual(payload["data"]["status"], "NO_MONITOR")

    def test_export_returns_server_path(self):
        args = _args(env_file=_env_file(ENV_MONITOR), start=100, end=200)
        remote = {
            "status": "OK",
            "device": "DUT1",
            "export_path": "/opt/tgfw-monitor/runs/x/monitor/DUT1/exports/e.csv",
            "export_ref": "runs/x/monitor/DUT1/exports/e.csv",
            "rows": 5,
        }
        with patch.object(run_monitor, "_remote_json", return_value=dict(remote)) as mocked:
            rc, payload = _capture(run_monitor._run_export, args)
        self.assertEqual(rc, 0)
        self.assertEqual(payload["data"]["rows"], 5)
        self.assertEqual(payload["data"]["export_path"], remote["export_path"])
        self.assertNotIn("local_path", payload["data"])
        self.assertEqual(mocked.call_args[0][1], "monitor_export.py")

    def test_export_copies_local_file(self):
        fd, local_path = tempfile.mkstemp(suffix=".csv")
        os.close(fd)
        os.unlink(local_path)
        args = _args(
            env_file=_env_file(ENV_MONITOR), start=100, end=200, output=local_path
        )
        remote = {
            "status": "OK",
            "device": "DUT1",
            "export_path": "/opt/tgfw-monitor/runs/x/monitor/DUT1/exports/e.csv",
            "rows": 1,
        }
        with patch.object(run_monitor, "_remote_json", return_value=dict(remote)), patch.object(
            run_monitor, "_ssh_read_file", return_value=b"\xef\xbb\xbf\xe7\xb1\xbb\xe5\x9e\x8b,\xe5\x90\x8d\xe7\xa7\xb0\r\nrestart,vpp\r\n"
        ) as sftp_mock:
            rc, payload = _capture(run_monitor._run_export, args)
        self.assertEqual(rc, 0)
        self.assertEqual(payload["data"]["local_path"], local_path)
        with open(local_path, "rb") as handle:
            data = handle.read()
        self.assertTrue(data.startswith(b"\xef\xbb\xbf"))
        self.assertIn(b"restart,vpp", data)
        self.assertEqual(sftp_mock.call_args[0][1], remote["export_path"])
        os.unlink(local_path)

    def test_export_validation_end_before_start(self):
        args = _args(env_file=_env_file(ENV_MONITOR), start=200, end=100)
        rc, payload = _capture(run_monitor._run_export, args)
        self.assertEqual(rc, 49)
        self.assertEqual(payload["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_remote_command_offline_strips_proxy_and_uses_uv(self):
        cfg = {"host": "10.9.9.9", "work_dir": "/opt/tgfw-monitor"}
        command = run_monitor._remote_command(
            cfg, "monitor_timecheck.py", ["--devices", "DUT1"], uv_mode="offline"
        )
        self.assertIn("env -u http_proxy", command)
        self.assertIn("uv run --offline", command)
        self.assertIn("/opt/tgfw-monitor", command)
        plain = run_monitor._remote_command(cfg, "monitor_query.py", ["--device", "DUT1"])
        self.assertTrue(plain.endswith("monitor_query.py --device DUT1"))


if __name__ == "__main__":
    unittest.main()
