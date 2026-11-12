#!/usr/bin/env python3
"""statistics 族（流量统计实时/历史）单测（2026-11-12）。

契约来自 WUI 录制：实时 intfspeed、历史 statistics/traffic。
"""

from __future__ import annotations

import unittest

from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.statistics import (
    build_history_payload,
    build_live_query,
    filter_live_rows,
    resolve_report_type,
)


class ReportTypeTests(unittest.TestCase):
    """维度别名归一。"""

    def test_page_names_map_to_backend_values(self) -> None:
        cases = {
            "sip": "sipReport",
            "dip": "dipReport",
            "intf": "intfReport",
            "app": "appReport",
            "user": "userReport",
            "policy": "policyReport",
            # 页面"服务"在后端叫 protoReport（页面没有"协议"页签）
            "service": "protoReport",
            "proto": "protoReport",
        }
        for page_name, backend in cases.items():
            self.assertEqual(resolve_report_type(page_name), backend)
            self.assertEqual(resolve_report_type(backend), backend)

    def test_unknown_report_type_raises(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            resolve_report_type("bogus")
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")


class LiveQueryTests(unittest.TestCase):
    """实时统计查询参数。"""

    def test_default_window_is_last_hour(self) -> None:
        query = build_live_query(now=1_000_000)
        self.assertEqual(
            query,
            {"starttime": "996400", "endtime": "1000000", "timetype": "1h"},
        )

    def test_explicit_window(self) -> None:
        query = build_live_query(starttime=100, endtime=200)
        self.assertEqual(query["starttime"], "100")
        self.assertEqual(query["endtime"], "200")

    def test_reversed_window_raises(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_live_query(starttime=200, endtime=100)
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_filter_rows_by_interface(self) -> None:
        payload = {
            "count": 3,
            "vals": [{"name": "TE0_7"}, {"name": "TE0_8"}, {"name": "intf"}],
        }
        result = filter_live_rows(payload, ["TE0_7"])
        self.assertEqual(result["count"], 1)
        self.assertEqual([row["name"] for row in result["vals"]], ["TE0_7"])

    def test_filter_without_match_raises(self) -> None:
        payload = {"count": 1, "vals": [{"name": "TE0_7"}]}
        with self.assertRaises(RunnerError) as ctx:
            filter_live_rows(payload, ["TE0_99"])
        self.assertEqual(ctx.exception.error_code, "RUNNER_RESPONSE_INVALID")

    def test_no_filter_passes_through(self) -> None:
        payload = {"count": 1, "vals": [{"name": "TE0_7"}]}
        self.assertIs(filter_live_rows(payload, None), payload)


class HistoryPayloadTests(unittest.TestCase):
    """历史统计请求体。"""

    def test_defaults(self) -> None:
        body = build_history_payload(
            report_type="sip", flow_type="total", timetype="1h", now=1_000_000
        )
        val = body["val"]
        self.assertEqual(val["report_type"], "sipReport")
        self.assertEqual(val["flow_type"], "total")
        self.assertEqual(val["timetype"], "1h")
        self.assertEqual(val["time_end"], 1_000_000)
        self.assertEqual(val["time_begin"], 1_000_000 - 3600)
        self.assertEqual(val["page"], 1)
        self.assertEqual(val["size"], 10)
        self.assertEqual(val["filter"], "")

    def test_custom_requires_explicit_begin(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_history_payload(
                report_type="sip", flow_type="total", timetype="custom", time_end=100
            )
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_custom_window_and_service_alias(self) -> None:
        body = build_history_payload(
            report_type="service",
            flow_type="session",
            timetype="custom",
            time_begin=100,
            time_end=200,
        )
        val = body["val"]
        self.assertEqual(val["report_type"], "protoReport")
        self.assertEqual(val["flow_type"], "session")
        self.assertEqual(val["time_begin"], 100)
        self.assertEqual(val["time_end"], 200)

    def test_all_flow_types_accepted(self) -> None:
        for flow_type in ("total", "up", "down", "session"):
            body = build_history_payload(
                report_type="sip", flow_type=flow_type, timetype="1h", now=10_000
            )
            self.assertEqual(body["val"]["flow_type"], flow_type)

    def test_unknown_flow_type_raises(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_history_payload(report_type="sip", flow_type="ipv4", timetype="1h")
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_unknown_timetype_raises(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_history_payload(report_type="sip", flow_type="total", timetype="2h")
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_non_positive_page_raises(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_history_payload(
                report_type="sip", flow_type="total", timetype="1h", page=0
            )
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_reversed_window_raises(self) -> None:
        with self.assertRaises(RunnerError):
            build_history_payload(
                report_type="sip",
                flow_type="total",
                timetype="custom",
                time_begin=200,
                time_end=100,
            )


if __name__ == "__main__":
    unittest.main()
