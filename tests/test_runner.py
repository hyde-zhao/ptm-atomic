from __future__ import annotations

import base64
import contextlib
import importlib
import inspect
import io
import json
import os
import shlex
import struct
import sys
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

import yaml

from atomic_ops.cli import main as cli_main
from atomic_ops.commands.run import _read_secret_env, _to_run_envelope
from atomic_ops.rollback import readiness_report, validate_rollback_contract
from atomic_ops.aliases_lookup import extract_alias_keywords, find_ops_by_alias
from atomic_ops.runner.errors import RunnerError, raise_if_resource_not_found
from atomic_ops.runner.interface import (
    build_interface_batch_delete_payload,
    build_interface_payload,
    build_interface_status_query,
    build_interface_toggle_body,
    execute_interface,
    execute_interface_toggle,
    find_interface_entry,
    validate_interface_payload,
)
from atomic_ops.runner.iptun import (
    build_iptun_batch_delete_payload,
    build_iptun_payload,
    validate_iptun_payload,
)
from atomic_ops.runner.nat import (
    SUPPORTED_NAT_TYPES,
    build_nat_batch_delete_payload,
    build_nat_delete_payload,
    build_nat_hitcount_payload,
    build_nat_rule_payload,
    validate_nat_payload,
)
from atomic_ops.runner.ipsec import (
    IPSEC_PORT_ID,
    build_ipsec_batch_delete_payload,
    build_ipsec_policy_payload,
    build_ipsec_port_payload,
    execute_ipsec,
    validate_ipsec_payload,
)
from atomic_ops.runner.ngfw_login import login
from atomic_ops.runner.object import (
    IP6POOL_OBJECT_RESOURCE,
    build_address_object_payload,
    build_address_object_update_payload,
    build_object_batch_delete_payload,
    build_object_dry_run,
    execute_object,
    validate_object_payload,
)
from atomic_ops.runner.ospfv2 import (
    build_ospfv2_delete_payload,
    build_ospfv2_global_payload,
    build_ospfv2_interface_payload,
    build_ospfv2_network_payload,
    build_ospfv2_payload,
    build_ospfv2_redistribution_payload,
    execute_ospfv2,
)
from atomic_ops.runner.ospfv3_bfd import (
    build_bfd_global_payload,
    build_ospfv3_bfd_payload,
    build_ospfv3_global_payload,
    build_ospfv3_interface_payload,
    build_ospfv3_network_payload,
    build_ospfv3_redistribution_payload,
    execute_ospfv3_bfd,
)
from atomic_ops.runner.policy_route import (
    build_policy_route_batch_config_payloads,
    build_policy_route_batch_delete_payload,
    build_policy_route_delete_payload,
    build_policy_route_payload,
    build_policy_route_priority_payload,
    execute_policy_route_batch_config,
    increment_value,
    validate_policy_route_payload,
)
from atomic_ops.runner.session import read_session_file, write_session_file
from atomic_ops.runner.system_log import build_system_log_dry_run, execute_system_log
from atomic_ops.runner.config_transfer import (
    build_export_payload,
    build_import_handle_payload,
    execute_export_file,
    execute_import_file,
)
from atomic_ops.runner.reboot import execute_reboot
from atomic_ops.runner.polling import poll_until
from atomic_ops.runner.ha import (
    build_hasync_payload,
    build_haconfig_payload,
    build_hainterface_payload,
    build_havrrp_payload,
    build_havrrp_update_payload,
    build_hainterface_batch_delete_payload,
    build_havrrp_batch_delete_payload,
    execute_ha,
)
from atomic_ops.runner.ha_iplink import (
    build_haiplink_payload,
    build_halinkgroup_payload,
    build_haiplink_batch_delete_payload,
    build_halinkgroup_batch_delete_payload,
    execute_ha_iplink,
)
from atomic_ops.runner._payload import load_json_payload
from atomic_ops.runner.customappobj import (
    build_customappobj_payload,
    build_customappobj_update_payload,
    build_customappobj_batch_delete_payload,
    build_customappobj_dry_run,
    validate_customappobj_payload,
)
from atomic_ops.runner.customappobjtag import (
    build_customappobjtag_payload,
    build_customappobjtag_update_payload,
    build_customappobjtag_batch_delete_payload,
    validate_customappobjtag_payload,
)
from atomic_ops.runner.servicepool import (
    build_servicepool_payload,
    build_servicepool_update_payload,
    build_servicepool_group_payload,
    build_servicepool_group_update_payload,
    build_servicepool_batch_delete_payload,
    build_servicepool_group_batch_delete_payload,
    build_servicepool_dry_run,
    validate_servicepool_payload,
)
from atomic_ops.runner.ippool_group import (
    build_ippool_group_payload,
    build_ippool_group_update_payload,
    build_ippool_group_batch_delete_payload,
    validate_ippool_group_payload,
)
from atomic_ops.runner.ip6pool_group import (
    build_ip6pool_group_payload,
    build_ip6pool_group_update_payload,
    build_ip6pool_group_batch_delete_payload,
    validate_ip6pool_group_payload,
)
from atomic_ops.runner.timeobject import (
    build_timeobject_payload,
    build_timeobject_update_payload,
    build_timeobject_batch_delete_payload,
    validate_timeobject_payload,
)
from atomic_ops.runner.macpool import (
    build_macpool_payload,
    build_macpool_update_payload,
    build_macpool_batch_delete_payload,
    validate_macpool_payload,
)
from atomic_ops.runner.domainpool import (
    build_domainpool_payload,
    build_domainpool_update_payload,
    build_domainpool_batch_delete_payload,
    validate_domainpool_payload,
)
from atomic_ops.runner.filetype import (
    build_filetype_payload,
    build_filetype_update_payload,
    build_filetypeobj_payload,
    build_filetypeobj_update_payload,
    build_filetype_batch_delete_payload,
    validate_filetype_payload,
)
from atomic_ops.runner.cert import (
    build_localcert_payload,
    build_localcert_update_payload,
    build_localcert_issue_payload,
    build_localcacert_payload,
    build_cert_batch_delete_payload,
    validate_cert_payload,
)
from atomic_ops.runner.geoip import (
    build_geoip_payload,
    build_geoip_update_payload,
    build_geoip_delete_payload,
    build_geoip_batch_delete_payload,
    validate_geoip_payload,
)
from atomic_ops.runner.keyword import (
    SEARCH_QUERY_KEY,
    build_keyword_payload,
    build_keyword_update_payload,
    build_keyword_batch_delete_payload,
    validate_keyword_payload,
)
from atomic_ops.runner.crl import (
    build_crl_upload_payload,
    build_crl_download_payload,
    build_crl_batch_delete_payload,
    validate_crl_payload,
)
from atomic_ops.runner.dhcp import (
    BATCH_V2_PATH,
    READ_MODIFY_WRITE_OPS,
    build_dhcp_binding,
    build_dhcp_delete_query,
    build_dhcp_payload,
    build_dhcp_server_val,
    build_dhcp_static_ip_batch_delete_payload,
    build_dhcp_subnet,
    build_dhcp_update_payload,
    build_disabled_dhcp_val,
    flatten_static_bindings,
    validate_dhcp_payload,
)
from atomic_ops.runner.dhcpv6 import (
    DHCP_STATIC_IP_RESOURCE,
    DHCPV6_RESOURCE,
    build_dhcpv6_binding,
    build_dhcpv6_delete_query,
    build_dhcpv6_payload,
    build_dhcpv6_server_val,
    build_dhcpv6_update_payload,
    build_disabled_dhcpv6_val,
    flatten_dhcpv6_static_bindings,
    validate_dhcpv6_payload,
)
from atomic_ops.runner.dhcp_lease import (
    build_delete_lease_payload,
    execute_delete_dhcp_lease,
)
from atomic_ops.runner.isp_pool import (
    build_isp_pool_batch_delete_payload,
    build_isp_pool_dry_run,
    build_isp_pool_payload,
    build_isp_pool_refcount_dry_run,
    build_isp_pool_refcount_url,
    build_isp_pool_update_payload,
    execute_isp_pool_refcount,
    validate_isp_pool_payload,
)
from atomic_ops.runner.isp_route import (
    build_isp_route_batch_delete_payload,
    build_isp_route_dry_run,
    build_isp_route_payload,
    validate_isp_route_payload,
)
from atomic_ops.runner.trex import (
    IDEMPOTENT_ERROR_TYPES,
    execute_trex,
    idempotent_error_details,
    validate_idempotent_registry,
)


class StopStreamIdempotentContractTests(unittest.TestCase):
    """幂等停流契约（CT-REM-ATOM-STOP v1.1）— UT-RB-08a~d + UT-RB-07（分层）。

    覆盖：停流失败信封统一键（UT-RB-08a）、契约双形态矩阵（UT-RB-08b）、
    非幂等 / 非命中路径逐键回归反例（UT-RB-08c）、登记表守卫反例（UT-RB-08d）。
    全程离线：mock 设备响应 + 只读解析仓内 atom 源文件；不触真机、不读凭据。
    """

    STOP_OP = "tg_stop_traffic_stream"
    NON_IDEMPOTENT_OP = "tg_start_traffic_stream"
    NOT_FOUND = "RESOURCE_NOT_FOUND"
    SOURCE_REF = "atoms/tg/tg_stop_traffic_stream.yaml#idempotent"
    # 改动前的失败信封键集合（逐键回归基线；新键只允许追加）
    BASELINE_DETAIL_KEYS = ["data", "diag_snapshot_ref", "envelope_status", "error_type", "op_id"]

    @classmethod
    def _atom_declaration(cls, op_id: str) -> dict:
        """只读解析仓内 atom 源文件（不走 cache，保证离线可判定）。"""
        device = op_id.split("_", 1)[0]
        path = Path(__file__).resolve().parents[1] / "atoms" / device / f"{op_id}.yaml"
        return yaml.safe_load(path.read_text(encoding="utf-8"))

    @classmethod
    def _registered_surface(cls, **extra: dict) -> dict:
        """登记表内每个 op 的仓内声明 + 额外注入项。

        登记表扩容后（2026-09-20 增 FW 删除族 3 个 op），守卫会遍历**全部**登记项，
        故各矩阵用例也须给出完整声明面 —— 否则缺失项会以 ``decl-unavailable`` 混入
        断言（那是另一条正交检查，已由 ``test_ut_rb_08d_unreadable_declaration_is_explicit``
        专测）。

        ``extra`` 中的 op（通常是反例注入的假 op，仓内无 atom 文件）直接采用注入值，
        不尝试读取仓内文件。
        """
        surface: dict = {
            op_id: cls._atom_declaration(op_id)
            for op_id in IDEMPOTENT_ERROR_TYPES
            if op_id not in extra
        }
        surface.update(extra)
        return surface

    def _execute_failure(self, op_id: str, error_type: str) -> RunnerError:
        """以 mock 的 trex-api 失败信封驱动 execute_trex，返回捕获到的 RunnerError。"""
        envelope = {"status": "error", "error_type": error_type, "data": {"name": "demo"}}
        with patch("atomic_ops.runner.trex.request_json", return_value=(200, envelope, "")):
            with self.assertRaises(RunnerError) as ctx:
                execute_trex(
                    op_id=op_id,
                    base_url="http://127.0.0.1:4500",
                    payload={},
                    verify_tls=False,
                    timeout=1.0,
                )
        return ctx.exception

    # ── UT-RB-08a：停流「目标不存在」归一为成功（统一键落在成功 data）──────
    def test_ut_rb_08a_stop_failure_envelope_exposes_unified_key(self) -> None:
        """2026-10-23 起 stop+RESOURCE_NOT_FOUND 不再抛错，而是归一为 success。

        统一键（idempotent / idempotent_source）从失败信封 details 移到了
        成功响应 data；失败信封基线（error_type/op_id/err_code…）不再适用。
        """
        envelope = (
            200,
            {"status": "error", "error_type": self.NOT_FOUND, "data": {"name": "demo"}},
            "",
        )
        with patch("atomic_ops.runner.trex.request_json", return_value=envelope):
            result = execute_trex(
                op_id=self.STOP_OP,
                base_url="http://trex.example",
                payload={},
                verify_tls=False,
                timeout=1.0,
            )

        self.assertEqual(result["status"], "success")
        data = result["response"]
        # 设备原 data 键保留 + 追加幂等标记（追加而非替换）
        self.assertEqual(data["name"], "demo")
        self.assertIs(data["idempotent"], True)
        self.assertEqual(data["idempotent_source"], self.SOURCE_REF)
        # 消费方判定式（成功 + 幂等标记同时成立才判「幂等成功」）
        self.assertTrue(
            result["status"] == "success" and data.get("idempotent") is True
        )

    # ── UT-RB-08c：非命中路径逐键回归（反例）─────────────────────────────
    def test_ut_rb_08c_non_idempotent_op_details_unchanged(self) -> None:
        error = self._execute_failure(self.NON_IDEMPOTENT_OP, self.NOT_FOUND)

        self.assertEqual(sorted(error.details), self.BASELINE_DETAIL_KEYS)
        self.assertNotIn("idempotent", error.details)
        self.assertNotIn("idempotent_source", error.details)

    def test_ut_rb_08c_registered_op_with_other_error_type_is_not_marked(self) -> None:
        """登记 op 但错误类型不属于幂等集合 → 不标记（避免把参数错判成幂等成功）。"""
        error = self._execute_failure(self.STOP_OP, "INVALID_PARAM")

        self.assertEqual(error.details["error_type"], "INVALID_PARAM")
        self.assertNotIn("idempotent", error.details)
        self.assertNotIn("idempotent_source", error.details)

    def test_detail_helper_hit_and_miss(self) -> None:
        self.assertEqual(
            idempotent_error_details(self.STOP_OP, self.NOT_FOUND),
            {"idempotent": True, "idempotent_source": self.SOURCE_REF},
        )
        self.assertEqual(idempotent_error_details(self.STOP_OP, "TIMEOUT"), {})
        self.assertEqual(idempotent_error_details(self.NON_IDEMPOTENT_OP, self.NOT_FOUND), {})

    # ── UT-RB-08b：契约双形态矩阵 ────────────────────────────────────────
    def test_ut_rb_08b_contract_declares_both_forms(self) -> None:
        """① 语义键 `idempotent` 与错误枚举 `error_types` 同时成立（二选一自洽判据）。"""
        declaration = self._atom_declaration(self.STOP_OP)

        self.assertIs(declaration.get("idempotent"), True)
        self.assertIn(self.NOT_FOUND, declaration.get("error_types") or [])
        # 收敛不新增顶层字段（schema `additionalProperties: false`）
        self.assertEqual(declaration.get("schema_version"), "1.1")

    def test_ut_rb_08b_registry_guard_reports_no_inconsistency(self) -> None:
        """② 登记表 ↔ 声明面一致（返回空列表）。"""
        surface = self._registered_surface()

        self.assertEqual(validate_idempotent_registry(surface), [])

    def test_ut_rb_08b_registry_guard_reads_declaration_via_repository(self) -> None:
        """无注入时的生产路径：经 Repository 只读读取声明并判定一致。"""
        surface = self._registered_surface()

        # 实现已迁至 runner/errors.py（FW 删除族共用同一契约），patch 目标随之迁移
        with patch(
            "atomic_ops.runner.errors.Repository.from_default_cache",
            return_value=_FakeRepo(surface),
        ):
            self.assertEqual(validate_idempotent_registry(), [])

    # ── UT-RB-08d：登记守卫反例（不静默通过）─────────────────────────────
    def test_ut_rb_08d_unreadable_declaration_is_explicit(self) -> None:
        with patch(
            "atomic_ops.runner.errors.Repository.from_default_cache",
            side_effect=RuntimeError("cache unavailable"),
        ):
            # 登记表内每个 op 都必须显式暴露不可读（不静默通过）
            self.assertEqual(
                validate_idempotent_registry(),
                [f"decl-unavailable:{op_id}" for op_id in sorted(IDEMPOTENT_ERROR_TYPES)],
            )

    def test_ut_rb_08d_injected_undeclared_op_is_reported(self) -> None:
        with patch.dict(
            IDEMPOTENT_ERROR_TYPES, {"tg_no_such_op": frozenset({self.NOT_FOUND})}
        ):
            surface = self._registered_surface(
                tg_no_such_op={"idempotent": False, "error_types": ["INVALID_PARAM"]},
            )
            findings = validate_idempotent_registry(surface)

        self.assertEqual(
            sorted(findings),
            [
                "idempotent-not-declared:tg_no_such_op",
                "undeclared-error-type:tg_no_such_op:RESOURCE_NOT_FOUND",
            ],
        )

    def test_ut_rb_08d_missing_registration_is_reported(self) -> None:
        """声明面内具幂等停流语义却未登记 → 漏登记（不静默通过）。"""
        surface = self._registered_surface(
            tg_delete_traffic_template={
                "idempotent": True,
                "error_types": ["INVALID_PARAM", self.NOT_FOUND],
            },
        )

        self.assertEqual(
            validate_idempotent_registry(surface),
            ["missing-registration:tg_delete_traffic_template"],
        )

    # ── UT-RB-07（分层）：契约侧可证 / 框架侧 deferred ───────────────────
    def test_ut_rb_07_contract_side_decision_rule(self) -> None:
        """契约侧可证：命中统一键 → 判「幂等成功」；未命中 → 维持真残留信号。

        2026-10-23 起 stop+RESOURCE_NOT_FOUND 在 runner 内归一为 success
        （统一键落在成功 data），未命中错误类型（如 TIMEOUT）仍抛错且无标记。

        框架侧断言（`case_runner._normalize_rollback_envelope` 逆序回滚不判
        `cleanup_failed`）**不在本 Story 所有权内**，按设计分层 deferred 至
        `STORY-REM-03-01`（消费方采纳）—— 本用例不冒充该最终结论。
        """
        envelope = (
            200,
            {"status": "error", "error_type": self.NOT_FOUND, "data": {}},
            "",
        )
        with patch("atomic_ops.runner.trex.request_json", return_value=envelope):
            hit = execute_trex(
                op_id=self.STOP_OP,
                base_url="http://trex.example",
                payload={},
                verify_tls=False,
                timeout=1.0,
            )
        self.assertTrue(
            hit["status"] == "success"
            and hit["response"].get("idempotent") is True
        )

        miss = self._execute_failure(self.STOP_OP, "TIMEOUT")
        self.assertFalse(bool(miss.details.get("idempotent")))


class DeleteResourceNotFoundIdempotentContractTests(unittest.TestCase):
    """幂等删除契约（CT-REM-ATOM-DELETE）—「目标对象不存在 == 目标状态已达成」。

    覆盖：登记 op 的失败信封统一键（**端到端**驱动各 runner 的失败分支，验证接线而非
    仅测 helper；2026-09-21 扩至 NAT 删除两族、策略路由修改与接口删除，共 7 op）、
    「被引用」类拒绝与非登记 op 的反例不归一（真失败保真）、通用参数码缺文案佐证时不归一、
    atom 声明双形态齐备。全程离线：mock 设备响应与 session 读取；不触真机、不读凭据。
    """

    BASE = "https://dut.example"
    SESSION = Path("/tmp/ptm-atomic-fake-session.json")  # 仅作参数占位，读取已被 mock
    AUTH = "Authorization"
    NOT_FOUND = "RESOURCE_NOT_FOUND"
    # 改动前的失败信封键集合（逐键回归基线；新键只允许追加）
    BASELINE_DETAIL_KEYS = ["err_code", "err_msg", "op_id", "status_code"]
    # nat.py / interface.py 旧分支额外带 response_keys（诊断键，经 extra_details 透传保留）
    RESPONSE_KEYS_BASELINE_DETAIL_KEYS = [
        "err_code",
        "err_msg",
        "op_id",
        "response_keys",
        "status_code",
    ]
    # op_id -> (runner 模块名, 执行函数名, 额外关键字参数)
    DRIVERS = {
        "fw_delete_policy_route": (
            "policy_route", "execute_policy_route", {"route_type": "ipv4"},
        ),
        "fw_delete_object": ("object", "execute_object", {}),
        "fw_delete_timeobject": ("timeobject", "execute_timeobject", {"keywords": ""}),
        # 2026-09-21 补登记（策略配置 run-20260921-174814 实测 7 条 cleanup_failed 取证）
        "fw_delete_nat_snat": ("nat", "execute_nat", {"nat_type": "nat44"}),
        "fw_delete_nat_dnat": ("nat", "execute_nat", {"nat_type": "nat44"}),
        "fw_update_policy_route": (
            "policy_route", "execute_policy_route", {"route_type": "ipv4"},
        ),
        # 2026-09-21 补登记（策略配置 run-20260921-190022 实测 3 条 cleanup_failed
        # 取证：028/029/030 清理步删子接口时，该接口已被创建步回滚删除）
        "fw_delete_interface": ("interface", "execute_interface", {}),
    }
    # op_id -> 改动前的失败信封键集合（dict.fromkeys 而非推导式：推导式作用域
    # 读不到类体名字）
    BASELINE_BY_OP = dict.fromkeys(DRIVERS, BASELINE_DETAIL_KEYS)
    BASELINE_BY_OP.update(
        {
            "fw_delete_nat_snat": RESPONSE_KEYS_BASELINE_DETAIL_KEYS,
            "fw_delete_nat_dnat": RESPONSE_KEYS_BASELINE_DETAIL_KEYS,
            "fw_delete_interface": RESPONSE_KEYS_BASELINE_DETAIL_KEYS,
        }
    )
    # op_id -> 驱动载荷（NAT 的删除 id 是 JSON **字符串**，见 nat.py 模块 docstring
    # 「不可归一化的不对称」第 1 条；传整数会被本地校验拦成 RUNNER_VALIDATION_FAILED）
    PAYLOADS = dict.fromkeys(DRIVERS, {"id": 1})
    PAYLOADS.update(
        {
            "fw_delete_nat_snat": {"id": "1"},
            "fw_delete_nat_dnat": {"id": "1"},
            # 接口删除的 id 是接口名（与实测原文 GE0_3.100 一致）
            "fw_delete_interface": {"id": "GE0_3.100"},
        }
    )
    # 现场实测的设备原文（策略配置 run 的清理失败取证）
    EVIDENCE = {
        "fw_delete_policy_route": {
            "errCode": "ePolicyRouteIdNotExist",
            "errMsg": "删除ipv4策略路由2失败，策略路由不存在",
        },
        "fw_delete_object": {
            "errCode": "eObjGetNoExist",
            "errMsg": "Couldn't found OBJ-SRC-192 from DB",
        },
        "fw_delete_timeobject": {
            "errCode": "eRequestParam",
            "errMsg": "Couldn't found TOBJ-5MIN from DB",
        },
        # 2026-09-21 实测（053/054 与 056/057 的清理失败原文，NAT 规则不存在）
        "fw_delete_nat_snat": {
            "errCode": "eRequestParam",
            "errMsg": "Couldn't found 1 from DB",
        },
        "fw_delete_nat_dnat": {
            "errCode": "eRequestParam",
            "errMsg": "Couldn't found 1 from DB",
        },
        # 2026-09-21 实测（062/064 的清理失败原文，回滚 restore_snapshot 时对象已不在）
        "fw_update_policy_route": {
            "errCode": "ePolicyRouteIdNotExist",
            "errMsg": "修改ipv4策略路由1失败，策略路由不存在",
        },
        # 2026-09-21 实测（028/029/030 的清理失败原文，子接口已被创建步回滚删除）
        "fw_delete_interface": {
            "errCode": "eIntfGetTypeByName",
            "errMsg": "unknow interface GE0_3.100",
        },
    }

    def _drive(self, op_id: str, response_payload: dict) -> RunnerError:
        """以 mock 的 400 设备响应驱动 runner 失败分支，返回捕获到的 RunnerError。"""
        module_name, func_name, extra = self.DRIVERS[op_id]
        module = importlib.import_module(f"atomic_ops.runner.{module_name}")
        target = getattr(module, func_name)
        kwargs: dict = {
            "op_id": op_id,
            "base_url": self.BASE,
            "session_file": self.SESSION,
            "auth_header": self.AUTH,
            "payload": self.PAYLOADS[op_id],
            "verify_tls": False,
            "timeout": 1.0,
            **extra,
        }
        # 分页参数按目标函数签名注入：policy_route / object / timeobject / nat 的 execute
        # 接受 page/size，interface 的 execute_interface 不接受（传了会 TypeError）。
        accepted = inspect.signature(target).parameters
        if "page" in accepted:
            kwargs["page"] = 1
        if "size" in accepted:
            kwargs["size"] = 20
        with patch.object(
            module, "read_session_file", return_value={"session_value": "s"}
        ), patch.object(module, "request_json", return_value=(400, response_payload, "")):
            with self.assertRaises(RunnerError) as ctx:
                target(**kwargs)
        return ctx.exception

    # ── UT-RB-09a：三个登记 delete op 的统一键（端到端）──────────────────
    def test_ut_rb_09a_registered_delete_ops_expose_unified_key(self) -> None:
        for op_id, payload in self.EVIDENCE.items():
            with self.subTest(op_id=op_id):
                error = self._drive(op_id, payload)

                # 运行时代码与退出码同改动前一致（NFR-01：不改映射、不改退出码）
                self.assertEqual(error.error_code, "RUNNER_CONFIG_REJECTED")
                self.assertEqual(error.details["error_type"], self.NOT_FOUND)
                self.assertEqual(error.details["op_id"], op_id)
                self.assertEqual(error.details["err_code"], payload["errCode"])
                self.assertIs(error.details["idempotent"], True)
                self.assertEqual(
                    error.details["idempotent_source"], f"atoms/fw/{op_id}.yaml#idempotent"
                )
                # 消费方判定式（双条件同时成立才判「幂等成功」）
                self.assertTrue(
                    error.details.get("error_type") == self.NOT_FOUND
                    and error.details.get("idempotent") is True
                )
                # 既有键保持原样 + 新增幂等标记（追加而非替换）
                self.assertEqual(
                    sorted(
                        set(error.details) - {"error_type", "idempotent", "idempotent_source"}
                    ),
                    self.BASELINE_BY_OP[op_id],
                )

    # ── UT-RB-09d：同 runner 未登记 op 免疫（登记表是唯一权威门）──────────
    def test_ut_rb_09d_unregistered_ops_stay_immune(self) -> None:
        """通用分支的归一不波及同 runner 的 create/update/verify 类 op。"""
        nat_not_found = {"errCode": "eRequestParam", "errMsg": "Couldn't found 1 from DB"}
        # 配置类负例（配置一个不存在的接口）用的是**同一个** errCode —— 只有删除
        # 语义下「接口不存在 == 目标状态已达成」成立，配置类必须保真为真失败。
        intf_not_found = {
            "errCode": "eIntfGetTypeByName",
            "errMsg": "unknow interface GE-NOT-EXIST",
        }
        for op_id, payload in (
            ("fw_config_nat_snat", nat_not_found),
            ("fw_update_nat_snat", nat_not_found),
            ("fw_delete_nat_static", nat_not_found),
            ("fw_verify_nat_dnat", nat_not_found),
            ("fw_config_interface", intf_not_found),
            ("fw_update_interface", intf_not_found),
            ("fw_verify_interface", intf_not_found),
        ):
            with self.subTest(op_id=op_id):
                self.assertIsNone(
                    raise_if_resource_not_found(400, payload, op_id=op_id)
                )

    # ── UT-RB-09b：反例（真失败保真，不归一）────────────────────────────
    def test_ut_rb_09b_rejection_without_not_found_semantics_is_not_normalized(self) -> None:
        # ① 未登记 op：即便 errCode 恰在「不存在」集合内也不归一（登记表是权威门）
        self.assertIsNone(
            raise_if_resource_not_found(
                400, {"errCode": "eObjGetNoExist"}, op_id="fw_update_interface"
            )
        )
        # ② 已登记 op +「被引用」类拒绝：删除确实未完成，是真失败
        self.assertIsNone(
            raise_if_resource_not_found(
                400,
                {"errCode": "eIntfisRefed", "errMsg": "该接口已被引用"},
                op_id="fw_delete_object",
            )
        )
        # ③ 通用参数码 eRequestParam 缺「不存在」文案佐证时不猜
        self.assertIsNone(
            raise_if_resource_not_found(
                400,
                {"errCode": "eRequestParam", "errMsg": "参数校验失败"},
                op_id="fw_delete_timeobject",
            )
        )

    # ── UT-RB-09c：atom 声明双形态齐备 ───────────────────────────────────
    def test_ut_rb_09c_atom_declarations_carry_idempotent_contract(self) -> None:
        """`idempotent: true` 与 RESOURCE_NOT_FOUND 须同时声明（只具其一即口径不一致）。"""
        for op_id in self.DRIVERS:
            with self.subTest(op_id=op_id):
                path = Path(__file__).resolve().parents[1] / "atoms" / "fw" / f"{op_id}.yaml"
                declaration = yaml.safe_load(path.read_text(encoding="utf-8"))
                self.assertIs(declaration.get("idempotent"), True)
                self.assertIn(self.NOT_FOUND, declaration.get("error_types") or [])


class InterfacePayloadTests(unittest.TestCase):
    def test_build_bvi_route_payload(self) -> None:
        payload = build_interface_payload(
            interface_kind="bvi",
            entry_id="bvi109",
            ip_addresses=["191.109.0.31/24", "2091:109::31/64"],
        )

        self.assertEqual(payload["id"], "bvi109")
        self.assertEqual(payload["val"]["name"], "bvi109")
        self.assertEqual(payload["val"]["type"], 14)
        self.assertEqual(payload["val"]["mode"], "Route")
        self.assertEqual(payload["val"]["bvi"]["instance"], 109)
        self.assertEqual(payload["val"]["bvi"]["bridge"]["name"], "bvi109")
        self.assertEqual(payload["val"]["bvi"]["bridge"]["interfaces"], [])
        self.assertEqual(payload["val"]["ip_addresses"], ["191.109.0.31/24", "2091:109::31/64"])

    def test_build_bvi_route_payload_with_parent_name(self) -> None:
        payload = build_interface_payload(
            interface_kind="bvi",
            entry_id="bvi88",
            bvi_instance=11,
            parent_name="GE0_2",
            ip_addresses=["192.88.0.31/24"],
        )

        self.assertEqual(payload["val"]["type"], 14)
        self.assertEqual(payload["val"]["bvi"]["instance"], 11)
        self.assertEqual(
            payload["val"]["bvi"]["bridge"]["interfaces"],
            [{"name": "GE0_2", "bridged_virtual_interface": False, "split_horizon_group": 0}],
        )
        self.assertEqual(payload["val"]["bvi"]["bridge"]["name"], "bvi88")

    def test_build_subinterface_route_payload(self) -> None:
        payload = build_interface_payload(
            interface_kind="sub",
            entry_id="GE0_2.106",
            ip_addresses=["192.106.0.31/24", "2092:106::31/64"],
        )

        self.assertEqual(payload["val"]["type"], 1)
        self.assertEqual(payload["val"]["sub"], {"parent_name": "GE0_2", "sub_id": 106})
        self.assertNotIn("ip6_nd", payload["val"])
        self.assertNotIn("ip6_racfg", payload["val"])

    def test_build_bvi_payload_with_ip6_nd_and_racfg(self) -> None:
        payload = build_interface_payload(
            interface_kind="bvi",
            entry_id="bvi88",
            ip6_nd_prefixes=["66::/96"],
            ip6_racfg_suppress=1,
        )

        self.assertEqual(payload["val"]["ip6_nd"], {"ip_prefix": ["66::/96"]})
        self.assertEqual(payload["val"]["ip6_racfg"], {"suppress": 1})

    def test_build_sub_payload_with_ip6_nd_only(self) -> None:
        payload = build_interface_payload(
            interface_kind="sub",
            entry_id="GE0_2.106",
            ip6_nd_prefixes=["66::/96", "2001:db8::/64"],
        )

        self.assertEqual(payload["val"]["ip6_nd"], {"ip_prefix": ["66::/96", "2001:db8::/64"]})
        self.assertNotIn("ip6_racfg", payload["val"])

    def test_rejects_invalid_ip6_nd_prefix(self) -> None:
        for bad in ("192.0.2.0/24", "66::", "not-a-prefix"):
            with self.assertRaises(RunnerError) as context:
                build_interface_payload(
                    interface_kind="bvi",
                    entry_id="bvi88",
                    ip6_nd_prefixes=[bad],
                )
            self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_rejects_invalid_ip6_racfg_suppress(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_interface_payload(
                interface_kind="bvi",
                entry_id="bvi88",
                ip6_racfg_suppress=2,
            )
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_rejects_ip6_nd_on_unsupported_kind(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_interface_payload(
                interface_kind="bond",
                entry_id="bond1",
                bond_members=["GE0_3"],
                ip6_nd_prefixes=["66::/96"],
            )
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_build_physical_payload_with_ip6_nd_and_racfg(self) -> None:
        # physical 于 2026-11-09 依规格 §1.2 + 10.113.55.110 实机 readback 放宽。
        payload = build_interface_payload(
            interface_kind="physical",
            entry_id="GE0_9",
            ip6_nd_prefixes=["66::/96"],
            ip6_racfg_suppress=0,
        )
        self.assertEqual(payload["val"]["ip6_nd"], {"ip_prefix": ["66::/96"]})
        self.assertEqual(payload["val"]["ip6_racfg"], {"suppress": 0})

    def test_validate_payload_accepts_ip6_nd_on_physical(self) -> None:
        payload = {
            "id": "GE0_9",
            "val": {
                "name": "GE0_9",
                "type": 3,
                "mode": "Route",
                "ip6_nd": {"ip_prefix": []},
                "ip6_racfg": {"suppress": 0},
            },
        }
        self.assertIs(
            validate_interface_payload(payload, op_id="fw_update_interface"), payload
        )

    def test_build_physical_payload_with_dhcp_address_modes(self) -> None:
        payload = build_interface_payload(
            interface_kind="physical",
            entry_id="GE0_9",
            ipv4_address_mode=1,
            ipv6_address_mode=1,
            ipv6_install_default_route=False,
        )
        val = payload["val"]
        self.assertEqual(
            val["ipv4_address_mode_config"],
            {"dhcp_client_setting": {}, "address_mode": 1},
        )
        self.assertEqual(
            val["ipv6_address_mode_config"],
            {"dhcp_client_setting": {}, "address_mode": 1, "install_default_route": False},
        )
        self.assertEqual(val["ip_addresses"], [])

    def test_static_address_mode_omits_ipv4_dhcp_client_setting(self) -> None:
        payload = build_interface_payload(
            interface_kind="physical",
            entry_id="GE0_9",
            ipv4_address_mode=0,
            ip_addresses=["10.1.1.110/24"],
        )
        self.assertEqual(payload["val"]["ipv4_address_mode_config"], {"address_mode": 0})
        self.assertEqual(payload["val"]["ip_addresses"], ["10.1.1.110/24"])

    def test_rejects_invalid_address_mode(self) -> None:
        for kwargs in (
            {"ipv4_address_mode": 2},
            {"ipv6_address_mode": -1},
            {"ipv4_address_mode": True},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(RunnerError) as context:
                    build_interface_payload(
                        interface_kind="physical", entry_id="GE0_9", **kwargs
                    )
                self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_rejects_address_mode_on_pppoe(self) -> None:
        # pppoe 的 ipv4 address_mode 由 _apply_pppoe 固定为 2，两者不可同时表达。
        with self.assertRaises(RunnerError) as context:
            build_interface_payload(
                interface_kind="pppoe",
                entry_id="GE0_21",
                pppoe_username="user",
                ipv4_address_mode=1,
            )
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_validate_payload_rejects_invalid_ip6_racfg_suppress(self) -> None:
        payload = {
            "id": "bvi88",
            "val": {
                "name": "bvi88",
                "type": 14,
                "mode": "Route",
                "bvi": {"instance": 11, "bridge": {"name": "bvi88", "interfaces": []}},
                "ip6_nd": {"ip_prefix": ["66::/96"]},
                "ip6_racfg": {"suppress": 9},
            },
        }
        with self.assertRaises(RunnerError) as context:
            validate_interface_payload(payload, op_id="fw_config_interface")
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_validate_payload_accepts_ip6_nd_and_racfg(self) -> None:
        payload = {
            "id": "bvi88",
            "val": {
                "name": "bvi88",
                "type": 14,
                "mode": "Route",
                "bvi": {"instance": 11, "bridge": {"name": "bvi88", "interfaces": []}},
                "ip6_nd": {"ip_prefix": ["66::/96"]},
                "ip6_racfg": {"suppress": 1},
            },
        }
        self.assertEqual(validate_interface_payload(payload, op_id="fw_config_interface"), payload)

    def test_build_physical_monitor_payload(self) -> None:
        payload = build_interface_payload(interface_kind="physical", entry_id="GE0_18", mode="Monitor")

        self.assertEqual(payload["val"]["type"], 3)
        self.assertEqual(payload["val"]["mode"], "Monitor")
        self.assertEqual(payload["val"]["allowPass"], "1-4094")
        self.assertEqual(payload["val"]["linkType"], 2)

    def test_build_bond_switch_payload(self) -> None:
        payload = build_interface_payload(
            interface_kind="bond",
            entry_id="bond1",
            mode="Switch",
            bond_members=["GE0_3"],
            ip_addresses=["3.3.3.3/22"],
        )

        self.assertEqual(payload["val"]["type"], 10)
        self.assertEqual(payload["val"]["bond"]["id"], 1)
        self.assertEqual(payload["val"]["bond"]["bonded_interfaces"][0]["name"], "GE0_3")
        self.assertEqual(payload["val"]["pvid"], 1)

    def test_rejects_bvi_non_route_mode(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_interface_payload(interface_kind="bvi", entry_id="bvi109", mode="Switch")

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_build_batch_delete_payload(self) -> None:
        # STORY-REM-02-04（#batch-id-list）：主形态 = 单 item 承载 N 个 id。
        # 旧「N item × 每 item 1 个 id」形态见 tests/test_batch.py 的 per_id_item 回归。
        payload = build_interface_batch_delete_payload(entry_ids=["bvi109", "GE0_2.106"])

        self.assertEqual(len(payload["batch"]), 1)
        self.assertEqual(payload["batch"][0]["method"], "DELETE")
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/intf")
        self.assertEqual(payload["batch"][0]["body"], {"id": ["bvi109", "GE0_2.106"]})


class InterfaceGarpPayloadTests(unittest.TestCase):
    """免费 ARP 定时发送字段（2026-09-12）。

    设备契约来源：设备前端 EditIntf 弹窗 + FW1 真机 API 往返实测（非推断）。
    端点与接口配置同一个 PUT /api/v1/intf。
    """

    def _val(self, **kwargs) -> dict:
        payload = build_interface_payload(
            interface_kind="physical", entry_id="GE0_18",
            ip_addresses=["11.1.1.1/24"], **kwargs,
        )
        return payload["val"]

    def test_enable_with_interval(self) -> None:
        val = self._val(garp_timed_send=True, garp_send_interval=30)
        self.assertIs(val["enable_garp_timed_send"], True)
        self.assertEqual(val["garp_send_interval"], 30)

    def test_disable_omits_interval(self) -> None:
        """关闭时不下发 garp_send_interval（与设备 UI 一致：undefined 被 JSON 丢弃）。"""
        val = self._val(garp_timed_send=False, garp_send_interval=30)
        self.assertIs(val["enable_garp_timed_send"], False)
        self.assertNotIn("garp_send_interval", val)

    def test_interval_alone_implies_enable(self) -> None:
        """只给间隔 = 隐含启用，避免设备把 interval 当无效配置静默丢弃。"""
        val = self._val(garp_send_interval=60)
        self.assertIs(val["enable_garp_timed_send"], True)
        self.assertEqual(val["garp_send_interval"], 60)

    def test_absent_leaves_config_untouched(self) -> None:
        """两个参数都不传 -> 不触碰（新建时走设备默认）。"""
        val = self._val()
        self.assertNotIn("enable_garp_timed_send", val)
        self.assertNotIn("garp_send_interval", val)

    def test_numeric_string_normalized_to_int(self) -> None:
        """CLI 传入的数字串归一为 int。"""
        val = self._val(garp_send_interval="45")
        self.assertEqual(val["garp_send_interval"], 45)
        self.assertIsInstance(val["garp_send_interval"], int)

    def test_out_of_range_passed_through(self) -> None:
        """0 / 超上限原样透传：runner 不校验范围，由 DUT 报错（CR-039 同口径，负例才测得到）。"""
        self.assertEqual(self._val(garp_send_interval=0)["garp_send_interval"], 0)
        self.assertEqual(self._val(garp_send_interval=9999)["garp_send_interval"], 9999)

    def test_non_numeric_passed_through(self) -> None:
        """非数字原样透传为字符串，由 DUT 拒绝。"""
        val = self._val(garp_send_interval="abc")
        self.assertEqual(val["garp_send_interval"], "abc")


class PolicyRoutePayloadTests(unittest.TestCase):
    def test_build_ipv4_policy_route_payload(self) -> None:
        payload = build_policy_route_payload(
            source_network="策略路由源IP1",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="18.18.2.2",
            in_interface="GE0_12",
            outgoing_interface="",
            service="any",
            weight=1,
            time_obj="",
        )

        self.assertEqual(payload["id"], 0)
        self.assertEqual(payload["val"]["type"], "ipv4")
        self.assertEqual(payload["val"]["source_network"], "策略路由源IP1")
        self.assertEqual(payload["val"]["dst_network"], "any")
        self.assertEqual(payload["val"]["forwarding_paths"][0]["next_hop_ip"], "18.18.2.2")

    def test_build_ipv6_policy_route_payload(self) -> None:
        payload = build_policy_route_payload(
            source_network="any",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="2091::1",
            in_interface="any",
            outgoing_interface="",
            service="any",
            weight=100,
            time_obj="",
            route_type="ipv6",
        )

        self.assertEqual(payload["val"]["type"], "ipv6")
        self.assertTrue(payload["val"]["active"])
        self.assertEqual(payload["val"]["forwarding_paths"][0]["next_hop_ip"], "2091::1")
        self.assertEqual(payload["val"]["forwarding_paths"][0]["health_check"], {})
        self.assertEqual(payload["val"]["config_source"], 0)

    def test_build_ipv4_policy_route_payload_with_outgoing_interface_only(self) -> None:
        payload = build_policy_route_payload(
            source_network="any",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="",
            in_interface="GE0_2.106",
            outgoing_interface="tunnel2",
            service="any",
            weight=123,
            time_obj="",
            route_type="ipv4",
        )

        forwarding_path = payload["val"]["forwarding_paths"][0]
        self.assertEqual(payload["val"]["type"], "ipv4")
        self.assertEqual(payload["val"]["in_interface"], "GE0_2.106")
        self.assertEqual(forwarding_path["next_hop_ip"], "")
        self.assertEqual(forwarding_path["outgoing_interface"], "tunnel2")
        self.assertEqual(forwarding_path["weight"], 123)

    def test_build_ipv6_policy_route_payload_with_outgoing_interface_only(self) -> None:
        payload = build_policy_route_payload(
            source_network="any",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="",
            in_interface="GE0_4",
            outgoing_interface="tunnel64",
            service="any",
            weight=100,
            time_obj="",
            route_type="ipv6",
        )

        forwarding_path = payload["val"]["forwarding_paths"][0]
        self.assertEqual(payload["val"]["type"], "ipv6")
        self.assertEqual(forwarding_path["next_hop_ip"], "")
        self.assertEqual(forwarding_path["outgoing_interface"], "tunnel64")

    def test_rejects_policy_route_without_next_hop_or_outgoing_interface(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_policy_route_payload(
                source_network="any",
                source_network_is_group=False,
                dst_network="any",
                dst_network_is_group=False,
                next_hop_ip="",
                in_interface="GE0_12",
                outgoing_interface="",
                service="any",
                weight=1,
                time_obj="",
            )

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_rejects_policy_route_with_both_next_hop_and_outgoing_interface(self) -> None:
        """P2-14（2026-09-14 下游反馈升级项）：两种转发模式互斥，二者同时提供必须前置拒绝。

        现场背景：DUT 对越界组合只给晦涩错误（「仅出接口」ePolicyRouteOutIfModeError、
        「网关+出接口」ePolicyRouteOutIfNextHopError，两批次 6+5 次一致），且型号能力不同
        （DAS-TGFW-290 实测仅支持「仅网关」）→ 工具侧显式声明限制并前置拒绝，
        调用方据 details.fields 立即定位，无需等设备回错。
        """
        with self.assertRaises(RunnerError) as context:
            build_policy_route_payload(
                source_network="any",
                source_network_is_group=False,
                dst_network="any",
                dst_network_is_group=False,
                next_hop_ip="18.18.2.2",
                in_interface="GE0_12",
                outgoing_interface="tunnel2",
                service="any",
                weight=1,
                time_obj="",
            )

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")
        self.assertEqual(
            context.exception.details.get("fields"),
            ["next_hop_ip", "outgoing_interface"],
        )

    def test_rejects_next_hop_version_mismatch(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_policy_route_payload(
                source_network="src",
                source_network_is_group=False,
                dst_network="any",
                dst_network_is_group=False,
                next_hop_ip="2115:101:2::11",
                in_interface="GE0_12",
                outgoing_interface="",
                service="any",
                weight=1,
                time_obj="",
                route_type="ipv4",
            )

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_build_policy_route_payload_with_address_groups(self) -> None:
        payload = build_policy_route_payload(
            source_network="srcGroup",
            source_network_is_group=True,
            dst_network="dstGroup",
            dst_network_is_group=True,
            next_hop_ip="1.1.1.1",
            in_interface="GE0_12",
            outgoing_interface="",
            service="any",
            weight=1,
            time_obj="",
        )

        self.assertTrue(payload["val"]["source_network_is_group"])
        self.assertTrue(payload["val"]["dst_network_is_group"])

    def test_build_policy_route_delete_payload(self) -> None:
        self.assertEqual(build_policy_route_delete_payload(entry_id="15"), {"id": 15})

    def test_update_policy_route_payload_includes_val_id(self) -> None:
        payload = build_policy_route_payload(
            source_network="any",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="2092:106::32",
            in_interface="GE0_12",
            outgoing_interface="",
            service="any",
            weight=2,
            time_obj="",
            route_type="ipv6",
            entry_id=3,
        )

        self.assertEqual(payload["id"], 3)
        self.assertEqual(payload["val"]["id"], 3)

    def test_build_policy_route_payload_with_applist_and_app_tag(self) -> None:
        payload = build_policy_route_payload(
            source_network="any",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="2.2.2.2",
            in_interface="any",
            outgoing_interface="",
            service="any",
            weight=213,
            time_obj="",
            applist=[{"appname": "UDP应用", "appid": "479"}],
            app_tag_name=["限速应用"],
        )

        self.assertEqual(payload["val"]["applist"], [{"appname": "UDP应用", "appid": "479"}])
        self.assertEqual(payload["val"]["app_tag_name"], ["限速应用"])

    def test_build_policy_route_payload_with_ip_link(self) -> None:
        payload = build_policy_route_payload(
            source_network="any",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="",
            in_interface="GE0_4",
            outgoing_interface="tunnel64",
            service="any",
            weight=100,
            time_obj="",
            ip_link_name="13-96",
        )

        self.assertEqual(
            payload["val"]["forwarding_paths"][0]["health_check"],
            {"type": "iplink", "name": "13-96"},
        )

    def test_build_policy_route_payload_health_check_defaults_empty(self) -> None:
        payload = build_policy_route_payload(
            source_network="any",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="1.1.1.1",
            in_interface="GE0_12",
            outgoing_interface="",
            service="any",
            weight=1,
            time_obj="",
        )

        self.assertEqual(payload["val"]["forwarding_paths"][0]["health_check"], {})

    def test_build_policy_route_payload_applist_defaults_empty(self) -> None:
        payload = build_policy_route_payload(
            source_network="any",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="1.1.1.1",
            in_interface="GE0_12",
            outgoing_interface="",
            service="any",
            weight=1,
            time_obj="",
        )

        self.assertEqual(payload["val"]["applist"], [])
        self.assertEqual(payload["val"]["app_tag_name"], [])

    def test_accepts_policy_route_applist_with_appname_only(self) -> None:
        """appid 不作强制（透传原则）：仅含 appname 的项原样透传，不自动补全 appid。

        真相源：runner/policy_route.py `_validate_applist` 注释 —— DUT 实测 2026-08-19
        接受仅含 appname 的项（如 {"appname":"HTTP"}），强制 appid 会拒绝 DUT 合法请求。

        本测试替代原 `test_rejects_policy_route_applist_missing_appid`：原断言要求
        「缺 appid 必须拒绝」，与现行透传语义矛盾，属历史整改后的陈旧测试
        （2026-09-14 经下游反馈核对后改写，非放宽校验）。
        """
        payload = build_policy_route_payload(
            source_network="any",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="1.1.1.1",
            in_interface="GE0_12",
            outgoing_interface="",
            service="any",
            weight=1,
            time_obj="",
            applist=[{"appname": "UDP应用"}],
        )

        # 原样透传：既不拒绝，也不自动补 appid（补全会引入 DUT 未请求的匹配条件）
        self.assertEqual(payload["val"]["applist"], [{"appname": "UDP应用"}])

    def test_rejects_policy_route_app_tag_name_empty_item(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_policy_route_payload(
                source_network="any",
                source_network_is_group=False,
                dst_network="any",
                dst_network_is_group=False,
                next_hop_ip="1.1.1.1",
                in_interface="GE0_12",
                outgoing_interface="",
                service="any",
                weight=1,
                time_obj="",
                app_tag_name=["限速应用", ""],
            )

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_build_policy_route_priority_payload(self) -> None:
        payload = build_policy_route_priority_payload(
            targetsite="before",
            targetid="1",
            moveid="15",
            route_type="ipv6",
        )

        self.assertEqual(
            payload,
            {"val": {"targetsite": "before", "targetid": 1, "moveid": 15, "is_ip6": True}},
        )

    def test_build_policy_route_batch_delete_payload_ipv4(self) -> None:
        # STORY-REM-02-04（#batch-id-list）：主形态 = 单 item 承载 N 个 id。
        # 旧「N item × 每 item 1 个 id」形态见 tests/test_batch.py 的 per_id_item 回归。
        payload = build_policy_route_batch_delete_payload(
            entry_ids=["1", "2"],
            route_type="ipv4",
        )

        self.assertEqual(len(payload["batch"]), 1)
        self.assertEqual(
            payload["batch"][0],
            {
                "method": "DELETE",
                "resource": "/api/v1/policyroute",
                "body": {"id": ["1", "2"], "is_ip6": ["false", "false"]},
            },
        )

    def test_build_policy_route_batch_delete_payload_ipv6(self) -> None:
        payload = build_policy_route_batch_delete_payload(
            entry_ids=["7"],
            route_type="ipv6",
        )

        self.assertEqual(payload["batch"][0]["body"], {"id": ["7"], "is_ip6": ["true"]})

    def test_policy_route_batch_delete_rejects_empty(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_policy_route_batch_delete_payload(entry_ids=[], route_type="ipv4")

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_validate_policy_route_batch_payload_rejects_wrong_resource(self) -> None:
        payload = {
            "batch": [
                {
                    "method": "DELETE",
                    "resource": "/api/v1/ippool",
                    "body": {"id": ["1"], "is_ip6": ["false"]},
                }
            ]
        }
        with self.assertRaises(RunnerError) as context:
            validate_policy_route_payload(payload, op_id="fw_delete_batch_policy_route")

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_extract_policy_route_ids_from_verify_response(self) -> None:
        from atomic_ops.runner.policy_route import _extract_policy_route_summary

        response = {
            "count": 3,
            "vals": [
                {"id": 1, "type": "ipv4"},
                {"id": 2, "type": "ipv4"},
                {"id": 3, "type": "ipv4"},
            ],
        }
        summary = _extract_policy_route_summary("fw_verify_policy_route", response)

        self.assertEqual(summary["policy_route_ids"], [1, 2, 3])
        self.assertEqual(summary["count"], 3)

    def test_extract_policy_route_id_singleton_from_verify_response(self) -> None:
        """verify 同时返回单值 policy_route_id（首条），兑现 atom returns.data 声明。

        现场实证（2026-09-21 策略配置 run，PC-STRATEGYROUTE-CFG-STRATEGY-035/039/040）：
        用例「批量创建 N 条 -> 全量查询 -> 抽样启用 1 条」引用 ${STEP-00N.policy_route_id}，
        此前实现只返回 policy_route_ids 列表 ⇒ resolve_step_refs 报
        「字段 'policy_route_id' 在被引 step 中不存在」（VALIDATION_FAILED，步不下发）。
        """
        from atomic_ops.runner.policy_route import _extract_policy_route_summary

        response = {"count": 3, "vals": [{"id": 7}, {"id": 8}, {"id": 9}]}
        summary = _extract_policy_route_summary("fw_verify_policy_route", response)

        self.assertEqual(summary["policy_route_id"], 7)
        self.assertEqual(summary["policy_route_ids"], [7, 8, 9])

    def test_extract_policy_route_id_absent_when_no_rows(self) -> None:
        """空结果不设 policy_route_id（不写空值占位）。

        调用方 resolve_step_refs 对「键缺失」与「值为 None/''/0」同判（均报字段不存在），
        故无需占位；不设键可让 result.json 的形态如实反映「设备无数据」。
        """
        from atomic_ops.runner.policy_route import _extract_policy_route_summary

        summary = _extract_policy_route_summary(
            "fw_verify_policy_route", {"count": 0, "vals": []}
        )

        self.assertNotIn("policy_route_id", summary)
        self.assertEqual(summary["policy_route_ids"], [])

    def test_extract_policy_route_id_skips_falsy_head(self) -> None:
        """首条 id 为 None 时取首个有效 id（设备返回残缺行的防御）。"""
        from atomic_ops.runner.policy_route import _extract_policy_route_summary

        summary = _extract_policy_route_summary(
            "fw_verify_policy_route", {"count": 2, "vals": [{"type": "ipv4"}, {"id": 4}]}
        )

        self.assertEqual(summary["policy_route_id"], 4)

    def test_extract_policy_route_id_from_config_response(self) -> None:
        from atomic_ops.runner.policy_route import _extract_policy_route_summary

        summary = _extract_policy_route_summary(
            "fw_config_policy_route", {"val": {"id": 2}, "msg": "success"}
        )

        self.assertEqual(summary["policy_route_id"], 2)

    def test_extract_summary_empty_for_delete_response(self) -> None:
        from atomic_ops.runner.policy_route import _extract_policy_route_summary

        summary = _extract_policy_route_summary("fw_delete_policy_route", {"msg": "success"})

        self.assertEqual(summary, {})

    def test_normalizes_empty_source_in_interface_dst_network_to_any(self) -> None:
        payload = build_policy_route_payload(
            source_network="",
            source_network_is_group=False,
            dst_network="",
            dst_network_is_group=False,
            next_hop_ip="2.2.2.2",
            in_interface="",
            outgoing_interface="",
            service="any",
            weight=1,
            time_obj="",
        )
        self.assertEqual(payload["val"]["source_network"], "any")
        self.assertEqual(payload["val"]["in_interface"], "any")
        self.assertEqual(payload["val"]["dst_network"], "any")

    def test_extract_created_from_config_response(self) -> None:
        from atomic_ops.runner.policy_route import _extract_policy_route_summary

        # 设备未显式返回 created -> 默认 True（成功 POST 即新建）
        summary = _extract_policy_route_summary(
            "fw_config_policy_route", {"val": {"id": 2}, "msg": "success"}
        )
        self.assertEqual(summary["policy_route_id"], 2)
        self.assertTrue(summary["created"])

        # 设备显式返回 created -> 用设备值
        summary2 = _extract_policy_route_summary(
            "fw_config_policy_route", {"val": {"id": 3}, "created": False}
        )
        self.assertFalse(summary2["created"])

    def test_update_response_has_no_created(self) -> None:
        from atomic_ops.runner.policy_route import _extract_policy_route_summary

        summary = _extract_policy_route_summary("fw_update_policy_route", {"val": {"id": 5}})
        self.assertEqual(summary["policy_route_id"], 5)
        self.assertNotIn("created", summary)

    def test_increment_value_trailing_digits(self) -> None:
        self.assertEqual(increment_value("GE0_1", 1), "GE0_1")
        self.assertEqual(increment_value("GE0_1", 2), "GE0_2")
        self.assertEqual(increment_value("GE0_1", 10), "GE0_10")
        self.assertEqual(increment_value("test001", 3), "test003")

    def test_increment_value_padded_name(self) -> None:
        self.assertEqual(increment_value("test", 1), "test0001")
        self.assertEqual(increment_value("test", 2), "test0002")
        self.assertEqual(increment_value("test", 12), "test0012")

    def test_increment_value_ipv4_host_and_carry(self) -> None:
        self.assertEqual(increment_value("1.1.1.1", 1), "1.1.1.1")
        self.assertEqual(increment_value("1.1.1.1", 2), "1.1.1.2")
        self.assertEqual(increment_value("1.1.1.1", 254), "1.1.1.254")
        # 主机位超过 254 进位到网段位：1.1.1.254 -> 1.1.2.1
        self.assertEqual(increment_value("1.1.1.1", 255), "1.1.2.1")

    def test_build_policy_route_batch_config_payloads_unchanged(self) -> None:
        payloads = build_policy_route_batch_config_payloads(
            count=3,
            source_network="srcNet",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="2.2.2.2",
            in_interface="any",
            outgoing_interface="",
            service="any",
            weight=100,
            time_obj="",
        )

        self.assertEqual(len(payloads), 3)
        self.assertEqual(payloads[0]["val"]["source_network"], "srcNet")
        self.assertEqual(payloads[1]["val"]["source_network"], "srcNet")
        self.assertEqual(payloads[2]["val"]["source_network"], "srcNet")
        self.assertEqual(payloads[0]["id"], 0)

    def test_build_policy_route_batch_config_payloads_increment(self) -> None:
        payloads = build_policy_route_batch_config_payloads(
            count=3,
            increment=True,
            source_network="srcNet",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="1.1.1.1",
            in_interface="any",
            outgoing_interface="",
            service="any",
            weight=100,
            time_obj="",
        )

        self.assertEqual(len(payloads), 3)
        self.assertEqual(payloads[0]["val"]["source_network"], "srcNet0001")
        self.assertEqual(payloads[1]["val"]["source_network"], "srcNet0002")
        self.assertEqual(payloads[2]["val"]["source_network"], "srcNet0003")
        self.assertEqual(payloads[1]["val"]["forwarding_paths"][0]["next_hop_ip"], "1.1.1.2")

    def test_build_policy_route_batch_config_payloads_rejects_non_positive_count(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_policy_route_batch_config_payloads(
                count=0,
                source_network="any",
                source_network_is_group=False,
                dst_network="any",
                dst_network_is_group=False,
                next_hop_ip="1.1.1.1",
                in_interface="any",
                outgoing_interface="",
                service="any",
                weight=1,
                time_obj="",
            )

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_build_policy_route_batch_config_payloads_keeps_empty_strings_unchanged(self) -> None:
        payloads = build_policy_route_batch_config_payloads(
            count=2,
            increment=True,
            source_network="srcNet",
            source_network_is_group=False,
            dst_network="any",
            dst_network_is_group=False,
            next_hop_ip="",
            in_interface="GE0_4",
            outgoing_interface="tunnel64",
            service="any",
            weight=100,
            time_obj="",
            ip_link_name="13-96",
        )

        self.assertEqual(len(payloads), 2)
        self.assertEqual(payloads[0]["val"]["forwarding_paths"][0]["next_hop_ip"], "")
        self.assertEqual(payloads[1]["val"]["forwarding_paths"][0]["next_hop_ip"], "")
        # 非空字符串仍参与编号
        self.assertEqual(
            payloads[1]["val"]["forwarding_paths"][0]["health_check"],
            {"type": "iplink", "name": "13-97"},
        )

    def test_execute_policy_route_batch_config(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            payloads = build_policy_route_batch_config_payloads(
                count=2,
                source_network="srcNet",
                source_network_is_group=False,
                dst_network="any",
                dst_network_is_group=False,
                next_hop_ip="1.1.1.1",
                in_interface="any",
                outgoing_interface="",
                service="any",
                weight=1,
                time_obj="",
            )
            with patch(
                "atomic_ops.runner.policy_route.request_json",
                side_effect=[(200, {"val": {"id": 11}}, "{}"), (200, {"val": {"id": 12}}, "{}")],
            ) as request:
                result = execute_policy_route_batch_config(
                    op_id="fw_config_policy_route",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payloads=payloads,
                    page=1,
                    size=40,
                    route_type="ipv4",
                    verify_tls=False,
                    timeout=10,
                )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["created_count"], 2)
        self.assertEqual(result["failed_count"], 0)
        self.assertEqual(request.call_count, 2)
        self.assertEqual(result["created"][0]["policy_route_id"], 11)
        self.assertEqual(result["created"][1]["policy_route_id"], 12)

    def test_execute_policy_route_batch_config_partial_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            payloads = build_policy_route_batch_config_payloads(
                count=2,
                source_network="srcNet",
                source_network_is_group=False,
                dst_network="any",
                dst_network_is_group=False,
                next_hop_ip="1.1.1.1",
                in_interface="any",
                outgoing_interface="",
                service="any",
                weight=1,
                time_obj="",
            )
            with patch(
                "atomic_ops.runner.policy_route.request_json",
                side_effect=[(200, {"val": {"id": 21}}, "{}"), (500, {"errCode": 1, "errMsg": "rejected"}, "{}")],
            ) as request:
                result = execute_policy_route_batch_config(
                    op_id="fw_config_policy_route",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payloads=payloads,
                    page=1,
                    size=40,
                    route_type="ipv4",
                    verify_tls=False,
                    timeout=10,
                )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["created_count"], 1)
        self.assertEqual(result["failed_count"], 1)
        self.assertEqual(result["failed"][0]["index"], 2)
        self.assertEqual(result["failed"][0]["error_code"], "RUNNER_CONFIG_REJECTED")


class AddressObjectPayloadTests(unittest.TestCase):
    def test_build_ipv4_address_object_payload(self) -> None:
        payload = build_address_object_payload(
            object_name="atomicSrc1921680016",
            ipaddr="192.168.0.0",
            mask="16",
            object_desc=None,
        )

        self.assertEqual(payload["val"]["name"], "atomicSrc1921680016")
        self.assertEqual(payload["val"]["type"], 4)
        self.assertEqual(payload["val"]["networks"][0]["ipaddr"], "192.168.0.0")
        self.assertEqual(payload["val"]["networks"][0]["mask"], "16")

    def test_rejects_address_object_name_with_underscore(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_address_object_payload(
                object_name="atomic_src",
                ipaddr="192.168.0.0",
                mask="16",
                object_desc=None,
            )

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_accepts_address_object_name_with_dot_chinese_hyphen(self) -> None:
        for name in ("OBJ-SRC-192", "name.1", "测试对象", "a"):
            payload = build_address_object_payload(
                object_name=name,
                ipaddr="192.168.0.0",
                mask="16",
                object_desc=None,
            )
            self.assertEqual(payload["val"]["name"], name)

    def test_rejects_address_object_name_too_long(self) -> None:
        with self.assertRaises(RunnerError):
            build_address_object_payload(
                object_name="a" * 32,
                ipaddr="192.168.0.0",
                mask="16",
                object_desc=None,
            )

    def test_rejects_address_object_name_dot_or_double_dot(self) -> None:
        for name in (".", ".."):
            with self.assertRaises(RunnerError):
                build_address_object_payload(
                    object_name=name,
                    ipaddr="192.168.0.0",
                    mask="16",
                    object_desc=None,
                )

    def test_rejects_address_object_name_with_idmc_prefix(self) -> None:
        with self.assertRaises(RunnerError):
            build_address_object_payload(
                object_name="IDMC-xxx",
                ipaddr="192.168.0.0",
                mask="16",
                object_desc=None,
            )

    def test_build_ipv4_payload_with_excluded_networks(self) -> None:
        payload = build_address_object_payload(
            object_name="srcWithExcl",
            ipaddr="192.168.0.0",
            mask="16",
            object_desc=None,
            exclnetworks=[{"ipaddr": "192.168.0.5", "mask": ""}],
        )
        self.assertEqual(payload["val"]["exclranges"], [])
        self.assertEqual(payload["val"]["exclnetworks"], [{"ipaddr": "192.168.0.5", "mask": ""}])

    def test_build_ipv4_payload_with_excluded_ranges(self) -> None:
        payload = build_address_object_payload(
            object_name="srcWithExclRng",
            ipaddr="192.168.0.0",
            mask="16",
            object_desc=None,
            exclranges=[{"s_start": 1, "s_end": 10}],
        )
        self.assertEqual(payload["val"]["exclranges"], [{"s_start": 1, "s_end": 10}])
        self.assertEqual(payload["val"]["exclnetworks"], [])

    def test_build_ipv6_payload_with_excluded_networks(self) -> None:
        payload = build_address_object_payload(
            object_name="v6SrcWithExcl",
            ipaddr="2001::",
            mask="64",
            object_desc=None,
            ip_version=6,
            exclnetworks=[{"ipaddr": "2001::1", "mask": ""}],
        )
        self.assertEqual(payload["val"]["networks"][0]["ipaddr"], "2001::")
        self.assertEqual(payload["val"]["networks"][0]["mask"], "64")
        self.assertEqual(payload["val"]["exclnetworks"], [{"ipaddr": "2001::1", "mask": ""}])

    def test_build_ipv6_payload_from_range(self) -> None:
        payload = build_address_object_payload(
            object_name="ipv6dizhi",
            object_desc="",
            ip_version=6,
            ranges=[{
                "start": "2001:db8:0:100::6400:19",
                "end": "2001:db8:0:100::6400:1c",
            }],
        )
        self.assertEqual(payload["val"]["type"], 5)
        self.assertEqual(payload["val"]["networks"], [])
        self.assertEqual(payload["val"]["ranges"], [{
            "start": "2001:db8:0:100::6400:19",
            "end": "2001:db8:0:100::6400:1c",
        }])
        self.assertEqual(payload["val"]["desc"], "")

    def test_rejects_reversed_address_object_range(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_address_object_payload(
                object_name="ipv6dizhi",
                object_desc="",
                ip_version=6,
                ranges=[{"start": "2001::2", "end": "2001::1"}],
            )
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_requires_network_or_range(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_address_object_payload(
                object_name="ipv6dizhi",
                object_desc="",
                ip_version=6,
            )
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_rejects_ipv6_mask_beyond_128(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_address_object_payload(
                object_name="v6BadMask",
                ipaddr="2001::",
                mask="129",
                object_desc=None,
                ip_version=6,
            )
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_rejects_ipv4_ipaddr_for_ipv6_payload(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_address_object_payload(
                object_name="v6WrongIp",
                ipaddr="192.168.0.0",
                mask="24",
                object_desc=None,
                ip_version=6,
            )
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_rejects_exclnetworks_non_list(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_address_object_payload(
                object_name="badExcl",
                ipaddr="192.168.0.0",
                mask="16",
                object_desc=None,
                exclnetworks="not-a-list",
            )
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_rejects_exclnetworks_missing_ipaddr(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_address_object_payload(
                object_name="badExcl",
                ipaddr="192.168.0.0",
                mask="16",
                object_desc=None,
                exclnetworks=[{"mask": "24"}],
            )
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_rejects_exclnetworks_wrong_ip_version(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_address_object_payload(
                object_name="badExcl",
                ipaddr="192.168.0.0",
                mask="16",
                object_desc=None,
                ip_version=6,
                exclnetworks=[{"ipaddr": "192.168.0.5", "mask": ""}],
            )
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_build_ipv6_update_payload(self) -> None:
        payload = build_address_object_update_payload(
            object_name="v6Src",
            ipaddr="2001::",
            mask="64",
            object_desc=None,
            ip_version=6,
            exclnetworks=[{"ipaddr": "2001::1", "mask": ""}],
        )
        self.assertEqual(payload["id"], "v6Src")
        self.assertEqual(payload["val"]["networks"][0]["ipaddr"], "2001::")
        self.assertEqual(payload["val"]["exclnetworks"], [{"ipaddr": "2001::1", "mask": ""}])


class Ospfv2PayloadTests(unittest.TestCase):
    def test_build_global_payload(self) -> None:
        payload = build_ospfv2_global_payload(
            entry_id="0",
            enable=True,
            router_id="10.113.55.51",
            originate=True,
            always=True,
        )

        self.assertEqual(
            payload,
            {
                "id": "0",
                "val": {
                    "enable": True,
                    "routerId": "10.113.55.51",
                    "originate": True,
                    "always": True,
                },
            },
        )

    def test_rejects_invalid_router_id(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_ospfv2_global_payload(
                entry_id="0",
                enable=True,
                router_id="not-an-ip",
                originate=True,
                always=True,
            )

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_build_redistribution_payload(self) -> None:
        payload = build_ospfv2_redistribution_payload(
            entry_id="0",
            redistribute=["connected=333", "static=666", "rip=333"],
        )

        self.assertEqual(payload["id"], "0")
        self.assertEqual(
            payload["val"]["redistribute"],
            [
                {"protocol": "connected", "metric": "333"},
                {"protocol": "static", "metric": "666"},
                {"protocol": "rip", "metric": "333"},
            ],
        )

    def test_rejects_unsupported_redistribution_protocol(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_ospfv2_redistribution_payload(entry_id="0", redistribute=["bgp=10"])

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_build_network_create_and_update_payloads(self) -> None:
        create_payload = build_ospfv2_network_payload(network="191.0.0.0/24", area="0")
        update_payload = build_ospfv2_network_payload(network="191.0.0.0/24", area="0", entry_id="7")

        self.assertEqual(create_payload, {"val": {"network": "191.0.0.0/24", "area": "0"}})
        self.assertEqual(update_payload["id"], "7")
        self.assertEqual(update_payload["val"]["network"], "191.0.0.0/24")

    def test_rejects_invalid_network_cidr(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_ospfv2_network_payload(network="999.0.0.0/24", area="0")

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_build_delete_payload(self) -> None:
        self.assertEqual(build_ospfv2_delete_payload(entry_id="12"), {"id": "12"})

    def test_build_interface_payload(self) -> None:
        payload = build_ospfv2_interface_payload(
            interface="bvi109",
            cost="1",
            priority="1",
            hello_interval="10",
            retransmit_interval="5",
            dead_interval="40",
            transmit_delay="1",
            type_network=0,
            int_auth_mode=0,
            bfd_enable=True,
            detect_multiplier=3,
            min_rx_interval=300,
            min_tx_interval=300,
            entry_id="9",
        )

        self.assertEqual(payload["id"], "9")
        self.assertEqual(payload["val"]["interface"], "bvi109")
        self.assertEqual(payload["val"]["helloInterval"], "10")
        self.assertEqual(payload["val"]["typeNetwork"], 0)
        self.assertTrue(payload["val"]["bfdEnable"])

    def test_update_op_requires_id(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_ospfv2_payload(
                "fw_config_ospfv2_network_update",
                {"network": "191.0.0.0/24", "area": "0"},
            )

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")


class Ospfv3BfdPayloadTests(unittest.TestCase):
    def test_build_ospfv3_global_payload(self) -> None:
        payload = build_ospfv3_global_payload(entry_id="0", enable=True, router_id="10.113.55.52")

        self.assertEqual(payload, {"id": "0", "val": {"enable": True, "routerId": "10.113.55.52"}})

    def test_build_ospfv3_redistribution_payload(self) -> None:
        payload = build_ospfv3_redistribution_payload(entry_id="0", redistribute=["connected=333", "static=333"])

        self.assertEqual(
            payload,
            {
                "id": "0",
                "val": {
                    "redistribute": [
                        {"protocol": "connected", "metric": "333"},
                        {"protocol": "static", "metric": "333"},
                    ]
                },
            },
        )

    def test_rejects_ospfv3_rip_redistribution(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_ospfv3_redistribution_payload(entry_id="0", redistribute=["rip=333"])

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_build_ospfv3_network_create_and_update_payloads(self) -> None:
        create_payload = build_ospfv3_network_payload(interface="bvi109", area="0")
        update_payload = build_ospfv3_network_payload(interface="bvi109", area="0", entry_id="8")

        self.assertEqual(create_payload, {"val": {"interface": "bvi109", "area": "0"}})
        self.assertEqual(update_payload["id"], "8")

    def test_build_ospfv3_interface_payload(self) -> None:
        payload = build_ospfv3_interface_payload(
            interface="bvi109",
            cost="1",
            priority="1",
            hello_interval="10",
            retransmit_interval="5",
            dead_interval="40",
            transmit_delay="1",
            type_network=0,
            entry_id="9",
        )

        self.assertEqual(payload["id"], "9")
        self.assertEqual(payload["val"]["interface"], "bvi109")
        self.assertEqual(payload["val"]["typeNetwork"], 0)

    def test_build_bfd_global_payload(self) -> None:
        payload = build_bfd_global_payload(entry_id="0", enable=True)

        self.assertEqual(payload, {"id": "0", "val": {"enable": True}})

    def test_ospfv3_update_op_requires_id(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_ospfv3_bfd_payload(
                "fw_config_ospfv3_network_update",
                {"interface": "bvi109", "area": "0"},
            )

        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")


class SessionFileTests(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "Windows ACL 模型下 Unix 权限位无意义，仅 Linux/macOS 验证")
    def test_write_and_read_session_file_with_private_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "session.json"
            write_session_file(
                path,
                base_url="https://10.0.0.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )

            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            payload = read_session_file(path)
            self.assertEqual(payload["session_value"], "abc123")

    @unittest.skipIf(sys.platform == "win32", "Windows ACL 模型下 Unix 权限位无意义，仅 Linux/macOS 验证")
    def test_rejects_broad_session_file_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "session.json"
            path.write_text(json.dumps({"session_value": "abc123"}), encoding="utf-8")
            os.chmod(path, 0o644)

            with self.assertRaises(RunnerError) as context:
                read_session_file(path)

        self.assertEqual(context.exception.error_code, "RUNNER_SESSION_INVALID")


class NgfwLoginTests(unittest.TestCase):
    def test_login_returns_session_value_from_auth_response(self) -> None:
        with patch("atomic_ops.runner.ngfw_login._encrypt_password", return_value="encrypted"):
            with patch(
                "atomic_ops.runner.ngfw_login.request_json",
                return_value=(200, {"token": "abc123"}, "{}"),
            ):
                result = login(
                    base_url="https://10.0.0.1",
                    username="admin",
                    password_value="pw",
                    timeout=10,
                    verify_tls=False,
                    change_default_password=False,
                    replacement_value=None,
                )

        self.assertEqual(result["session_value"], "abc123")

    def test_login_requires_explicit_default_password_change(self) -> None:
        with patch("atomic_ops.runner.ngfw_login._encrypt_password", return_value="encrypted"):
            with patch(
                "atomic_ops.runner.ngfw_login.request_json",
                return_value=(200, {"errCode": "eChangDeafPwd"}, "{}"),
            ):
                with self.assertRaises(RunnerError) as context:
                    login(
                        base_url="https://10.0.0.1",
                        username="admin",
                        password_value="pw",
                        timeout=10,
                        verify_tls=False,
                        change_default_password=False,
                        replacement_value=None,
                    )

        self.assertEqual(context.exception.error_code, "RUNNER_LOGIN_FAILED")

    def test_login_http_400_changepwd_errcode_routes_to_change(self) -> None:
        """设备用 HTTP 400 + errCode=eChangDeafPwd 表达改密要求（DUT3 实测形态）。

        修复前 `_login_once` 在非 2xx 一律抛错，使 `--change-default-password`
        的改密通道不可达；修复后应真正走到 changeDefPwd 并用新密码登录。
        """
        responses = [
            (400, {"errCode": "eChangDeafPwd", "errMsg": "需要修改默认密码后才能登录"}, "{}"),
            (200, {"msg": "success"}, "{}"),
            (200, {"token": "abc123"}, "{}"),
        ]
        with patch("atomic_ops.runner.ngfw_login._encrypt_password", return_value="encrypted"):
            with patch(
                "atomic_ops.runner.ngfw_login.request_json", side_effect=responses
            ) as mocked:
                result = login(
                    base_url="https://10.0.0.1",
                    username="audit",
                    password_value="pw",
                    timeout=10,
                    verify_tls=False,
                    change_default_password=True,
                    replacement_value="newpw",
                )

        self.assertEqual(result["session_value"], "abc123")
        urls = [call.args[1] for call in mocked.call_args_list]
        self.assertEqual(len(urls), 3)
        self.assertTrue(urls[0].endswith("/api/v1/auth"))
        self.assertTrue(urls[1].endswith("/api/v1/changeDefPwd"))
        self.assertTrue(urls[2].endswith("/api/v1/auth"))

    def test_login_http_400_other_errcode_still_fails(self) -> None:
        """非改密类 errCode（如口令不符）语义不变：仍抛 RUNNER_LOGIN_FAILED。"""
        with patch("atomic_ops.runner.ngfw_login._encrypt_password", return_value="encrypted"):
            with patch(
                "atomic_ops.runner.ngfw_login.request_json",
                return_value=(400, {"errCode": "eAuthPasswordMismatch"}, "{}"),
            ):
                with self.assertRaises(RunnerError) as context:
                    login(
                        base_url="https://10.0.0.1",
                        username="audit",
                        password_value="pw",
                        timeout=10,
                        verify_tls=False,
                        change_default_password=False,
                        replacement_value=None,
                    )

        self.assertEqual(context.exception.error_code, "RUNNER_LOGIN_FAILED")
        self.assertEqual(context.exception.details.get("err_code"), "eAuthPasswordMismatch")

    def test_login_http_400_without_errcode_still_fails(self) -> None:
        """非 2xx 且 body 无 errCode：保持原行为（RUNNER_LOGIN_FAILED）。"""
        with patch("atomic_ops.runner.ngfw_login._encrypt_password", return_value="encrypted"):
            with patch(
                "atomic_ops.runner.ngfw_login.request_json", return_value=(400, {}, "{}")
            ):
                with self.assertRaises(RunnerError) as context:
                    login(
                        base_url="https://10.0.0.1",
                        username="audit",
                        password_value="pw",
                        timeout=10,
                        verify_tls=False,
                        change_default_password=False,
                        replacement_value=None,
                    )

        self.assertEqual(context.exception.error_code, "RUNNER_LOGIN_FAILED")
        self.assertEqual(context.exception.details.get("status_code"), 400)


class RunCommandEnvelopeTests(unittest.TestCase):
    def test_wraps_runner_payload_in_fixed_envelope(self) -> None:
        envelope = _to_run_envelope(
            {
                "op_id": "fw_config_object",
                "status": "dry_run",
                "execute_required": True,
                "request": {"method": "POST"},
            }
        )

        self.assertEqual(envelope["op_id"], "fw_config_object")
        self.assertEqual(envelope["status"], "dry_run")
        self.assertEqual(envelope["error_type"], "NONE")
        self.assertEqual(envelope["diag_snapshot_ref"], "")
        self.assertEqual(envelope["data"], {"execute_required": True, "request": {"method": "POST"}})

    def test_wraps_rollback_context_when_contract_exists(self) -> None:
        fake_repo = SimpleNamespace(
            read_operation=lambda op_id: SimpleNamespace(
                data={
                    "side_effect": "state_mutation",
                    "rollback_strategy": {
                        "type": "inverse_op",
                        "op_id": "fw_delete_policy_route",
                        "snapshot_required": False,
                        "required_inputs": ["policy_route_id"],
                    },
                }
            )
        )
        with patch("atomic_ops.commands.run.Repository.from_default_cache", return_value=fake_repo):
            envelope = _to_run_envelope(
                {
                    "op_id": "fw_config_policy_route",
                    "status": "success",
                    "policy_route_id": "pbr-001",
                }
            )

        rollback_context = envelope["metadata"]["rollback_context"]
        self.assertEqual(rollback_context["strategy"], "inverse_op")
        self.assertEqual(rollback_context["op_id"], "fw_delete_policy_route")
        self.assertEqual(rollback_context["inputs"], {"policy_route_id": "pbr-001"})

    def test_cli_dry_run_json_uses_fixed_envelope(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "object",
                    "config",
                    "--object-name",
                    "srcObj",
                    "--ipaddr",
                    "192.168.0.0",
                    "--mask",
                    "16",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_object")
        self.assertEqual(payload["status"], "dry_run")
        self.assertEqual(payload["error_type"], "NONE")
        self.assertEqual(payload["diag_snapshot_ref"], "")
        self.assertNotIn("request", payload)
        self.assertTrue(payload["data"]["execute_required"])
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())

    def test_cli_interface_bvi_post_generates_payload(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "interface",
                    "create",
                    "--interface-kind",
                    "bvi",
                    "--id",
                    "bvi109",
                    "--ip-address",
                    "191.109.0.31/24",
                    "--ip-address",
                    "2091:109::31/64",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_interface")
        self.assertEqual(payload["data"]["request"]["method"], "POST")


class RollbackContractTests(unittest.TestCase):
    def test_readiness_passes_inverse_policy_route_contract(self) -> None:
        data = {
            "side_effect": "state_mutation",
            "parameters": {},
            "returns": {"data": {"policy_route_id": "<id>"}},
            "rollback_strategy": {
                "type": "inverse_op",
                "op_id": "fw_delete_policy_route",
                "snapshot_required": False,
                "required_inputs": ["policy_route_id"],
            },
            "post_verify": {"op_id": "fw_verify_policy_route", "expected_state": "absent"},
        }

        report = readiness_report(
            "fw_config_policy_route",
            data,
            {"fw_delete_policy_route", "fw_verify_policy_route"}.__contains__,
        )

        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["rollback_strategy"], "inverse_op")
        self.assertEqual(report["missing"], [])

    def test_validate_blocks_restore_snapshot_without_snapshot(self) -> None:
        data = {
            "side_effect": "state_mutation",
            "rollback_strategy": {
                "type": "restore_snapshot",
                "snapshot_required": True,
                "required_inputs": [],
            },
        }

        findings = validate_rollback_contract("fw_update_policy_route", data, set().__contains__)

        self.assertIn("ROLLBACK_PRE_SNAPSHOT_MISSING", {finding.finding_type for finding in findings})
        self.assertIn("ROLLBACK_APPLY_MISSING", {finding.finding_type for finding in findings})

    def test_cli_validate_rollback_uses_repo_contracts(self) -> None:
        fake_repo = _FakeRepo(
            {
                "fw_config_policy_route": {
                    "side_effect": "state_mutation",
                    "returns": {"data": {"policy_route_id": "<id>"}},
                    "rollback_strategy": {
                        "type": "inverse_op",
                        "op_id": "fw_delete_policy_route",
                        "snapshot_required": False,
                        "required_inputs": ["policy_route_id"],
                    },
                    "post_verify": {"op_id": "fw_verify_policy_route", "expected_state": "absent"},
                },
                "fw_delete_policy_route": {"side_effect": "observation"},
                "fw_verify_policy_route": {"side_effect": "observation"},
            }
        )
        stdout = io.StringIO()

        with patch("atomic_ops.commands.validate.Repository.from_default_cache", return_value=fake_repo):
            with contextlib.redirect_stdout(stdout):
                exit_code = cli_main(["validate", "--check", "rollback", "--format", "json"])

        payload = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, 0)
        self.assertEqual(payload["status"], "passed")
        self.assertEqual(payload["error_count"], 0)

    def test_cli_rollback_check_blocks_irreversible_contract(self) -> None:
        fake_repo = _FakeRepo(
            {
                "fw_clear_policy_route_hitcount": {
                    "side_effect": "destructive",
                    "rollback_strategy": {
                        "type": "irreversible",
                        "snapshot_required": False,
                        "required_inputs": [],
                        "notes": "hitcount cannot be restored after clear",
                    },
                    "post_verify": {"op_id": "fw_verify_policy_route", "expected_state": "hitcount_zero"},
                },
                "fw_verify_policy_route": {"side_effect": "observation"},
            }
        )
        stdout = io.StringIO()

        with patch("atomic_ops.commands.rollback.Repository.from_default_cache", return_value=fake_repo):
            with contextlib.redirect_stdout(stdout):
                exit_code = cli_main(
                    [
                        "rollback",
                        "check",
                        "--op",
                        "fw_clear_policy_route_hitcount",
                        "--format",
                        "json",
                    ]
                )

        payload = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, 1)
        self.assertEqual(payload["status"], "blocked")
        self.assertEqual(payload["rollback_strategy"], "irreversible")


class _FakeRepo:
    def __init__(self, documents: dict[str, dict[str, object]]) -> None:
        self.documents = documents
        self.is_stale = False

    def metadata_summary(self) -> dict[str, object]:
        return {"last_sync_status": "SYNCED"}

    def list_operations(self, device: str | None = None) -> list[object]:
        return [SimpleNamespace(op_id=op_id) for op_id in sorted(self.documents)]

    def read_operation(self, op_id: str) -> object:
        return SimpleNamespace(data=self.documents[op_id])
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/intf"))
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["type"], 14)
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["bvi"]["instance"], 109)
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())

    def test_cli_interface_get_sends_no_body(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_verify_interface",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["data"]["request"]["method"], "GET")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/intf"))
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_interface_delete_uses_query_id_and_no_body(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_delete_interface",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--id",
                    "GE0_2.106",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["data"]["request"]["method"], "DELETE")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/intf?id=GE0_2.106"))
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_interface_batch_delete_uses_batch_body(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_delete_batch_interface",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--id",
                    "bvi109",
                    "--id",
                    "GE0_2.106",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/batch"))
        self.assertEqual(payload["data"]["request"]["payload"]["batch"][0]["body"], {"id": ["bvi109"]})
        self.assertEqual(payload["data"]["request"]["payload"]["batch"][1]["body"], {"id": ["GE0_2.106"]})

    def test_cli_ospfv2_post_dry_run_json_uses_fixed_envelope(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_config_ospfv2_network",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--network",
                    "191.0.0.0/24",
                    "--area",
                    "0",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_ospfv2_network")
        self.assertEqual(payload["status"], "dry_run")
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["network"], "191.0.0.0/24")
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())

    def test_cli_policy_route_ipv6_post_dry_run_json_uses_fixed_envelope(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_config_policy_route",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--policy-route-type",
                    "ipv6",
                    "--source-network",
                    "any",
                    "--dst-network",
                    "any",
                    "--next-hop-ip",
                    "2091::1",
                    "--in-interface",
                    "any",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_policy_route")
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["type"], "ipv6")
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["forwarding_paths"][0]["weight"], 100)
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())

    def test_cli_policy_route_outgoing_interface_only_dry_run_json(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_config_policy_route",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--source-network",
                    "any",
                    "--dst-network",
                    "any",
                    "--in-interface",
                    "GE0_2.106",
                    "--outgoing-interface",
                    "tunnel2",
                    "--weight",
                    "123",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        forwarding_path = payload["data"]["request"]["payload"]["val"]["forwarding_paths"][0]
        self.assertEqual(payload["op_id"], "fw_config_policy_route")
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["type"], "ipv4")
        self.assertEqual(forwarding_path["next_hop_ip"], "")
        self.assertEqual(forwarding_path["outgoing_interface"], "tunnel2")
        self.assertEqual(forwarding_path["weight"], 123)
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())

    def test_cli_policy_route_get_uses_query_and_no_body(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_verify_policy_route",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--policy-route-type",
                    "ipv6",
                    "--page",
                    "1",
                    "--size",
                    "40",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["data"]["request"]["method"], "GET")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/policyroute?page=1&size=40&is_ip6=true"))
        self.assertIsNone(payload["data"]["request"]["payload"])
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())

    def test_cli_policy_route_delete_uses_query_id_and_no_body(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_delete_policy_route",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--id",
                    "15",
                    "--policy-route-type",
                    "ipv6",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["data"]["request"]["method"], "DELETE")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/policyroute?id=15&is_ip6=true"))
        self.assertIsNone(payload["data"]["request"]["payload"])
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())

    def test_cli_policy_route_priority_uses_pridpriconf(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_update_policy_route_priority",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--targetsite",
                    "before",
                    "--targetid",
                    "1",
                    "--moveid",
                    "15",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/pridpriconf"))
        self.assertEqual(
            payload["data"]["request"]["payload"],
            {"val": {"targetsite": "before", "targetid": 1, "moveid": 15, "is_ip6": False}},
        )
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())

    def test_cli_ospfv2_network_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_delete_ospfv2_network",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--id",
                    "7",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_ospfv2_network")
        self.assertEqual(payload["data"]["request"]["method"], "DELETE")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/ospfnetwork?id=7"))
        self.assertIsNone(payload["data"]["request"]["payload"])
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())

    def test_cli_ospfv2_interface_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_delete_ospfv2_interface",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--id",
                    "GE0_12",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["data"]["request"]["method"], "DELETE")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/ospfinterface?id=GE0_12"))
        self.assertIsNone(payload["data"]["request"]["payload"])
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())

    def test_cli_ospfv2_paginated_get_dry_run_json_uses_fixed_envelope(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_verify_ospfv2_neighbor",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--page",
                    "2",
                    "--size",
                    "10",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_ospfv2_neighbor")
        self.assertEqual(payload["data"]["request"]["method"], "GET")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/ospfneighbor?page=2&size=10"))
        self.assertIsNone(payload["data"]["request"]["payload"])
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())

    def test_cli_ospfv3_post_dry_run_json_uses_fixed_envelope(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_config_ospfv3_network",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--interface",
                    "bvi109",
                    "--area",
                    "0",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_ospfv3_network")
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertEqual(payload["data"]["request"]["payload"], {"val": {"interface": "bvi109", "area": "0"}})
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())

    def test_cli_bfd_paginated_get_dry_run_json_uses_fixed_envelope(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "fw_verify_bfd_session",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "--page",
                    "3",
                    "--size",
                    "20",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_bfd_session")
        self.assertEqual(payload["data"]["request"]["method"], "GET")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/bfdsession?page=3&size=20"))
        self.assertIsNone(payload["data"]["request"]["payload"])
        self.assertIn("TLS_VERIFY_DISABLED", stderr.getvalue())


class Ospfv2ExecuteTests(unittest.TestCase):
    def test_execute_get_sends_no_json_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.ospfv2.request_json", return_value=(200, {"items": []}, "{}")) as request:
                result = execute_ospfv2(
                    op_id="fw_verify_ospfv2_neighbor",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payload=None,
                    page=1,
                    size=40,
                    verify_tls=False,
                    timeout=10,
                )

        self.assertEqual(result["status"], "success")
        request.assert_called_once()
        args, kwargs = request.call_args
        self.assertEqual(args[0], "GET")
        self.assertTrue(args[1].endswith("/api/v1/ospfneighbor?page=1&size=40"))
        self.assertIsNone(kwargs["json_payload"])
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer abc123")

    def test_execute_ospfv2_network_delete_uses_query_id(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.ospfv2.request_json", return_value=(200, {"ok": True}, "{}")) as request:
                result = execute_ospfv2(
                    op_id="fw_delete_ospfv2_network",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="AuthorizationToken",
                    payload={"id": "7"},
                    page=1,
                    size=40,
                    verify_tls=False,
                    timeout=10,
                )

        self.assertEqual(result["status"], "success")
        request.assert_called_once()
        args, kwargs = request.call_args
        self.assertEqual(args[0], "DELETE")
        self.assertTrue(args[1].endswith("/api/v1/ospfnetwork?id=7"))
        self.assertIsNone(kwargs["json_payload"])
        self.assertEqual(kwargs["headers"]["AuthorizationToken"], "abc123")

    def test_execute_ospfv2_interface_delete_uses_query_id(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.ospfv2.request_json", return_value=(200, {"ok": True}, "{}")) as request:
                result = execute_ospfv2(
                    op_id="fw_delete_ospfv2_interface",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payload={"id": "GE0_12"},
                    page=1,
                    size=40,
                    verify_tls=False,
                    timeout=10,
                )

        self.assertEqual(result["status"], "success")
        args, kwargs = request.call_args
        self.assertEqual(args[0], "DELETE")
        self.assertTrue(args[1].endswith("/api/v1/ospfinterface?id=GE0_12"))
        self.assertIsNone(kwargs["json_payload"])


class InterfaceCliTests(unittest.TestCase):
    def test_cli_interface_get_with_page_and_size(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "interface",
                    "verify",
                    "--page",
                    "2",
                    "--size",
                    "20",
                ]
            )

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["data"]["request"]["method"], "GET")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/intf?page=2&size=20"))
        self.assertEqual(payload["data"]["request"]["query"], {"page": 2, "size": 20})
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_interface_get_rejects_invalid_page(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "--format",
                    "json",
                    "--base-url",
                    "https://192.0.2.1",
                    "interface",
                    "verify",
                    "--page",
                    "0",
                ]
            )

        self.assertNotEqual(exit_code, 0)
        self.assertIn("must be a positive integer", stderr.getvalue())

    def test_cli_interface_update_sets_dhcp_address_modes(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run", "--format", "json", "--base-url", "https://192.0.2.1",
                    "interface", "update",
                    "--id", "GE0_9",
                    "--interface-kind", "physical",
                    "--ipv4-address-mode", "1",
                    "--ipv6-address-mode", "1",
                    "--no-ipv6-install-default-route",
                ]
            )

        self.assertEqual(exit_code, 0, stderr.getvalue())
        payload = json.loads(stdout.getvalue())
        val = payload["data"]["request"]["payload"]["val"]
        self.assertEqual(val["ipv4_address_mode_config"]["address_mode"], 1)
        self.assertEqual(
            val["ipv6_address_mode_config"],
            {"dhcp_client_setting": {}, "address_mode": 1, "install_default_route": False},
        )
        self.assertEqual(val["ip_addresses"], [])

    def test_cli_interface_status_dry_run_fixes_intf_stats(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run", "--format", "json", "--base-url", "https://192.0.2.1",
                    "interface", "status",
                    "--page", "1",
                    "--size", "40",
                ]
            )

        self.assertEqual(exit_code, 0, stderr.getvalue())
        payload = json.loads(stdout.getvalue())["data"]
        self.assertEqual(payload["request"]["method"], "GET")
        self.assertTrue(
            payload["request"]["url"].endswith("/api/v1/intf?intfStats=true&page=1&size=40")
        )
        self.assertEqual(
            payload["request"]["query"], {"intfStats": "true", "page": 1, "size": 40}
        )
        self.assertIsNone(payload["request"]["payload"])

    def test_cli_interface_status_dry_run_without_pagination(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run", "--format", "json", "--base-url", "https://192.0.2.1",
                    "interface", "status",
                ]
            )

        self.assertEqual(exit_code, 0, stderr.getvalue())
        payload = json.loads(stdout.getvalue())["data"]
        self.assertTrue(payload["request"]["url"].endswith("/api/v1/intf?intfStats=true"))

    def test_cli_interface_disable_dry_run_plans_read_then_put(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run", "--format", "json", "--base-url", "https://192.0.2.1",
                    "interface", "disable", "--id", "GE0_9",
                ]
            )

        self.assertEqual(exit_code, 0, stderr.getvalue())
        payload = json.loads(stdout.getvalue())["data"]
        self.assertEqual(payload["request"]["method"], "PUT")
        self.assertTrue(payload["request"]["url"].endswith("/api/v1/intf"))
        self.assertEqual(payload["read_plan"]["method"], "GET")
        self.assertEqual(payload["entry_id"], "GE0_9")
        self.assertFalse(payload["enabled"])

    def test_cli_interface_enable_dry_run_sets_enabled_true(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run", "--format", "json", "--base-url", "https://192.0.2.1",
                    "interface", "enable", "--id", "GE0_9",
                ]
            )

        self.assertEqual(exit_code, 0, stderr.getvalue())
        payload = json.loads(stdout.getvalue())["data"]
        self.assertEqual(payload["request"]["method"], "PUT")
        self.assertTrue(payload["enabled"])

    def test_cli_interface_disable_requires_id(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run", "--format", "json", "--base-url", "https://192.0.2.1",
                    "interface", "disable",
                ]
            )

        self.assertNotEqual(exit_code, 0)
        self.assertIn("--id", stderr.getvalue())

    def test_cli_interface_disable_rejects_repeated_id(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run", "--format", "json", "--base-url", "https://192.0.2.1",
                    "interface", "disable", "--id", "GE0_9", "--id", "GE0_10",
                ]
            )

        self.assertNotEqual(exit_code, 0)
        self.assertIn("only be provided once", stderr.getvalue())


class InterfaceStatusAndPowerTests(unittest.TestCase):
    def test_status_query_fixes_intf_stats(self) -> None:
        self.assertEqual(build_interface_status_query(), {"intfStats": "true"})
        self.assertEqual(
            build_interface_status_query(page=2, size=40),
            {"intfStats": "true", "page": 2, "size": 40},
        )

    def test_status_query_rejects_non_positive_pagination(self) -> None:
        for kwargs in ({"page": 0}, {"size": -1}):
            with self.assertRaises(RunnerError) as context:
                build_interface_status_query(**kwargs)
            self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_find_interface_entry_handles_flat_and_nested_rows(self) -> None:
        flat = {"name": "GE0_9", "enabled": True, "stat": {}}
        nested = {"id": "GE0_9", "val": {"name": "GE0_9", "enabled": True}}
        self.assertIs(find_interface_entry({"vals": [flat]}, "GE0_9"), flat)
        self.assertIs(find_interface_entry({"vals": [nested]}, "GE0_9"), nested)

        with self.assertRaises(RunnerError) as context:
            find_interface_entry({"vals": [flat]}, "GE0_10")
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

        with self.assertRaises(RunnerError) as context:
            find_interface_entry({}, "GE0_9")
        self.assertEqual(context.exception.error_code, "RUNNER_RESPONSE_INVALID")

    def test_toggle_body_strips_read_only_stat_and_sets_enabled(self) -> None:
        entry = {
            "name": "GE0_9",
            "enabled": True,
            "type": 3,
            "mode": "Route",
            "ip_addresses": ["10.1.1.2/24"],
            "stat": {"dhcp_lease": {}, "dhcpv6_lease": {}},
        }
        body = build_interface_toggle_body(entry, entry_id="GE0_9", enabled=False)
        self.assertEqual(body["id"], "GE0_9")
        self.assertNotIn("stat", body["val"])
        self.assertFalse(body["val"]["enabled"])
        self.assertEqual(body["val"]["ip_addresses"], ["10.1.1.2/24"])
        self.assertEqual(body["val"]["name"], "GE0_9")

    def test_execute_interface_toggle_reads_then_puts_full_body(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            entry = {
                "name": "GE0_9",
                "enabled": True,
                "type": 3,
                "mode": "Route",
                "ip_addresses": [],
                "stat": {"dhcp_lease": {}, "dhcpv6_lease": {}},
            }
            with patch(
                "atomic_ops.runner.interface.request_json",
                side_effect=[
                    (200, {"count": 1, "vals": [entry]}, "{}"),
                    (200, {"msg": "success"}, "{}"),
                ],
            ) as request:
                result = execute_interface_toggle(
                    op_id="fw_disable_interface",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    entry_id="GE0_9",
                    verify_tls=False,
                    timeout=10,
                )

        self.assertEqual(result["status"], "success")
        self.assertFalse(result["enabled"])
        self.assertTrue(result["pre_read"]["previous_enabled"])
        self.assertEqual(result["pre_read"]["previous_stat_present"], True)
        self.assertNotIn("stat", result["readback_val_keys"])
        first, second = request.call_args_list
        self.assertEqual(first.args[0], "GET")
        self.assertTrue(first.args[1].endswith("/api/v1/intf"))
        self.assertEqual(second.args[0], "PUT")
        body = second.kwargs["json_payload"]
        self.assertEqual(body["id"], "GE0_9")
        self.assertNotIn("stat", body["val"])
        self.assertFalse(body["val"]["enabled"])

    def test_execute_interface_status_adds_interface_and_lease_counts(self) -> None:
        rows = [
            {"name": "GE0_9", "stat": {"dhcp_lease": {"ip": "10.1.1.2"}, "dhcpv6_lease": {}}},
            {"name": "GE0_10", "stat": {"dhcp_lease": {}, "dhcpv6_lease": {}}},
            {"name": "GE0_11"},
        ]
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch(
                "atomic_ops.runner.interface.request_json",
                return_value=(200, {"count": 3, "vals": rows}, "{}"),
            ) as request:
                result = execute_interface(
                    op_id="fw_verify_interface_status",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payload=None,
                    verify_tls=False,
                    timeout=10,
                    query={"intfStats": "true"},
                )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["interface_count"], 3)
        self.assertEqual(result["client_lease_count"], 1)
        self.assertTrue(request.call_args.args[1].endswith("/api/v1/intf?intfStats=true"))


class InterfaceExecuteTests(unittest.TestCase):
    def test_execute_interface_get_sends_no_json_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.interface.request_json", return_value=(200, {"vals": []}, "{}")) as request:
                result = execute_interface(
                    op_id="fw_verify_interface",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payload=None,
                    verify_tls=False,
                    timeout=10,
                )

        self.assertEqual(result["status"], "success")
        args, kwargs = request.call_args
        self.assertEqual(args[0], "GET")
        self.assertTrue(args[1].endswith("/api/v1/intf"))
        self.assertIsNone(kwargs["json_payload"])

    def test_execute_interface_get_applies_page_and_size_query(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.interface.request_json", return_value=(200, {"vals": []}, "{}")) as request:
                result = execute_interface(
                    op_id="fw_verify_interface",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payload=None,
                    verify_tls=False,
                    timeout=10,
                    query={"page": 2, "size": 20},
                )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["request"]["query"], {"page": 2, "size": 20})
        args, kwargs = request.call_args
        self.assertEqual(args[0], "GET")
        self.assertTrue(args[1].endswith("/api/v1/intf?page=2&size=20"))
        self.assertIsNone(kwargs["json_payload"])

    def test_execute_interface_delete_uses_query_id(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.interface.request_json", return_value=(200, {"ok": True}, "{}")) as request:
                result = execute_interface(
                    op_id="fw_delete_interface",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="AuthorizationToken",
                    payload={"id": "GE0_2.106"},
                    verify_tls=False,
                    timeout=10,
                )

        self.assertEqual(result["status"], "success")
        args, kwargs = request.call_args
        self.assertEqual(args[0], "DELETE")
        self.assertTrue(args[1].endswith("/api/v1/intf?id=GE0_2.106"))
        self.assertIsNone(kwargs["json_payload"])
        self.assertEqual(kwargs["headers"]["AuthorizationToken"], "abc123")

    def test_execute_interface_bvi_member_rejection_suggests_member_port_setup(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            payload = build_interface_payload(
                interface_kind="bvi",
                entry_id="bvi67",
                mode="Route",
                ip_addresses=[],
                name=None,
                desc="",
                enabled=True,
                parent_name="GE0_2",
                sub_id=None,
                bvi_instance=67,
                bond_id=None,
                bond_members=[],
                bond_mode=5,
                bond_lb=0,
                link_type=None,
                pvid=1,
                allow_pass=None,
                tunnel_type=None,
                src_addr=None,
                dst_addr=None,
                gre_tunnel_type=1,
                gre_key=0,
                gre_check_sum=False,
                gre_keepalive_enable=False,
            )
            with patch(
                "atomic_ops.runner.interface.request_json",
                return_value=(400, {"errCode": "eRequestParam", "errMsg": "添加Vlan接口失败"}, "{}"),
            ):
                with self.assertRaises(RunnerError) as context:
                    execute_interface(
                        op_id="fw_config_interface",
                        base_url="https://192.0.2.1",
                        session_file=session_file,
                        auth_header="AuthorizationToken",
                        payload=payload,
                        verify_tls=False,
                        timeout=10,
                    )

        self.assertEqual(context.exception.error_code, "RUNNER_CONFIG_REJECTED")
        self.assertIsNotNone(context.exception.suggestion)
        self.assertIn("Switch mode", context.exception.suggestion)
        self.assertIn("linkType 1", context.exception.suggestion)

    def test_execute_interface_bvi_without_member_rejection_has_no_member_suggestion(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            payload = build_interface_payload(
                interface_kind="bvi",
                entry_id="bvi67",
                mode="Route",
                ip_addresses=[],
                name=None,
                desc="",
                enabled=True,
                parent_name=None,
                sub_id=None,
                bvi_instance=67,
                bond_id=None,
                bond_members=[],
                bond_mode=5,
                bond_lb=0,
                link_type=None,
                pvid=1,
                allow_pass=None,
                tunnel_type=None,
                src_addr=None,
                dst_addr=None,
                gre_tunnel_type=1,
                gre_key=0,
                gre_check_sum=False,
                gre_keepalive_enable=False,
            )
            with patch(
                "atomic_ops.runner.interface.request_json",
                return_value=(400, {"errCode": "eRequestParam", "errMsg": "添加Vlan接口失败"}, "{}"),
            ):
                with self.assertRaises(RunnerError) as context:
                    execute_interface(
                        op_id="fw_config_interface",
                        base_url="https://192.0.2.1",
                        session_file=session_file,
                        auth_header="AuthorizationToken",
                        payload=payload,
                        verify_tls=False,
                        timeout=10,
                    )

        self.assertIsNone(context.exception.suggestion)


class Ospfv3BfdExecuteTests(unittest.TestCase):
    def test_execute_ospfv3_get_sends_no_json_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.ospfv3_bfd.request_json", return_value=(200, {"items": []}, "{}")) as request:
                result = execute_ospfv3_bfd(
                    op_id="fw_verify_ospfv3_neighbor",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payload=None,
                    page=1,
                    size=40,
                    verify_tls=False,
                    timeout=10,
                )

        self.assertEqual(result["status"], "success")
        args, kwargs = request.call_args
        self.assertEqual(args[0], "GET")
        self.assertTrue(args[1].endswith("/api/v1/ospf6neighbor?page=1&size=40"))
        self.assertIsNone(kwargs["json_payload"])

    def test_execute_bfd_put_sends_enable_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.ospfv3_bfd.request_json", return_value=(200, {"ok": True}, "{}")) as request:
                result = execute_ospfv3_bfd(
                    op_id="fw_config_bfd_global",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payload={"id": "0", "val": {"enable": True}},
                    page=1,
                    size=40,
                    verify_tls=False,
                    timeout=10,
                )

        self.assertEqual(result["status"], "success")
        args, kwargs = request.call_args
        self.assertEqual(args[0], "PUT")
        self.assertTrue(args[1].endswith("/api/v1/bfdconfig"))
        self.assertEqual(kwargs["json_payload"], {"id": "0", "val": {"enable": True}})


class IptunPayloadTests(unittest.TestCase):
    def test_build_4over6_payload(self) -> None:
        payload = build_iptun_payload(
            tunnel_type="4over6", entry_id="tunnel1",
            src_addr="2001::1", dst_addr="2001::2", ip_addresses=["13.0.0.1/24"],
        )
        self.assertEqual(payload["id"], "tunnel1")
        self.assertEqual(payload["val"]["type"], 15)
        self.assertEqual(payload["val"]["ipip"], {"src_addr": "2001::1", "dst_addr": "2001::2"})
        self.assertNotIn("gre", payload["val"])

    def test_build_gre_payload(self) -> None:
        payload = build_iptun_payload(
            tunnel_type="gre", entry_id="tunnel3",
            src_addr="7.7.7.1", dst_addr="7.7.7.2", ip_addresses=["6.6.6.6/24"], gre_key=0,
        )
        self.assertEqual(payload["val"]["type"], 11)
        self.assertEqual(payload["val"]["gre"]["tunnel_type"], 1)
        self.assertEqual(payload["val"]["gre"]["key"], 0)
        self.assertNotIn("ipip", payload["val"])

    def test_build_gre_payload_omits_optional_fields_by_default(self) -> None:
        # 2026-10-12：key/check_sum/keepalive_enable 缺省不携带——部分设备型号的
        # GreLink 模型不含这些字段，恒发会被设备 eConfigWrite 拒绝。
        payload = build_iptun_payload(
            tunnel_type="gre", entry_id="tunnel3",
            src_addr="7.7.7.1", dst_addr="7.7.7.2", ip_addresses=["6.6.6.6/24"],
        )
        gre = payload["val"]["gre"]
        self.assertEqual(gre, {"tunnel_type": 1, "src_addr": "7.7.7.1", "dst_addr": "7.7.7.2"})
        self.assertNotIn("key", gre)
        self.assertNotIn("check_sum", gre)
        self.assertNotIn("keepalive_enable", gre)

    def test_build_gre_payload_includes_explicit_optional_fields(self) -> None:
        payload = build_iptun_payload(
            tunnel_type="gre", entry_id="tunnel3",
            src_addr="7.7.7.1", dst_addr="7.7.7.2", ip_addresses=["6.6.6.6/24"],
            gre_key=7, gre_check_sum=True, gre_keepalive_enable=True,
        )
        gre = payload["val"]["gre"]
        self.assertEqual(gre["key"], 7)
        self.assertTrue(gre["check_sum"])
        self.assertTrue(gre["keepalive_enable"])

    def test_rejects_4over6_with_ipv4_endpoints(self) -> None:
        with self.assertRaises(RunnerError) as context:
            build_iptun_payload(
                tunnel_type="4over6", entry_id="tunnel1",
                src_addr="1.1.1.1", dst_addr="2.2.2.2", ip_addresses=["13.0.0.1/24"],
            )
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_rejects_gre_payload_with_ipip_subobject(self) -> None:
        with self.assertRaises(RunnerError):
            validate_iptun_payload(
                {"id": "tunnel3", "val": {"name": "tunnel3", "type": 11, "ipip": {"src_addr": "1.1.1.1", "dst_addr": "2.2.2.2"}}},
                op_id="fw_config_iptun",
            )

    def test_build_batch_delete_payload(self) -> None:
        payload = build_iptun_batch_delete_payload(entry_ids=["tunnel1", "tunnel2"])
        self.assertEqual(len(payload["batch"]), 2)
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/iptun")
        self.assertEqual(payload["batch"][0]["body"], {"id": ["tunnel1"]})

    def test_rejects_batch_delete_with_wrong_resource(self) -> None:
        with self.assertRaises(RunnerError):
            validate_iptun_payload(
                {"batch": [{"method": "DELETE", "resource": "/api/v1/intf", "body": {"id": ["tunnel1"]}}]},
                op_id="fw_delete_batch_iptun",
            )


class InterfaceTunnelPayloadTests(unittest.TestCase):
    def test_build_tunnel_4over6_payload(self) -> None:
        payload = build_interface_payload(
            interface_kind="tunnel", entry_id="tunnel1",
            tunnel_type="4over6", src_addr="2001::1", dst_addr="2001::2",
            ip_addresses=["3.3.3.3/24"],
        )
        self.assertEqual(payload["val"]["type"], 15)
        self.assertEqual(payload["val"]["mode"], "Route")
        self.assertEqual(payload["val"]["ipip"]["src_addr"], "2001::1")
        self.assertIn("ipv4_address_mode_config", payload["val"])

    def test_rejects_tunnel_create_via_post(self) -> None:
        payload = build_interface_payload(
            interface_kind="tunnel", entry_id="tunnel1",
            tunnel_type="4over6", src_addr="2001::1", dst_addr="2001::2",
        )
        with self.assertRaises(RunnerError) as context:
            validate_interface_payload(payload, op_id="fw_config_interface")
        self.assertIn("PUT and GET only", context.exception.message)

    def test_rejects_tunnel_non_route_mode(self) -> None:
        with self.assertRaises(RunnerError):
            build_interface_payload(
                interface_kind="tunnel", entry_id="tunnel1", mode="Switch",
                tunnel_type="gre", src_addr="1.1.1.1", dst_addr="2.2.2.2",
            )

    def test_interface_gre_explicit_false_is_preserved(self) -> None:
        """2026-11-13：显式 False 必须下发（False ≠ 未传；None 才省略）。"""
        payload = build_interface_payload(
            interface_kind="tunnel", entry_id="tunnel1",
            tunnel_type="gre", src_addr="1.1.1.1", dst_addr="2.2.2.2",
            gre_check_sum=False, gre_keepalive_enable=False,
        )
        gre = payload["val"]["gre"]
        self.assertIs(gre["check_sum"], False)
        self.assertIs(gre["keepalive_enable"], False)
        # 未传（None）仍省略
        payload2 = build_interface_payload(
            interface_kind="tunnel", entry_id="tunnel1",
            tunnel_type="gre", src_addr="1.1.1.1", dst_addr="2.2.2.2",
        )
        self.assertNotIn("check_sum", payload2["val"]["gre"])
        self.assertNotIn("keepalive_enable", payload2["val"]["gre"])


class AliasLookupTests(unittest.TestCase):
    def test_extract_keywords(self) -> None:
        self.assertEqual(extract_alias_keywords("fw_config_pppoe"), ["pppoe"])
        self.assertEqual(extract_alias_keywords("fw_config_security_policy"), ["security-policy"])
        self.assertEqual(extract_alias_keywords("fw_config_southbound_interface"), ["southbound-interface"])
        self.assertEqual(extract_alias_keywords("fw_config_batch_acl_policy"), ["acl-policy"])
        self.assertEqual(extract_alias_keywords("fw_delete_batch_iptun"), ["iptun"])

    def test_find_ops_by_alias_matches_aliases(self) -> None:
        operations = [
            SimpleNamespace(op_id="fw_config_interface", aliases=["pppoe", "subinterface"], tags=["interface"], description="Create interface."),
            SimpleNamespace(op_id="fw_config_acl_policy", aliases=["security-policy"], tags=["acl"], description="ACL policy."),
        ]
        matches = find_ops_by_alias("pppoe", operations)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["op_id"], "fw_config_interface")
        self.assertEqual(matches[0]["matched_field"], "aliases")
        self.assertIn("pppoe", matches[0]["matched_aliases"])

    def test_find_ops_by_alias_matches_description(self) -> None:
        operations = [
            SimpleNamespace(op_id="fw_config_iptun", aliases=[], tags=["iptun"], description="Create an IP tunnel."),
        ]
        matches = find_ops_by_alias("tunnel", operations)
        self.assertEqual(matches[0]["op_id"], "fw_config_iptun")
        self.assertEqual(matches[0]["matched_field"], "description")


class IptunCliDryRunTests(unittest.TestCase):
    def test_cli_iptun_config_4over6_dry_run(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "iptun", "config", "--id", "tunnel1", "--tunnel-type", "4over6",
                 "--src-addr", "2001::1", "--dst-addr", "2001::2", "--ip-address", "13.0.0.1/24"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_iptun")
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["type"], 15)

    def test_cli_iptun_verify_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(["run", "--format", "json", "--base-url", "https://192.0.2.1", "iptun", "verify"])
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_iptun")
        self.assertEqual(payload["data"]["request"]["method"], "GET")

    def test_cli_iptun_delete_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(["run", "--format", "json", "--base-url", "https://192.0.2.1", "iptun", "delete", "--id", "tunnel6"])
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/iptun?id=tunnel6"))


class InterfaceTunnelCliTests(unittest.TestCase):
    def test_cli_interface_update_tunnel_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "interface", "update", "--interface-kind", "tunnel", "--id", "tunnel1",
                 "--tunnel-type", "4over6", "--src-addr", "2001::1", "--dst-addr", "2001::2",
                 "--ip-address", "3.3.3.3/24"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_update_interface")
        self.assertEqual(payload["data"]["request"]["method"], "PUT")
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["type"], 15)

    def test_cli_interface_create_tunnel_rejected(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1", "--verify-tls",
                 "interface", "create", "--interface-kind", "tunnel", "--id", "tunnel1",
                 "--tunnel-type", "4over6", "--src-addr", "2001::1", "--dst-addr", "2001::2",
                 "--ip-address", "3.3.3.3/24"]
            )
        self.assertNotEqual(exit_code, 0)
        payload = json.loads(stderr.getvalue())
        self.assertEqual(payload["error_code"], "RUNNER_VALIDATION_FAILED")
        self.assertIn("PUT and GET only", payload["message"])

    def test_cli_interface_delete_tunnel_is_passed_through(self) -> None:
        """delete 的 id 不做类别强校验（透传原则）：物理口/tunnel 是否可删由 DUT 决定。

        真相源：runner/interface.py `_validate_deletable_interface_id` 注释 ——
        「物理口/tunnel 是否可删由 DUT 决定，runner 不再拦截」，仅要求 id 非空。

        本测试替代原 `test_cli_interface_delete_tunnel_rejected`：原断言要求 tunnel delete
        被 runner 拦截，与现行透传语义矛盾，属历史整改后的陈旧测试
        （2026-09-14 经下游反馈核对后改写，非放宽校验）。
        """
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1", "--verify-tls",
                 "interface", "delete", "--id", "tunnel1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_interface")
        self.assertEqual(payload["data"]["request"]["method"], "DELETE")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/intf?id=tunnel1"))


class InterfaceUpdateReplayCliTests(unittest.TestCase):
    """接口族回滚重放的 CLI 通道（2026-09-21，缺口 E 后半）。

    现场：ptm-team 的 restore_snapshot 回滚把设备 verify 返回的
    ``{"id":..,"val":{..}}`` 整包经 ``--payload-json`` 回灌，但 `interface update`
    的 ``--id`` / ``--interface-kind`` 是 argparse 层 required
    -> 命令被 ``error: the following arguments are required: --id, --interface-kind``
    拦下，接口快照**永远重放不出去**（与缺口 D 的策略路由 update 同款）。
    """

    BASE = "https://192.0.2.1"

    # 设备 GET /api/v1/intf 的真实记录（**扁平、无 id 键**，2026-09-21 现场实测 12 条）。
    # 经 ptm-team 的 _locate_snapshot_record(match_field="name") 归一化为下方 REPLAY。
    FLAT_RECORD = {
        "desc": "",
        "enabled": True,
        "ip_addresses": ["50.0.0.1/24"],
        "ipv4_address_mode_config": {"address_mode": 0},
        "ipv4_gateway": "",
        "ipv4_reverse_path": True,
        "ipv6_address_mode_config": {"address_mode": 0, "dhcp_client_setting": {}},
        "ipv6_gateway": "",
        "ipv6_reverse_path": False,
        "level": 100,
        "linkType": 0,
        "mode": "Route",
        "mtus": [1500, 0, 0, 0],
        "name": "GE0_3",
        "service": {"https": False, "ping": False, "ssh": False},
        "sip": [],
        "smac": [],
        "type": 3,
        "vltype": "VPP",
    }
    REPLAY = {"id": "GE0_3", "val": FLAT_RECORD}

    def _dry_run(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, "interface", *argv])
        self.assertEqual(exit_code, 0, stderr.getvalue())
        return json.loads(stdout.getvalue())

    def _dry_run_error(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, "interface", *argv])
        self.assertEqual(exit_code, 49)
        return json.loads(stdout.getvalue()) if stdout.getvalue().strip() else json.loads(stderr.getvalue())

    def test_update_payload_json_replay_needs_no_id_or_kind(self) -> None:
        payload = self._dry_run(
            ["update", "--payload-json", json.dumps(self.REPLAY, ensure_ascii=False)]
        )
        self.assertEqual(payload["op_id"], "fw_update_interface")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/intf")
        # 整包透传：id 与 val 原样下发，name 保留在 val 内（PUT 的 val.name 必填）
        self.assertEqual(request["payload"]["id"], "GE0_3")
        self.assertEqual(request["payload"]["val"]["name"], "GE0_3")
        self.assertTrue(request["payload"]["val"]["ipv4_reverse_path"])

    def test_update_payload_file_replay_needs_no_id_or_kind(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "snapshot.json"
            path.write_text(json.dumps(self.REPLAY, ensure_ascii=False), encoding="utf-8")
            payload = self._dry_run(["update", "--payload-file", str(path)])
        self.assertEqual(payload["data"]["request"]["payload"]["id"], "GE0_3")

    def test_update_payload_missing_id_is_structured_error(self) -> None:
        """缺 id 必须给结构化 RUNNER_VALIDATION_FAILED（不是 argparse usage、非裸 traceback）。"""
        error = self._dry_run_error(
            ["update", "--payload-json", json.dumps({"val": dict(self.FLAT_RECORD)})]
        )
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")
        self.assertEqual(error["details"]["field"], "id")

    def test_update_payload_name_must_match_id(self) -> None:
        """重放载荷的 val.name 必须等于 id —— 归一化时若丢了 name 会在此被拦。"""
        bad = {"id": "GE0_3", "val": {**self.FLAT_RECORD, "name": "GE0_4"}}
        error = self._dry_run_error(["update", "--payload-json", json.dumps(bad)])
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_structured_update_still_requires_id(self) -> None:
        """未走整包通道时，--id 仍必填（只是改由 runner 给结构化错误）。"""
        error = self._dry_run_error(["update", "--interface-kind", "physical"])
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_structured_update_allows_omitting_interface_kind(self) -> None:
        """契约变更（2026-11-10）：update 不再强制 --interface-kind。

        设备把「带 kind 的更新」当作修改接口类型并 400 拒绝，故 kind 改由
        build_interface_payload 按 id 推断、val 与设备现状合并后再 PUT。dry-run
        不查设备，只产出骨架 payload 并标 execute_required，真正的合并发生在
        execute 期。原用例断言「缺 kind 必须 49」随之失效。
        """
        payload = self._dry_run(["update", "--id", "GE0_3"])
        self.assertEqual(payload["op_id"], "fw_update_interface")
        self.assertEqual(payload["data"]["request"]["method"], "PUT")
        self.assertTrue(payload["data"].get("execute_required"))

    def test_structured_update_unchanged(self) -> None:
        """结构化路径回归：改动不得影响既有 flag 组装。"""
        payload = self._dry_run(
            ["update", "--interface-kind", "physical", "--id", "GE0_3",
             "--ip-address", "50.0.0.1/24"]
        )
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["payload"]["val"]["ip_addresses"], ["50.0.0.1/24"])


class _FakeAliasOp:
    def __init__(self, op_id, aliases, tags, description):
        self.op_id = op_id
        self.aliases = aliases
        self.tags = tags
        self.description = description

    def to_dict(self):
        return {"op_id": self.op_id, "aliases": self.aliases, "tags": self.tags, "description": self.description}


class _FakeAliasRepo:
    def __init__(self, operations):
        self.operations = operations
        self.is_stale = False

    def metadata_summary(self):
        return {"last_sync_status": "SYNCED"}

    def list_operations(self, device=None):
        return self.operations

    def read_operation(self, op_id):
        from atomic_ops.repository import ERROR_OP_NOT_FOUND, ReadError
        raise ReadError(ERROR_OP_NOT_FOUND, f"Operation not found: {op_id}", {"op_id": op_id})


class ListQueryTests(unittest.TestCase):
    def test_list_query_filters_by_alias(self) -> None:
        operations = [
            _FakeAliasOp("fw_config_interface", ["pppoe", "subinterface"], ["interface"], "Create interface."),
            _FakeAliasOp("fw_config_acl_policy", ["security-policy"], ["acl"], "ACL policy."),
        ]
        fake_repo = _FakeAliasRepo(operations)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), patch(
            "atomic_ops.commands.list_ops.Repository.from_default_cache", return_value=fake_repo
        ):
            exit_code = cli_main(["list", "--query", "pppoe", "--format", "json"])
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        op_ids = [op["op_id"] for op in payload["operations"]]
        self.assertEqual(op_ids, ["fw_config_interface"])


class ValidateAliasTests(unittest.TestCase):
    def test_validate_reports_alias_suggestions_for_missing_op(self) -> None:
        operations = [
            _FakeAliasOp("fw_config_interface", ["pppoe", "subinterface"], ["interface"], "Create interface."),
            _FakeAliasOp("fw_config_acl_policy", ["security-policy"], ["acl"], "ACL policy."),
        ]
        fake_repo = _FakeAliasRepo(operations)
        with tempfile.TemporaryDirectory() as tmp:
            case_path = Path(tmp) / "case.yaml"
            case_path.write_text(
                "test_case_id: tc\n"
                "steps:\n  - step: s\n    op_id: fw_config_pppoe\n    device: fw\n"
                "tight_sequence:\n  enabled: true\n  steps:\n"
                "    - step: s2\n      op_id: fw_config_security_policy\n      device: fw\n",
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), patch(
                "atomic_ops.commands.validate.Repository.from_default_cache", return_value=fake_repo
            ):
                exit_code = cli_main(["validate", str(case_path), "--format", "json"])
        self.assertNotEqual(exit_code, 0)
        data = json.loads(stderr.getvalue())
        refs = {ref["op_id"]: ref for ref in data["details"]["missing_refs"]}
        pppoe_suggestions = [s["op_id"] for s in refs["fw_config_pppoe"]["alias_suggestions"]]
        security_suggestions = [s["op_id"] for s in refs["fw_config_security_policy"]["alias_suggestions"]]
        self.assertIn("fw_config_interface", pppoe_suggestions)
        self.assertIn("fw_config_acl_policy", security_suggestions)


class ConfigTransferPayloadTests(unittest.TestCase):
    def test_build_export_payload(self) -> None:
        payload = build_export_payload(moduletype="systemconfig", filetype="tgz", data_id=["a", "b"])
        self.assertEqual(payload["val"]["moduletype"], "systemconfig")
        self.assertEqual(payload["val"]["filetype"], "tgz")
        self.assertEqual(payload["val"]["dataId"], ["a", "b"])

    def test_build_import_handle_payload(self) -> None:
        payload = build_import_handle_payload(
            moduletype="systemconfig", filetype="tgz", operationtype="override", chunkornot=False,
        )
        self.assertEqual(payload["val"]["operationtype"], "override")
        self.assertFalse(payload["val"]["chunkornot"])

    def test_rejects_empty_moduletype(self) -> None:
        with self.assertRaises(RunnerError):
            build_export_payload(moduletype="", filetype="tgz")


class PollingTests(unittest.TestCase):
    def test_poll_until_returns_when_done(self) -> None:
        responses = iter([{"vals": []}, {"vals": [{"filename": "systemconfig/systemconfig.tgz"}]}])
        result = poll_until(lambda: next(responses), timeout_ms=1000, interval_ms=0, is_done=lambda r: bool(r.get("vals")))
        self.assertEqual(result["vals"][0]["filename"], "systemconfig/systemconfig.tgz")

    def test_poll_until_times_out(self) -> None:
        with self.assertRaises(RunnerError) as context:
            poll_until(lambda: {"vals": []}, timeout_ms=50, interval_ms=5, is_done=lambda r: bool(r.get("vals")))
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")


class ExportFileExecuteTests(unittest.TestCase):
    def test_execute_export_file_downloads_and_writes_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            out_path = Path(temp_dir) / "systemconfig.tgz"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )

            def json_side_effect(method, url, **kwargs):
                # POST 发起返回 taskid；GET 轮询返回 filename
                if method == "POST":
                    return (200, {"msg": "success", "vals": [{"downloadtaskid": 1}]}, "{}")
                return (200, {"msg": "success", "vals": [{"filename": "systemconfig/systemconfig.tgz"}]}, "{}")

            with patch("atomic_ops.runner.config_transfer.request_json", side_effect=json_side_effect) as json_mock, \
                 patch("atomic_ops.runner.config_transfer.request_bytes", return_value=(200, b"fake-tgz-bytes")) as bytes_mock:
                result = execute_export_file(
                    base_url="https://192.0.2.1", session_file=session_file, auth_header="Authorization",
                    moduletype="systemconfig", filetype="tgz", output_path=str(out_path),
                    data_id=[], poll_timeout_ms=2000, poll_interval_ms=0,
                    verify_tls=False, timeout=10,
                )
                self.assertEqual(result["op_id"], "fw_config_export_file")
                self.assertEqual(result["status"], "success")
                self.assertEqual(result["moduletype"], "systemconfig")
                self.assertEqual(result["download_task_id"], 1)
                self.assertEqual(result["file_size"], len(b"fake-tgz-bytes"))
                self.assertEqual(out_path.read_bytes(), b"fake-tgz-bytes")
                self.assertEqual(len(json_mock.call_args_list), 2)
                self.assertEqual(bytes_mock.call_args_list[0].args[0], "GET")
                self.assertIn("downloadfile?id=systemconfig", bytes_mock.call_args_list[0].args[1])

    def test_execute_export_file_times_out_when_filename_never_ready(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            out_path = Path(temp_dir) / "out.tgz"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )

            def json_side_effect(method, url, **kwargs):
                # POST 发起返回 taskid；GET 轮询永远返回空 vals（filename 未就绪）
                if url.endswith("/downloadfilehandle"):
                    return (200, {"msg": "success", "vals": [{"downloadtaskid": 1}]}, "{}")
                return (200, {"msg": "success", "vals": []}, "{}")

            with patch("atomic_ops.runner.config_transfer.request_json", side_effect=json_side_effect):
                with self.assertRaises(RunnerError) as context:
                    execute_export_file(
                        base_url="https://192.0.2.1", session_file=session_file, auth_header="Authorization",
                        moduletype="systemconfig", filetype="tgz", output_path=str(out_path),
                        data_id=[], poll_timeout_ms=50, poll_interval_ms=5,
                        verify_tls=False, timeout=10,
                    )
            self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")


class ImportFileExecuteTests(unittest.TestCase):
    def test_execute_import_file_runs_full_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            in_path = Path(temp_dir) / "systemconfig.tgz"
            in_path.write_bytes(b"fake-tgz-bytes")
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )

            def json_side_effect(method, url, **kwargs):
                if url.endswith("/uploadfilehandle") and method == "POST":
                    return (200, {"msg": "success", "vals": [{"uploadtaskid": 1}]}, "{}")
                if url.endswith("/uploadfilehandle"):  # GET 轮询
                    return (200, {"msg": "success"}, "{}")
                if url.endswith("/importfile"):  # 确认
                    return (200, {"msg": "success", "vals": [{"havefile": True}]}, "{}")
                return (200, {"msg": "success"}, "{}")

            with patch("atomic_ops.runner.config_transfer.request_multipart", return_value=(200, {"msg": "success"}, "{}")) as mp_mock, \
                 patch("atomic_ops.runner.config_transfer.request_json", side_effect=json_side_effect):
                result = execute_import_file(
                    base_url="https://192.0.2.1", session_file=session_file, auth_header="Authorization",
                    moduletype="systemconfig", filetype="tgz", operationtype="override",
                    input_path=str(in_path), chunkornot=False,
                    poll_timeout_ms=2000, poll_interval_ms=0,
                    verify_tls=False, timeout=10,
                )

        self.assertEqual(result["op_id"], "fw_config_import_file")
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["upload_task_id"], 1)
        self.assertTrue(result["import_confirmed"])
        self.assertTrue(result["havefile"])
        # multipart 上传字段
        _args, kwargs = mp_mock.call_args
        self.assertEqual(kwargs["fields"]["file_name"], "systemconfig.tgz")
        self.assertEqual(kwargs["fields"]["chunkornot"], "no")
        self.assertIn("filename", kwargs["files"])

    def test_execute_import_file_rejects_missing_input(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with self.assertRaises(RunnerError) as context:
                execute_import_file(
                    base_url="https://192.0.2.1", session_file=session_file, auth_header="Authorization",
                    moduletype="systemconfig", filetype="tgz", operationtype="override",
                    input_path=str(Path(temp_dir) / "missing.tgz"), chunkornot=False,
                    poll_timeout_ms=2000, poll_interval_ms=0, verify_tls=False, timeout=10,
                )
            self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")


class RebootExecuteTests(unittest.TestCase):
    def test_execute_reboot_success_invalidates_session(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.reboot.request_json", return_value=(200, {"msg": "success"}, "{}")):
                result = execute_reboot(
                    base_url="https://192.0.2.1", session_file=session_file, auth_header="Authorization",
                    expected_unavailable_seconds=300, verify_tls=False, timeout=10,
                )

        self.assertEqual(result["op_id"], "fw_config_reboot")
        self.assertEqual(result["status"], "success")
        self.assertTrue(result["reboot_initiated"])
        self.assertTrue(result["session_invalidated"])
        self.assertEqual(result["expected_unavailable_seconds"], 300)

    def test_execute_reboot_treats_disconnect_as_initiated(self) -> None:
        from atomic_ops.runner.errors import RunnerError as _RunnerError
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            # 模拟 reboot 已触发但设备在响应前断连
            with patch("atomic_ops.runner.reboot.request_json", side_effect=_RunnerError("RUNNER_DEVICE_UNREACHABLE", "disconnected", {}, retryable=True)):
                result = execute_reboot(
                    base_url="https://192.0.2.1", session_file=session_file, auth_header="Authorization",
                    expected_unavailable_seconds=300, verify_tls=False, timeout=10,
                )

        self.assertTrue(result["reboot_initiated"])
        self.assertTrue(result["session_invalidated"])
        self.assertEqual(result["response"]["disconnected_before_response"], True)


class ConfigTransferCliDryRunTests(unittest.TestCase):
    def test_cli_export_file_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "export-file", "config", "--moduletype", "systemconfig", "--output-path", "/tmp/sc.tgz"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_export_file")
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["moduletype"], "systemconfig")

    def test_cli_import_file_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "import-file", "config", "--moduletype", "systemconfig", "--input-path", "/tmp/sc.tgz"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_import_file")
        self.assertEqual(payload["data"]["handle_request"]["payload"]["val"]["operationtype"], "override")


class RebootCliDryRunTests(unittest.TestCase):
    def test_cli_reboot_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1", "reboot", "config"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_reboot")
        self.assertEqual(payload["data"]["expected_unavailable_seconds"], 300)
        self.assertEqual(payload["data"]["request"]["method"], "GET")


class HaPayloadTests(unittest.TestCase):
    def test_build_hasync_payload(self) -> None:
        payload = build_hasync_payload(module="all")
        self.assertEqual(payload["id"], 0)
        self.assertEqual(payload["val"]["module"], "all")

    def test_build_haconfig_payload(self) -> None:
        payload = build_haconfig_payload(
            enable=True, role="BACKUP", mode="MB", hb_interface="HA",
            local_addr="1.1.1.2", remote_addr="1.1.1.1",
        )
        self.assertEqual(payload["id"], "haconfig")
        self.assertEqual(payload["val"]["role"], "BACKUP")
        self.assertEqual(payload["val"]["hb"]["interface"], "HA")
        self.assertEqual(payload["val"]["hb"]["localAddr"], "1.1.1.2")

    def test_build_hainterface_payload(self) -> None:
        payload = build_hainterface_payload(track_intf="GE0_1")
        self.assertEqual(payload["val"]["trackIntf"], "GE0_1")

    def test_build_havrrp_payload(self) -> None:
        payload = build_havrrp_payload(
            interface="GE0_9", vr_id=1, vr_role="MASTER", vips=["3.3.3.3/24"],
        )
        self.assertEqual(payload["val"]["vrId"], 1)
        self.assertEqual(payload["val"]["vrRole"], "MASTER")
        self.assertEqual(payload["val"]["vips"], ["3.3.3.3/24"])
        self.assertTrue(payload["val"]["enable"])

    def test_build_havrrp_update_payload(self) -> None:
        payload = build_havrrp_update_payload(
            entry_id="GE0_9_1", interface="GE0_9", vr_id=1, vr_role="MASTER", vips=["6.6.6.5/24"],
        )
        self.assertEqual(payload["id"], "GE0_9_1")
        self.assertNotIn("enable", payload["val"])
        self.assertNotIn("useVirtualMac", payload["val"])

    def test_build_hainterface_batch_delete_payload(self) -> None:
        payload = build_hainterface_batch_delete_payload(entry_ids=["1", "2"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/hainterface")
        self.assertEqual(payload["batch"][0]["body"]["id"], ["1"])

    def test_build_havrrp_batch_delete_payload(self) -> None:
        payload = build_havrrp_batch_delete_payload(entry_ids=["GE0_9_1"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/havrrp")


class HaIplinkPayloadTests(unittest.TestCase):
    def test_build_haiplink_payload(self) -> None:
        payload = build_haiplink_payload(
            name="iplink1", destination="3.3.3.3", interface="any",
        )
        self.assertEqual(payload["val"]["name"], "iplink1")
        self.assertEqual(payload["val"]["destination"], "3.3.3.3")
        self.assertEqual(payload["val"]["detectType"], 0)

    def test_build_halinkgroup_payload(self) -> None:
        payload = build_halinkgroup_payload(name="iplinkgroup", link_name=["iplink1"])
        self.assertEqual(payload["val"]["name"], "iplinkgroup")
        self.assertEqual(payload["val"]["link_name"], ["iplink1"])
        self.assertFalse(payload["val"]["mode_strict"])

    def test_haiplink_batch_delete_has_is_group_undefined(self) -> None:
        payload = build_haiplink_batch_delete_payload(entry_ids=["iplink1"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/ha/iplink")
        self.assertEqual(payload["batch"][0]["body"]["isGroup"], ["undefined"])

    def test_halinkgroup_batch_delete_has_is_group_true(self) -> None:
        payload = build_halinkgroup_batch_delete_payload(entry_ids=["iplinkgroup"])
        self.assertEqual(payload["batch"][0]["body"]["isGroup"], ["true"])

    def test_halinkgroup_batch_delete_rejects_empty(self) -> None:
        with self.assertRaises(RunnerError):
            build_halinkgroup_batch_delete_payload(entry_ids=[])


class HaExecuteTests(unittest.TestCase):
    def test_execute_hasync_put_success(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.ha.request_json", return_value=(200, {"msg": "success"}, "{}")) as request:
                result = execute_ha(
                    op_id="fw_config_hasync", base_url="https://192.0.2.1", session_file=session_file,
                    auth_header="Authorization", payload=build_hasync_payload(module="all"),
                    verify_tls=False, timeout=10,
                )
            args, kwargs = request.call_args
            self.assertEqual(args[0], "PUT")
            self.assertTrue(args[1].endswith("/api/v1/hasync"))
        self.assertEqual(result["op_id"], "fw_config_hasync")
        self.assertEqual(result["status"], "success")

    def test_execute_hasynclist_get_returns_menu_list(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.ha.request_json", return_value=(200, {"menuList": [{"name": "INTERFACE"}]}, "{}")):
                result = execute_ha(
                    op_id="fw_verify_hasynclist", base_url="https://192.0.2.1", session_file=session_file,
                    auth_header="Authorization", payload=None, verify_tls=False, timeout=10,
                )
        self.assertEqual(result["response"]["menuList"][0]["name"], "INTERFACE")

    def test_execute_hainterface_delete_uses_query_id(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.ha.request_json", return_value=(200, {"msg": "success"}, "{}")) as request:
                execute_ha(
                    op_id="fw_delete_hainterface", base_url="https://192.0.2.1", session_file=session_file,
                    auth_header="Authorization", payload={"id": "1"}, verify_tls=False, timeout=10,
                )
            args, kwargs = request.call_args
            self.assertEqual(args[0], "DELETE")
            self.assertIn("id=1", args[1])


class HaIplinkExecuteTests(unittest.TestCase):
    def test_execute_halinkgroup_delete_carries_is_group(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.ha_iplink.request_json", return_value=(200, {"msg": "success"}, "{}")) as request:
                execute_ha_iplink(
                    op_id="fw_delete_halinkgroup", base_url="https://192.0.2.1", session_file=session_file,
                    auth_header="Authorization", payload={"id": "iplinkgroup"},
                    page=1, size=100, verify_tls=False, timeout=10,
                )
            args, kwargs = request.call_args
            self.assertEqual(args[0], "DELETE")
            self.assertIn("id=iplinkgroup", args[1])
            self.assertIn("isGroup=true", args[1])

    def test_execute_haiplink_delete_has_no_is_group(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.ha_iplink.request_json", return_value=(200, {"msg": "success"}, "{}")) as request:
                execute_ha_iplink(
                    op_id="fw_delete_haiplink", base_url="https://192.0.2.1", session_file=session_file,
                    auth_header="Authorization", payload={"id": "iplink1"},
                    page=1, size=100, verify_tls=False, timeout=10,
                )
            args, kwargs = request.call_args
            self.assertNotIn("isGroup", args[1])

    def test_execute_haiplink_verify_uses_pagination(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.ha_iplink.request_json", return_value=(200, {"count": 0, "vals": []}, "{}")) as request:
                execute_ha_iplink(
                    op_id="fw_verify_haiplink", base_url="https://192.0.2.1", session_file=session_file,
                    auth_header="Authorization", payload=None,
                    page=2, size=50, verify_tls=False, timeout=10,
                )
            args, kwargs = request.call_args
            self.assertIn("page=2", args[1])
            self.assertIn("size=50", args[1])


class HaCliDryRunTests(unittest.TestCase):
    def test_cli_hasync_config_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ha", "hasync-config", "--module", "all"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_hasync")
        self.assertEqual(payload["data"]["request"]["method"], "PUT")

    def test_cli_havrrp_config_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ha", "havrrp-config", "--interface", "GE0_9", "--vr-id", "1",
                 "--vr-role", "MASTER", "--vip", "3.3.3.3/24"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_havrrp")
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["vrId"], 1)

    def test_cli_halinkgroup_delete_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "halinkgroup", "delete", "--id", "iplinkgroup"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_halinkgroup")
        self.assertIn("isGroup=true", payload["data"]["request"]["url"])


class ObjectDeleteVerifyTests(unittest.TestCase):
    def test_build_delete_dry_run_url_carries_id(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            result = build_object_dry_run(
                op_id="fw_delete_object",
                base_url="https://192.0.2.1",
                session_file=session_file,
                auth_header="Authorization",
                payload={"id": "srcObj"},
                page=1,
                size=40,
                verify_tls=False,
                timeout=10.0,
            )
        self.assertEqual(result["op_id"], "fw_delete_object")
        self.assertEqual(result["request"]["method"], "DELETE")
        self.assertTrue(result["request"]["url"].endswith("/api/v1/ippool?id=srcObj"))
        self.assertIsNone(result["request"]["payload"])

    def test_build_verify_dry_run_url_carries_pagination(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            result = build_object_dry_run(
                op_id="fw_verify_object",
                base_url="https://192.0.2.1",
                session_file=session_file,
                auth_header="Authorization",
                payload=None,
                page=2,
                size=20,
                verify_tls=False,
                timeout=10.0,
            )
        self.assertEqual(result["op_id"], "fw_verify_object")
        self.assertEqual(result["request"]["method"], "GET")
        self.assertTrue(result["request"]["url"].endswith("/api/v1/ippool?page=2&size=20"))
        self.assertIsNone(result["request"]["payload"])

    def test_execute_verify_get_sends_no_json_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.object.request_json", return_value=(200, {"count": 1, "vals": []}, "{}")) as request:
                result = execute_object(
                    op_id="fw_verify_object",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payload=None,
                    page=1,
                    size=40,
                    verify_tls=False,
                    timeout=10,
                )
        self.assertEqual(result["status"], "success")
        request.assert_called_once()
        args, kwargs = request.call_args
        self.assertEqual(args[0], "GET")
        self.assertTrue(args[1].endswith("/api/v1/ippool?page=1&size=40"))
        self.assertIsNone(kwargs["json_payload"])
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer abc123")

    def test_execute_delete_uses_query_id(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.object.request_json", return_value=(200, {"ok": True}, "{}")) as request:
                result = execute_object(
                    op_id="fw_delete_object",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="AuthorizationToken",
                    payload={"id": "srcObj"},
                    page=1,
                    size=40,
                    verify_tls=False,
                    timeout=10,
                )
        self.assertEqual(result["status"], "success")
        request.assert_called_once()
        args, kwargs = request.call_args
        self.assertEqual(args[0], "DELETE")
        self.assertTrue(args[1].endswith("/api/v1/ippool?id=srcObj"))
        self.assertIsNone(kwargs["json_payload"])
        self.assertEqual(kwargs["headers"]["AuthorizationToken"], "abc123")

    def test_execute_verify_ip6pool_with_filters(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.object.request_json", return_value=(200, {"count": 1, "vals": []}, "{}")) as request:
                result = execute_object(
                    op_id="fw_verify_ip6pool_object",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payload=None,
                    page=1,
                    size=40,
                    keywords="v6test",
                    types=["ANY", "CUSTOM"],
                    verify_tls=False,
                    timeout=10,
                )
        self.assertEqual(result["status"], "success")
        request.assert_called_once()
        args, kwargs = request.call_args
        self.assertEqual(args[0], "GET")
        self.assertTrue(
            args[1].endswith("/api/v1/ip6pool?page=1&size=40&type=ANY&type=CUSTOM&keywords=v6test")
        )
        self.assertIsNone(kwargs["json_payload"])
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer abc123")

    def test_execute_delete_ip6pool_uses_query_id(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.object.request_json", return_value=(200, {"ok": True}, "{}")) as request:
                result = execute_object(
                    op_id="fw_delete_ip6pool_object",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payload={"id": "v6Src"},
                    page=1,
                    size=40,
                    verify_tls=False,
                    timeout=10,
                )
        self.assertEqual(result["status"], "success")
        args, kwargs = request.call_args
        self.assertEqual(args[0], "DELETE")
        self.assertTrue(args[1].endswith("/api/v1/ip6pool?id=v6Src"))

    def test_build_ip6pool_batch_delete_payload(self) -> None:
        payload = build_object_batch_delete_payload(
            entry_ids=["v6Obj1", "v6Obj2"],
            resource=IP6POOL_OBJECT_RESOURCE,
        )
        self.assertEqual(
            payload["batch"],
            [
                {"method": "DELETE", "resource": "/api/v1/ip6pool", "body": {"id": ["v6Obj1"]}},
                {"method": "DELETE", "resource": "/api/v1/ip6pool", "body": {"id": ["v6Obj2"]}},
            ],
        )
        validated = validate_object_payload(payload, op_id="fw_delete_batch_ip6pool_object")
        self.assertEqual(validated["batch"][0]["resource"], "/api/v1/ip6pool")

    def test_rejects_delete_with_empty_id(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            with self.assertRaises(RunnerError) as context:
                build_object_dry_run(
                    op_id="fw_delete_object",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payload={"id": ""},
                    page=1,
                    size=40,                    verify_tls=False,
                    timeout=10.0,
                )
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_cli_object_delete_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "object", "delete", "--object-name", "srcObj"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_object")
        self.assertEqual(payload["data"]["request"]["method"], "DELETE")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/ippool?id=srcObj"))

    def test_cli_object_verify_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "object", "verify", "--page", "1", "--size", "40"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_object")
        self.assertEqual(payload["data"]["request"]["method"], "GET")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/ippool?page=1&size=40"))

    def test_build_update_payload_carries_id_and_val(self) -> None:
        payload = build_address_object_update_payload(
            object_name="srcObj", ipaddr="192.168.0.0", mask="16", object_desc=None,
        )
        self.assertEqual(payload["id"], "srcObj")
        self.assertEqual(payload["val"]["name"], "srcObj")
        self.assertEqual(payload["val"]["type"], 4)
        self.assertEqual(payload["val"]["networks"][0]["ipaddr"], "192.168.0.0")
        self.assertEqual(payload["val"]["networks"][0]["mask"], "16")

    def test_build_batch_delete_payload(self) -> None:
        payload = build_object_batch_delete_payload(entry_ids=["srcObj", "dstObj"])
        self.assertEqual(len(payload["batch"]), 2)
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/ippool")
        self.assertEqual(payload["batch"][0]["body"], {"id": ["srcObj"]})

    def test_rejects_batch_delete_with_wrong_resource(self) -> None:
        with self.assertRaises(RunnerError):
            validate_object_payload(
                {"batch": [{"method": "DELETE", "resource": "/api/v1/intf", "body": {"id": ["srcObj"]}}]},
                op_id="fw_delete_batch_object",
            )

    def test_build_update_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            result = build_object_dry_run(
                op_id="fw_update_object",
                base_url="https://192.0.2.1",
                session_file=session_file,
                auth_header="Authorization",
                payload={"id": "srcObj", "val": {"name": "srcObj"}},
                page=1,
                size=40,
                verify_tls=False,
                timeout=10.0,
            )
        self.assertEqual(result["op_id"], "fw_update_object")
        self.assertEqual(result["request"]["method"], "PUT")
        self.assertTrue(result["request"]["url"].endswith("/api/v1/ippool"))
        self.assertEqual(result["request"]["payload"]["id"], "srcObj")

    def test_build_batch_delete_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            result = build_object_dry_run(
                op_id="fw_delete_batch_object",
                base_url="https://192.0.2.1",
                session_file=session_file,
                auth_header="Authorization",
                payload={"batch": [{"method": "DELETE", "resource": "/api/v1/ippool", "body": {"id": ["srcObj"]}}]},
                page=1,
                size=40,
                verify_tls=False,
                timeout=10.0,
            )
        self.assertEqual(result["op_id"], "fw_delete_batch_object")
        self.assertEqual(result["request"]["method"], "POST")
        self.assertTrue(result["request"]["url"].endswith("/api/v1/batch"))
        self.assertEqual(len(result["request"]["payload"]["batch"]), 1)

    def test_cli_object_update_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "object", "update", "--object-name", "srcObj", "--ipaddr", "192.168.0.0", "--mask", "16"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_update_object")
        self.assertEqual(payload["data"]["request"]["method"], "PUT")
        self.assertEqual(payload["data"]["request"]["payload"]["id"], "srcObj")

    def test_cli_object_delete_batch_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "object", "delete-batch", "--object-name", "srcObj", "--object-name", "dstObj"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_batch_object")
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/batch"))
        self.assertEqual(len(payload["data"]["request"]["payload"]["batch"]), 2)


class CustomAppObjPayloadTests(unittest.TestCase):
    def test_build_customappobj_payload(self) -> None:
        payload = build_customappobj_payload(
            name_cn="testObj",
            pid="268435599",
            protocol="TCP",
            pattern_type="Ascii",
            pattern="222",
            platform="Windows、MacOS",
        )
        self.assertEqual(payload["val"]["name_cn"], "testObj")
        self.assertEqual(payload["val"]["pid"], "268435599")
        self.assertEqual(payload["val"]["tcpudpcfg"]["direct"], "client")
        self.assertTrue(payload["val"]["customflag"])

    def test_name_en_defaults_to_name_cn(self) -> None:
        payload = build_customappobj_payload(
            name_cn="testObj", pid="1", protocol="TCP", pattern_type="Ascii", pattern="p"
        )
        self.assertEqual(payload["val"]["name_en"], "testObj")

    def test_update_payload_uses_name_cn_as_top_id_and_appid_in_val(self) -> None:
        payload = build_customappobj_update_payload(
            name_cn="testObj", appid="2000000",
            pid="1", protocol="TCP", pattern_type="Ascii", pattern="p",
        )
        # 顶层 id 为 name_cn（设备 delete/update 的 id 语义），val.id 为数字 appid
        self.assertEqual(payload["id"], "testObj")
        self.assertEqual(payload["val"]["id"], "2000000")

    def test_rejects_missing_required_fields(self) -> None:
        with self.assertRaises(RunnerError):
            build_customappobj_payload(name_cn="", pid="1", protocol="TCP", pattern_type="Ascii", pattern="p")

    def test_build_batch_delete_payload(self) -> None:
        payload = build_customappobj_batch_delete_payload(entry_ids=["2000000", "ikun"])
        self.assertEqual(len(payload["batch"]), 2)
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/customappobj")
        self.assertEqual(payload["batch"][0]["body"]["id"], ["2000000"])

    def test_batch_delete_rejects_empty(self) -> None:
        with self.assertRaises(RunnerError):
            build_customappobj_batch_delete_payload(entry_ids=[])

    def test_validate_batch_rejects_wrong_resource(self) -> None:
        payload = {"batch": [{"method": "DELETE", "resource": "/api/v1/ippool", "body": {"id": ["x"]}}]}
        with self.assertRaises(RunnerError):
            validate_customappobj_payload(payload, op_id="fw_delete_batch_customappobj")


class CustomAppObjTagPayloadTests(unittest.TestCase):
    def test_build_customappobjtag_payload(self) -> None:
        payload = build_customappobjtag_payload(
            name_cn="myTag",
            desc="desc",
            appobjkeys=[{"appname": "914CG", "appid": "4"}],
        )
        self.assertEqual(payload["val"]["name_cn"], "myTag")
        self.assertEqual(payload["val"]["appobjkeys"][0]["appid"], "4")

    def test_appobjkeys_normalizes_appid_to_string(self) -> None:
        payload = build_customappobjtag_payload(
            name_cn="myTag", appobjkeys=[{"appname": "x", "appid": 7}]
        )
        self.assertEqual(payload["val"]["appobjkeys"][0]["appid"], "7")

    def test_appobjkeys_rejects_missing_appname(self) -> None:
        with self.assertRaises(RunnerError):
            build_customappobjtag_payload(name_cn="myTag", appobjkeys=[{"appid": "7"}])

    def test_update_payload_wraps_id_and_val(self) -> None:
        payload = build_customappobjtag_update_payload(
            entry_id="myTag", name_cn="myTag", appobjkeys=[{"appname": "x", "appid": "1"}]
        )
        self.assertEqual(payload["id"], "myTag")
        self.assertEqual(payload["val"]["name_cn"], "myTag")

    def test_build_batch_delete_payload(self) -> None:
        payload = build_customappobjtag_batch_delete_payload(entry_ids=["tag1", "tag2"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/customappobjtag")
        self.assertEqual(len(payload["batch"]), 2)

    def test_validate_batch_rejects_wrong_resource(self) -> None:
        payload = {"batch": [{"method": "DELETE", "resource": "/api/v1/customappobj", "body": {"id": ["x"]}}]}
        with self.assertRaises(RunnerError):
            validate_customappobjtag_payload(payload, op_id="fw_delete_batch_customappobjtag")


class ServicePoolPayloadTests(unittest.TestCase):
    def test_build_servicepool_payload_forces_custom_type(self) -> None:
        payload = build_servicepool_payload(
            name="mypool",
            ranges=[{"proto": 6, "s_start": 0, "s_end": 65535, "d_start": 0, "d_end": 65535}],
        )
        self.assertEqual(payload["val"]["type"], "CUSTOM")
        self.assertEqual(payload["val"]["ranges"][0]["proto"], 6)

    def test_ranges_rejects_non_int_proto(self) -> None:
        with self.assertRaises(RunnerError):
            build_servicepool_payload(name="p", ranges=[{"proto": "TCP", "s_start": 0, "s_end": 0, "d_start": 0, "d_end": 0}])

    def test_update_payload_includes_config_source(self) -> None:
        payload = build_servicepool_update_payload(
            entry_id="mypool", name="mypool",
            ranges=[{"proto": 6, "s_start": 0, "s_end": 0, "d_start": 0, "d_end": 0}],
        )
        self.assertEqual(payload["id"], "mypool")
        self.assertEqual(payload["val"]["config_source"], 0)

    def test_build_servicepool_group_payload(self) -> None:
        payload = build_servicepool_group_payload(name="g1", servicepools=["ah", "bgp"])
        self.assertEqual(payload["val"]["servicepools"], ["ah", "bgp"])

    def test_servicepools_rejects_non_string(self) -> None:
        with self.assertRaises(RunnerError):
            build_servicepool_group_payload(name="g1", servicepools=["ah", 5])

    def test_servicepool_batch_delete_resource(self) -> None:
        payload = build_servicepool_batch_delete_payload(entry_ids=["p1"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/servicepool")

    def test_servicepool_group_batch_delete_resource_has_group_suffix(self) -> None:
        payload = build_servicepool_group_batch_delete_payload(entry_ids=["g1"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/servicepool/group")

    def test_validate_servicepool_batch_rejects_group_resource_mismatch(self) -> None:
        # 服务对象的 batch 校验应拒绝服务组的 resource
        payload = {"batch": [{"method": "DELETE", "resource": "/api/v1/servicepool/group", "body": {"id": ["g1"]}}]}
        with self.assertRaises(RunnerError):
            validate_servicepool_payload(payload, op_id="fw_delete_batch_servicepool")

    def test_validate_servicepool_group_batch_rejects_plain_resource(self) -> None:
        # 服务组的 batch 校验应拒绝服务对象的 resource（漏 /group 后缀）
        payload = {"batch": [{"method": "DELETE", "resource": "/api/v1/servicepool", "body": {"id": ["g1"]}}]}
        with self.assertRaises(RunnerError):
            validate_servicepool_payload(payload, op_id="fw_delete_batch_servicepool_group")

    def test_verify_preset_dry_run_without_filters_only_type_preset(self) -> None:
        # 无搜索参数时保持既有行为：只带 type=PRESET，不出现关键字/端口
        dry = build_servicepool_dry_run(
            op_id="fw_verify_servicepool_preset",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload=None,
            page=1,
            size=40,
            keywords="",
            verify_tls=False,
            timeout=10.0,
        )
        url = dry["request"]["url"]
        self.assertIn("type=PRESET", url)
        self.assertNotIn("keywords", url)
        self.assertNotIn("sport", url)

    def test_verify_preset_dry_run_maps_search_params(self) -> None:
        # preset_query 的 CLI 字段经 PRESET_QUERY_FIELD_MAP 映射为设备查询参数
        dry = build_servicepool_dry_run(
            op_id="fw_verify_servicepool_preset",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload=None,
            page=1,
            size=40,
            keywords="",
            preset_query={"keywords": "http", "src_port": "80", "dst_port": "8080", "protocol": "6"},
            verify_tls=False,
            timeout=10.0,
        )
        url = dry["request"]["url"]
        self.assertIn("type=PRESET", url)
        self.assertIn("keywords=http", url)
        self.assertIn("sport=80", url)
        self.assertIn("dport=8080", url)
        self.assertIn("protocol=6", url)

    def test_verify_preset_dry_run_drops_empty_fields(self) -> None:
        # 空值字段不进入 URL；未知字段被映射跳过
        dry = build_servicepool_dry_run(
            op_id="fw_verify_servicepool_preset",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload=None,
            page=1,
            size=40,
            keywords="",
            preset_query={"keywords": "ssh", "src_port": "", "dst_port": "22", "protocol": "", "bogus_field": "x"},
            verify_tls=False,
            timeout=10.0,
        )
        url = dry["request"]["url"]
        self.assertIn("keywords=ssh", url)
        self.assertIn("dport=22", url)
        self.assertNotIn("sport=", url)
        self.assertNotIn("bogus_field", url)

    def test_verify_custom_dry_run_maps_port_protocol_params(self) -> None:
        # 自定义服务搜索：keywords 直接进 URL，端口/协议经映射进 URL（设备忽略但接受）
        dry = build_servicepool_dry_run(
            op_id="fw_verify_servicepool",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload=None,
            page=1,
            size=40,
            keywords="my-svc",
            preset_query={"keywords": "my-svc", "src_port": "65535", "dst_port": "65535", "protocol": "6"},
            verify_tls=False,
            timeout=10.0,
        )
        url = dry["request"]["url"]
        self.assertIn("type=CUSTOM", url)
        self.assertIn("keywords=my-svc", url)
        self.assertIn("sport=65535", url)
        self.assertIn("dport=65535", url)
        self.assertIn("protocol=6", url)
        self.assertEqual(url.count("keywords"), 1)

    def test_verify_group_dry_run_maps_port_protocol_params(self) -> None:
        # 服务组搜索：keywords 直接进 URL，端口/协议参数经映射进 URL
        dry = build_servicepool_dry_run(
            op_id="fw_verify_servicepool_group",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload=None,
            page=1,
            size=40,
            keywords="",
            preset_query={"src_port": "80", "protocol": "6"},
            verify_tls=False,
            timeout=10.0,
        )
        url = dry["request"]["url"]
        self.assertIn("/api/v1/servicepool/group?", url)
        self.assertIn("sport=80", url)
        self.assertIn("protocol=6", url)
        self.assertNotIn("keywords", url)


class LoadJsonPayloadTests(unittest.TestCase):
    def test_returns_none_when_both_empty(self) -> None:
        self.assertIsNone(load_json_payload(payload_file=None, payload_json=None))

    def test_rejects_both_provided(self) -> None:
        with self.assertRaises(RunnerError):
            load_json_payload(payload_file="x", payload_json="{}")

    def test_rejects_invalid_json(self) -> None:
        with self.assertRaises(RunnerError):
            load_json_payload(payload_file=None, payload_json="{not json")

    def test_rejects_non_dict_root(self) -> None:
        with self.assertRaises(RunnerError):
            load_json_payload(payload_file=None, payload_json="[1,2,3]")

    def test_parses_json_string(self) -> None:
        result = load_json_payload(payload_file=None, payload_json='{"val":{"name":"x"}}')
        self.assertEqual(result["val"]["name"], "x")

    def test_parses_file(self) -> None:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write('{"val":{"name":"x"}}')
            path = f.name
        try:
            result = load_json_payload(payload_file=path, payload_json=None)
            self.assertEqual(result["val"]["name"], "x")
        finally:
            os.unlink(path)


class NewModuleCliDryRunTests(unittest.TestCase):
    def test_cli_app_obj_config_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "app-obj", "config", "--name-cn", "testObj", "--pid", "1",
                 "--protocol", "TCP", "--pattern-type", "Ascii", "--pattern", "222"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_customappobj")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/customappobj"))
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["name_cn"], "testObj")

    def test_cli_app_obj_verify_url_has_search_params(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "app-obj", "verify", "--search-keyword", "QQ", "--tag-custom", "1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        url = payload["data"]["request"]["url"]
        self.assertIn("/api/v1/appobjsearch?", url)
        self.assertIn("searchkeyword=QQ", url)
        self.assertIn("istagcustom=1", url)

    def test_cli_app_tag_verify_url_has_pagination(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "app-tag", "verify", "--keywords", "3", "--page", "1", "--size", "40"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        url = payload["data"]["request"]["url"]
        self.assertIn("/api/v1/customappobjtag?", url)
        self.assertIn("keywords=3", url)

    def test_cli_service_pool_verify_preset_url(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "service-pool", "verify-preset"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        url = payload["data"]["request"]["url"]
        self.assertIn("type=PRESET", url)
        self.assertNotIn("keywords", url)

    def test_cli_service_pool_verify_custom_search_params(self) -> None:
        # 自定义服务搜索：--src-port/--dst-port/--protocol 透传到设备查询参数
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "service-pool", "verify", "--src-port", "65535", "--dst-port", "65535",
                 "--protocol", "6"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        url = payload["data"]["request"]["url"]
        self.assertIn("type=CUSTOM", url)
        self.assertIn("sport=65535", url)
        self.assertIn("dport=65535", url)
        self.assertIn("protocol=6", url)

    def test_cli_service_pool_group_verify_search_params(self) -> None:
        # 服务组搜索：--protocol 透传到 /api/v1/servicepool/group
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "service-pool", "group-verify", "--protocol", "6"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        url = payload["data"]["request"]["url"]
        self.assertIn("/api/v1/servicepool/group?", url)
        self.assertIn("protocol=6", url)

    def test_cli_service_pool_group_delete_uses_group_resource(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "service-pool", "group-delete", "--id", "g1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_servicepool_group")
        url = payload["data"]["request"]["url"]
        self.assertIn("/api/v1/servicepool/group?id=g1", url)
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_service_pool_config_forces_custom_type(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "service-pool", "config", "--name", "mypool",
                 "--ranges", '[{"proto":6,"s_start":0,"s_end":65535,"d_start":0,"d_end":65535}]']
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["type"], "CUSTOM")


class IpPoolGroupPayloadTests(unittest.TestCase):
    def test_build_ippool_group_payload(self) -> None:
        payload = build_ippool_group_payload(name="g1", ippools=["any"])
        self.assertEqual(payload["val"]["name"], "g1")
        self.assertEqual(payload["val"]["ippools"], ["any"])

    def test_ippools_rejects_non_string(self) -> None:
        with self.assertRaises(RunnerError):
            build_ippool_group_payload(name="g1", ippools=["any", 5])

    def test_update_payload_includes_id_and_val(self) -> None:
        payload = build_ippool_group_update_payload(entry_id="g1", name="g1", ippools=["any"])
        self.assertEqual(payload["id"], "g1")
        self.assertEqual(payload["val"]["ippools"], ["any"])

    def test_batch_delete_resource(self) -> None:
        payload = build_ippool_group_batch_delete_payload(entry_ids=["g1"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/ippool/group")

    def test_validate_batch_rejects_wrong_resource(self) -> None:
        payload = {"batch": [{"method": "DELETE", "resource": "/api/v1/servicepool", "body": {"id": ["g1"]}}]}
        with self.assertRaises(RunnerError):
            validate_ippool_group_payload(payload, op_id="fw_delete_batch_ippool_group")


class Ip6PoolGroupPayloadTests(unittest.TestCase):
    def test_build_ip6pool_group_payload(self) -> None:
        payload = build_ip6pool_group_payload(name="g1", ip6pools=["any"])
        self.assertEqual(payload["val"]["ip6pools"], ["any"])

    def test_batch_delete_resource(self) -> None:
        payload = build_ip6pool_group_batch_delete_payload(entry_ids=["g1"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/ip6pool/group")


class TimeObjectPayloadTests(unittest.TestCase):
    def test_build_oneshot_payload(self) -> None:
        payload = build_timeobject_payload(
            name="t1", scheduletype="oneshot",
            start_time="2026-07-24 00:00:00", end_time="2026-07-24 23:59:59",
        )
        self.assertEqual(payload["val"]["scheduletype"], "oneshot")
        self.assertEqual(payload["val"]["timequantum"][0]["starttime"]["time"], "2026-07-24 00:00:00")

    def test_build_day_payload(self) -> None:
        payload = build_timeobject_payload(
            name="t1", scheduletype="day", start_time="00:00:00", end_time="23:59:59",
        )
        self.assertEqual(payload["val"]["timequantum"][0]["endtime"]["time"], "23:59")  # day/week 归一为 HH:MM（2026-10-12 设备口径）

    def test_build_week_payload_includes_weekday(self) -> None:
        payload = build_timeobject_payload(
            name="t1", scheduletype="week", start_time="00:30:00", end_time="21:30:00", weekday=1,
        )
        self.assertEqual(payload["val"]["timequantum"][0]["starttime"]["weekday"], 1)
        self.assertEqual(payload["val"]["timequantum"][0]["endtime"]["weekday"], 1)

    def test_build_month_payload_uses_timemonquantum(self) -> None:
        payload = build_timeobject_payload(
            name="t1", scheduletype="month", month_time=24, planday="11",
        )
        self.assertEqual(payload["val"]["timemonquantum"][0]["time"], 24)
        self.assertEqual(payload["val"]["timemonquantum"][0]["planday"], "11")
        self.assertNotIn("timequantum", payload["val"])

    def test_oneshot_rejects_time_only_format(self) -> None:
        with self.assertRaises(RunnerError):
            build_timeobject_payload(
                name="t1", scheduletype="oneshot", start_time="00:00:00", end_time="23:59:59",
            )

    def test_month_requires_month_time(self) -> None:
        with self.assertRaises(RunnerError):
            build_timeobject_payload(name="t1", scheduletype="month", planday="11")

    def test_week_requires_weekday(self) -> None:
        with self.assertRaises(RunnerError):
            build_timeobject_payload(
                name="t1", scheduletype="week", start_time="00:30:00", end_time="21:30:00",
            )

    def test_invalid_scheduletype(self) -> None:
        with self.assertRaises(RunnerError):
            build_timeobject_payload(
                name="t1", scheduletype="yearly", start_time="00:00:00", end_time="23:59:59",
            )

    def test_batch_delete_resource(self) -> None:
        payload = build_timeobject_batch_delete_payload(entry_ids=["t1"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/timeobject")


class NewModuleV2CliDryRunTests(unittest.TestCase):
    def test_cli_ippool_group_config_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ippool-group", "config", "--name", "g1", "--ippools", "any"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_ippool_group")
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["ippools"], ["any"])

    def test_cli_ippool_group_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ippool-group", "delete", "--id", "g1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_ippool_group")
        self.assertIn("/api/v1/ippool/group?id=g1", payload["data"]["request"]["url"])
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_ippool_group_verify_url_has_repeatable_type(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ippool-group", "verify", "--type", "ANY", "--type", "CUSTOM", "--keywords", "g1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        url = payload["data"]["request"]["url"]
        self.assertIn("type=ANY", url)
        self.assertIn("type=CUSTOM", url)
        self.assertIn("keywords=g1", url)

    def test_cli_ip6pool_group_config_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ip6pool-group", "config", "--name", "g1", "--ip6pools", "any"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_ip6pool_group")
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["ip6pools"], ["any"])

    def test_cli_ip6pool_group_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ip6pool-group", "delete", "--id", "g1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_ip6pool_group")
        self.assertIn("/api/v1/ip6pool/group?id=g1", payload["data"]["request"]["url"])

    def test_cli_timeobject_config_oneshot(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "time-object", "config", "--name", "t1", "--scheduletype", "oneshot",
                 "--start-time", "2026-07-24 00:00:00", "--end-time", "2026-07-24 23:59:59"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_timeobject")
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["scheduletype"], "oneshot")

    def test_cli_timeobject_config_month(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "time-object", "config", "--name", "t1", "--scheduletype", "month",
                 "--month-time", "24", "--planday", "11"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        val = payload["data"]["request"]["payload"]["val"]
        self.assertEqual(val["timemonquantum"][0]["time"], 24)
        self.assertNotIn("timequantum", val)

    def test_cli_timeobject_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "time-object", "delete", "--id", "t1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_timeobject")
        self.assertIn("/api/v1/timeobject?id=t1", payload["data"]["request"]["url"])

    def test_cli_timeobject_verify_url(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "time-object", "verify", "--keywords", "t1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        url = payload["data"]["request"]["url"]
        self.assertIn("/api/v1/timeobject?", url)
        self.assertIn("keywords=t1", url)

    def test_cli_service_pool_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "service-pool", "delete", "--id", "p1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_servicepool")
        self.assertIn("/api/v1/servicepool?id=p1", payload["data"]["request"]["url"])
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_app_obj_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "app-obj", "delete", "--id", "obj1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_customappobj")
        self.assertIn("/api/v1/customappobj?id=obj1", payload["data"]["request"]["url"])

    def test_cli_app_tag_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "app-tag", "delete", "--id", "tag1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_customappobjtag")
        self.assertIn("/api/v1/customappobjtag?id=tag1", payload["data"]["request"]["url"])


class MacPoolPayloadTests(unittest.TestCase):
    def test_config_payload_forces_type_two(self) -> None:
        payload = build_macpool_payload(name="m1", macs=["02:03:0a:00:53:0c"])
        self.assertEqual(payload["val"]["type"], 2)
        self.assertEqual(payload["val"]["macaddrs"], [{"mac": "02:03:0a:00:53:0c"}])

    def test_macs_rejects_non_string(self) -> None:
        with self.assertRaises(RunnerError):
            build_macpool_payload(name="m1", macs=["02:03:0a:00:53:0c", 5])

    def test_update_payload_includes_id_and_val(self) -> None:
        payload = build_macpool_update_payload(
            entry_id="m1", name="m1", desc="d", macs=["00:00:5e:00:53:01"]
        )
        self.assertEqual(payload["id"], "m1")
        self.assertEqual(payload["val"]["desc"], "d")
        self.assertEqual(payload["val"]["macaddrs"][0]["mac"], "00:00:5e:00:53:01")

    def test_batch_delete_resource(self) -> None:
        payload = build_macpool_batch_delete_payload(entry_ids=["m1"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/macpool")
        self.assertEqual(payload["batch"][0]["body"]["id"], ["m1"])

    def test_validate_batch_rejects_wrong_resource(self) -> None:
        payload = {"batch": [{"method": "DELETE", "resource": "/api/v1/servicepool", "body": {"id": ["m1"]}}]}
        with self.assertRaises(RunnerError):
            validate_macpool_payload(payload, op_id="fw_delete_batch_macpool")

    def test_delete_dry_run_uses_query_id(self) -> None:
        from atomic_ops.runner.macpool import build_macpool_dry_run
        dry = build_macpool_dry_run(
            op_id="fw_delete_macpool",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload={"id": "m1"},
            page=1,
            size=40,
            keywords="",
            types=[],
            verify_tls=False,
            timeout=10.0,
        )
        self.assertIn("/api/v1/macpool?id=m1", dry["request"]["url"])
        self.assertIsNone(dry["request"]["payload"])


class NewModuleV3CliDryRunTests(unittest.TestCase):
    def test_cli_macpool_config_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "mac-pool", "config", "--name", "m1", "--mac", "02:03:0a:00:53:0c"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_macpool")
        val = payload["data"]["request"]["payload"]["val"]
        self.assertEqual(val["type"], 2)
        self.assertEqual(val["macaddrs"][0]["mac"], "02:03:0a:00:53:0c")

    def test_cli_macpool_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "mac-pool", "delete", "--id", "m1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_macpool")
        self.assertIn("/api/v1/macpool?id=m1", payload["data"]["request"]["url"])

    def test_cli_macpool_delete_batch_resource(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "mac-pool", "delete-batch", "--id", "m1", "--id", "m2"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_batch_macpool")
        self.assertIn("/api/v1/batch", payload["data"]["request"]["url"])

    def test_cli_macpool_verify_url_has_pagination(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "mac-pool", "verify", "--keywords", "m1", "--page", "1", "--size", "40"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        url = payload["data"]["request"]["url"]
        self.assertIn("/api/v1/macpool?", url)
        self.assertIn("keywords=m1", url)


class DomainPoolPayloadTests(unittest.TestCase):
    def test_config_payload_uses_domainaddrs(self) -> None:
        payload = build_domainpool_payload(name="d1", domains=["example.com"])
        self.assertEqual(payload["val"]["domainaddrs"], [{"domain": "example.com"}])

    def test_domains_rejects_non_string(self) -> None:
        with self.assertRaises(RunnerError):
            build_domainpool_payload(name="d1", domains=["example.com", 5])

    def test_update_payload_includes_id_and_val(self) -> None:
        payload = build_domainpool_update_payload(
            entry_id="d1", name="d1", desc="d", domains=["example.org"]
        )
        self.assertEqual(payload["id"], "d1")
        self.assertEqual(payload["val"]["desc"], "d")
        self.assertEqual(payload["val"]["domainaddrs"][0]["domain"], "example.org")

    def test_batch_delete_resource(self) -> None:
        payload = build_domainpool_batch_delete_payload(entry_ids=["d1"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/domainpool")
        self.assertEqual(payload["batch"][0]["body"]["id"], ["d1"])

    def test_validate_batch_rejects_wrong_resource(self) -> None:
        payload = {"batch": [{"method": "DELETE", "resource": "/api/v1/servicepool", "body": {"id": ["d1"]}}]}
        with self.assertRaises(RunnerError):
            validate_domainpool_payload(payload, op_id="fw_delete_batch_domainpool")

    def test_delete_dry_run_uses_query_id(self) -> None:
        from atomic_ops.runner.domainpool import build_domainpool_dry_run
        dry = build_domainpool_dry_run(
            op_id="fw_delete_domainpool",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload={"id": "d1"},
            page=1,
            size=40,
            keywords="",
            verify_tls=False,
            timeout=10.0,
        )
        self.assertIn("/api/v1/domainpool?id=d1", dry["request"]["url"])
        self.assertIsNone(dry["request"]["payload"])


class NewModuleV4CliDryRunTests(unittest.TestCase):
    def test_cli_domainpool_config_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "domain-pool", "config", "--name", "d1", "--domain", "example.com"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_domainpool")
        val = payload["data"]["request"]["payload"]["val"]
        self.assertEqual(val["domainaddrs"][0]["domain"], "example.com")

    def test_cli_domainpool_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "domain-pool", "delete", "--id", "d1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_domainpool")
        self.assertIn("/api/v1/domainpool?id=d1", payload["data"]["request"]["url"])

    def test_cli_domainpool_delete_batch_resource(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "domain-pool", "delete-batch", "--id", "d1", "--id", "d2"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_batch_domainpool")
        self.assertIn("/api/v1/batch", payload["data"]["request"]["url"])

    def test_cli_domainpool_verify_url_has_pagination(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "domain-pool", "verify", "--keywords", "d1", "--page", "1", "--size", "40"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        url = payload["data"]["request"]["url"]
        self.assertIn("/api/v1/domainpool?", url)
        self.assertIn("keywords=d1", url)


class FileTypePayloadTests(unittest.TestCase):
    def test_single_config_payload_has_id_zero(self) -> None:
        payload = build_filetype_payload(name="ft1", description="d")
        self.assertEqual(payload["id"], 0)
        self.assertEqual(payload["val"]["name"], "ft1")
        self.assertEqual(payload["val"]["type"], True)
        self.assertEqual(payload["val"]["classify"], [0])
        self.assertEqual(payload["val"]["refcnt"], 0)

    def test_single_update_payload_includes_id(self) -> None:
        payload = build_filetype_update_payload(entry_id="ft1", name="ft1", description="d2")
        self.assertEqual(payload["id"], "ft1")
        self.assertEqual(payload["val"]["description"], "d2")

    def test_group_config_payload_has_filetype_members(self) -> None:
        payload = build_filetypeobj_payload(name="g1", des="desc", filetypes=["PGD", "TAR"])
        self.assertEqual(payload["id"], 0)
        self.assertEqual(payload["val"]["des"], "desc")
        self.assertEqual(payload["val"]["filetype"], [{"name": "PGD", "type": False}, {"name": "TAR", "type": False}])

    def test_group_update_payload_includes_id(self) -> None:
        payload = build_filetypeobj_update_payload(entry_id="g1", name="g1", des="d", filetypes=["PGD"])
        self.assertEqual(payload["id"], "g1")
        self.assertEqual(payload["val"]["filetype"][0]["name"], "PGD")

    def test_group_delete_batch_resource(self) -> None:
        payload = build_filetype_batch_delete_payload(entry_ids=["g1"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/appsec/filetypeObj")
        self.assertEqual(payload["batch"][0]["body"]["id"], ["g1"])

    def test_validate_batch_rejects_wrong_resource(self) -> None:
        payload = {"batch": [{"method": "DELETE", "resource": "/api/v1/appsec/filetype", "body": {"id": ["g1"]}}]}
        with self.assertRaises(RunnerError):
            validate_filetype_payload(payload, op_id="fw_delete_batch_filetypeobj")

    def test_delete_dry_run_uses_query_id(self) -> None:
        from atomic_ops.runner.filetype import build_filetype_dry_run
        dry = build_filetype_dry_run(
            op_id="fw_delete_filetype",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload={"id": "ft1"},
            page=1,
            size=40,
            keywords="",
            verify_tls=False,
            timeout=10.0,
        )
        self.assertIn("/api/v1/appsec/filetype?id=ft1", dry["request"]["url"])
        self.assertIsNone(dry["request"]["payload"])


class NewModuleV5CliDryRunTests(unittest.TestCase):
    def test_cli_filetype_config_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "filetype", "config", "--name", "ft1", "--description", "d"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_filetype")
        val = payload["data"]["request"]["payload"]["val"]
        self.assertEqual(val["name"], "ft1")
        self.assertEqual(val["type"], True)

    def test_cli_filetype_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "filetype", "delete", "--id", "ft1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_filetype")
        self.assertIn("/api/v1/appsec/filetype?id=ft1", payload["data"]["request"]["url"])

    def test_cli_filetype_group_config_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "filetype", "group-config", "--name", "g1", "--filetype", "PGD"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_filetypeobj")
        val = payload["data"]["request"]["payload"]["val"]
        self.assertEqual(val["filetype"][0]["name"], "PGD")

    def test_cli_filetype_group_verify_url_has_pagination(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "filetype", "group-verify", "--keywords", "g1", "--page", "1", "--size", "40"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        url = payload["data"]["request"]["url"]
        self.assertIn("/api/v1/appsec/filetypeObj?", url)
        self.assertIn("keywords=g1", url)

    def test_cli_filetype_group_delete_batch_resource(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "filetype", "group-delete-batch", "--id", "g1", "--id", "g2"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_batch_filetypeobj")
        self.assertIn("/api/v1/batch", payload["data"]["request"]["url"])


class CertPayloadTests(unittest.TestCase):
    def test_localcert_rsa_payload_has_subject_and_option(self) -> None:
        payload = build_localcert_payload(
            name="c1", subject={"country": "CN", "state": "SC", "location": "CD", "organization": "A", "organUnit": "QA"}
        )
        self.assertEqual(payload["val"]["subject"]["country"], "CN")
        self.assertEqual(payload["val"]["option"], {"type": "RSA", "keyLenth": 2048})

    def test_localcert_sm2_payload_omits_key_length(self) -> None:
        payload = build_localcert_payload(name="c1", key_type="SM2")
        self.assertEqual(payload["val"]["option"], {"type": "SM2"})

    def test_localcert_issue_payload(self) -> None:
        payload = build_localcert_issue_payload(entry_id="5", cacert="defaultLocalCA.crt", time_length=30)
        self.assertEqual(payload["id"], "5")
        self.assertEqual(payload["val"], {"option": "1", "cacert": "defaultLocalCA.crt", "timeLenth": 30})

    def test_localcacert_payload_is_flat(self) -> None:
        payload = build_localcacert_payload(name="ca1", key_type="RSA", time_length=30)
        self.assertEqual(payload["val"]["type"], "RSA")
        self.assertEqual(payload["val"]["timeLenth"], 30)
        self.assertNotIn("option", payload["val"])

    def test_batch_delete_casts_ids_to_string(self) -> None:
        payload = build_cert_batch_delete_payload(entry_ids=["3", "4"], resource="/api/v1/cert/localcert")
        self.assertEqual(payload["batch"][0]["body"]["id"], ["3"])
        self.assertEqual(payload["batch"][1]["body"]["id"], ["4"])

    def test_validate_batch_rejects_wrong_resource(self) -> None:
        payload = {"batch": [{"method": "DELETE", "resource": "/api/v1/cert/localcacert", "body": {"id": ["3"]}}]}
        with self.assertRaises(RunnerError):
            validate_cert_payload(payload, op_id="fw_delete_batch_localcert")

    def test_delete_dry_run_uses_query_id(self) -> None:
        from atomic_ops.runner.cert import build_cert_dry_run
        dry = build_cert_dry_run(
            op_id="fw_delete_localcert",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload={"id": "5"},
            page=1,
            size=40,
            keywords="",
            verify_tls=False,
            timeout=10.0,
        )
        self.assertIn("/api/v1/cert/localcert?id=5", dry["request"]["url"])
        self.assertIsNone(dry["request"]["payload"])


class NewModuleV6CliDryRunTests(unittest.TestCase):
    def test_cli_localcert_config_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cert", "localcert-config", "--name", "c1", "--key-type", "RSA"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_localcert")
        val = payload["data"]["request"]["payload"]["val"]
        self.assertEqual(val["option"]["type"], "RSA")

    def test_cli_localcert_issue_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cert", "localcert-issue", "--id", "5", "--cacert", "defaultLocalCA.crt"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_update_localcert")
        val = payload["data"]["request"]["payload"]["val"]
        self.assertEqual(val["option"], "1")
        self.assertEqual(val["timeLenth"], 30)

    def test_cli_localcert_delete_batch_resource(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cert", "localcert-delete-batch", "--id", "3", "--id", "4"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_batch_localcert")
        self.assertIn("/api/v1/batch", payload["data"]["request"]["url"])

    def test_cli_localcacert_config_dry_run_flat(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cert", "localcacert-config", "--name", "ca1", "--key-type", "RSA"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_localcacert")
        val = payload["data"]["request"]["payload"]["val"]
        self.assertEqual(val["type"], "RSA")
        self.assertNotIn("option", val)

    def test_cli_localcacert_verify_url_has_pagination(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cert", "localcacert-verify", "--keywords", "ca1", "--page", "1", "--size", "40"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        url = payload["data"]["request"]["url"]
        self.assertIn("/api/v1/cert/localcacert?", url)
        self.assertIn("keywords=ca1", url)


class GeoipPayloadTests(unittest.TestCase):
    def test_config_payload_has_region_fields(self) -> None:
        payload = build_geoip_payload(
            ip="FEC0::2-FEC0::3", country="CN", province="Hunan", city="Changsha", desc="d"
        )
        self.assertEqual(payload["val"]["accuracy"], 2)
        self.assertEqual(payload["val"]["ip"], "FEC0::2-FEC0::3")
        self.assertEqual(payload["val"]["country"], "CN")
        self.assertEqual(payload["val"]["province"], "Hunan")
        self.assertEqual(payload["val"]["city"], "Changsha")
        self.assertEqual(payload["val"]["desc"], "d")

    def test_config_payload_requires_ip_and_country(self) -> None:
        with self.assertRaises(RunnerError):
            build_geoip_payload(country="CN")
        with self.assertRaises(RunnerError):
            build_geoip_payload(ip="FEC0::2-FEC0::3")

    def test_config_payload_rejects_negative_accuracy(self) -> None:
        with self.assertRaises(RunnerError):
            build_geoip_payload(ip="FEC0::2", country="CN", accuracy=-1)

    def test_update_payload_includes_id_and_val(self) -> None:
        payload = build_geoip_update_payload(
            entry_id="4", ip="FEC0::2-FEC0::4", country="CN", province="Hunan", city="Changsha", desc="upd"
        )
        self.assertEqual(payload["id"], "4")
        self.assertEqual(payload["val"]["ip"], "FEC0::2-FEC0::4")
        self.assertEqual(payload["val"]["desc"], "upd")
        # Device requires the unique id both at top level and inside val.
        self.assertEqual(payload["val"]["id"], "4")

    def test_config_payload_requires_province_and_city(self) -> None:
        with self.assertRaises(RunnerError):
            build_geoip_payload(ip="FEC0::2", country="CN")
        with self.assertRaises(RunnerError):
            build_geoip_payload(ip="FEC0::2", country="CN", province="Hunan")

    def test_delete_payload_carries_numeric_id(self) -> None:
        payload = build_geoip_delete_payload(entry_id="4")
        self.assertEqual(payload, {"id": "4"})

    def test_batch_delete_casts_ids_to_string_and_uses_custom_resource(self) -> None:
        payload = build_geoip_batch_delete_payload(entry_ids=[4, "5"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/geoip/custom")
        self.assertEqual(payload["batch"][0]["body"]["id"], ["4"])
        self.assertEqual(payload["batch"][1]["body"]["id"], ["5"])

    def test_validate_batch_rejects_wrong_resource(self) -> None:
        payload = {"batch": [{"method": "DELETE", "resource": "/api/v1/geoip", "body": {"id": ["4"]}}]}
        with self.assertRaises(RunnerError):
            validate_geoip_payload(payload, op_id="fw_delete_batch_geoip")

    def test_delete_dry_run_uses_query_id(self) -> None:
        from atomic_ops.runner.geoip import build_geoip_dry_run
        dry = build_geoip_dry_run(
            op_id="fw_delete_geoip",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload={"id": "4"},
            page=1,
            size=40,
            keywords="",
            verify_tls=False,
            timeout=10.0,
        )
        self.assertIn("/api/v1/geoip/custom?id=4", dry["request"]["url"])
        self.assertIsNone(dry["request"]["payload"])


class NewModuleV7CliDryRunTests(unittest.TestCase):
    def test_cli_geoip_config_dry_run(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "geoip", "config", "--ip", "FEC0::2-FEC0::3", "--country", "CN",
                 "--province", "Hunan", "--city", "Changsha", "--desc", "d"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_geoip")
        self.assertIn("/api/v1/geoip/custom", payload["data"]["request"]["url"])
        val = payload["data"]["request"]["payload"]["val"]
        self.assertEqual(val["ip"], "FEC0::2-FEC0::3")
        self.assertEqual(val["country"], "CN")
        self.assertEqual(val["accuracy"], 2)

    def test_cli_geoip_update_dry_run_includes_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "geoip", "update", "--id", "4", "--ip", "FEC0::2-FEC0::4",
                 "--country", "CN", "--province", "Hunan", "--city", "Changsha"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_update_geoip")
        self.assertIn("/api/v1/geoip/custom", payload["data"]["request"]["url"])
        req = payload["data"]["request"]["payload"]
        self.assertEqual(req["id"], "4")
        self.assertEqual(req["val"]["ip"], "FEC0::2-FEC0::4")
        self.assertEqual(req["val"]["id"], "4")

    def test_cli_geoip_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "geoip", "delete", "--id", "4"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_geoip")
        self.assertIn("/api/v1/geoip/custom?id=4", payload["data"]["request"]["url"])
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_geoip_delete_batch_uses_string_ids(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "geoip", "delete-batch", "--id", "4", "--id", "5"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_batch_geoip")
        self.assertIn("/api/v1/batch", payload["data"]["request"]["url"])
        batch = payload["data"]["request"]["payload"]["batch"]
        self.assertEqual(batch[0]["resource"], "/api/v1/geoip/custom")
        self.assertEqual(batch[0]["body"]["id"], ["4"])
        self.assertEqual(batch[1]["body"]["id"], ["5"])

    def test_cli_geoip_verify_url_has_pagination(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "geoip", "verify", "--keywords", "d", "--page", "1", "--size", "40"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        url = payload["data"]["request"]["url"]
        self.assertIn("/api/v1/geoip/custom?", url)
        self.assertIn("keywords=d", url)

    def test_cli_geoip_config_requires_ip(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "geoip", "config", "--country", "CN"]
            )
        self.assertNotEqual(exit_code, 0)


class StaticDnsPayloadTests(unittest.TestCase):
    def test_config_payload_wraps_val_object(self) -> None:
        from atomic_ops.runner.dns_static import build_static_dns_payload
        payload = build_static_dns_payload(name="www.example.com", ip4addr="10.10.10.10")
        self.assertEqual(payload, {"val": {"name": "www.example.com", "ip4addr": "10.10.10.10"}})

    def test_config_payload_includes_optional_ip6addr(self) -> None:
        from atomic_ops.runner.dns_static import build_static_dns_payload
        payload = build_static_dns_payload(name="v6.example.com", ip4addr="10.10.10.11", ip6addr="2001:db8::1")
        self.assertEqual(payload["val"]["ip6addr"], "2001:db8::1")

    def test_validate_requires_name_and_ip4addr(self) -> None:
        from atomic_ops.runner.dns_static import validate_static_dns_payload
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            validate_static_dns_payload({"val": {"name": "", "ip4addr": "10.10.10.10"}})
        with self.assertRaises(RunnerError):
            validate_static_dns_payload({"val": {"name": "www.example.com"}})
        with self.assertRaises(RunnerError):
            validate_static_dns_payload({"val": None})

    def test_delete_payload_requires_id(self) -> None:
        from atomic_ops.runner.dns_static import build_static_dns_dry_run
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            build_static_dns_dry_run(
                op_id="fw_delete_static_dns", base_url="https://192.0.2.1",
                session_file=Path("x"), auth_header="Authorization", payload=None,
                verify_tls=False, timeout=10.0,
            )


class StaticDnsCliTests(unittest.TestCase):
    def test_cli_static_dns_config_posts_val_body(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "static-dns-config", "--name", "www.example.com", "--ip4addr", "10.10.10.10"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_static_dns")
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/dns/cache"))
        self.assertEqual(
            payload["data"]["request"]["payload"],
            {"val": {"name": "www.example.com", "ip4addr": "10.10.10.10"}},
        )

    def test_cli_static_dns_delete_uses_query_id_and_no_body(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "static-dns-delete", "--id", "www.example.com"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_static_dns")
        self.assertEqual(payload["data"]["request"]["method"], "DELETE")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/dns/cache?id=www.example.com"))
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_static_dns_update_puts_id_and_val_body(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "static-dns-update", "--id", "old.example.com",
                 "--name", "new.example.com", "--ip4addr", "10.10.10.20"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_update_static_dns")
        self.assertEqual(payload["data"]["request"]["method"], "PUT")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/dns/cache"))
        self.assertEqual(
            payload["data"]["request"]["payload"],
            {"id": "old.example.com", "val": {"name": "new.example.com", "ip4addr": "10.10.10.20"}},
        )

    def test_cli_static_dns_delete_batch_posts_batch_body(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "static-dns-delete-batch", "--id", "a.example.com", "--id", "b.example.com"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_batch_static_dns")
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/batch"))
        self.assertEqual(
            payload["data"]["request"]["payload"],
            {"batch": [
                {"method": "DELETE", "resource": "/api/v1/dns/cache", "body": {"id": ["a.example.com"]}},
                {"method": "DELETE", "resource": "/api/v1/dns/cache", "body": {"id": ["b.example.com"]}},
            ]},
        )

    def test_cli_static_dns_verify_uses_static_query_no_payload(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "static-dns-verify"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_static_dns")
        self.assertEqual(payload["data"]["request"]["method"], "GET")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/dns/cache?type=static"))
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_dynamic_cache_verify_uses_paged_dynamic_query_no_payload(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "dynamic-cache-verify", "--page", "2", "--size", "20"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_dns_cache_entry")
        self.assertEqual(payload["data"]["request"]["method"], "GET")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/dns/cache?page=2&size=20&type=dynamic"))
        self.assertIsNone(payload["data"]["request"]["payload"])


class StaticDnsGroup1Tests(unittest.TestCase):
    def test_update_payload_wraps_id_and_val(self) -> None:
        from atomic_ops.runner.dns_static import build_static_dns_update_payload
        payload = build_static_dns_update_payload(
            entry_id="old.example.com", name="new.example.com", ip4addr="10.10.10.20"
        )
        self.assertEqual(
            payload,
            {"id": "old.example.com", "val": {"name": "new.example.com", "ip4addr": "10.10.10.20"}},
        )

    def test_update_payload_includes_optional_ip6addr(self) -> None:
        from atomic_ops.runner.dns_static import build_static_dns_update_payload
        payload = build_static_dns_update_payload(
            entry_id="v6.example.com", name="v6.example.com", ip4addr="10.10.10.21", ip6addr="2001:db8::2"
        )
        self.assertEqual(payload["val"]["ip6addr"], "2001:db8::2")

    def test_validate_update_requires_id(self) -> None:
        from atomic_ops.runner.dns_static import validate_static_dns_update_payload
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            validate_static_dns_update_payload(
                {"val": {"name": "new.example.com", "ip4addr": "10.10.10.20"}}
            )

    def test_batch_delete_payload_builds_one_item_per_domain(self) -> None:
        from atomic_ops.runner.dns_static import build_static_dns_batch_delete_payload
        payload = build_static_dns_batch_delete_payload(["a.example.com", "b.example.com"])
        self.assertEqual(len(payload["batch"]), 2)
        self.assertEqual(
            payload["batch"][0],
            {"method": "DELETE", "resource": "/api/v1/dns/cache", "body": {"id": ["a.example.com"]}},
        )

    def test_validate_batch_rejects_bad_item(self) -> None:
        from atomic_ops.runner.dns_static import validate_batch_payload
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            validate_batch_payload({"batch": [{"method": "GET", "resource": "/api/v1/dns/cache", "body": {"id": ["x"]}}]})
        with self.assertRaises(RunnerError):
            validate_batch_payload({"batch": [{"method": "DELETE", "resource": "/api/v1/dns/cache", "body": {"id": []}}]})
        with self.assertRaises(RunnerError):
            validate_batch_payload({"batch": []})

    def test_dynamic_verify_dry_run_builds_paged_url(self) -> None:
        from atomic_ops.runner.dns_static import build_static_dns_dry_run
        result = build_static_dns_dry_run(
            op_id="fw_verify_dns_cache_entry", base_url="https://192.0.2.1",
            session_file=Path("x"), auth_header="Authorization", payload={"page": 2, "size": 20},
            verify_tls=False, timeout=10.0,
        )
        self.assertTrue(result["request"]["url"].endswith("/api/v1/dns/cache?page=2&size=20&type=dynamic"))
        self.assertIsNone(result["request"]["payload"])

    def test_dynamic_verify_rejects_non_positive_paging(self) -> None:
        from atomic_ops.runner.dns_static import build_static_dns_dry_run
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            build_static_dns_dry_run(
                op_id="fw_verify_dns_cache_entry", base_url="https://192.0.2.1",
                session_file=Path("x"), auth_header="Authorization", payload={"page": 0, "size": 20},
                verify_tls=False, timeout=10.0,
            )


class DnsSysPayloadTests(unittest.TestCase):
    def test_dns_server_payload_puts_id_zero_and_serveraddr(self) -> None:
        from atomic_ops.runner.dns_sys import build_dns_server_payload
        payload = build_dns_server_payload(["11.11.11.11", "12.12.12.12"])
        self.assertEqual(payload, {"id": 0, "val": {"serveraddr": ["11.11.11.11", "12.12.12.12"]}})

    def test_dns_proxy_payload_puts_dns_server_id_and_enable(self) -> None:
        from atomic_ops.runner.dns_sys import build_dns_proxy_payload
        self.assertEqual(build_dns_proxy_payload(True), {"id": "dnsServer", "val": {"enable": True}})
        self.assertEqual(build_dns_proxy_payload(False), {"id": "dnsServer", "val": {"enable": False}})

    def test_dns_proxy_server_payload_wraps_addr_entries(self) -> None:
        from atomic_ops.runner.dns_sys import build_dns_proxy_server_payload
        payload = build_dns_proxy_server_payload(["10.113.66.150", "10.20.150.1"])
        self.assertEqual(
            payload,
            {"val": {"servers": [{"addr": "10.113.66.150"}, {"addr": "10.20.150.1"}]}},
        )

    def test_dns_proxy_server_batch_payload_builds_one_item_per_addr(self) -> None:
        from atomic_ops.runner.dns_sys import build_dns_proxy_server_batch_delete_payload
        payload = build_dns_proxy_server_batch_delete_payload(["10.113.66.150", "10.20.150.1"])
        self.assertEqual(len(payload["batch"]), 2)
        self.assertEqual(
            payload["batch"][0],
            {"method": "DELETE", "resource": "/api/v1/dns/globalserver", "body": {"id": ["10.113.66.150"]}},
        )

    def test_validate_dns_server_requires_id_zero_and_nonempty_list(self) -> None:
        from atomic_ops.runner.dns_sys import validate_dns_server_payload
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            validate_dns_server_payload({"id": 1, "val": {"serveraddr": ["11.11.11.11"]}})
        with self.assertRaises(RunnerError):
            validate_dns_server_payload({"id": 0, "val": {"serveraddr": []}})
        with self.assertRaises(RunnerError):
            validate_dns_server_payload({"id": 0, "val": {"serveraddr": [""]}})

    def test_validate_dns_proxy_requires_boolean_enable(self) -> None:
        from atomic_ops.runner.dns_sys import validate_dns_proxy_payload
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            validate_dns_proxy_payload({"id": "dnsServer", "val": {"enable": "yes"}})
        with self.assertRaises(RunnerError):
            validate_dns_proxy_payload({"id": "other", "val": {"enable": True}})

    def test_validate_proxy_server_requires_addr_entries(self) -> None:
        from atomic_ops.runner.dns_sys import validate_dns_proxy_server_payload
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            validate_dns_proxy_server_payload({"val": {"servers": []}})
        with self.assertRaises(RunnerError):
            validate_dns_proxy_server_payload({"val": {"servers": [{"addr": ""}]}})

    def test_validate_batch_rejects_bad_item(self) -> None:
        from atomic_ops.runner.dns_sys import validate_dns_proxy_server_batch_payload
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            validate_dns_proxy_server_batch_payload(
                {"batch": [{"method": "DELETE", "resource": "/api/v1/dns/cache", "body": {"id": ["x"]}}]}
            )
        with self.assertRaises(RunnerError):
            validate_dns_proxy_server_batch_payload({"batch": [{"method": "DELETE", "resource": "/api/v1/dns/globalserver", "body": {"id": []}}]})

    def test_delete_dry_run_builds_query_url_no_body(self) -> None:
        from atomic_ops.runner.dns_sys import build_dns_sys_dry_run
        result = build_dns_sys_dry_run(
            op_id="fw_delete_dns_proxy_server", base_url="https://192.0.2.1",
            session_file=Path("x"), auth_header="Authorization", payload={"id": "10.113.66.150"},
            verify_tls=False, timeout=10.0,
        )
        self.assertTrue(result["request"]["url"].endswith("/api/v1/dns/globalserver?id=10.113.66.150"))
        self.assertIsNone(result["request"]["payload"])

    def test_verify_dry_run_builds_plain_url_no_body(self) -> None:
        from atomic_ops.runner.dns_sys import build_dns_sys_dry_run
        for op_id in ("fw_verify_dns_server", "fw_verify_dns_proxy_server"):
            result = build_dns_sys_dry_run(
                op_id=op_id, base_url="https://192.0.2.1",
                session_file=Path("x"), auth_header="Authorization", payload=None,
                verify_tls=False, timeout=10.0,
            )
            self.assertTrue(result["request"]["url"].endswith("/api/v1/sysdns" if op_id == "fw_verify_dns_server" else "/api/v1/dns/globalserver"))
            self.assertIsNone(result["request"]["payload"])


class DnsSysCliTests(unittest.TestCase):
    def test_cli_dns_server_config_puts_id_zero_and_serveraddr(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "dns-server-config", "--serveraddr", "11.11.11.11", "--serveraddr", "12.12.12.12"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_dns_server")
        self.assertEqual(payload["data"]["request"]["method"], "PUT")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/sysdns"))
        self.assertEqual(
            payload["data"]["request"]["payload"],
            {"id": 0, "val": {"serveraddr": ["11.11.11.11", "12.12.12.12"]}},
        )

    def test_cli_dns_proxy_config_parses_enable(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "dns-proxy-config", "--enable", "true"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_dns_proxy")
        self.assertEqual(
            payload["data"]["request"]["payload"],
            {"id": "dnsServer", "val": {"enable": True}},
        )

    def test_cli_dns_proxy_server_config_posts_val_servers(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "dns-proxy-server-config", "--addr", "10.113.66.150"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_dns_proxy_server")
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/dns/globalserver"))
        self.assertEqual(
            payload["data"]["request"]["payload"],
            {"val": {"servers": [{"addr": "10.113.66.150"}]}},
        )

    def test_cli_dns_proxy_server_delete_uses_query_id_and_no_body(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "dns-proxy-server-delete", "--id", "10.113.66.150"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_dns_proxy_server")
        self.assertEqual(payload["data"]["request"]["method"], "DELETE")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/dns/globalserver?id=10.113.66.150"))
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_dns_proxy_server_delete_batch_posts_batch_body(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "dns-proxy-server-delete-batch", "--id", "10.113.66.150", "--id", "10.20.150.1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_batch_dns_proxy_server")
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/batch"))
        self.assertEqual(
            payload["data"]["request"]["payload"],
            {"batch": [
                {"method": "DELETE", "resource": "/api/v1/dns/globalserver", "body": {"id": ["10.113.66.150"]}},
                {"method": "DELETE", "resource": "/api/v1/dns/globalserver", "body": {"id": ["10.20.150.1"]}},
            ]},
        )

    def test_cli_dns_server_verify_uses_plain_get_no_payload(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "dns-server-verify"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_dns_server")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/sysdns"))
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_dns_proxy_server_verify_uses_plain_get_no_payload(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "dns-proxy-server-verify"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_dns_proxy_server")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/dns/globalserver"))
        self.assertIsNone(payload["data"]["request"]["payload"])


class PppoeCliTests(unittest.TestCase):
    def test_cli_pppoe_config_dry_run_builds_interface_body_with_placeholder(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "interface", "pppoe-config", "--id", "TE0_21", "--username", "user01"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_pppoe")
        self.assertEqual(payload["data"]["request"]["method"], "PUT")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/intf"))
        request_payload = payload["data"]["request"]["payload"]
        self.assertEqual(request_payload["id"], "TE0_21")
        self.assertEqual(request_payload["val"]["type"], 3)
        self.assertEqual(request_payload["val"]["pppoe"]["username"], "user01")
        self.assertEqual(request_payload["val"]["pppoe"]["password"], "<encrypted-at-execute>")

    def test_cli_pppoe_config_dry_run_never_leaks_password(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "interface", "pppoe-config", "--id", "TE0_21", "--username", "user01"]
            )
        self.assertEqual(exit_code, 0)
        self.assertNotIn("Pass@123", stdout.getvalue())

    def test_execute_pppoe_config_requires_password_env(self) -> None:
        from atomic_ops.runner.pppoe import execute_pppoe_config
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError) as context:
            execute_pppoe_config(
                base_url="https://192.0.2.1", session_file=Path("x"),
                auth_header="Authorization", intf_id="TE0_21", username="user01",
                password_env="PTM_PPPOE_PASSWORD_UNSET", verify_tls=False, timeout=10.0,
            )
        self.assertEqual(context.exception.error_code, "RUNNER_CREDENTIAL_MISSING")

    def test_pppoe_payload_requires_nonempty_fields(self) -> None:
        from atomic_ops.runner.pppoe import build_pppoe_config_dry_run
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            build_pppoe_config_dry_run(
                base_url="https://192.0.2.1", session_file=Path("x"),
                auth_header="Authorization", intf_id="", username="user01",
                verify_tls=False, timeout=10.0,
            )


class InterfacePppoeSecretTests(unittest.TestCase):
    """interface create/update --interface-kind pppoe 的密码密文化（方案 A）。

    覆盖：构建期占位符（明文参数已删除）、--pppoe-password 拒绝指路、execute 时
    env -> RSA 加密注入、env/参数缺失的凭据分层出口（对齐 CredentialAuthSplit）。
    """

    PPPOE_ENV = "PTM_TEST_INTERFACE_PPPOE_PW"

    def test_cli_interface_pppoe_kind_dry_run_uses_placeholder(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "interface", "create", "--id", "TE0_8", "--interface-kind", "pppoe",
                 "--pppoe-username", "user01"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        request_payload = payload["data"]["request"]["payload"]
        self.assertEqual(request_payload["id"], "TE0_8")
        self.assertEqual(request_payload["val"]["type"], 3)
        self.assertEqual(request_payload["val"]["mode"], "Route")
        self.assertEqual(request_payload["val"]["pppoe"]["username"], "user01")
        self.assertEqual(
            request_payload["val"]["pppoe"]["password"], "<encrypted-at-execute>"
        )

    def test_cli_interface_rejects_removed_plaintext_pppoe_password_flag(self) -> None:
        with self.assertRaises(SystemExit) as context:
            cli_main(
                ["run", "--base-url", "https://192.0.2.1",
                 "interface", "create", "--id", "TE0_8", "--interface-kind", "pppoe",
                 "--pppoe-username", "user01", "--pppoe-password", "Pass@123"]
            )
        self.assertEqual(context.exception.code, 2)

    def _build_pppoe_payload(self) -> dict:
        from atomic_ops.runner.interface import build_interface_payload

        return build_interface_payload(
            interface_kind="pppoe", entry_id="TE0_8",
            pppoe_username="user01",
        )

    def test_execute_interface_pppoe_injects_encrypted_secret(self) -> None:
        from atomic_ops.runner.interface import execute_interface

        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.interface._encrypt_password", return_value="CIPHERTEXT") as encrypt:
                with patch("atomic_ops.runner.interface.request_json", return_value=(200, {"ok": True}, "{}")) as request:
                    with patch.dict(os.environ, {self.PPPOE_ENV: "Pass@123"}, clear=False):
                        result = execute_interface(
                            op_id="fw_config_interface",
                            base_url="https://192.0.2.1",
                            session_file=session_file,
                            auth_header="Authorization",
                            payload=self._build_pppoe_payload(),
                            verify_tls=False,
                            timeout=10,
                            pppoe_password_env=self.PPPOE_ENV,
                        )

        self.assertEqual(result["status"], "success")
        self.assertTrue(result["password_encrypted"])
        _, kwargs = request.call_args
        sent = kwargs["json_payload"]["val"]["pppoe"]
        self.assertEqual(sent["username"], "user01")
        self.assertEqual(sent["password"], "CIPHERTEXT")
        self.assertNotIn("Pass@123", json.dumps(kwargs["json_payload"]))
        encrypt.assert_called_once()
        self.assertEqual(encrypt.call_args.args[1], "Pass@123")

    def test_execute_interface_pppoe_requires_password_env_name(self) -> None:
        from atomic_ops.runner.interface import execute_interface

        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.interface.request_json", return_value=(200, {"ok": True}, "{}")) as request:
                with self.assertRaises(RunnerError) as context:
                    execute_interface(
                        op_id="fw_config_interface",
                        base_url="https://192.0.2.1",
                        session_file=session_file,
                        auth_header="Authorization",
                        payload=self._build_pppoe_payload(),
                        verify_tls=False,
                        timeout=10,
                        pppoe_password_env=None,
                    )
        self.assertEqual(context.exception.error_code, "RUNNER_CREDENTIAL_MISSING")
        self.assertEqual(context.exception.details["missing"], "pppoe_password_env")
        request.assert_not_called()

    def test_execute_interface_pppoe_env_unset_uses_credential_missing_error(self) -> None:
        from atomic_ops.runner.interface import execute_interface

        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.interface.request_json", return_value=(200, {"ok": True}, "{}")) as request:
                with self.assertRaises(RunnerError) as context:
                    execute_interface(
                        op_id="fw_update_interface",
                        base_url="https://192.0.2.1",
                        session_file=session_file,
                        auth_header="Authorization",
                        payload=self._build_pppoe_payload(),
                        verify_tls=False,
                        timeout=10,
                        pppoe_password_env="PTM_TEST_INTERFACE_PPPOE_PW_UNSET",
                    )
        self.assertEqual(context.exception.error_code, "RUNNER_CREDENTIAL_MISSING")
        self.assertEqual(
            context.exception.details["env"], "PTM_TEST_INTERFACE_PPPOE_PW_UNSET"
        )
        request.assert_not_called()

    def test_execute_interface_non_pppoe_payload_ignores_env(self) -> None:
        """非 pppoe payload 传了 pppoe env 名也不触发注入/报错（no-op）。"""
        from atomic_ops.runner.interface import build_interface_payload, execute_interface

        payload = build_interface_payload(
            interface_kind="bvi", entry_id="bvi1", bvi_instance=1,
            ip_addresses=["10.0.0.1/24"],
        )
        self.assertNotIn("pppoe", payload["val"])
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.interface.request_json", return_value=(200, {"ok": True}, "{}")) as request:
                with patch.dict(os.environ, {self.PPPOE_ENV: "Pass@123"}, clear=False):
                    result = execute_interface(
                        op_id="fw_config_interface",
                        base_url="https://192.0.2.1",
                        session_file=session_file,
                        auth_header="Authorization",
                        payload=payload,
                        verify_tls=False,
                        timeout=10,
                        pppoe_password_env=self.PPPOE_ENV,
                    )
        self.assertEqual(result["status"], "success")
        self.assertNotIn("password_encrypted", result)
        _, kwargs = request.call_args
        self.assertEqual(kwargs["json_payload"]["val"]["type"], 14)


class SshDnsOpsCliTests(unittest.TestCase):
    def test_cli_verify_process_state_dry_run_builds_anchored_pgrep(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cli", "verify-process-state", "--process", "vpp"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_process_state")
        self.assertIn("pgrep -f", payload["data"]["request"]["command"])
        self.assertIn("^/opt/dbappsecurity/bin/vpp -c /appdata/etc/vpp/startup.conf", payload["data"]["request"]["command"])
        self.assertEqual(payload["data"]["request"]["success_pattern"], "\\d+")

    def test_cli_verify_process_state_dnsmasq_uses_anchored_pattern(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cli", "verify-process-state", "--process", "dnsmasq"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertIn("^/opt/dbappsecurity/bin/dnsmasq -k -C /appdata/etc/dns/dnsmasq.conf", payload["data"]["request"]["command"])

    def test_cli_kill_process_dry_run_builds_escaped_kill(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cli", "kill-process", "--process", "vpp", "--pid", "2249"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_kill_process")
        self.assertEqual(payload["data"]["request"]["command"], "kill -9 2249")

    def test_kill_pid_is_shell_escaped(self) -> None:
        from atomic_ops.runner.ssh import build_kill_process_dry_run
        result = build_kill_process_dry_run(
            base_url="https://192.0.2.1", session_file=Path("x"), transport="ssh",
            host=None, port=None, process="vpp", pid="2249; rm -rf /", timeout=10.0,
        )
        command = result["request"]["command"]
        self.assertEqual(command, "kill -9 '2249; rm -rf /'")

    def test_cli_config_dns_diag_ping_mode(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cli", "config-dns-diag", "--domain", "www.baidu.com", "--mode", "ping"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_dns_diag")
        self.assertEqual(payload["data"]["request"]["command"], "ping -c 3 www.baidu.com")
        self.assertEqual(payload["data"]["request"]["success_pattern"], "\\d+ bytes from")

    def test_cli_config_dns_diag_traceroute_mode(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cli", "config-dns-diag", "--domain", "www.baidu.com", "--mode", "traceroute"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["data"]["request"]["command"], "traceroute www.baidu.com")
        self.assertEqual(payload["data"]["request"]["success_pattern"], "\\d+ hops max")

    def test_unsupported_process_raises_validation_error(self) -> None:
        from atomic_ops.runner.ssh import build_verify_process_state_dry_run
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            build_verify_process_state_dry_run(
                base_url="https://192.0.2.1", session_file=Path("x"), transport="ssh",
                host=None, port=None, process="unknown", timeout=10.0,
            )

    def test_unsupported_diag_mode_raises_validation_error(self) -> None:
        from atomic_ops.runner.ssh import build_dns_diag_dry_run
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            build_dns_diag_dry_run(
                base_url="https://192.0.2.1", session_file=Path("x"), transport="ssh",
                host=None, port=None, domain="www.baidu.com", mode="nslookup", timeout=10.0,
            )


class UesPayloadTests(unittest.TestCase):
    """UES 原子操作 runner 载荷构造测试（期望值对齐 UESAPI.txt 录制请求体）。"""

    def test_access_payload_matches_recording(self) -> None:
        from atomic_ops.runner.ues import build_ues_access_payload
        payload = build_ues_access_payload(
            uesswitch=True,
            uesip="10.113.53.100",
            port="53443",
            securitykey="",
            thirdpartycode="tgfw",
        )
        self.assertEqual(payload["id"], "uesaccess")
        self.assertEqual(
            payload["val"],
            {"uesswitch": True, "uesip": "10.113.53.100", "port": "53443",
             "securitykey": "", "thirdpartycode": "tgfw"},
        )

    def test_connection_payload_matches_recording(self) -> None:
        from atomic_ops.runner.ues import build_ues_connection_payload
        payload = build_ues_connection_payload(
            uesip="10.113.53.100",
            port="53443",
            securitykey="",
            thirdpartycode="tgfw",
        )
        self.assertEqual(payload["id"], "ues")
        self.assertEqual(payload["val"]["uesip"], "10.113.53.100")
        self.assertEqual(payload["val"]["port"], "53443")

    def test_global_payload_matches_recording(self) -> None:
        from atomic_ops.runner.ues import build_ues_global_payload
        payload = build_ues_global_payload(
            httpdstport=[80],
            httpsdstport=[443],
            blackadd=True,
            blocktime=300,
            hashadd=True,
            uesurl="https://10.113.53.100:53443/publish/index.html?language=zh-CN",
            notipstate=True,
            open_service=["DNS", "DHCP"],
        )
        self.assertEqual(payload["id"], "uesglobal")
        self.assertEqual(payload["val"]["httpdstport"], [80])
        self.assertEqual(payload["val"]["httpsdstport"], [443])
        self.assertEqual(payload["val"]["blocktime"], 300)
        self.assertEqual(payload["val"]["open_service"], ["DNS", "DHCP"])

    def test_ip_policy_create_payload_matches_recording(self) -> None:
        from atomic_ops.runner.ues import build_ues_ip_policy_payload
        payload = build_ues_ip_policy_payload(
            entry_id=0,
            name="hh",
            enable=True,
            action=0,
            log=False,
            cycletime=0,
            desc="",
            srcip="any",
            srcipisgroup=False,
            dstip="any",
            dstipisgroup=False,
        )
        self.assertEqual(payload["id"], 0)
        self.assertNotIn("id", payload["val"])  # 新建时不携带 val.id
        self.assertEqual(payload["val"]["name"], "hh")
        self.assertEqual(payload["val"]["action"], 0)
        self.assertFalse(payload["val"]["log"])

    def test_ip_policy_update_payload_carries_val_id(self) -> None:
        from atomic_ops.runner.ues import build_ues_ip_policy_payload
        payload = build_ues_ip_policy_payload(
            entry_id=1,
            name="zyz",
            enable=True,
            action=2,
            log=True,
            cycletime=1,
            desc="",
            srcip="any",
            srcipisgroup=False,
            dstip="any",
            dstipisgroup=False,
        )
        self.assertEqual(payload["id"], 1)
        self.assertEqual(payload["val"]["id"], 1)
        self.assertEqual(payload["val"]["action"], 2)
        self.assertEqual(payload["val"]["cycletime"], 1)

    def test_ip_policy_srcip_dstip_empty_normalized_to_any(self) -> None:
        from atomic_ops.runner.ues import build_ues_ip_policy_payload
        payload = build_ues_ip_policy_payload(
            entry_id=0,
            name="n",
            enable=True,
            action=0,
            log=False,
            cycletime=0,
            desc="",
            srcip="",
            srcipisgroup=False,
            dstip=None,
            dstipisgroup=False,
        )
        self.assertEqual(payload["val"]["srcip"], "any")
        self.assertEqual(payload["val"]["dstip"], "any")

    def test_delete_payload(self) -> None:
        from atomic_ops.runner.ues import build_ues_delete_payload
        self.assertEqual(build_ues_delete_payload(entry_id=2), {"id": 2})

    def test_priority_payload_matches_recording_without_targetid(self) -> None:
        from atomic_ops.runner.ues import build_ues_priority_payload
        payload = build_ues_priority_payload(targetsite="first", moveid=1, targetid=None)
        self.assertEqual(payload, {"val": {"targetsite": "first", "moveid": 1}})
        self.assertNotIn("targetid", payload["val"])

    def test_priority_payload_includes_targetid_when_provided(self) -> None:
        from atomic_ops.runner.ues import build_ues_priority_payload
        payload = build_ues_priority_payload(targetsite="before", moveid=3, targetid=1)
        self.assertEqual(payload["val"]["targetid"], 1)

    def test_action_out_of_range_rejected(self) -> None:
        from atomic_ops.runner.ues import build_ues_ip_policy_payload
        with self.assertRaises(RunnerError):
            build_ues_ip_policy_payload(
                entry_id=0, name="n", enable=True, action=3, log=False,
                cycletime=0, desc="", srcip="any", srcipisgroup=False,
                dstip="any", dstipisgroup=False,
            )

    def test_required_fields_rejected(self) -> None:
        from atomic_ops.runner.ues import (
            build_ues_access_payload,
            build_ues_global_payload,
            build_ues_ip_policy_payload,
        )
        with self.assertRaises(RunnerError):
            build_ues_access_payload(uesswitch=True, uesip="", port="53443", securitykey="", thirdpartycode="tgfw")
        with self.assertRaises(RunnerError):
            build_ues_access_payload(uesswitch=True, uesip="10.0.0.1", port="", securitykey="", thirdpartycode="tgfw")
        with self.assertRaises(RunnerError):
            build_ues_global_payload(httpdstport=[], httpsdstport=[443], blackadd=True, blocktime=300, hashadd=True,
                                     uesurl="https://x/y", notipstate=True, open_service=["DNS"])
        with self.assertRaises(RunnerError):
            build_ues_global_payload(httpdstport=[80], httpsdstport=[70000], blackadd=True, blocktime=300, hashadd=True,
                                     uesurl="https://x/y", notipstate=True, open_service=["DNS"])
        with self.assertRaises(RunnerError):
            build_ues_ip_policy_payload(
                entry_id=0, name="", enable=True, action=0, log=False,
                cycletime=0, desc="", srcip="any", srcipisgroup=False,
                dstip="any", dstipisgroup=False,
            )
        with self.assertRaises(RunnerError):
            build_ues_ip_policy_payload(
                entry_id=-1, name="n", enable=True, action=0, log=False,
                cycletime=0, desc="", srcip="any", srcipisgroup=False,
                dstip="any", dstipisgroup=False,
            )

    def test_unsupported_targetsite_rejected(self) -> None:
        from atomic_ops.runner.ues import build_ues_priority_payload
        with self.assertRaises(RunnerError):
            build_ues_priority_payload(targetsite="middle", moveid=1, targetid=None)

    def test_priority_moveid_must_be_positive(self) -> None:
        from atomic_ops.runner.ues import build_ues_priority_payload
        with self.assertRaises(RunnerError):
            build_ues_priority_payload(targetsite="first", moveid=0, targetid=None)


class UesSummaryExtractionTests(unittest.TestCase):
    """响应摘要提取（returns.data 契约兑现）测试。"""

    def setUp(self) -> None:
        from atomic_ops.runner.ues import _extract_ues_summary
        self._extract = _extract_ues_summary

    def test_verify_ip_policy_extracts_ids_count_hitcount(self) -> None:
        response = {"count": 2, "vals": [
            {"id": 1, "name": "zyz", "hitcount": "0", "action": 2},
            {"id": 2, "name": "hh", "hitcount": "5", "action": 0},
        ]}
        summary = self._extract("fw_verify_ues_ip_policy", None, response)
        self.assertEqual(summary["count"], 2)
        self.assertEqual(summary["ip_policy_ids"], [1, 2])
        self.assertEqual(summary["hitcount"], "0")

    def test_verify_order_extracts_ordered_ids(self) -> None:
        response = {"count": 1, "page": 1, "size": 300, "vals": [1]}
        summary = self._extract("fw_verify_ues_ip_policy_order", None, response)
        self.assertEqual(summary["count"], 1)
        self.assertEqual(summary["policy_order_ids"], [1])

    def test_verify_access_global_existence(self) -> None:
        self.assertTrue(self._extract("fw_verify_ues_access", None, {"uesswitch": True})["existence"])
        self.assertFalse(self._extract("fw_verify_ues_global", None, {})["existence"])

    def test_config_ip_policy_created_flag(self) -> None:
        summary = self._extract("fw_config_ues_ip_policy", {"id": 0, "val": {}}, {"msg": "success"})
        self.assertTrue(summary["created"])
        self.assertNotIn("ip_policy_id", summary)

    def test_update_and_delete_carry_ip_policy_id(self) -> None:
        summary = self._extract("fw_update_ues_ip_policy", {"id": 1, "val": {}}, {"msg": "success"})
        self.assertEqual(summary["ip_policy_id"], 1)
        self.assertNotIn("created", summary)
        summary = self._extract("fw_delete_ues_ip_policy", {"id": 2}, {"msg": "success"})
        self.assertEqual(summary["ip_policy_id"], 2)


class UesRequestUrlTests(unittest.TestCase):
    """请求 URL 构造测试。"""

    def test_verify_ip_policy_url_with_page_size(self) -> None:
        from atomic_ops.runner.ues import _request_url
        url = _request_url("https://192.0.2.1", "fw_verify_ues_ip_policy", page=1, size=40, config_source=0)
        self.assertEqual(url, "https://192.0.2.1/api/v1/uesippolicy?page=1&size=40")

    def test_verify_order_url_with_config_source(self) -> None:
        from atomic_ops.runner.ues import _request_url
        url = _request_url("https://192.0.2.1", "fw_verify_ues_ip_policy_order", page=1, size=300, config_source=0)
        self.assertEqual(url, "https://192.0.2.1/api/v1/uesippolicyorder?page=1&size=300&config_source=0")

    def test_delete_url_with_id(self) -> None:
        from atomic_ops.runner.ues import _request_url
        url = _request_url("https://192.0.2.1", "fw_delete_ues_ip_policy", page=1, size=40, config_source=0, payload={"id": 2})
        self.assertEqual(url, "https://192.0.2.1/api/v1/uesippolicy?id=2")

    def test_flat_verify_ops_have_no_query(self) -> None:
        from atomic_ops.runner.ues import _request_url
        url = _request_url("https://192.0.2.1", "fw_verify_ues_access", page=1, size=40, config_source=0)
        self.assertEqual(url, "https://192.0.2.1/api/v1/uesaccess")

    def test_unsupported_op_rejected(self) -> None:
        from atomic_ops.runner.ues import _request_url
        with self.assertRaises(RunnerError):
            _request_url("https://192.0.2.1", "fw_config_nat", page=1, size=40, config_source=0)


class UesCliTests(unittest.TestCase):
    """run ues 命令族 dry-run CLI 测试。"""

    def test_cli_access_puts_uesaccess_body(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ues", "access", "--ues-ip", "10.113.53.100", "--ues-port", "53443"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_ues_access")
        self.assertEqual(payload["data"]["request"]["method"], "PUT")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/uesaccess"))
        self.assertEqual(payload["data"]["request"]["payload"]["id"], "uesaccess")

    def test_cli_connection_posts_ues_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ues", "connection", "--ues-ip", "10.113.53.100", "--ues-port", "53443"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_check_ues_connection")
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertEqual(payload["data"]["request"]["payload"]["id"], "ues")

    def test_cli_policy_creates_with_id_zero(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ues", "policy", "--name", "hh", "--action", "2", "--cycletime", "1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_ues_ip_policy")
        self.assertEqual(payload["data"]["request"]["payload"]["id"], 0)
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["action"], 2)
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["cycletime"], 1)

    def test_cli_policy_update_requires_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ues", "policy-update", "--id", "1", "--name", "zyz", "--action", "0"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_update_ues_ip_policy")
        self.assertEqual(payload["data"]["request"]["payload"]["id"], 1)
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["id"], 1)

    def test_cli_policy_delete_uses_query_id(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ues", "policy-delete", "--id", "2"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_ues_ip_policy")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/uesippolicy?id=2"))
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_policy_verify_queries_page_size(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ues", "policy-verify", "--page", "1", "--size", "40"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_ues_ip_policy")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/uesippolicy?page=1&size=40"))

    def test_cli_global_puts_uesglobal_body(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ues", "global", "--ues-url", "https://10.113.53.100:53443/publish/index.html?language=zh-CN"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_ues_global")
        self.assertEqual(payload["data"]["request"]["payload"]["id"], "uesglobal")
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["httpdstport"], [80])
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["open_service"], ["DNS", "DHCP"])

    def test_cli_priority_posts_move_payload(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ues", "priority", "--targetsite", "first", "--moveid", "1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_update_ues_ip_policy_priority")
        self.assertEqual(payload["data"]["request"]["payload"], {"val": {"targetsite": "first", "moveid": 1}})

    def test_cli_order_queries_with_config_source(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ues", "order"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_ues_ip_policy_order")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/uesippolicyorder?page=1&size=40&config_source=0"))

    def test_cli_verify_access_flat_get(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ues", "access-verify"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_ues_access")
        self.assertEqual(payload["data"]["request"]["method"], "GET")

    def test_cli_invalid_action_returns_validation_error(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "ues", "policy", "--name", "hh", "--action", "9"]
            )
        self.assertEqual(exit_code, 49)  # ERROR_RUNNER_VALIDATION_FAILED 退出码
        payload = json.loads(stderr.getvalue().splitlines()[-1])
        self.assertEqual(payload["error_code"], "RUNNER_VALIDATION_FAILED")


class CredentialAuthSplitTests(unittest.TestCase):
    """STORY-S6-02：凭据缺失（环境变量未注入/为空）与认证失败（口令/凭据被拒）分层出口。

    - 凭据缺失 -> RUNNER_CREDENTIAL_MISSING（exit 43），消息点名环境变量并附注入指引；
    - 认证失败 -> RUNNER_LOGIN_FAILED（exit 44），消息说明被设备拒绝（认证环节）；
    - 文案安全口径：不出现独立词 password/token（输出层整行 REDACT），不回显凭据值。
    """

    def test_read_secret_env_missing_var_is_credential_class_with_hint(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RunnerError) as context:
                _read_secret_env("FW_WEB_PASSWORD", "password_env")
        self.assertEqual(context.exception.error_code, "RUNNER_CREDENTIAL_MISSING")
        # 消息点名未注入的环境变量并附注入指引
        self.assertIn("FW_WEB_PASSWORD", context.exception.message)
        self.assertIn("credential not injected", context.exception.message)
        self.assertIn("set -a; source .env; set +a", context.exception.suggestion or "")

    def test_read_secret_env_empty_value_is_credential_class(self) -> None:
        with patch.dict(os.environ, {"FW_SSH_PASSWORD": ""}):
            with self.assertRaises(RunnerError) as context:
                _read_secret_env("FW_SSH_PASSWORD", "password_env")
        self.assertEqual(context.exception.error_code, "RUNNER_CREDENTIAL_MISSING")
        self.assertEqual(context.exception.details.get("env"), "FW_SSH_PASSWORD")

    def test_read_secret_env_set_value_returns_value(self) -> None:
        with patch.dict(os.environ, {"FW_SSH_PASSWORD": "unit-test-value"}):
            self.assertEqual(_read_secret_env("FW_SSH_PASSWORD", "password_env"), "unit-test-value")

    def test_ssh_read_credential_env_missing_is_credential_class(self) -> None:
        from atomic_ops.runner.ssh import _read_credential_env

        with patch("atomic_ops.runner.ssh._load_dotenv"), patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RunnerError) as context:
                _read_credential_env("FW_TELNET_PASSWORD")
        self.assertEqual(context.exception.error_code, "RUNNER_CREDENTIAL_MISSING")
        self.assertIn("FW_TELNET_PASSWORD", context.exception.message)
        self.assertIn("set -a; source .env; set +a", context.exception.suggestion or "")

    def test_login_wrong_credential_is_auth_rejected_class(self) -> None:
        # 设备返回 errCode（口令错/凭据失效）-> RUNNER_LOGIN_FAILED，与凭据缺失（43）分层
        with patch("atomic_ops.runner.ngfw_login._encrypt_password", return_value="encrypted"):
            with patch(
                "atomic_ops.runner.ngfw_login.request_json",
                return_value=(200, {"errCode": "eUserOrPwdError", "errMsg": "unit"}, "{}"),
            ):
                with self.assertRaises(RunnerError) as context:
                    login(
                        base_url="https://10.0.0.1",
                        username="admin",
                        password_value="pw",
                        timeout=10,
                        verify_tls=False,
                        change_default_password=False,
                        replacement_value=None,
                    )
        self.assertEqual(context.exception.error_code, "RUNNER_LOGIN_FAILED")
        self.assertIn("Authentication rejected", context.exception.message)
        self.assertEqual(context.exception.details.get("err_code"), "eUserOrPwdError")

    def test_login_http_401_is_auth_rejected_class(self) -> None:
        with patch("atomic_ops.runner.ngfw_login._encrypt_password", return_value="encrypted"):
            with patch(
                "atomic_ops.runner.ngfw_login.request_json",
                return_value=(401, {}, "{}"),
            ):
                with self.assertRaises(RunnerError) as context:
                    login(
                        base_url="https://10.0.0.1",
                        username="admin",
                        password_value="pw",
                        timeout=10,
                        verify_tls=False,
                        change_default_password=False,
                        replacement_value=None,
                    )
        self.assertEqual(context.exception.error_code, "RUNNER_LOGIN_FAILED")
        self.assertIn("Authentication rejected", context.exception.message)
        self.assertIn("401", context.exception.message)

    def test_login_without_err_code_keeps_response_message(self) -> None:
        # 无 errCode 也无会话引用：保持响应异常语义（非认证被拒）
        with patch("atomic_ops.runner.ngfw_login._encrypt_password", return_value="encrypted"):
            with patch(
                "atomic_ops.runner.ngfw_login.request_json",
                return_value=(200, {"foo": "bar"}, "{}"),
            ):
                with self.assertRaises(RunnerError) as context:
                    login(
                        base_url="https://10.0.0.1",
                        username="admin",
                        password_value="pw",
                        timeout=10,
                        verify_tls=False,
                        change_default_password=False,
                        replacement_value=None,
                    )
        self.assertEqual(context.exception.error_code, "RUNNER_LOGIN_FAILED")
        self.assertIn("did not contain a session reference", context.exception.message)

    def test_credential_message_survives_output_redaction(self) -> None:
        # 凭据缺失文案可安全通过输出脱敏层（不被整行 REDACT），且只含变量名不含凭据值
        from atomic_ops.errors import CliError, write_error
        from atomic_ops.runner.errors import credential_missing_error

        error = credential_missing_error("FW_WEB_PASSWORD", field_name="password_env")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            write_error(
                CliError(error.error_code, error.message, error.details, suggestion=error.suggestion),
                "json",
            )
        payload = json.loads(stderr.getvalue())
        self.assertIn("FW_WEB_PASSWORD", payload["message"])
        self.assertIn("set -a; source .env; set +a", payload["suggestion"])


class NatPayloadTests(unittest.TestCase):
    """NAT 请求构造：端点分歧、id 类型、协议参数。"""

    def test_config_snat_wraps_val_without_id(self) -> None:
        payload = build_nat_rule_payload(op_id="fw_config_nat_snat", val={"srcName": "any"})
        self.assertEqual(payload, {"val": {"srcName": "any", "natType": "nat44"}})

    def test_update_carries_integer_id(self) -> None:
        payload = build_nat_rule_payload(op_id="fw_update_nat_dnat", val={"dstName": ""}, entry_id="3")
        self.assertEqual(payload["id"], 3)
        self.assertIsInstance(payload["id"], int)

    def test_delete_carries_string_id(self) -> None:
        payload = build_nat_delete_payload(op_id="fw_delete_nat_static", entry_id="2")
        self.assertEqual(payload, {"id": "2"})
        self.assertIsInstance(payload["id"], str)

    def test_update_rejects_non_numeric_id(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_nat_rule_payload(op_id="fw_update_nat_snat", val={"srcName": "any"}, entry_id="rule-a")
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_read_modify_write_fields_pass_through_unchanged(self) -> None:
        """PUT 需要原样回传设备只读回显字段，不做任何归一化。"""
        val = {
            "dstName": "",
            "config_source": 0,
            "effect_type": "None",
            "enable_status": True,
            "hitcount": 0,
            "auto_disable": False,
            "originRow": {"id": 2, "natType": "nat44"},
        }
        payload = build_nat_rule_payload(op_id="fw_update_nat_dnat", val=val, entry_id=2)
        self.assertEqual(payload["val"]["originRow"], {"id": 2, "natType": "nat44"})
        self.assertEqual(payload["val"]["effect_type"], "None")
        self.assertEqual(payload["val"]["enable_status"], True)

    def test_relate_is_ipv6_spelling_is_preserved(self) -> None:
        """创建/修改 payload 用 relate.isIpv6，回读记录用 relate.is_ipv6，两侧不可共用键名。"""
        payload = build_nat_rule_payload(
            op_id="fw_config_nat_snat",
            val={"relate": {"isIpv6": False, "VRRPId": 0}},
        )
        self.assertEqual(payload["val"]["relate"], {"isIpv6": False, "VRRPId": 0})
        self.assertNotIn("is_ipv6", payload["val"]["relate"])

    def test_nat_type_conflict_is_rejected(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_nat_rule_payload(op_id="fw_config_nat_snat", val={"natType": "nat66"})
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_unsupported_nat_type_is_rejected(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_nat_rule_payload(op_id="fw_config_nat_snat", val={"srcName": "any"}, nat_type="nat46")
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")
        self.assertEqual(ctx.exception.details["allowed"], list(SUPPORTED_NAT_TYPES))

    def test_registered_nat_protocols(self) -> None:
        # 2026-10-30：nat66 真机确认（设备 /api/v1/natdnat 存在 natType=nat66 规则）
        self.assertEqual(list(SUPPORTED_NAT_TYPES), ["nat44", "nat66"])

    def test_hitcount_payload_shape(self) -> None:
        payload = build_nat_hitcount_payload(family="snat", rule_ids=["1", "2"])
        self.assertEqual(payload, {"id": 0, "val": {"type": "snat", "is_ipv6": False, "rule_ids": ["1", "2"]}})

    def test_hitcount_rejects_unknown_family(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_nat_hitcount_payload(family="cross")
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_batch_delete_uses_family_resource(self) -> None:
        payload = build_nat_batch_delete_payload(family="dnat", entry_ids=["1", "2"])
        self.assertEqual(
            payload["batch"],
            [
                {"method": "DELETE", "resource": "/api/v1/iterate/natdnat", "body": {"id": ["1"]}},
                {"method": "DELETE", "resource": "/api/v1/iterate/natdnat", "body": {"id": ["2"]}},
            ],
        )

    def test_batch_delete_requires_ids(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_nat_batch_delete_payload(family="snat", entry_ids=[])
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_validate_rejects_non_nat_delete_resource(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            validate_nat_payload(
                {"batch": [{"method": "DELETE", "resource": "/api/v1/ipsec", "body": {"id": ["p1"]}}]},
                op_id="fw_delete_batch_nat",
            )
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_validate_coerces_update_id_to_integer(self) -> None:
        """回滚重放的快照记录带字符串 id，PUT 契约只认整数，校验时写回整数形态。"""
        payload = validate_nat_payload(
            {"id": "7", "val": {"natType": "nat44", "srcName": "any"}},
            op_id="fw_update_nat_snat",
        )
        self.assertEqual(payload["id"], 7)
        self.assertIsInstance(payload["id"], int)

    def test_validate_strips_id_from_create_payload(self) -> None:
        """创建抓包 body 只有 {"val": {...}}，id 由设备分配 —— 重放带来的 id 不下发。"""
        payload = validate_nat_payload(
            {"id": "9", "val": {"natType": "nat44", "srcName": "any"}},
            op_id="fw_config_nat_snat",
        )
        self.assertNotIn("id", payload)
        self.assertEqual(payload["val"]["srcName"], "any")


class NatCliDryRunTests(unittest.TestCase):
    """NAT CLI dry-run：端点、方法、id 类型与查询参数。"""

    BASE = "https://192.0.2.1"

    def _dry_run(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, "nat", *argv])
        self.assertEqual(exit_code, 0, stderr.getvalue())
        return json.loads(stdout.getvalue())

    def _dry_run_error(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, "nat", *argv])
        self.assertEqual(exit_code, 49)
        return json.loads(stdout.getvalue()) if stdout.getvalue().strip() else json.loads(stderr.getvalue())

    def test_config_snat_dry_run(self) -> None:
        payload = self._dry_run(["config-snat", "--val-json", '{"srcName":"any","outInterfaceName":"TE0_7"}'])
        self.assertEqual(payload["op_id"], "fw_config_nat_snat")
        self.assertEqual(payload["status"], "dry_run")
        self.assertEqual(payload["error_type"], "NONE")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertTrue(request["url"].endswith("/api/v1/natsnat"))
        self.assertEqual(request["payload"]["val"]["outInterfaceName"], "TE0_7")
        self.assertIsNone(request["query"])

    def test_config_dnat_uses_iterate_endpoint(self) -> None:
        payload = self._dry_run(["config-dnat", "--val-json", '{"dstName":"","dstIp":"4.4.4.4"}'])
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertTrue(request["url"].endswith("/api/v1/iterate/natdnat"))

    def test_update_static_sends_integer_id(self) -> None:
        payload = self._dry_run(["update-static", "--id", "1", "--val-json", '{"external_ip":"6.6.6.6"}'])
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["payload"]["id"], 1)
        self.assertIsInstance(request["payload"]["id"], int)

    def test_delete_snat_sends_string_id_in_query_and_no_body(self) -> None:
        payload = self._dry_run(["delete-snat", "--id", "4"])
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "DELETE")
        self.assertIsNone(request["payload"])
        self.assertEqual(request["query"], {"id": "4"})
        self.assertIsInstance(request["query"]["id"], str)
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/natsnat?id=4")

    def test_delete_dnat_keeps_iterate_endpoint_and_query_id(self) -> None:
        payload = self._dry_run(["delete-dnat", "--id", "3"])
        request = payload["data"]["request"]
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/iterate/natdnat?id=3")
        self.assertIsNone(request["payload"])
        self.assertEqual(request["query"], {"id": "3"})

    def test_delete_static_rejects_empty_id(self) -> None:
        error = self._dry_run_error(["delete-static", "--id", ""])
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_verify_sends_query_and_no_body(self) -> None:
        payload = self._dry_run(["verify-static", "--page", "1", "--size", "10"])
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "GET")
        self.assertIsNone(request["payload"])
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/natstatic?page=1&size=10&natType=nat44")

    def test_verify_rejects_unsupported_nat_type(self) -> None:
        error = self._dry_run_error(["verify-snat", "--nat-type", "nat64"])
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_update_hitcount_dry_run(self) -> None:
        payload = self._dry_run(["update-hitcount", "--nat-family", "dnat"])
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_update_nat_hitcount")
        self.assertEqual(request["method"], "PUT")
        self.assertTrue(request["url"].endswith("/api/v1/nathitcount"))
        # 2026-10-26 真机：DNAT44 迭代模型在设备侧叫 iterate（传 dnat 时 rule_ids
        # 报 id not exists），对外仍保留 nat_family=dnat 的语义。
        self.assertEqual(request["payload"], {"id": 0, "val": {"type": "iterate", "is_ipv6": False}})

    def test_update_hitcount_snat_keeps_family_name(self) -> None:
        payload = self._dry_run(["update-hitcount", "--nat-family", "snat"])
        request = payload["data"]["request"]
        self.assertEqual(request["payload"], {"id": 0, "val": {"type": "snat", "is_ipv6": False}})

    def test_update_hitcount_serverload_maps_to_dnat(self) -> None:
        # 2026-10-26 真机：serverload 传 serverload 返回 200 空响应但不生效；
        # 传 dnat 时单条/多条/全部均清零。
        payload = self._dry_run(["update-hitcount", "--nat-family", "serverload"])
        request = payload["data"]["request"]
        self.assertEqual(request["payload"], {"id": 0, "val": {"type": "dnat", "is_ipv6": False}})

    def test_delete_batch_dry_run(self) -> None:
        payload = self._dry_run(["delete-batch", "--nat-family", "snat", "--id", "1"])
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_delete_batch_nat")
        self.assertEqual(request["method"], "POST")
        self.assertTrue(request["url"].endswith("/api/v1/batch"))
        self.assertEqual(
            request["payload"]["batch"],
            [{"method": "DELETE", "resource": "/api/v1/natsnat", "body": {"id": ["1"]}}],
        )

    def test_envelope_shape(self) -> None:
        payload = self._dry_run(["verify-snat"])
        self.assertEqual(
            sorted(payload.keys()),
            ["data", "diag_snapshot_ref", "error_type", "op_id", "status"],
        )

    # 回滚重放路径（op_mapper 只给 payload_json，不给 --id）：update 的 --id 因此改为
    # 「除非直传 payload 否则必填」，形状取自 ptm-atomic 既有 timeobject 先例。
    def test_update_payload_replay_needs_no_id_flag(self) -> None:
        payload = self._dry_run(
            ["update-snat", "--payload-json", '{"id":"1","val":{"srcName":"any","natType":"nat44"}}']
        )
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["payload"]["id"], 1)
        self.assertIsInstance(request["payload"]["id"], int)

    def test_update_payload_without_id_requires_the_flag(self) -> None:
        error = self._dry_run_error(
            ["update-snat", "--payload-json", '{"val":{"srcName":"any","natType":"nat44"}}']
        )
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_update_payload_injects_id_flag(self) -> None:
        payload = self._dry_run(
            ["update-snat", "--id", "5", "--payload-json", '{"val":{"srcName":"any","natType":"nat44"}}']
        )
        self.assertEqual(payload["data"]["request"]["payload"]["id"], 5)

    def test_update_structured_path_still_requires_id(self) -> None:
        error = self._dry_run_error(["update-snat", "--val-json", '{"srcName":"any"}'])
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_config_payload_replay_drops_device_id(self) -> None:
        payload = self._dry_run(
            ["config-snat", "--payload-json", '{"id":"9","val":{"srcName":"any","natType":"nat44"}}']
        )
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertNotIn("id", request["payload"])
        self.assertEqual(request["payload"]["val"]["srcName"], "any")


class IpsecPayloadTests(unittest.TestCase):
    """IPsec 请求构造：upsert 信封、固定端口 id、批量删除形状、无 body 的 op。"""

    def test_policy_upsert_keeps_id_and_passes_val_through(self) -> None:
        """PUT /api/v1/ipsec 是 upsert：id 即策略名，val 整体直传（两种 scene 形状共用）。"""
        envelope = {
            "id": "p2mp",
            "val": {"scene": "PTMP", "name": "p2mp", "ike": {"ptmp_remote_psk": [{"psk": "<psk-ref>"}]}},
        }
        payload = build_ipsec_policy_payload(op_id="fw_config_ipsec_policy", envelope=envelope)
        self.assertEqual(payload["id"], "p2mp")
        self.assertIsInstance(payload["id"], str)
        self.assertEqual(payload["val"]["scene"], "PTMP")
        self.assertEqual(payload["val"]["ike"]["ptmp_remote_psk"], [{"psk": "<psk-ref>"}])

    def test_policy_upsert_requires_id(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_ipsec_policy_payload(op_id="fw_config_ipsec_policy", envelope={"val": {"scene": "PTMP"}})
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_policy_upsert_requires_val(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_ipsec_policy_payload(op_id="fw_config_ipsec_policy", envelope={"id": "p2mp"})
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_policy_upsert_rejects_empty_val(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_ipsec_policy_payload(op_id="fw_config_ipsec_policy", envelope={"id": "p2mp", "val": {}})
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_unknown_policy_field_passes_through(self) -> None:
        """抓包里多处枚举标「(推断)」——不做白名单校验，字段原样透传。"""
        envelope = {
            "id": "p1",
            "val": {"scene": "PTP", "name": "p1", "remote_type": ["UNRECORDED_VALUE"]},
        }
        payload = build_ipsec_policy_payload(op_id="fw_config_ipsec_policy", envelope=envelope)
        self.assertEqual(payload["val"]["remote_type"], ["UNRECORDED_VALUE"])

    def test_port_payload_uses_fixed_id(self) -> None:
        payload = build_ipsec_port_payload(val={"local_port": 500, "ip_protocol": "ipv4", "nat_t": "enable"})
        self.assertEqual(payload["id"], IPSEC_PORT_ID)
        self.assertEqual(IPSEC_PORT_ID, "0")
        self.assertEqual(payload["val"]["local_port"], 500)

    def test_port_payload_requires_val(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_ipsec_port_payload(val=None)
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_validate_rejects_non_fixed_port_id(self) -> None:
        """端口信封 id 是设备契约的固定字面量，不是选择器 —— 非 0 一律拒绝。"""
        with self.assertRaises(RunnerError) as ctx:
            validate_ipsec_payload(
                {"id": "1", "val": {"local_port": 500}}, op_id="fw_update_ipsec_port"
            )
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")
        self.assertEqual(ctx.exception.details["expected"], "0")

    def test_validate_accepts_fixed_port_id(self) -> None:
        payload = validate_ipsec_payload(
            {"id": "0", "val": {"local_port": 4500}}, op_id="fw_update_ipsec_port"
        )
        self.assertEqual(payload["id"], "0")

    def _run_execute_config_policy(self, existing_names, payload):
        """执行 fw_config_ipsec_policy 并记录请求序列（mock request_json）。"""
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            calls = []

            def fake_request_json(method, url, *, headers, json_payload, timeout, verify_tls):
                calls.append((method, url, json_payload))
                if method == "GET":
                    return 200, {"count": len(existing_names),
                                 "vals": [{"name": n} for n in existing_names]}, "{}"
                return 200, {"msg": "success"}, "{}"

            with patch("atomic_ops.runner.ipsec.request_json", side_effect=fake_request_json):
                result = execute_ipsec(
                    op_id="fw_config_ipsec_policy",
                    base_url="https://192.0.2.1",
                    session_file=session_file,
                    auth_header="Authorization",
                    payload=payload,
                    verify_tls=False,
                    timeout=10,
                )
        return calls, result

    def test_execute_config_policy_creates_via_post_when_absent(self) -> None:
        """2026-10-12：GET 查重未命中 → POST {"val": ...}（部分设备型号 PUT 为严格更新、拒创建）。"""
        payload = {"id": "p1", "val": {"scene": "PTP", "name": "p1"}}
        calls, result = self._run_execute_config_policy(existing_names=[], payload=payload)

        self.assertEqual(result["status"], "success")
        self.assertEqual([c[0] for c in calls], ["GET", "POST"])
        self.assertEqual(calls[1][1], "https://192.0.2.1/api/v1/ipsec")
        self.assertEqual(calls[1][2], {"val": {"scene": "PTP", "name": "p1"}})
        self.assertEqual(result["request"]["method"], "POST")

    def test_execute_config_policy_updates_via_put_when_present(self) -> None:
        """GET 命中同名 → 维持 PUT（更新；信封 id=策略名、val 直传）。"""
        payload = {"id": "p1", "val": {"scene": "PTP", "name": "p1"}}
        calls, result = self._run_execute_config_policy(existing_names=["other", "p1"], payload=payload)

        self.assertEqual(result["status"], "success")
        self.assertEqual([c[0] for c in calls], ["GET", "PUT"])
        self.assertEqual(calls[1][2], {"id": "p1", "val": {"scene": "PTP", "name": "p1"}})
        self.assertEqual(result["request"]["method"], "PUT")

    def test_execute_config_policy_fails_loud_on_precheck_error(self) -> None:
        """查重 GET 失败必须响亮报错（不蒙猜方法）。"""
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url="https://192.0.2.1",
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )

            def fake_request_json(method, url, *, headers, json_payload, timeout, verify_tls):
                return 500, {"errMsg": "boom"}, "{}"

            with patch("atomic_ops.runner.ipsec.request_json", side_effect=fake_request_json):
                with self.assertRaises(RunnerError) as ctx:
                    execute_ipsec(
                        op_id="fw_config_ipsec_policy",
                        base_url="https://192.0.2.1",
                        session_file=session_file,
                        auth_header="Authorization",
                        payload={"id": "p1", "val": {"scene": "PTP", "name": "p1"}},
                        verify_tls=False,
                        timeout=10,
                    )
        self.assertEqual(ctx.exception.error_code, "RUNNER_RESPONSE_INVALID")

    def test_no_body_ops_return_none(self) -> None:
        """GET 四个查询与 delete-policy 都不下发 body（delete 的 id 走查询串）。"""
        for op_id in (
            "fw_verify_ipsec_policy",
            "fw_verify_ipsec_port",
            "fw_verify_ipsec_ikesa",
            "fw_verify_ipsec_sa",
            "fw_delete_ipsec_policy",
        ):
            with self.subTest(op_id=op_id):
                self.assertIsNone(validate_ipsec_payload({"unexpected": True}, op_id=op_id))

    def test_batch_delete_shape(self) -> None:
        payload = build_ipsec_batch_delete_payload(policy_names=["p2mp", "p2mp2"])
        self.assertEqual(
            payload["batch"],
            [
                {
                    "method": "DELETE",
                    "resource": "/api/v1/ipsec",
                    "body": {"id": ["p2mp", "p2mp2"]},
                }
            ],
        )

    def test_batch_delete_requires_names(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            build_ipsec_batch_delete_payload(policy_names=[])
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_batch_delete_rejects_unregistered_resource(self) -> None:
        """批量契约只认 /api/v1/ipsec；NAT 端点由 fw_delete_batch_nat 承接。"""
        with self.assertRaises(RunnerError) as ctx:
            validate_ipsec_payload(
                {"batch": [{"method": "DELETE", "resource": "/api/v1/natsnat", "body": {"id": ["1"]}}]},
                op_id="fw_delete_batch_ipsec",
            )
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_batch_delete_rejects_non_delete_method(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            validate_ipsec_payload(
                {"batch": [{"method": "POST", "resource": "/api/v1/ipsec", "body": {"id": ["p1"]}}]},
                op_id="fw_delete_batch_ipsec",
            )
        self.assertEqual(ctx.exception.error_code, "RUNNER_VALIDATION_FAILED")


class IpsecCliDryRunTests(unittest.TestCase):
    """IPsec CLI dry-run：端点、方法、DELETE 形态差异与固定端口 id。"""

    BASE = "https://192.0.2.1"

    def _dry_run(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, "ipsec", *argv])
        self.assertEqual(exit_code, 0, stderr.getvalue())
        return json.loads(stdout.getvalue())

    def _dry_run_error(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, "ipsec", *argv])
        self.assertEqual(exit_code, 49)
        return json.loads(stdout.getvalue()) if stdout.getvalue().strip() else json.loads(stderr.getvalue())

    def test_config_policy_dry_run(self) -> None:
        payload = self._dry_run(
            ["config-policy", "--id", "p2mp", "--val-json", '{"scene":"PTMP","name":"p2mp"}']
        )
        self.assertEqual(payload["op_id"], "fw_config_ipsec_policy")
        self.assertEqual(payload["status"], "dry_run")
        self.assertEqual(payload["error_type"], "NONE")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/ipsec")
        self.assertEqual(request["payload"]["id"], "p2mp")
        self.assertEqual(request["payload"]["val"]["scene"], "PTMP")
        self.assertIsNone(request["query"])

    def test_config_policy_result_carries_no_created_flag(self) -> None:
        """响应只有 {"msg":"success"}：upsert 无法区分新建/覆盖，故不得臆造 created。"""
        payload = self._dry_run(
            ["config-policy", "--id", "p1", "--val-json", '{"scene":"PTMP","name":"p1"}']
        )
        self.assertNotIn("created", payload["data"])

    def test_config_policy_payload_replay_needs_no_id_flag(self) -> None:
        """回滚重放只给 payload_json（op_mapper 不传 --id）。"""
        payload = self._dry_run(
            ["config-policy", "--payload-json", '{"id":"p2mp","val":{"scene":"PTMP","name":"p2mp"}}']
        )
        self.assertEqual(payload["data"]["request"]["payload"]["id"], "p2mp")

    def test_config_policy_requires_id_without_payload(self) -> None:
        error = self._dry_run_error(["config-policy", "--val-json", '{"scene":"PTMP"}'])
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_delete_policy_sends_query_id_and_no_body(self) -> None:
        """DELETE 形态差异：IPsec 用 ?id=，NAT 三族用 JSON body —— 不得互相类比。"""
        payload = self._dry_run(["delete-policy", "--id", "p2mp"])
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_delete_ipsec_policy")
        self.assertEqual(request["method"], "DELETE")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/ipsec?id=p2mp")
        self.assertIsNone(request["payload"])

    def test_verify_policy_sends_no_body_and_no_query(self) -> None:
        payload = self._dry_run(["verify-policy"])
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_verify_ipsec_policy")
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/ipsec")
        self.assertIsNone(request["payload"])
        self.assertIsNone(request["query"])

    def test_verify_port_sends_no_body_and_no_query(self) -> None:
        payload = self._dry_run(["verify-port"])
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/ipsec/port")
        self.assertIsNone(request["payload"])
        self.assertIsNone(request["query"])

    def test_update_port_dry_run_from_flat_flags(self) -> None:
        payload = self._dry_run(
            ["update-port", "--local-port", "4500", "--remote-port", "4500",
             "--ip-protocol", "ipv4", "--nat-t", "disable"]
        )
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_update_ipsec_port")
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/ipsec/port")
        self.assertEqual(
            request["payload"],
            {
                "id": "0",
                "val": {
                    "local_port": 4500,
                    "remote_port": 4500,
                    "ip_protocol": "ipv4",
                    "nat_t": "disable",
                },
            },
        )

    def test_update_port_payload_replay_keeps_fixed_id(self) -> None:
        """回滚快照重放：信封 id 必须是 0，val 是整条端口记录。"""
        payload = self._dry_run(
            ["update-port", "--payload-json", '{"id":"0","val":{"local_port":500,"ip_protocol":"ipv6","nat_t":"enable"}}']
        )
        request = payload["data"]["request"]
        self.assertEqual(request["payload"]["id"], "0")
        self.assertEqual(request["payload"]["val"]["ip_protocol"], "ipv6")

    def test_update_port_rejects_foreign_id_in_replay(self) -> None:
        error = self._dry_run_error(
            ["update-port", "--payload-json", '{"id":"1","val":{"local_port":500}}']
        )
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_verify_ikesa_sends_paging_query(self) -> None:
        payload = self._dry_run(["verify-ikesa", "--page", "2", "--size", "5"])
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_verify_ipsec_ikesa")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/ipsec/ikesa?page=2&size=5")
        self.assertIsNone(request["payload"])

    def test_verify_sa_sends_paging_query(self) -> None:
        payload = self._dry_run(["verify-sa"])
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_verify_ipsec_sa")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/ipsec/ipsecsa?page=1&size=10")
        self.assertIsNone(request["payload"])

    def test_delete_batch_dry_run(self) -> None:
        payload = self._dry_run(["delete-batch", "--id", "p2mp", "--id", "p2mp2"])
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_delete_batch_ipsec")
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/batch")
        self.assertEqual(request["payload"]["batch"][0]["resource"], "/api/v1/ipsec")
        self.assertEqual(request["payload"]["batch"][0]["body"]["id"], ["p2mp", "p2mp2"])

    def test_delete_batch_requires_at_least_one_id(self) -> None:
        error = self._dry_run_error(["delete-batch"])
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_envelope_shape(self) -> None:
        payload = self._dry_run(["verify-policy"])
        self.assertEqual(
            sorted(payload.keys()),
            ["data", "diag_snapshot_ref", "error_type", "op_id", "status"],
        )


class KeywordPayloadTests(unittest.TestCase):
    """关键字对象载荷：规格 1.1／1.2／1.4 的逐字段形状与校验。"""

    def test_config_payload_matches_spec_shape(self) -> None:
        payload = build_keyword_payload(name="kw1", desc="d1", content=["abc", "def"])
        self.assertEqual(payload, {"val": {"name": "kw1", "desc": "d1", "content": ["abc", "def"]}})

    def test_config_payload_defaults_desc_to_empty_string(self) -> None:
        payload = build_keyword_payload(name="kw1", content=["abc"])
        self.assertEqual(payload["val"]["desc"], "")

    def test_config_payload_requires_name(self) -> None:
        with self.assertRaises(RunnerError):
            build_keyword_payload(name="", content=["abc"])
        with self.assertRaises(RunnerError):
            build_keyword_payload(name="   ", content=["abc"])

    def test_config_payload_requires_non_empty_content(self) -> None:
        with self.assertRaises(RunnerError):
            build_keyword_payload(name="kw1")
        with self.assertRaises(RunnerError):
            build_keyword_payload(name="kw1", content=[])

    def test_config_payload_rejects_blank_content_entry(self) -> None:
        with self.assertRaises(RunnerError):
            build_keyword_payload(name="kw1", content=["abc", "  "])

    def test_update_payload_carries_name_as_id(self) -> None:
        payload = build_keyword_update_payload(
            entry_id="kw1", name="kw1", desc="d2", content=["xyz"]
        )
        self.assertEqual(payload["id"], "kw1")
        self.assertEqual(payload["val"], {"name": "kw1", "desc": "d2", "content": ["xyz"]})

    def test_update_payload_requires_id(self) -> None:
        with self.assertRaises(RunnerError):
            build_keyword_update_payload(entry_id="", name="kw1", content=["abc"])

    def test_batch_delete_delegates_to_shared_builder(self) -> None:
        from atomic_ops.runner.batch import build_batch_delete_payload

        expected = build_batch_delete_payload(
            entry_ids=["k1", "k2"], resource="/api/v1/keywords"
        )
        self.assertEqual(build_keyword_batch_delete_payload(entry_ids=["k1", "k2"]), expected)
        self.assertEqual(
            build_keyword_batch_delete_payload(entry_ids=["k1", "k2"])["batch"][0]["resource"],
            "/api/v1/keywords",
        )

    def test_validate_batch_rejects_foreign_resource(self) -> None:
        payload = {
            "batch": [
                {"method": "DELETE", "resource": "/api/v1/cert/certcrl", "body": {"id": ["k1"]}}
            ]
        }
        with self.assertRaises(RunnerError):
            validate_keyword_payload(payload, op_id="fw_delete_batch_keyword")

    def test_verify_dry_run_uses_seeded_search_key(self) -> None:
        """规格 1.3 写 ``key``：实机探测后只翻 SEARCH_QUERY_KEY 一行，本测试跟着走。"""
        from atomic_ops.runner.keyword import build_keyword_dry_run

        dry = build_keyword_dry_run(
            op_id="fw_verify_keyword",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload=None,
            page=1,
            size=40,
            key="kw1",
            verify_tls=False,
            timeout=10.0,
        )
        url = dry["request"]["url"]
        self.assertEqual(dry["request"]["method"], "GET")
        self.assertIn(f"{SEARCH_QUERY_KEY}=kw1", url)
        # 反向断言：不得同时冒出另一种拼写，否则设备侧过滤会静默失效。
        other = "keywords" if SEARCH_QUERY_KEY == "key" else "key"
        self.assertNotIn(f"{other}=", url)
        self.assertIsNone(dry["request"]["payload"])

    def test_verify_dry_run_omits_filter_when_key_absent(self) -> None:
        from atomic_ops.runner.keyword import build_keyword_dry_run

        dry = build_keyword_dry_run(
            op_id="fw_verify_keyword",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload=None,
            page=1,
            size=40,
            key="",
            verify_tls=False,
            timeout=10.0,
        )
        self.assertTrue(dry["request"]["url"].endswith("/api/v1/keywords?page=1&size=40"))


class CrlPayloadTests(unittest.TestCase):
    """CRL 载荷：规格 2.2／2.3／2.5 的逐字段形状与校验。"""

    def test_upload_payload_matches_spec_shape(self) -> None:
        payload = build_crl_upload_payload(cert_name="GDCA_HKMR_IV_CA.crl")
        self.assertEqual(payload["id"], "0")
        self.assertEqual(payload["val"]["funcType"], "certcrl")
        self.assertEqual(payload["val"]["certName"], "GDCA_HKMR_IV_CA.crl")
        self.assertEqual(payload["val"]["uploadType"], "local")
        # keyType 规格未列、实测报文携带。
        self.assertEqual(payload["val"]["keyType"], "RSA")
        self.assertEqual(
            sorted(payload["val"]),
            sorted(
                [
                    "funcType",
                    "certType",
                    "certName",
                    "keyName",
                    "pfxPasswd",
                    "keyPasswd",
                    "uploadType",
                    "urlName",
                    "crlAutoUpTime",
                    "keyType",
                ]
            ),
        )

    def test_upload_payload_requires_cert_name(self) -> None:
        with self.assertRaises(RunnerError):
            build_crl_upload_payload(cert_name="")

    def test_upload_payload_rejects_unknown_upload_type(self) -> None:
        with self.assertRaises(RunnerError):
            build_crl_upload_payload(cert_name="c.crl", upload_type="ftp")

    def test_upload_payload_rejects_unknown_key_type(self) -> None:
        with self.assertRaises(RunnerError):
            build_crl_upload_payload(cert_name="c.crl", key_type="ECDSA")

    def test_http_upload_requires_url_name(self) -> None:
        with self.assertRaises(RunnerError):
            build_crl_upload_payload(cert_name="c.crl", upload_type="http")
        payload = build_crl_upload_payload(
            cert_name="c.crl", upload_type="http", url_name="https://x/y.crl"
        )
        self.assertEqual(payload["val"]["uploadType"], "http")
        self.assertEqual(payload["val"]["urlName"], "https://x/y.crl")

    def test_download_payload_matches_spec_shape(self) -> None:
        payload = build_crl_download_payload(cert_name="GDCA_HKMR_IV_CA.crl")
        self.assertEqual(
            payload,
            {
                "id": "0",
                "val": {
                    "funcType": "certcrl",
                    "certName": "GDCA_HKMR_IV_CA.crl",
                    "fileType": "cert",
                    "pfxPasswd": "",
                },
            },
        )

    def test_download_payload_rejects_unknown_file_type(self) -> None:
        with self.assertRaises(RunnerError):
            build_crl_download_payload(cert_name="c.crl", file_type="zip")

    def test_batch_delete_delegates_to_shared_builder(self) -> None:
        from atomic_ops.runner.batch import build_batch_delete_payload

        expected = build_batch_delete_payload(
            entry_ids=["1", "2"], resource="/api/v1/cert/certcrl"
        )
        self.assertEqual(build_crl_batch_delete_payload(entry_ids=["1", "2"]), expected)

    def test_validate_batch_rejects_foreign_resource(self) -> None:
        payload = {
            "batch": [{"method": "DELETE", "resource": "/api/v1/keywords", "body": {"id": ["1"]}}]
        }
        with self.assertRaises(RunnerError):
            validate_crl_payload(payload, op_id="fw_delete_batch_crl")


class KeywordCliDryRunTests(unittest.TestCase):
    """关键字 CLI dry-run：端点、方法与信封形状。"""

    BASE = "https://192.0.2.1"

    def _dry_run(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, "keyword", *argv])
        self.assertEqual(exit_code, 0, stderr.getvalue())
        return json.loads(stdout.getvalue())

    def _dry_run_error(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, "keyword", *argv])
        self.assertEqual(exit_code, 49)
        return json.loads(stdout.getvalue()) if stdout.getvalue().strip() else json.loads(stderr.getvalue())

    def test_config_dry_run(self) -> None:
        payload = self._dry_run(
            ["config", "--name", "kw1", "--desc", "d1", "--content", "abc", "--content", "def"]
        )
        self.assertEqual(payload["op_id"], "fw_config_keyword")
        self.assertEqual(payload["status"], "dry_run")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/keywords")
        self.assertEqual(
            request["payload"], {"val": {"name": "kw1", "desc": "d1", "content": ["abc", "def"]}}
        )

    def test_config_requires_name_without_payload(self) -> None:
        error = self._dry_run_error(["config", "--content", "abc"])
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_config_requires_content_without_payload(self) -> None:
        error = self._dry_run_error(["config", "--name", "kw1"])
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_update_dry_run_carries_name_as_id(self) -> None:
        payload = self._dry_run(
            ["update", "--id", "kw1", "--name", "kw1", "--desc", "d2", "--content", "xyz"]
        )
        self.assertEqual(payload["op_id"], "fw_update_keyword")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/keywords")
        self.assertEqual(request["payload"]["id"], "kw1")
        self.assertEqual(request["payload"]["val"]["content"], ["xyz"])

    def test_verify_dry_run_paginates_and_omits_body(self) -> None:
        payload = self._dry_run(["verify", "--key", "kw1", "--page", "1", "--size", "40"])
        self.assertEqual(payload["op_id"], "fw_verify_keyword")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(
            request["url"], f"{self.BASE}/api/v1/keywords?page=1&size=40&{SEARCH_QUERY_KEY}=kw1"
        )
        self.assertIsNone(request["payload"])

    def test_delete_batch_uses_shared_batch_resource(self) -> None:
        payload = self._dry_run(["delete-batch", "--id", "k1", "--id", "k2"])
        self.assertEqual(payload["op_id"], "fw_delete_batch_keyword")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/batch")
        batch = request["payload"]["batch"]
        self.assertEqual(batch[0]["resource"], "/api/v1/keywords")
        self.assertEqual(batch[0]["body"]["id"], ["k1", "k2"])

    def test_delete_batch_requires_at_least_one_id(self) -> None:
        # --id 是 argparse 级 required（与 cert／geoip 族同款），故缺参由 argparse 退出 2。
        with self.assertRaises(SystemExit) as context:
            cli_main(
                ["run", "--format", "json", "--base-url", self.BASE, "keyword", "delete-batch"]
            )
        self.assertEqual(context.exception.code, 2)

    def test_envelope_shape(self) -> None:
        payload = self._dry_run(["verify", "--page", "1", "--size", "10"])
        self.assertEqual(
            sorted(payload.keys()),
            ["data", "diag_snapshot_ref", "error_type", "op_id", "status"],
        )


class CrlCliDryRunTests(unittest.TestCase):
    """CRL CLI dry-run：折叠流的步骤声明与端点。"""

    BASE = "https://192.0.2.1"

    def _dry_run(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, "cert", *argv])
        self.assertEqual(exit_code, 0, stderr.getvalue())
        return json.loads(stdout.getvalue())

    def _dry_run_error(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, "cert", *argv])
        self.assertEqual(exit_code, 49)
        return json.loads(stdout.getvalue()) if stdout.getvalue().strip() else json.loads(stderr.getvalue())

    def test_config_local_declares_stage_then_register(self) -> None:
        payload = self._dry_run(["crl-config", "--file", "/tmp/GDCA_HKMR_IV_CA.crl"])
        self.assertEqual(payload["op_id"], "fw_config_crl")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/cert/upload")
        self.assertEqual(request["payload"]["id"], "0")
        self.assertEqual(request["payload"]["val"]["funcType"], "certcrl")
        # 未给 --cert-name：从 --file basename 派生。
        self.assertEqual(request["payload"]["val"]["certName"], "GDCA_HKMR_IV_CA.crl")
        steps = payload["data"]["upload_steps"]
        self.assertEqual([step["method"] for step in steps], ["POST", "PUT"])
        self.assertEqual(steps[0]["path"], "/api/v1/upload")
        self.assertEqual(steps[0]["module"], "certcrl")

    def test_config_http_skips_staging_step(self) -> None:
        payload = self._dry_run(
            ["crl-config", "--upload-type", "http", "--cert-name", "c.crl", "--url-name", "https://x/y.crl"]
        )
        steps = payload["data"]["upload_steps"]
        self.assertEqual([step["method"] for step in steps], ["PUT"])
        self.assertEqual(payload["data"]["request"]["payload"]["val"]["uploadType"], "http")

    def test_config_http_requires_url_name(self) -> None:
        error = self._dry_run_error(
            ["crl-config", "--upload-type", "http", "--cert-name", "c.crl"]
        )
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_config_local_requires_file(self) -> None:
        error = self._dry_run_error(["crl-config"])
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_verify_url_uses_keywords_parameter(self) -> None:
        payload = self._dry_run(["crl-verify", "--keywords", "GDCA", "--page", "1", "--size", "40"])
        self.assertEqual(payload["op_id"], "fw_verify_crl")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "GET")
        # 规格 2.4 在 CRL 族用 keywords（与仓内其余族一致），与关键字族的 key 不同。
        self.assertEqual(
            request["url"], f"{self.BASE}/api/v1/cert/certcrl?page=1&size=40&keywords=GDCA"
        )
        self.assertIsNone(request["payload"])

    def test_download_declares_trigger_then_fetch(self) -> None:
        payload = self._dry_run(
            ["crl-download", "--cert-name", "GDCA_HKMR_IV_CA.crl", "--out", "/tmp/rt.crl"]
        )
        self.assertEqual(payload["op_id"], "fw_download_crl")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/cert/download")
        self.assertEqual(request["payload"]["val"]["fileType"], "cert")
        steps = payload["data"]["download_steps"]
        self.assertEqual([step["method"] for step in steps], ["PUT", "GET"])
        self.assertEqual(steps[1]["path"], "/api/v1/downloadfile")

    def test_delete_batch_uses_certcrl_resource(self) -> None:
        payload = self._dry_run(["crl-delete-batch", "--id", "7", "--id", "8"])
        self.assertEqual(payload["op_id"], "fw_delete_batch_crl")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/batch")
        batch = request["payload"]["batch"]
        self.assertEqual(batch[0]["resource"], "/api/v1/cert/certcrl")
        self.assertEqual(batch[0]["body"]["id"], ["7", "8"])


class DhcpPayloadTests(unittest.TestCase):
    """DHCP payload 构建器：形状、必填校验与 lease 崩溃护栏。"""

    def _subnet(self) -> dict:
        return build_dhcp_subnet(
            subnet="8.1.1.0/24", range_start="8.1.1.1", range_end="8.1.1.5", gateway="8.1.1.1"
        )

    def test_subnet_shape_matches_spec(self) -> None:
        self.assertEqual(
            self._subnet(),
            {
                "subnet": "8.1.1.0/24",
                "range": [{"start": "8.1.1.1", "end": "8.1.1.5"}],
                "gateway": "8.1.1.1",
            },
        )

    def test_subnet_requires_all_four_fields(self) -> None:
        for missing in ("subnet", "range_start", "range_end", "gateway"):
            fields = {
                "subnet": "8.1.1.0/24",
                "range_start": "8.1.1.1",
                "range_end": "8.1.1.5",
                "gateway": "8.1.1.1",
            }
            fields[missing] = ""
            with self.subTest(missing=missing), self.assertRaises(RunnerError):
                build_dhcp_subnet(**fields)

    def test_binding_requires_all_three_fields(self) -> None:
        self.assertEqual(
            build_dhcp_binding(name="h1", addr="8.1.1.2", mac="08:00:20:0A:8C:6D"),
            {"name": "h1", "addr": "8.1.1.2", "mac": "08:00:20:0A:8C:6D"},
        )
        with self.assertRaises(RunnerError):
            build_dhcp_binding(name="h1", addr="", mac="08:00:20:0A:8C:6D")

    def test_config_payload_wraps_val_and_defaults_ifmode_server(self) -> None:
        payload = build_dhcp_payload(ifname="GE0_13", subnets=[self._subnet()])
        self.assertEqual(list(payload), ["val"])
        val = payload["val"]
        self.assertEqual(val["ifname"], "GE0_13")
        self.assertEqual(val["ifmode"], "SERVER")
        self.assertEqual(val["server"]["name"], "GE0_13")
        self.assertTrue(val["server"]["enable"])
        self.assertEqual(val["server"]["subnets"], [self._subnet()])

    def test_config_payload_always_emits_lease(self) -> None:
        # 设备在缺 lease 时崩管理面（实测 502），故 lease 必须恒在，且不可为 None。
        val = build_dhcp_payload(ifname="GE0_13", subnets=[self._subnet()])["val"]
        self.assertEqual(val["server"]["lease"], {"limited": True, "default_seconds": 86400})

    def test_server_val_rejects_unknown_ifmode(self) -> None:
        with self.assertRaises(RunnerError):
            build_dhcp_server_val(ifname="GE0_13", subnets=[self._subnet()], ifmode="RELAY")

    def test_server_val_requires_at_least_one_subnet(self) -> None:
        with self.assertRaises(RunnerError):
            build_dhcp_server_val(ifname="GE0_13", subnets=[])

    def test_update_payload_carries_ifname_as_id(self) -> None:
        payload = build_dhcp_update_payload(
            entry_id="GE0_13", ifname="GE0_13", subnets=[self._subnet()], dns1="1.1.1.1"
        )
        self.assertEqual(payload["id"], "GE0_13")
        self.assertEqual(payload["val"]["server"]["dns1"], "1.1.1.1")
        self.assertIn("lease", payload["val"]["server"])

    def test_update_payload_requires_id(self) -> None:
        with self.assertRaises(RunnerError):
            build_dhcp_update_payload(entry_id="", ifname="GE0_13", subnets=[self._subnet()])

    def test_delete_query_is_a_query_carrier_not_a_body(self) -> None:
        self.assertEqual(build_dhcp_delete_query(entry_id="GE0_13"), {"id": "GE0_13"})
        with self.assertRaises(RunnerError):
            build_dhcp_delete_query(entry_id="")

    def test_lease_guard_rejects_lease_less_payload(self) -> None:
        """护栏的核心回归：任何来源的载荷缺 lease 都必须被拒，不得下发到设备。"""
        payload = {"val": {"ifname": "GE0_13", "ifmode": "SERVER", "server": {"name": "GE0_13"}}}
        for op_id in ("fw_config_dhcp_server", "fw_update_dhcp_server"):
            with self.subTest(op_id=op_id), self.assertRaises(RunnerError):
                validate_dhcp_payload(payload, op_id=op_id)

    def test_lease_guard_rejects_non_object_lease(self) -> None:
        for bad in (None, "", [], 0):
            payload = {"val": {"ifname": "GE0_13", "server": {"lease": bad}}}
            with self.subTest(lease=bad), self.assertRaises(RunnerError):
                validate_dhcp_payload(payload, op_id="fw_config_dhcp_server")

    def test_lease_guard_accepts_complete_payload(self) -> None:
        payload = build_dhcp_payload(ifname="GE0_13", subnets=[self._subnet()])
        self.assertIs(validate_dhcp_payload(payload, op_id="fw_config_dhcp_server"), payload)

    def test_batch_delete_delegates_to_shared_builder_with_per_id_items(self) -> None:
        from atomic_ops.runner.batch import build_batch_delete_payload

        expected = build_batch_delete_payload(
            entry_ids=["8.1.1.2", "8.1.1.3"],
            resource="/api/v1/dhcpstaticip",
            carrier="per_id_item",
        )
        actual = build_dhcp_static_ip_batch_delete_payload(entry_ids=["8.1.1.2", "8.1.1.3"])
        self.assertEqual(actual, expected)
        self.assertEqual(BATCH_V2_PATH, "/api/v1/batchv2")
        self.assertEqual(
            [item["resource"] for item in actual["batch"]],
            ["/api/v1/dhcpstaticip", "/api/v1/dhcpstaticip"],
        )

    def test_batch_delete_emits_one_item_per_id(self) -> None:
        """本设备只认 body.id 的首元素：打包成一个 item 会静默漏删（实测 2026-10-13）。

        这条测试钉住 carrier="per_id_item" —— 若有人改回共享构建器的默认
        single_item 形态，两条 id 会被合并进一个 item，本断言必须失败。
        """
        batch = build_dhcp_static_ip_batch_delete_payload(
            entry_ids=["8.1.1.101", "8.1.1.102", "8.1.1.103"]
        )["batch"]
        self.assertEqual(len(batch), 3)
        self.assertEqual(
            [item["body"]["id"] for item in batch],
            [["8.1.1.101"], ["8.1.1.102"], ["8.1.1.103"]],
        )
        for item in batch:
            self.assertEqual(item["method"], "DELETE")
            self.assertEqual(len(item["body"]["id"]), 1)

    def test_batch_delete_requires_at_least_one_id(self) -> None:
        with self.assertRaises(RunnerError):
            build_dhcp_static_ip_batch_delete_payload(entry_ids=[])

    def test_validate_batch_rejects_foreign_resource(self) -> None:
        payload = {"batch": [{"method": "DELETE", "resource": "/api/v1/dhcp", "body": {"id": ["x"]}}]}
        with self.assertRaises(RunnerError):
            validate_dhcp_payload(payload, op_id="fw_delete_batch_dhcp_static_ip")

    def test_flatten_static_bindings_projects_hosts_across_entries(self) -> None:
        vals = [
            {
                "ifname": "GE0_13",
                "server": {
                    "hosts": [
                        {"name": "a", "addr": "8.1.1.2", "mac": "08:00:20:0A:8C:6D"},
                        {"name": "b", "addr": "8.1.1.3", "mac": "08:00:20:0A:8C:6E"},
                    ]
                },
            },
            {"ifname": "GE0_14", "server": {"hosts": [{"name": "c", "addr": "9.1.1.2", "mac": "m3"}]}},
        ]
        rows = flatten_static_bindings(vals)
        self.assertEqual([row["addr"] for row in rows], ["8.1.1.2", "8.1.1.3", "9.1.1.2"])
        self.assertEqual(rows[0], {"ifname": "GE0_13", "name": "a", "addr": "8.1.1.2", "mac": "08:00:20:0A:8C:6D"})
        self.assertEqual(rows[2]["ifname"], "GE0_14")

    def test_flatten_static_bindings_tolerates_missing_hosts(self) -> None:
        self.assertEqual(flatten_static_bindings([]), [])
        self.assertEqual(flatten_static_bindings([{"ifname": "GE0_13"}]), [])
        self.assertEqual(flatten_static_bindings([{"ifname": "GE0_13", "server": {}}]), [])
        self.assertEqual(flatten_static_bindings([{"ifname": "GE0_13", "server": {"hosts": []}}]), [])
        self.assertEqual(flatten_static_bindings(None), [])


class DhcpCliDryRunTests(unittest.TestCase):
    """DHCP CLI dry-run：六个子命令的 method/url/payload 与规范对齐。"""

    BASE = "https://192.0.2.1"

    def _dry_run(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, "dhcp", *argv])
        self.assertEqual(exit_code, 0, stderr.getvalue())
        return json.loads(stdout.getvalue())

    def _dry_run_error(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, "dhcp", *argv])
        self.assertNotEqual(exit_code, 0)
        text = stdout.getvalue() if stdout.getvalue().strip() else stderr.getvalue()
        return json.loads(text)

    def test_config_posts_val_body_with_lease(self) -> None:
        payload = self._dry_run(
            [
                "config",
                "--ifname", "GE0_13",
                "--subnet", "8.1.1.0/24",
                "--range-start", "8.1.1.1",
                "--range-end", "8.1.1.5",
                "--gateway", "8.1.1.1",
                "--binding", "test,8.1.1.2,08:00:20:0A:8C:6D",
            ]
        )
        self.assertEqual(payload["op_id"], "fw_config_dhcp_server")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcp")
        val = request["payload"]["val"]
        self.assertEqual(val["ifname"], "GE0_13")
        self.assertEqual(val["server"]["lease"], {"limited": True, "default_seconds": 86400})
        self.assertEqual(
            val["server"]["hosts"], [{"name": "test", "addr": "8.1.1.2", "mac": "08:00:20:0A:8C:6D"}]
        )

    def test_update_puts_id_and_val_body(self) -> None:
        payload = self._dry_run(
            [
                "update",
                "--id", "GE0_13",
                "--ifname", "GE0_13",
                "--subnet", "8.1.1.0/24",
                "--range-start", "8.1.1.1",
                "--range-end", "8.1.1.5",
                "--gateway", "8.1.1.1",
            ]
        )
        self.assertEqual(payload["op_id"], "fw_update_dhcp_server")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcp")
        self.assertEqual(request["payload"]["id"], "GE0_13")
        self.assertIn("lease", request["payload"]["val"]["server"])

    def test_verify_gets_bare_endpoint_without_payload_or_query(self) -> None:
        # 实测七个候选过滤参数全部被静默忽略，故 CLI 一个都不暴露。
        payload = self._dry_run(["verify"])
        self.assertEqual(payload["op_id"], "fw_verify_dhcp_server")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcp")
        self.assertIsNone(request["payload"])

    def test_delete_uses_query_id_and_sends_no_body(self) -> None:
        payload = self._dry_run(["delete", "--id", "GE0_13"])
        self.assertEqual(payload["op_id"], "fw_delete_dhcp_server")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "DELETE")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcp?id=GE0_13")
        self.assertIsNone(request["payload"])

    def test_static_ip_verify_is_a_projection_over_the_dhcp_endpoint(self) -> None:
        payload = self._dry_run(["static-ip-verify"])
        self.assertEqual(payload["op_id"], "fw_verify_dhcp_static_ip")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcp")
        self.assertIsNone(request["payload"])
        self.assertEqual(payload["data"]["projection"]["source_op"], "fw_verify_dhcp_server")

    def test_static_ip_delete_batch_posts_batchv2(self) -> None:
        payload = self._dry_run(["static-ip-delete-batch", "--id", "8.1.1.2", "--id", "8.1.1.3"])
        self.assertEqual(payload["op_id"], "fw_delete_batch_dhcp_static_ip")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/batchv2")
        batch = request["payload"]["batch"]
        self.assertEqual(len(batch), 2)
        self.assertEqual(batch[0]["resource"], "/api/v1/dhcpstaticip")
        self.assertEqual(batch[0]["body"]["id"], ["8.1.1.2"])
        self.assertEqual(batch[1]["body"]["id"], ["8.1.1.3"])

    def test_config_rejects_a_repeated_subnet_flag_loudly(self) -> None:
        # 嵌套数组不做按下标对齐的平行 flag；重复给出必须报错并指向 --payload-json。
        error = self._dry_run_error(
            [
                "config",
                "--ifname", "GE0_13",
                "--subnet", "8.1.1.0/24",
                "--subnet", "9.9.9.0/24",
                "--range-start", "8.1.1.1",
                "--range-end", "8.1.1.5",
                "--gateway", "8.1.1.1",
            ]
        )
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")
        self.assertEqual(error["message"], "Runner argument can only be provided once for this operation.")
        self.assertEqual(error["details"], {"argument": "--subnet"})

    def test_config_rejects_any_repeated_scalar_flag(self) -> None:
        # 统一不变量：所有标量 flag 走 action="append" + _single_arg，重复即报错。
        base = [
            "--ifname", "GE0_13",
            "--subnet", "8.1.1.0/24",
            "--range-start", "8.1.1.1",
            "--range-end", "8.1.1.5",
            "--gateway", "8.1.1.1",
        ]
        for flag, value in (
            ("--ifname", "GE0_14"),
            ("--range-start", "8.1.1.6"),
            ("--range-end", "8.1.1.9"),
            ("--gateway", "8.1.1.254"),
            ("--dns1", "1.1.1.1"),
            ("--ifmode", "SERVER"),
            ("--server-name", "srv"),
        ):
            with self.subTest(flag=flag):
                error = self._dry_run_error(["config", *base, *(flag, value) * 2])
                self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")
                self.assertEqual(error["details"], {"argument": flag})

    def test_config_requires_ifname(self) -> None:
        self._dry_run_error(
            ["config", "--subnet", "8.1.1.0/24", "--range-start", "8.1.1.1",
             "--range-end", "8.1.1.5", "--gateway", "8.1.1.1"]
        )

    def test_static_ip_delete_batch_requires_an_id(self) -> None:
        # --id 是 argparse 级 required（与 cert／geoip／keyword 族同款），故缺参由 argparse 退出 2。
        with self.assertRaises(SystemExit) as context:
            cli_main(
                ["run", "--format", "json", "--base-url", self.BASE, "dhcp", "static-ip-delete-batch"]
            )
        self.assertEqual(context.exception.code, 2)

    def test_delete_requires_an_id(self) -> None:
        with self.assertRaises(SystemExit) as context:
            cli_main(["run", "--format", "json", "--base-url", self.BASE, "dhcp", "delete"])
        self.assertEqual(context.exception.code, 2)

    def test_an_empty_id_fails_structurally_instead_of_raising(self) -> None:
        """空 id 是设备「静默空操作答 200」的入口，拒绝必须是结构化的。

        回归：这些 handler 曾在调用 _run_dhcp **之前**做 _require_arg，于是
        RunnerError 越过函数内的 except，变成裸 traceback + 非 JSON 输出。
        """
        for argv in (
            ["delete", "--id", ""],
            ["disable", "--id", ""],
            ["static-ip-delete-batch", "--id", ""],
        ):
            with self.subTest(argv=argv):
                error = self._dry_run_error(argv)
                self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")
                self.assertEqual(error["details"], {"argument": "--id"})

    def test_lease_verify_defaults_to_condition_all(self) -> None:
        payload = self._dry_run(["lease-verify"])
        self.assertEqual(payload["op_id"], "fw_verify_dhcp_lease")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcpd/lease?condition=all")
        self.assertIsNone(request["payload"])
        self.assertIsNone(request["query"].get("intf"))
        self.assertIsNone(request["query"].get("ip"))

    def test_lease_verify_by_intf_sends_condition_and_intf(self) -> None:
        payload = self._dry_run(["lease-verify", "--condition", "intf", "--intf", "GE0_9"])
        request = payload["data"]["request"]
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcpd/lease?condition=intf&intf=GE0_9")

    def test_lease_verify_by_ip_with_pagination(self) -> None:
        payload = self._dry_run(
            ["lease-verify", "--condition", "ip", "--ip", "10.1.1.2",
             "--page-no", "1", "--page-size", "10"]
        )
        request = payload["data"]["request"]
        self.assertEqual(
            request["url"],
            f"{self.BASE}/api/v1/dhcpd/lease?condition=ip&ip=10.1.1.2&pageNo=1&pageSize=10",
        )

    def test_lease_verify_rejects_filters_that_would_be_silently_ignored(self) -> None:
        """设备对错误过滤组合静默回退全量，不能把这种请求发出去。"""
        for argv in (
            # condition=all（默认）带 intf
            ["lease-verify", "--intf", "GE0_9"],
            # condition=intf 但缺 intf
            ["lease-verify", "--condition", "intf"],
            # condition=ip 但缺 ip
            ["lease-verify", "--condition", "ip"],
            # 分页只给一半
            ["lease-verify", "--page-no", "1"],
            ["lease-verify", "--page-size", "10"],
        ):
            with self.subTest(argv=argv):
                error = self._dry_run_error(argv)
                self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_lease_clear_deletes_with_fixed_ipv4_type(self) -> None:
        payload = self._dry_run(["lease-clear"])
        self.assertEqual(payload["op_id"], "fw_clear_dhcp_lease")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "DELETE")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcpreleaseip?type=ipv4")
        self.assertIsNone(request["payload"])

    def test_lease_delete_posts_one_batch_item_with_a_single_id(self) -> None:
        payload = self._dry_run(["lease-delete", "--ip", "3.3.7.10"])
        self.assertEqual(payload["op_id"], "fw_delete_dhcp_lease")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/batchv2")
        self.assertIsNone(request["query"])
        self.assertEqual(
            request["payload"],
            {
                "batch": [
                    {
                        "method": "DELETE",
                        "resource": "/api/v1/dhcpreleaseip",
                        "body": {"id": ["3.3.7.10"]},
                    }
                ]
            },
        )

    def test_lease_delete_rejects_non_ipv4_malformed_empty_and_repeated_ip(self) -> None:
        for argv in (
            ["lease-delete", "--ip", "6555::23ff:9eda"],
            ["lease-delete", "--ip", "not-an-ip"],
            ["lease-delete", "--ip", ""],
            ["lease-delete", "--ip", "3.3.7.10", "--ip", "3.3.7.11"],
        ):
            with self.subTest(argv=argv):
                error = self._dry_run_error(argv)
                self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")


class DhcpLeaseDeleteTests(unittest.TestCase):
    """单地址租约删除（batchv2）的载荷与执行形态（2026-11-11 实测）。"""

    BASE = "https://192.0.2.1"

    def test_builder_emits_the_documented_single_item_batch(self) -> None:
        payload = build_delete_lease_payload(op_id="fw_delete_dhcp_lease", ip="3.3.7.10")
        self.assertEqual(
            payload,
            {
                "batch": [
                    {
                        "method": "DELETE",
                        "resource": "/api/v1/dhcpreleaseip",
                        "body": {"id": ["3.3.7.10"]},
                    }
                ]
            },
        )

    def test_builder_normalises_the_ipv6_address(self) -> None:
        payload = build_delete_lease_payload(
            op_id="fw_delete_dhcpv6_lease", ip="6555::023f:9eda"
        )
        self.assertEqual(payload["batch"][0]["body"]["id"], ["6555::23f:9eda"])

    def test_builder_rejects_wrong_family_malformed_and_empty(self) -> None:
        for op_id, ip in (
            ("fw_delete_dhcp_lease", "6555::23ff:9eda"),
            ("fw_delete_dhcpv6_lease", "3.3.7.10"),
            ("fw_delete_dhcp_lease", "not-an-ip"),
            ("fw_delete_dhcpv6_lease", "not-an-ip"),
            ("fw_delete_dhcp_lease", ""),
            ("fw_delete_dhcpv6_lease", ""),
        ):
            with self.subTest(op_id=op_id, ip=ip):
                with self.assertRaises(RunnerError) as context:
                    build_delete_lease_payload(op_id=op_id, ip=ip)
                self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_execute_posts_to_batchv2_and_reports_the_echoed_id(self) -> None:
        payload = build_delete_lease_payload(op_id="fw_delete_dhcp_lease", ip="3.3.7.10")
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = Path(temp_dir) / "session.json"
            write_session_file(
                session_file,
                base_url=self.BASE,
                username="admin",
                session_value="abc123",
                source_op_id="fw_login_web_management",
            )
            with patch(
                "atomic_ops.runner.dhcp_lease.request_json",
                return_value=(
                    200,
                    {"BatchResult": [{"id": "3.3.7.10", "data": "success"}]},
                    "{}",
                ),
            ) as request:
                result = execute_delete_dhcp_lease(
                    op_id="fw_delete_dhcp_lease",
                    base_url=self.BASE,
                    session_file=session_file,
                    auth_header="Authorization",
                    ip="3.3.7.10",
                    payload=payload,
                    verify_tls=False,
                    timeout=10,
                )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["ip"], "3.3.7.10")
        self.assertEqual(result["batch_ids"], ["3.3.7.10"])
        self.assertEqual(request.call_args.args[0], "POST")
        self.assertEqual(request.call_args.args[1], f"{self.BASE}/api/v1/batchv2")
        self.assertEqual(request.call_args.kwargs["json_payload"], payload)


class DhcpEnableDriftTests(unittest.TestCase):
    """v4 族的 enable 漂移修复 + 禁用读取改写（2026-10-16 实测）。"""

    def _subnet(self) -> dict:
        return build_dhcp_subnet(
            subnet="8.1.1.0/24", range_start="8.1.1.1", range_end="8.1.1.5", gateway="8.1.1.1"
        )

    def test_server_val_emits_both_enable_levels(self) -> None:
        """顶层 enable 曾经缺失：任何一次静态地址删除都会把条目漂成 enable=false。

        设备对一个**未发送**的顶层 enable 会实体化为 false，故它必须显式出现。
        这条测试是那次漂移的回归钉子。
        """
        val = build_dhcp_server_val(ifname="GE0_13", subnets=[self._subnet()])
        self.assertIn("enable", val)
        self.assertIs(val["enable"], True)
        self.assertTrue(val["server"]["enable"])

    def test_server_val_enable_false_propagates_to_both_levels(self) -> None:
        # 构建器把一个 enable 同时写到两级；真正的「读取改写」由 build_disabled_*_val
        # 承担（它按回读原样翻转，不经过构建器）。
        val = build_dhcp_server_val(ifname="GE0_13", subnets=[self._subnet()], enable=False)
        self.assertIs(val["enable"], False)
        self.assertIs(val["server"]["enable"], False)

    def test_disabled_val_flips_both_enable_levels(self) -> None:
        entry = {"ifname": "GE0_13", "enable": True, "server": {"enable": True, "hosts": []}}
        disabled = build_disabled_dhcp_val(entry)
        self.assertIs(disabled["enable"], False)
        self.assertIs(disabled["server"]["enable"], False)

    def test_disabled_val_preserves_every_other_key(self) -> None:
        entry = {
            "ifname": "GE0_13",
            "enable": True,
            "server": {
                "enable": True,
                "subnets": [self._subnet()],
                "lease": {"limited": True, "default_seconds": 86400},
            },
        }
        disabled = build_disabled_dhcp_val(entry)
        self.assertEqual(disabled["server"]["subnets"], entry["server"]["subnets"])
        self.assertEqual(disabled["server"]["lease"], entry["server"]["lease"])
        self.assertEqual(entry["enable"], True, "不得就地改写设备回读的原对象")

    def test_disable_is_registered_as_a_read_modify_write_op(self) -> None:
        self.assertEqual(READ_MODIFY_WRITE_OPS, {"fw_disable_dhcp_server"})

    def test_disabled_v6_val_flips_both_enable_levels(self) -> None:
        entry = {"ifname": "GE0_13", "enable": True, "server": {"enable": True, "hosts": []}}
        disabled = build_disabled_dhcpv6_val(entry)
        self.assertIs(disabled["enable"], False)
        self.assertIs(disabled["server"]["enable"], False)
        self.assertIs(entry["enable"], True)


class DhcpNestedErrorEnvelopeTests(unittest.TestCase):
    """DHCPv6 是仓库里第一个嵌套 error 信封；归一化必须在判定前发生。"""

    NESTED = {
        "error": {
            "code": "eRequestParam",
            "message": "http请求参数错误",
            "target": "/api/v1/dhcpv6",
            "details": [],
            "innererror": {},
        }
    }

    def test_flatten_promotes_nested_code_and_message_to_flat_keys(self) -> None:
        from atomic_ops.runner.dhcpv6 import _flatten_device_error

        flat = _flatten_device_error(self.NESTED)
        self.assertEqual(flat["errCode"], "eRequestParam")
        self.assertEqual(flat["errMsg"], "http请求参数错误")
        self.assertIn("error", flat, "原始嵌套对象保留，供诊断")

    def test_flatten_is_identity_for_flat_and_non_mapping_payloads(self) -> None:
        from atomic_ops.runner.dhcpv6 import _flatten_device_error

        flat = {"errCode": "eIntfisRefed", "errMsg": "该接口已被引用"}
        self.assertEqual(_flatten_device_error(flat), flat)
        self.assertIsNone(_flatten_device_error(None))
        self.assertEqual(_flatten_device_error("boom"), "boom")
        self.assertEqual(_flatten_device_error({"error": "not-a-mapping"}), {"error": "not-a-mapping"})

    def test_nested_form_alone_is_invisible_to_the_judgement(self) -> None:
        """判定读的是**扁平**键，故归一化必须先于判定发生；否则本族永不自愈。

        同一条「已不存在」报文：直接喂给判定函数（不先扁平化）不归一 —— 这正是
        runner 把 ``_flatten_device_error`` 放在 ``raise_if_resource_not_found``
        之前的原因。
        """
        from atomic_ops.runner.errors import raise_if_resource_not_found

        self.assertIsNone(
            raise_if_resource_not_found(400, self.NESTED, op_id="fw_delete_dhcpv6_server")
        )


class OpScopedNotFoundMarkerTests(unittest.TestCase):
    """op 专属「不存在」判据：eRequestParam + 文案，作用域锁死单个 op。"""

    def _raises_for(self, op_id: str, payload: dict) -> bool:
        from atomic_ops.runner.errors import raise_if_resource_not_found

        try:
            raise_if_resource_not_found(400, payload, op_id=op_id)
        except RunnerError as error:
            self.assertEqual(error.details["error_type"], "RESOURCE_NOT_FOUND")
            self.assertIs(error.details["idempotent"], True)
            return True
        return False

    def test_marked_op_normalizes_on_code_plus_message(self) -> None:
        from atomic_ops.runner.dhcpv6 import _flatten_device_error

        flattened = _flatten_device_error(
            {"error": {"code": "eRequestParam", "message": "http请求参数错误"}}
        )
        self.assertTrue(self._raises_for("fw_delete_dhcpv6_server", flattened))

    def test_same_code_without_the_marker_message_is_not_normalized(self) -> None:
        # 真·畸形请求（同码、异文案）必须保真为真失败，不得报「已达成」。
        payload = {"errCode": "eRequestParam", "errMsg": "参数校验失败"}
        self.assertFalse(self._raises_for("fw_delete_dhcpv6_server", payload))

    def test_marker_is_scoped_to_one_op_and_does_not_leak(self) -> None:
        payload = {"errCode": "eRequestParam", "errMsg": "http请求参数错误"}
        self.assertFalse(self._raises_for("fw_delete_dhcp_server", payload))
        self.assertFalse(self._raises_for("fw_delete_timeobject", payload))

    def test_v6_disable_is_registered_but_static_delete_is_not(self) -> None:
        """静态删端点从不报告「不存在」，登记即为空转，故刻意留在表外。"""
        from atomic_ops.runner.errors import IDEMPOTENT_ERROR_TYPES

        self.assertIn("RESOURCE_NOT_FOUND", IDEMPOTENT_ERROR_TYPES["fw_disable_dhcpv6_server"])
        self.assertIn("RESOURCE_NOT_FOUND", IDEMPOTENT_ERROR_TYPES["fw_disable_dhcp_server"])
        self.assertNotIn(
            "RESOURCE_NOT_FOUND",
            IDEMPOTENT_ERROR_TYPES.get("fw_delete_dhcpv6_static_ip", frozenset()),
        )

    def test_marker_ops_are_all_registered_gate_authorities(self) -> None:
        from atomic_ops.runner.errors import (
            IDEMPOTENT_ERROR_TYPES,
            RESOURCE_NOT_FOUND_OP_CODE_MARKERS,
        )

        self.assertEqual(
            set(RESOURCE_NOT_FOUND_OP_CODE_MARKERS),
            {
                "fw_delete_dhcpv6_server",
                "fw_delete_ips_rule",
                "fw_delete_ips_profile",
                "fw_delete_isp_route",
            },
        )
        for op_id in RESOURCE_NOT_FOUND_OP_CODE_MARKERS:
            self.assertIn(op_id, IDEMPOTENT_ERROR_TYPES)

    def test_isp_route_marker_normalizes_on_code_plus_message_only(self) -> None:
        payload = {"errCode": "eRequestParamWithDetail", "errMsg": "ISP路由未找到ISP路由"}
        self.assertTrue(self._raises_for("fw_delete_isp_route", payload))
        # 同码异文案（真·畸形请求）不得归一；同文案换 op 也不得泄漏。
        self.assertFalse(
            self._raises_for(
                "fw_delete_isp_route",
                {"errCode": "eRequestParamWithDetail", "errMsg": "参数校验失败"},
            )
        )
        self.assertFalse(self._raises_for("fw_delete_isp_ippool", payload))


class Dhcpv6PayloadTests(unittest.TestCase):
    """DHCPv6 payload 构建器：形状、必填校验与两道崩溃护栏。"""

    def _val(self, **overrides: object) -> dict:
        kwargs = {
            "ifname": "GE0_13",
            "subnet": "1111::/96",
            "prefix": "8888::1111/96",
            "prefix_len": 96,
        }
        kwargs.update(overrides)
        return build_dhcpv6_server_val(**kwargs)

    def test_val_shape_matches_spec(self) -> None:
        val = self._val()
        self.assertEqual(val["ifname"], "GE0_13")
        self.assertEqual(val["ifmode"], "SERVER")
        self.assertIs(val["enable"], True)
        server = val["server"]
        self.assertEqual(server["name"], "GE0_13")
        self.assertEqual(server["subnet"], "1111::/96")
        self.assertEqual(server["prefix"], "8888::1111/96")
        self.assertEqual(server["prefix_len"], 96)
        self.assertEqual(server["hosts"], [])
        # v4 的 server.subnets[] 是 {subnet, range, gateway} 列表；v6 退化为单个字符串。
        self.assertNotIn("subnets", server)
        self.assertIsInstance(server["subnet"], str)

    def test_val_always_emits_lease(self) -> None:
        self.assertEqual(
            self._val()["server"]["lease"], {"limited": True, "default_seconds": 86400}
        )

    def test_val_always_emits_the_three_v6_only_option_keys(self) -> None:
        # 实测空串被接受且回读会实体化全部 12 个键，故显式补齐而非省略。
        server = self._val()["server"]
        for key in ("sip", "sntp", "domain"):
            self.assertEqual(server[key], "")

    def test_binding_uses_duid_not_mac(self) -> None:
        binding = build_dhcpv6_binding(name="h1", addr="1111::100", duid="00:03:00:01:00:00:00:00:01:01")
        self.assertEqual(binding, {"name": "h1", "addr": "1111::100", "duid": "00:03:00:01:00:00:00:00:01:01"})
        self.assertNotIn("mac", binding)
        for missing in ("name", "addr", "duid"):
            with self.subTest(missing=missing), self.assertRaises(RunnerError):
                build_dhcpv6_binding(**{**binding, missing: ""})

    def test_val_rejects_unknown_ifmode(self) -> None:
        # 实测 CLIENT / RELAY / OFF / 垃圾值全部 400 eRequestParam，只认 SERVER。
        for ifmode in ("CLIENT", "RELAY", "OFF", "garbage"):
            with self.subTest(ifmode=ifmode), self.assertRaises(RunnerError):
                self._val(ifmode=ifmode)

    def test_val_requires_subnet_prefix_and_prefix_len(self) -> None:
        for missing, blank in (
            ("subnet", ""),
            ("prefix", ""),
            ("prefix_len", None),
        ):
            with self.subTest(missing=missing), self.assertRaises(RunnerError):
                self._val(**{missing: blank})

    def test_val_rejects_subnet_equal_to_prefix(self) -> None:
        # 实测 eDhcpdNetworkDuplicateWithDetail，但那是**设备**规则：本地不做 CIDR
        # 解析，构建器只如实透传，判定权留给 DUT（与 v4「格式由 DUT 校验」同口径）。
        val = self._val(subnet="8888::1111/96", prefix="8888::1111/96")
        self.assertEqual(val["server"]["subnet"], val["server"]["prefix"])

    def test_val_tolerates_a_subnet_outside_the_interface_network(self) -> None:
        # 与 v4 相反：v6 没有「子网须落在网卡自身子网内」这条规则（实测 9999::/96 通过）。
        self.assertEqual(self._val(subnet="9999::/96")["server"]["subnet"], "9999::/96")

    def test_prefix_len_guard_checks_type_only(self) -> None:
        """本地只验类型与非负；[前缀长度, +16] 的区间是设备规则，不复制一份本地 CIDR 解析。"""
        for bad in (None, "96", 96.0, True):
            with self.subTest(prefix_len=bad), self.assertRaises(RunnerError):
                self._val(prefix_len=bad)
        with self.assertRaises(RunnerError):
            self._val(prefix_len=-1)
        # 95 与 128 本地**放行**（区间判定归设备），故构建器如实透传。
        for prefix_len in (95, 128):
            with self.subTest(prefix_len=prefix_len):
                self.assertEqual(
                    self._val(prefix_len=prefix_len)["server"]["prefix_len"], prefix_len
                )

    def test_config_payload_wraps_val(self) -> None:
        payload = build_dhcpv6_payload(ifname="GE0_13", subnet="1111::/96", prefix="8888::1111/96", prefix_len=96)
        self.assertEqual(list(payload), ["val"])
        self.assertEqual(payload["val"]["server"]["subnet"], "1111::/96")

    def test_update_payload_carries_ifname_as_id(self) -> None:
        payload = build_dhcpv6_update_payload(
            entry_id="GE0_13", ifname="GE0_13", subnet="1111::/96", prefix="8888::1111/96", prefix_len=96
        )
        self.assertEqual(payload["id"], "GE0_13")
        self.assertIn("lease", payload["val"]["server"])
        with self.assertRaises(RunnerError):
            build_dhcpv6_update_payload(
                entry_id="", ifname="GE0_13", subnet="1111::/96", prefix="8888::1111/96", prefix_len=96
            )

    def test_delete_query_is_a_query_carrier_not_a_body(self) -> None:
        self.assertEqual(build_dhcpv6_delete_query(entry_id="GE0_13"), {"id": "GE0_13"})
        with self.assertRaises(RunnerError):
            build_dhcpv6_delete_query(entry_id="")

    def test_crash_guards_reject_payloads_missing_lease_or_subnet(self) -> None:
        """护栏的核心回归：缺 lease 或 subnet 会崩设备管理面（实测 502）。"""
        cases = (
            {"val": {"ifname": "GE0_13", "ifmode": "SERVER", "server": {"subnet": "1111::/96"}}},
            {"val": {"ifname": "GE0_13", "ifmode": "SERVER", "server": {"lease": {"limited": True}}}},
            {"val": {"ifname": "GE0_13", "ifmode": "SERVER", "server": {}}},
        )
        for payload in cases:
            for op_id in ("fw_config_dhcpv6_server", "fw_update_dhcpv6_server"):
                with self.subTest(op_id=op_id), self.assertRaises(RunnerError):
                    validate_dhcpv6_payload(payload, op_id=op_id)

    def test_crash_guard_accepts_complete_payload(self) -> None:
        payload = build_dhcpv6_payload(
            ifname="GE0_13", subnet="1111::/96", prefix="8888::1111/96", prefix_len=96
        )
        self.assertIs(validate_dhcpv6_payload(payload, op_id="fw_config_dhcpv6_server"), payload)

    def test_binding_requires_name_addr_and_duid(self) -> None:
        """本地只验三键非空；「地址须落在 subnet 内」是设备规则（见下条）。"""
        binding = build_dhcpv6_binding(name="h1", addr="1111::100", duid="d1")
        with self.assertRaises(RunnerError):
            build_dhcpv6_server_val(
                ifname="GE0_13", subnet="1111::/96", prefix="8888::1111/96", prefix_len=96,
                bindings=[{**binding, "duid": ""}],
            )

    def test_binding_outside_subnet_is_passed_through_to_the_device(self) -> None:
        # _validate_bindings 不做 CIDR 判定；越界由设备答
        # eDhcpdConfigHostIpWithinSubnetWithDetail，本地不复制一份可能不一致的解析。
        from atomic_ops.runner.dhcpv6 import _validate_bindings

        binding = build_dhcpv6_binding(name="h1", addr="2222::100", duid="d1")
        self.assertEqual(_validate_bindings([binding]), [binding])

    def test_flatten_static_bindings_projects_hosts_across_entries(self) -> None:
        data = [
            {
                "ifname": "GE0_13",
                "server": {
                    "hosts": [
                        {"name": "a", "addr": "1111::100", "duid": "d1"},
                        {"name": "b", "addr": "1111::101", "duid": "d2"},
                    ]
                },
            },
            {"ifname": "GE0_14", "server": {"hosts": [{"name": "c", "addr": "2222::100", "duid": "d3"}]}},
        ]
        rows = flatten_dhcpv6_static_bindings(data)
        self.assertEqual([row["addr"] for row in rows], ["1111::100", "1111::101", "2222::100"])
        self.assertEqual(
            rows[0], {"ifname": "GE0_13", "name": "a", "addr": "1111::100", "duid": "d1"}
        )
        self.assertEqual(rows[2]["ifname"], "GE0_14")

    def test_flatten_static_bindings_tolerates_missing_hosts(self) -> None:
        for entries in ([], None, [{"ifname": "GE0_13"}], [{"ifname": "GE0_13", "server": {}}]):
            with self.subTest(entries=entries):
                self.assertEqual(flatten_dhcpv6_static_bindings(entries), [])

    def test_endpoints_share_the_static_delete_resource_with_v4(self) -> None:
        from atomic_ops.runner.dhcp import DHCP_STATIC_IP_RESOURCE as v4_static

        self.assertEqual(DHCP_STATIC_IP_RESOURCE, v4_static)
        self.assertEqual(DHCPV6_RESOURCE, "/api/v1/dhcpv6")


class Dhcpv6CliDryRunTests(unittest.TestCase):
    """DHCPv6 CLI dry-run：七个子命令的 method/url/payload 与规范对齐。"""

    BASE = "https://192.0.2.1"

    def _dry_run(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", self.BASE, "dhcpv6", *argv]
            )
        self.assertEqual(exit_code, 0, stderr.getvalue())
        return json.loads(stdout.getvalue())

    def _dry_run_error(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", self.BASE, "dhcpv6", *argv]
            )
        self.assertNotEqual(exit_code, 0)
        text = stdout.getvalue() if stdout.getvalue().strip() else stderr.getvalue()
        return json.loads(text)

    def _config_argv(self) -> list[str]:
        return [
            "config",
            "--ifname", "GE0_13",
            "--subnet", "1111::/96",
            "--prefix", "8888::1111/96",
            "--prefix-len", "96",
            "--binding", "test,1111::100,00:03:00:01:00:00:00:00:01:01",
        ]

    def test_config_posts_val_body_with_lease(self) -> None:
        payload = self._dry_run(self._config_argv())
        self.assertEqual(payload["op_id"], "fw_config_dhcpv6_server")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcpv6")
        val = request["payload"]["val"]
        self.assertEqual(val["ifmode"], "SERVER")
        self.assertEqual(val["server"]["subnet"], "1111::/96")
        self.assertEqual(val["server"]["prefix_len"], 96)
        self.assertEqual(val["server"]["lease"], {"limited": True, "default_seconds": 86400})
        self.assertEqual(
            val["server"]["hosts"], [{"name": "test", "addr": "1111::100", "duid": "00:03:00:01:00:00:00:00:01:01"}]
        )

    def test_update_puts_id_and_val_body(self) -> None:
        payload = self._dry_run(["update", "--id", "GE0_13", *self._config_argv()[1:]])
        self.assertEqual(payload["op_id"], "fw_update_dhcpv6_server")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcpv6")
        self.assertEqual(request["payload"]["id"], "GE0_13")
        self.assertIn("lease", request["payload"]["val"]["server"])

    def test_disable_is_a_two_step_read_modify_write(self) -> None:
        payload = self._dry_run(["disable", "--id", "GE0_13"])
        self.assertEqual(payload["op_id"], "fw_disable_dhcpv6_server")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "PUT")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcpv6")
        self.assertIsNone(request["payload"], "载荷在执行期由回读生成，dry-run 无可展示 body")
        steps = payload["data"]["disable_steps"]
        self.assertEqual([step["method"] for step in steps], ["GET", "PUT"])
        self.assertEqual([step["path"] for step in steps], ["/api/v1/dhcpv6", "/api/v1/dhcpv6"])

    def test_verify_gets_bare_endpoint_without_payload_or_query(self) -> None:
        payload = self._dry_run(["verify"])
        self.assertEqual(payload["op_id"], "fw_verify_dhcpv6_server")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcpv6")
        self.assertIsNone(request["payload"])

    def test_delete_uses_query_id_and_sends_no_body(self) -> None:
        payload = self._dry_run(["delete", "--id", "GE0_13"])
        self.assertEqual(payload["op_id"], "fw_delete_dhcpv6_server")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "DELETE")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcpv6?id=GE0_13")
        self.assertIsNone(request["payload"])

    def test_static_ip_verify_is_a_projection_over_the_dhcpv6_endpoint(self) -> None:
        payload = self._dry_run(["static-ip-verify"])
        self.assertEqual(payload["op_id"], "fw_verify_dhcpv6_static_ip")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcpv6")
        self.assertIsNone(request["payload"])
        self.assertEqual(payload["data"]["projection"]["source_op"], "fw_verify_dhcpv6_server")

    def test_static_ip_delete_uses_the_address_as_a_url_encoded_query_id(self) -> None:
        payload = self._dry_run(["static-ip-delete", "--id", "1111::100"])
        self.assertEqual(payload["op_id"], "fw_delete_dhcpv6_static_ip")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "DELETE")
        # 冒号被转义；实测设备能正确解码 %3A 并**精确**删掉所寻址的那条绑定。
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcpstaticip?id=1111%3A%3A100")
        self.assertIsNone(request["payload"])

    def test_config_rejects_a_repeated_scalar_flag(self) -> None:
        # 字符串标量 flag 一律走 action="append" + _single_arg，重复即报错。
        # **整数标量例外**（--prefix-len、--lease-default-seconds）与 v4 族逐字同款：
        # 它们是纯标量，重复由 argparse 后者胜出。此处刻意不钉，以免两族的
        # 同名 op 在重复 flag 语义上分岔。
        for flag, value in (
            ("--ifname", "GE0_14"),
            ("--subnet", "2222::/96"),
            ("--prefix", "8888::2222/96"),
            ("--ifmode", "SERVER"),
            ("--dns1", "1111::4133"),
            ("--sip", "1111::4111"),
            ("--domain", "example.internal"),
        ):
            with self.subTest(flag=flag):
                error = self._dry_run_error([*self._config_argv(), *(flag, value) * 2])
                self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")
                self.assertEqual(error["details"], {"argument": flag})

    def test_config_accepts_a_repeated_binding_flag(self) -> None:
        # --binding 与标量 flag 相反：可重复，是唯一的多值入口。
        payload = self._dry_run(
            [*self._config_argv(), "--binding", "second,1111::101,0001000122334456"]
        )
        hosts = payload["data"]["request"]["payload"]["val"]["server"]["hosts"]
        self.assertEqual([host["addr"] for host in hosts], ["1111::100", "1111::101"])

    def test_config_requires_ifname_and_subnet(self) -> None:
        # 四个必填 flag 各自缺失都必须报错，不得下发给设备。
        base = [
            "--ifname", "GE0_13",
            "--subnet", "1111::/96",
            "--prefix", "8888::1111/96",
            "--prefix-len", "96",
        ]
        for index in (0, 2, 4, 6):
            argv = base[:index] + base[index + 2 :]
            with self.subTest(missing=base[index]):
                error = self._dry_run_error(["config", *argv])
                self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_delete_and_static_ip_delete_require_an_id(self) -> None:
        for subcommand in ("delete", "static-ip-delete"):
            with self.subTest(subcommand=subcommand):
                with self.assertRaises(SystemExit) as context:
                    cli_main(
                        ["run", "--format", "json", "--base-url", self.BASE, "dhcpv6", subcommand]
                    )
                self.assertEqual(context.exception.code, 2)

    def test_an_empty_id_fails_structurally_instead_of_raising(self) -> None:
        """空 id 是设备「静默空操作答 200」的入口，拒绝必须是结构化的。

        回归：这些 handler 曾在调用 _run_dhcpv6 **之前**做 _require_arg，于是
        RunnerError 越过函数内的 except，变成裸 traceback + 非 JSON 输出。
        """
        for subcommand in ("delete", "static-ip-delete", "disable"):
            with self.subTest(subcommand=subcommand):
                error = self._dry_run_error([subcommand, "--id", ""])
                self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")
                self.assertEqual(error["details"], {"argument": "--id"})

    def test_disable_declares_only_an_id_argument(self) -> None:
        """disable 只收 --id：正文由回读生成，任何配置字段都不该被调用方重述。

        用**解析器**断言而非「未知 flag 报错」——cli.py:184 全局走
        ``parse_known_args`` 并丢弃未知项（既有、全族一致的行为），故「多给一个 flag
        是否报错」在此仓库不是可钉的性质。可钉的是 disable 自己一个配置 flag 都没有。
        """
        import argparse as _argparse

        from atomic_ops.commands.run_dhcpv6 import _add_disable_args

        parser = _argparse.ArgumentParser(prog="disable")
        _add_disable_args(parser)
        declared = {action.dest for action in parser._actions}
        self.assertEqual(declared, {"id", "help"})

    def test_lease_verify_defaults_to_condition_all(self) -> None:
        payload = self._dry_run(["lease-verify"])
        self.assertEqual(payload["op_id"], "fw_verify_dhcpv6_lease")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcpdv6/lease?condition=all")
        self.assertIsNone(request["payload"])

    def test_lease_verify_by_ip_sends_condition_and_ip(self) -> None:
        payload = self._dry_run(
            ["lease-verify", "--condition", "ip", "--ip", "6111::23ff:9eda"]
        )
        request = payload["data"]["request"]
        self.assertEqual(
            request["url"],
            f"{self.BASE}/api/v1/dhcpdv6/lease?condition=ip&ip=6111%3A%3A23ff%3A9eda",
        )

    def test_lease_verify_rejects_filters_that_would_be_silently_ignored(self) -> None:
        for argv in (
            ["lease-verify", "--intf", "GE0_9"],
            ["lease-verify", "--condition", "intf"],
            ["lease-verify", "--condition", "ip"],
            ["lease-verify", "--page-no", "1"],
        ):
            with self.subTest(argv=argv):
                error = self._dry_run_error(argv)
                self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_lease_clear_deletes_with_fixed_ipv6_type(self) -> None:
        payload = self._dry_run(["lease-clear"])
        self.assertEqual(payload["op_id"], "fw_clear_dhcpv6_lease")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "DELETE")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/dhcpreleaseip?type=ipv6")
        self.assertIsNone(request["payload"])

    def test_lease_delete_posts_one_batch_item_with_a_single_id(self) -> None:
        payload = self._dry_run(["lease-delete", "--ip", "6555::23ff:9eda"])
        self.assertEqual(payload["op_id"], "fw_delete_dhcpv6_lease")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/batchv2")
        self.assertIsNone(request["query"])
        self.assertEqual(
            request["payload"],
            {
                "batch": [
                    {
                        "method": "DELETE",
                        "resource": "/api/v1/dhcpreleaseip",
                        "body": {"id": ["6555::23ff:9eda"]},
                    }
                ]
            },
        )

    def test_lease_delete_rejects_non_ipv6_malformed_empty_and_repeated_ip(self) -> None:
        for argv in (
            ["lease-delete", "--ip", "3.3.7.10"],
            ["lease-delete", "--ip", "not-an-ip"],
            ["lease-delete", "--ip", ""],
            ["lease-delete", "--ip", "6555::23ff:9eda", "--ip", "6555::23ff:9edb"],
        ):
            with self.subTest(argv=argv):
                error = self._dry_run_error(argv)
                self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")


class Nat44P2P4CliDryRunTests(unittest.TestCase):
    """NAT44 P2~P4 新增原子操作：端点、载荷形态与本地校验（离线）。

    覆盖 2026-10-22~28 为 NAT44 用例 TE 化新增的 17 个 API op 中的代表形态：
    地址池 ippool 族、服务器负载 serverload 族、优先级 idpriv 族。
    """

    BASE = "https://192.0.2.1"

    def _dry_run(self, argv: list[str], *, group: str) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, group, *argv])
        self.assertEqual(exit_code, 0, stderr.getvalue())
        return json.loads(stdout.getvalue())

    def _dry_run_error(self, argv: list[str], *, group: str) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(["run", "--format", "json", "--base-url", self.BASE, group, *argv])
        self.assertEqual(exit_code, 49)
        return json.loads(stdout.getvalue()) if stdout.getvalue().strip() else json.loads(stderr.getvalue())

    # ── 地址池 ippool（type=5，名字即 id）───────────────────────────────

    def test_ippool_config_dry_run(self) -> None:
        payload = self._dry_run(
            ["config", "--name", "NAT44_TE_POOL", "--range", "33.1.1.1~33.1.1.10"], group="ippool"
        )
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_config_ippool")
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/ippool")
        self.assertEqual(request["payload"]["val"]["name"], "NAT44_TE_POOL")
        self.assertEqual(request["payload"]["val"]["type"], 5)
        self.assertEqual(request["payload"]["val"]["networks"], [])
        self.assertEqual(request["payload"]["val"]["ranges"], [{"start": "33.1.1.1", "end": "33.1.1.10"}])

    def test_ippool_delete_uses_query_id_without_body(self) -> None:
        payload = self._dry_run(["delete", "--id", "NAT44_TE_POOL"], group="ippool")
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_delete_ippool")
        self.assertEqual(request["method"], "DELETE")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/ippool?id=NAT44_TE_POOL")
        self.assertIsNone(request["payload"])

    def test_ippool_delete_batch_uses_batch_endpoint(self) -> None:
        payload = self._dry_run(["delete-batch", "--id", "POOL_A", "--id", "POOL_B"], group="ippool")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/batch")
        self.assertEqual(
            request["payload"]["batch"],
            [
                {"method": "DELETE", "resource": "/api/v1/ippool", "body": {"id": ["POOL_A"]}},
                {"method": "DELETE", "resource": "/api/v1/ippool", "body": {"id": ["POOL_B"]}},
            ],
        )

    def test_ippool_verify_query_shape(self) -> None:
        payload = self._dry_run(
            ["verify", "--page", "2", "--size", "5", "--name", "NAT44_TE_POOL"], group="ippool"
        )
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "GET")
        url = request["url"]
        self.assertTrue(url.startswith(f"{self.BASE}/api/v1/ippool?"))
        self.assertIn("type=NAT", url)
        self.assertIn("config_source=0%2C18", url)
        self.assertIn("page=2", url)
        self.assertIn("size=5", url)
        self.assertIsNone(request["payload"])
        self.assertEqual(payload["data"]["name"], "NAT44_TE_POOL")

    # ── 服务器负载 serverload（/api/v1/natdnat，st_mappings 模型）────────

    def test_serverload_config_dry_run(self) -> None:
        payload = self._dry_run(
            ["config-serverload", "--val-json", '{"st_mappings":[{"local_ips":["39.9.9.20"]}]}'],
            group="nat",
        )
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_config_nat_serverload")
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/natdnat")
        self.assertEqual(request["payload"]["val"]["st_mappings"][0]["local_ips"], ["39.9.9.20"])

    def test_serverload_delete_uses_query_id(self) -> None:
        payload = self._dry_run(["delete-serverload", "--id", "7"], group="nat")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "DELETE")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/natdnat?id=7")
        self.assertIsNone(request["payload"])

    def test_serverload_nat66_injects_relate_is_ipv6(self) -> None:
        # nat66 契约：val.relate.isIpv6 必须为 true（2026-10-30 设备抓包）
        payload = self._dry_run(
            ["config-serverload", "--nat-type", "nat66", "--val-json",
             '{"st_mappings":[{"external_ip":"2001::1","local_ips":[{"local_ip":"2002::1"}]}]}'],
            group="nat",
        )
        val = payload["data"]["request"]["payload"]["val"]
        self.assertEqual(val["natType"], "nat66")
        self.assertEqual(val["relate"], {"isIpv6": True, "VRRPId": 0, "VRRPIntf": "", "enabled": False})

    def test_serverload_nat66_rejects_explicit_is_ipv6_false(self) -> None:
        error = self._dry_run_error(
            ["config-serverload", "--nat-type", "nat66", "--val-json",
             '{"relate":{"isIpv6":false},"st_mappings":[{"external_ip":"2001::1"}]}'],
            group="nat",
        )
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_verify_serverload_nat66_query(self) -> None:
        payload = self._dry_run(["verify-serverload", "--nat-type", "nat66", "--page", "1", "--size", "10"], group="nat")
        self.assertEqual(payload["data"]["request"]["query"], {"natType": "nat66", "page": "1", "size": "10"})

    def test_hitcount_serverload_nat66_sets_is_ipv6(self) -> None:
        payload = self._dry_run(["update-hitcount", "--nat-family", "serverload", "--nat-type", "nat66"], group="nat")
        self.assertEqual(payload["data"]["request"]["payload"], {"id": 0, "val": {"type": "dnat", "is_ipv6": True}})

    # ── 优先级 idpriv（first/last/before/after）─────────────────────────

    def test_snat_priority_first_dry_run(self) -> None:
        payload = self._dry_run(
            ["update-snat-priority", "--move-id", "3", "--target-site", "first"], group="nat"
        )
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_update_nat_snat_priority")
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/snatidpriv")
        self.assertEqual(request["payload"], {"val": {"moveid": "3", "targetsite": "first"}})

    def test_dnat_priority_before_requires_target_id(self) -> None:
        error = self._dry_run_error(
            ["update-dnat-priority", "--move-id", "3", "--target-site", "before"], group="nat"
        )
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_dnat_priority_before_carries_target(self) -> None:
        payload = self._dry_run(
            ["update-dnat-priority", "--move-id", "3", "--target-site", "before", "--target-id", "1"],
            group="nat",
        )
        request = payload["data"]["request"]
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/iterate/dnatidpriv")
        self.assertEqual(
            request["payload"], {"val": {"moveid": "3", "targetsite": "before", "id": 0, "targetid": "1"}}
        )

    def test_idpriv_verify_expect_order_dry_run(self) -> None:
        payload = self._dry_run(
            ["verify-static-idpriv", "--expect-order", "1", "--expect-order", "2"], group="nat"
        )
        request = payload["data"]["request"]
        self.assertEqual(payload["op_id"], "fw_verify_nat_static_idpriv")
        self.assertEqual(request["method"], "GET")
        self.assertTrue(request["url"].startswith(f"{self.BASE}/api/v1/staticidpriv?"))
        self.assertEqual(payload["data"]["expect_order"], ["1", "2"])

    # ── 批量删除载荷单点锚点（委托 runner/batch.py）─────────────────────

    def test_ippool_batch_payload_delegates_to_shared_helper(self) -> None:
        from atomic_ops.runner.batch import build_batch_delete_payload
        from atomic_ops.runner.ippool import build_ippool_batch_delete_payload

        self.assertEqual(
            build_ippool_batch_delete_payload(entry_ids=["POOL_A"]),
            build_batch_delete_payload(
                entry_ids=["POOL_A"], resource="/api/v1/ippool", carrier="per_id_item"
            ),
        )


if __name__ == "__main__":
    unittest.main()


class DnsResolutionVerifyTests(unittest.TestCase):
    QUESTION = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)

    @classmethod
    def response_packet(cls, *records, rcode=0):
        header = struct.pack(
            "!HHHHHH", 0x1234, 0x8180 | (rcode & 0x0F), 1, len(records), 0, 0
        )
        body = b""
        for rtype, ttl, rdata in records:
            body += b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata
        return header + cls.QUESTION + body

    @staticmethod
    def a_record(ip, ttl=55):
        return (1, ttl, bytes(int(part) for part in ip.split(".")))

    def _parsed_answers(self):
        from atomic_ops.runner.ssh import parse_dns_response
        return parse_dns_response(
            self.response_packet(self.a_record("1.1.1.1"), self.a_record("2.2.2.2"))
        )

    def _execute(self, stdout, *, exit_code=0, expected_ip=None):
        from atomic_ops.runner import ssh as ssh_runner
        from atomic_ops.runner.ssh import ShellCommandResult

        with tempfile.TemporaryDirectory() as tmp:
            session_file = Path(tmp) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch(
                "atomic_ops.runner.ssh._run_shell_command",
                return_value=ShellCommandResult(stdout=stdout, stderr="", exit_code=exit_code),
            ), patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                return ssh_runner.execute_dns_resolution(
                    base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                    host=None, port=None, credential_env="TEST_FW_CRED",
                    domain="example.com", server=None, qtype="A",
                    expected_ip=expected_ip, expect_rcode=None,
                    query_timeout=3, timeout=10.0,
                )

    def test_cli_verify_dns_resolution_dry_run_builds_python_query_with_server(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cli", "verify-dns-resolution", "--domain", "example.com",
                 "--server", "192.168.101.1", "--expected-ip", "1.1.1.1"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_dns_resolution")
        command = payload["data"]["request"]["command"]
        self.assertTrue(command.startswith("/usr/bin/python3 -c "))
        tokens = shlex.split(command)
        self.assertEqual(len(tokens), 6)
        self.assertEqual(tokens[3], "192.168.101.1")
        self.assertEqual(tokens[5], "3")
        query = base64.b64decode(tokens[4])
        self.assertIn(b"\x07example\x03com\x00", query)
        self.assertTrue(query.endswith(struct.pack("!HH", 1, 1)))
        self.assertEqual(payload["data"]["expected"], ["1.1.1.1"])
        self.assertEqual(payload["data"]["qtype"], "A")
        self.assertEqual(payload["data"]["request"]["username"], "root")

    def test_cli_verify_dns_resolution_dry_run_accepts_explicit_username(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cli", "verify-dns-resolution", "--username", "ops",
                 "--domain", "example.com"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["data"]["request"]["username"], "ops")

    def test_execute_dns_resolution_uses_root_despite_admin_session(self) -> None:
        from atomic_ops.runner import ssh as ssh_runner
        from atomic_ops.runner.ssh import ShellCommandResult

        with tempfile.TemporaryDirectory() as tmp:
            session_file = Path(tmp) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            captured: dict = {}
            packet = self.response_packet(self.a_record("1.1.1.1"))
            marker = "DNS_RESPONSE:" + base64.b64encode(packet).decode("ascii")

            def fake_run_shell(**kwargs):
                captured.update(kwargs)
                return ShellCommandResult(stdout=marker + "\n", stderr="", exit_code=0)

            with patch("atomic_ops.runner.ssh._run_shell_command", side_effect=fake_run_shell), \
                 patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                result = ssh_runner.execute_dns_resolution(
                    base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                    host=None, port=None, credential_env="TEST_FW_CRED",
                    domain="example.com", server=None, qtype="A",
                    expected_ip=["1.1.1.1"], expect_rcode=None,
                    query_timeout=3, timeout=10.0,
                )
        self.assertEqual(captured["username"], "root")
        self.assertEqual(result["request"]["username"], "root")
        self.assertEqual(result["data"]["verdict"], "PASS")
        self.assertEqual(
            result["data"]["answers"],
            [{"name": "example.com.", "ttl": 55, "type": "A", "value": "1.1.1.1"}],
        )

    def test_execute_dns_resolution_timeout_marker_yields_dns_timeout(self) -> None:
        result = self._execute("DNS_TIMEOUT\n", exit_code=9, expected_ip=["1.1.1.1"])
        self.assertTrue(result["data"]["timed_out"])
        self.assertIsNone(result["data"]["rcode"])
        self.assertEqual(result["data"]["answers"], [])
        self.assertEqual(result["data"]["verdict"], "DNS_TIMEOUT")
        self.assertFalse(result["data"]["matched"])

    def test_execute_dns_resolution_network_error_counts_as_no_reply(self) -> None:
        result = self._execute(
            "DNS_ERROR:[Errno 111] Connection refused\n", exit_code=9, expected_ip=["0.0.0.0"],
        )
        self.assertTrue(result["data"]["timed_out"])
        self.assertEqual(result["data"]["verdict"], "PASS")
        self.assertTrue(result["data"]["matched"])

    def test_execute_dns_resolution_echoed_script_is_not_an_outcome(self) -> None:
        echoed = (
            '    print("DNS_TIMEOUT")\n'
            '    print("DNS_RESPONSE:" + base64.b64encode(data).decode("ascii"))\n'
        )
        with self.assertRaises(RunnerError) as ctx:
            self._execute(echoed)
        self.assertEqual(ctx.exception.error_code, "STATE_MISMATCH")

    def test_execute_dns_resolution_missing_python_is_state_mismatch(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            self._execute(
                "bash: line 1: /usr/bin/python3: No such file or directory\n", exit_code=127,
            )
        self.assertEqual(ctx.exception.error_code, "STATE_MISMATCH")
        self.assertEqual(ctx.exception.details["exit_code"], 127)

    def test_execute_dns_resolution_malformed_packet_is_state_mismatch(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            self._execute("DNS_RESPONSE:AAAA\n")
        self.assertEqual(ctx.exception.error_code, "STATE_MISMATCH")
        self.assertIn("parse_error", ctx.exception.details)

    def test_execute_dns_resolution_absent_nameserver_is_state_mismatch(self) -> None:
        with self.assertRaises(RunnerError) as ctx:
            self._execute("DNS_NO_NAMESERVER\n", exit_code=3)
        self.assertEqual(ctx.exception.error_code, "STATE_MISMATCH")

    def test_cli_verify_dns_resolution_dry_run_without_server_uses_system_resolver(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cli", "verify-dns-resolution", "--domain", "example.com",
                 "--query-timeout", "5"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        tokens = shlex.split(payload["data"]["request"]["command"])
        self.assertEqual(tokens[3], "")
        self.assertEqual(tokens[5], "5")
        self.assertEqual(payload["data"]["server"], "")

    def test_domain_is_encoded_into_the_query_packet_not_the_shell(self) -> None:
        from atomic_ops.runner.ssh import build_dns_resolution_command
        command = build_dns_resolution_command(
            domain="example.com; rm -rf /", server="192.168.101.1",
            qtype="A", query_timeout=3,
        )
        self.assertNotIn("rm -rf", command)
        tokens = shlex.split(command)
        self.assertEqual(len(tokens), 6)
        self.assertEqual(tokens[3], "192.168.101.1")
        self.assertIn(b"rm -rf /", base64.b64decode(tokens[4]))

    def test_invalid_domain_raises_validation_error(self) -> None:
        from atomic_ops.runner.ssh import build_dns_resolution_dry_run
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            build_dns_resolution_dry_run(
                base_url="https://192.0.2.1", session_file=Path("x"), transport="ssh",
                host=None, port=None, domain="example.com; rm -rf /", server=None,
                qtype="A", expected_ip=None, expect_rcode=None,
                query_timeout=3, timeout=10.0,
            )

    def test_invalid_server_and_qtype_raise_validation_error(self) -> None:
        from atomic_ops.runner.ssh import build_dns_resolution_dry_run
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            build_dns_resolution_dry_run(
                base_url="https://192.0.2.1", session_file=Path("x"), transport="ssh",
                host=None, port=None, domain="example.com", server="not-an-ip",
                qtype="A", expected_ip=None, expect_rcode=None,
                query_timeout=3, timeout=10.0,
            )
        with self.assertRaises(RunnerError):
            build_dns_resolution_dry_run(
                base_url="https://192.0.2.1", session_file=Path("x"), transport="ssh",
                host=None, port=None, domain="example.com", server=None,
                qtype="SRV", expected_ip=None, expect_rcode=None,
                query_timeout=3, timeout=10.0,
            )

    def test_query_timeout_bounds_are_enforced(self) -> None:
        from atomic_ops.runner.ssh import build_dns_resolution_dry_run
        from atomic_ops.runner.errors import RunnerError
        for bad_timeout in (0, 31):
            with self.assertRaises(RunnerError):
                build_dns_resolution_dry_run(
                    base_url="https://192.0.2.1", session_file=Path("x"), transport="ssh",
                    host=None, port=None, domain="example.com", server=None,
                    qtype="A", expected_ip=None, expect_rcode=None,
                    query_timeout=bad_timeout, timeout=10.0,
                )

    def test_special_expectation_keywords_cannot_be_combined(self) -> None:
        from atomic_ops.runner.ssh import build_dns_resolution_dry_run
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            build_dns_resolution_dry_run(
                base_url="https://192.0.2.1", session_file=Path("x"), transport="ssh",
                host=None, port=None, domain="example.com", server=None,
                qtype="A", expected_ip=["any", "1.1.1.1"], expect_rcode=None,
                query_timeout=3, timeout=10.0,
            )

    def test_build_dns_query_wire_format(self) -> None:
        from atomic_ops.runner.ssh import build_dns_query
        query = build_dns_query(domain="example.com", qtype="A", query_id=0x1234)
        self.assertEqual(
            query,
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x07example\x03com\x00\x00\x01\x00\x01",
        )
        aaaa = build_dns_query(domain="example.com", qtype="AAAA", query_id=1)
        self.assertTrue(aaaa.endswith(b"\x00\x1c\x00\x01"))

    def test_parse_dns_response_reads_rcode_and_answers(self) -> None:
        from atomic_ops.runner.ssh import parse_dns_response
        rcode, answers = self._parsed_answers()
        self.assertEqual(rcode, "NOERROR")
        self.assertEqual(
            answers,
            [
                {"name": "example.com.", "ttl": 55, "type": "A", "value": "1.1.1.1"},
                {"name": "example.com.", "ttl": 55, "type": "A", "value": "2.2.2.2"},
            ],
        )
        rcode_nx, answers_nx = parse_dns_response(self.response_packet(rcode=3))
        self.assertEqual(rcode_nx, "NXDOMAIN")
        self.assertEqual(answers_nx, [])

    def test_parse_dns_response_decodes_cname_and_aaaa(self) -> None:
        from atomic_ops.runner.ssh import parse_dns_response
        packet = self.response_packet(
            (5, 60, b"\xc0\x0c"),
            (28, 60, bytes.fromhex("fd00" + "00" * 13 + "01")),
        )
        _, answers = parse_dns_response(packet)
        self.assertEqual(
            answers,
            [
                {"name": "example.com.", "ttl": 60, "type": "CNAME", "value": "example.com."},
                {"name": "example.com.", "ttl": 60, "type": "AAAA", "value": "fd00::1"},
            ],
        )

    def test_parse_dns_response_decodes_mx_and_txt(self) -> None:
        from atomic_ops.runner.ssh import parse_dns_response
        packet = self.response_packet(
            (15, 60, struct.pack("!H", 10) + b"\xc0\x0c"),
            (16, 60, bytes([11]) + b"v=spf1 -all"),
        )
        _, answers = parse_dns_response(packet)
        self.assertEqual(
            answers,
            [
                {"name": "example.com.", "ttl": 60, "type": "MX", "value": "10 example.com."},
                {"name": "example.com.", "ttl": 60, "type": "TXT", "value": '"v=spf1 -all"'},
            ],
        )

    def test_parse_dns_response_rejects_truncated_packets(self) -> None:
        from atomic_ops.runner.ssh import parse_dns_response
        with self.assertRaises(ValueError):
            parse_dns_response(b"\x12\x34\x81\x80")
        with self.assertRaises(ValueError):
            parse_dns_response(self.response_packet()[:15])

    def test_verdict_expected_ip_presence_and_mismatch(self) -> None:
        from atomic_ops.runner.ssh import dns_resolution_verdict
        rcode, answers = self._parsed_answers()
        verdict, _ = dns_resolution_verdict(
            rcode=rcode, answers=answers, timed_out=False,
            expected=["2.2.2.2"], expect_rcode=None,
        )
        self.assertEqual(verdict, "PASS")
        verdict, _ = dns_resolution_verdict(
            rcode=rcode, answers=answers, timed_out=False,
            expected=["9.9.9.9"], expect_rcode=None,
        )
        self.assertEqual(verdict, "RESOLUTION_MISMATCH")

    def test_verdict_any_requires_noerror_with_answer(self) -> None:
        from atomic_ops.runner.ssh import dns_resolution_verdict
        rcode, answers = self._parsed_answers()
        verdict, _ = dns_resolution_verdict(
            rcode=rcode, answers=answers, timed_out=False,
            expected=["any"], expect_rcode=None,
        )
        self.assertEqual(verdict, "PASS")
        verdict, _ = dns_resolution_verdict(
            rcode="NXDOMAIN", answers=[], timed_out=False,
            expected=["any"], expect_rcode=None,
        )
        self.assertEqual(verdict, "DNS_RCODE_NXDOMAIN")

    def test_verdict_fail_expectation_accepts_timeout_and_nodata(self) -> None:
        from atomic_ops.runner.ssh import dns_resolution_verdict
        verdict, _ = dns_resolution_verdict(
            rcode=None, answers=[], timed_out=True,
            expected=["0.0.0.0"], expect_rcode=None,
        )
        self.assertEqual(verdict, "PASS")
        verdict, _ = dns_resolution_verdict(
            rcode="NOERROR", answers=[], timed_out=False,
            expected=["fail"], expect_rcode=None,
        )
        self.assertEqual(verdict, "PASS")
        verdict, _ = dns_resolution_verdict(
            rcode="NOERROR", answers=[{"name": "x", "ttl": 60, "type": "A", "value": "1.1.1.1"}],
            timed_out=False, expected=["0.0.0.0"], expect_rcode=None,
        )
        self.assertEqual(verdict, "RESOLUTION_MISMATCH")

    def test_verdict_expect_rcode(self) -> None:
        from atomic_ops.runner.ssh import dns_resolution_verdict
        verdict, _ = dns_resolution_verdict(
            rcode="NXDOMAIN", answers=[], timed_out=False,
            expected=[], expect_rcode="NXDOMAIN",
        )
        self.assertEqual(verdict, "PASS")
        verdict, _ = dns_resolution_verdict(
            rcode="REFUSED", answers=[], timed_out=False,
            expected=[], expect_rcode="NXDOMAIN",
        )
        self.assertEqual(verdict, "DNS_RCODE_REFUSED")

    def test_verdict_not_static_uses_ttl_threshold(self) -> None:
        from atomic_ops.runner.ssh import dns_resolution_verdict
        verdict, _ = dns_resolution_verdict(
            rcode="NOERROR",
            answers=[{"name": "example.com.", "ttl": 60, "type": "A", "value": "1.1.1.1"}],
            timed_out=False, expected=["not-static"], expect_rcode=None,
        )
        self.assertEqual(verdict, "PASS")
        verdict, _ = dns_resolution_verdict(
            rcode="NOERROR",
            answers=[{"name": "example.com.", "ttl": 1000, "type": "A", "value": "1.1.1.1"}],
            timed_out=False, expected=["not-static"], expect_rcode=None,
        )
        self.assertEqual(verdict, "RESOLUTION_MISMATCH")

    def test_verdict_responsive_accepts_nxdomain_but_not_timeout(self) -> None:
        from atomic_ops.runner.ssh import dns_resolution_verdict
        verdict, _ = dns_resolution_verdict(
            rcode="NXDOMAIN", answers=[], timed_out=False,
            expected=["responsive"], expect_rcode=None,
        )
        self.assertEqual(verdict, "PASS")
        verdict, _ = dns_resolution_verdict(
            rcode=None, answers=[], timed_out=True,
            expected=["responsive"], expect_rcode=None,
        )
        self.assertEqual(verdict, "DNS_TIMEOUT")

    def test_verdict_timeout_without_fail_expectation_is_dns_timeout(self) -> None:
        from atomic_ops.runner.ssh import dns_resolution_verdict
        verdict, _ = dns_resolution_verdict(
            rcode=None, answers=[], timed_out=True,
            expected=["1.1.1.1"], expect_rcode=None,
        )
        self.assertEqual(verdict, "DNS_TIMEOUT")


class DnsCacheClearTests(unittest.TestCase):
    def test_cli_cache_clear_dry_run_builds_pgrep_kill_and_verify_plan(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "cache-clear", "--wait-seconds", "20"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_dns_cache")
        self.assertEqual(payload["status"], "dry_run")
        data = payload["data"]
        self.assertEqual(data["operation"], "clear")
        self.assertEqual(data["wait_seconds"], 20)
        self.assertEqual(data["transport"], "ssh")
        self.assertIn("pgrep -f", data["request"]["command"])
        self.assertIn("dnsmasq -k -C /appdata/etc/dns/dnsmasq.conf", data["request"]["command"])
        self.assertEqual(data["request"]["kill_command"], "kill {{pid}}")
        self.assertEqual(data["request"]["port"], 22)
        self.assertIn("/api/v1/dns/cache", data["request"]["cache_url"])
        self.assertIn("type=dynamic", data["request"]["cache_url"])

    def test_cli_cache_clear_delete_operation_fails_closed(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "cache-clear", "--operation", "delete", "--domain", "example.com"]
            )
        self.assertNotEqual(exit_code, 0)
        error = json.loads(stderr.getvalue().strip().splitlines()[-1])
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_delete_operation_and_domain_are_rejected(self) -> None:
        from atomic_ops.runner.dns_cache import build_cache_clear_dry_run
        for kwargs in (
            {"operation": "delete", "domain": None},
            {"operation": "clear", "domain": "example.com"},
        ):
            with self.assertRaises(RunnerError) as context:
                build_cache_clear_dry_run(
                    base_url="https://192.0.2.1", session_file=Path("x"), transport="ssh",
                    host=None, port=None, wait_seconds=15, timeout=10.0, **kwargs,
                )
            self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_wait_seconds_bounds_are_enforced(self) -> None:
        from atomic_ops.runner.dns_cache import build_cache_clear_dry_run
        for bad_wait in (0, 121):
            with self.assertRaises(RunnerError) as context:
                build_cache_clear_dry_run(
                    base_url="https://192.0.2.1", session_file=Path("x"), transport="ssh",
                    host=None, port=None, operation="clear", wait_seconds=bad_wait, timeout=10.0,
                )
            self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_parse_pids_reads_pgrep_output(self) -> None:
        from atomic_ops.runner.dns_cache import _parse_pids
        self.assertEqual(_parse_pids("2249\n"), ["2249"])
        self.assertEqual(_parse_pids("2249\n2412"), ["2249", "2412"])
        self.assertEqual(_parse_pids(""), [])

    def test_cache_count_prefers_count_and_falls_back_to_vals(self) -> None:
        from atomic_ops.runner.dns_cache import _cache_count
        self.assertEqual(_cache_count({"count": 3, "vals": [1, 2, 3]}), 3)
        self.assertEqual(_cache_count({"vals": [{"name": "example.com"}]}), 1)
        with self.assertRaises(RunnerError) as context:
            _cache_count({"config_source": -1})
        self.assertEqual(context.exception.error_code, "RUNNER_RESPONSE_INVALID")

    def _write_session(self, tmp: str) -> Path:
        session_file = Path(tmp) / "session.json"
        write_session_file(
            session_file, base_url="https://192.0.2.1", username="admin",
            session_value="abc123", source_op_id="fw_login_web_management",
        )
        return session_file

    def test_execute_reports_cache_cleared_after_restart(self) -> None:
        from atomic_ops.runner.dns_cache import execute_cache_clear
        from atomic_ops.runner.ssh import ShellCommandResult

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)
            responses = iter([
                ShellCommandResult(stdout="2249\n", stderr="", exit_code=0),
                ShellCommandResult(stdout="", stderr="", exit_code=0),
                ShellCommandResult(stdout="", stderr="", exit_code=1),
                ShellCommandResult(stdout="2412\n", stderr="", exit_code=0),
            ])
            with patch("atomic_ops.runner.dns_cache._run_shell_command", side_effect=lambda **_: next(responses)) as ssh_mock, \
                 patch("atomic_ops.runner.dns_cache.request_json", return_value=(200, {"config_source": -1, "count": 0, "vals": []}, "{}")) as json_mock, \
                 patch("atomic_ops.runner.dns_cache.time.sleep", return_value=None), \
                 patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                result = execute_cache_clear(
                    base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                    host=None, port=None, credential_env="TEST_FW_CRED", operation="clear",
                    wait_seconds=15, timeout=10.0,
                )
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["data"]["verdict"], "CACHE_CLEARED")
        self.assertTrue(result["data"]["matched"])
        self.assertEqual(result["data"]["pid_before"], "2249")
        self.assertEqual(result["data"]["pid_after"], "2412")
        self.assertEqual(result["data"]["cache_count_after"], 0)
        kill_commands = [call.kwargs["command"] for call in ssh_mock.call_args_list]
        self.assertEqual(kill_commands[1], "kill 2249")
        self.assertIn("type=dynamic", json_mock.call_args[0][1])

    def test_execute_reports_unconfirmed_when_cache_not_empty(self) -> None:
        from atomic_ops.runner.dns_cache import execute_cache_clear
        from atomic_ops.runner.ssh import ShellCommandResult

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)
            responses = iter([
                ShellCommandResult(stdout="2249\n", stderr="", exit_code=0),
                ShellCommandResult(stdout="", stderr="", exit_code=0),
                ShellCommandResult(stdout="2412\n", stderr="", exit_code=0),
            ])
            with patch("atomic_ops.runner.dns_cache._run_shell_command", side_effect=lambda **_: next(responses)), \
                 patch("atomic_ops.runner.dns_cache.request_json", return_value=(200, {"count": 2, "vals": [{}, {}]}, "{}")), \
                 patch("atomic_ops.runner.dns_cache.time.sleep", return_value=None), \
                 patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                result = execute_cache_clear(
                    base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                    host=None, port=None, credential_env="TEST_FW_CRED", operation="clear",
                    wait_seconds=15, timeout=10.0,
                )
        self.assertEqual(result["data"]["verdict"], "CACHE_CLEAR_UNCONFIRMED")
        self.assertFalse(result["data"]["matched"])
        self.assertEqual(result["data"]["cache_count_after"], 2)

    def test_execute_reports_restart_timeout(self) -> None:
        from atomic_ops.runner.dns_cache import execute_cache_clear
        from atomic_ops.runner.ssh import ShellCommandResult

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)
            responses = iter([
                ShellCommandResult(stdout="2249\n", stderr="", exit_code=0),
                ShellCommandResult(stdout="", stderr="", exit_code=0),
                ShellCommandResult(stdout="", stderr="", exit_code=1),
            ])
            with patch("atomic_ops.runner.dns_cache._run_shell_command", side_effect=lambda **_: next(responses)), \
                 patch("atomic_ops.runner.dns_cache.request_json") as json_mock, \
                 patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                result = execute_cache_clear(
                    base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                    host=None, port=None, credential_env="TEST_FW_CRED", operation="clear",
                    wait_seconds=1, timeout=10.0,
                )
        self.assertEqual(result["data"]["verdict"], "DNSMASQ_RESTART_TIMEOUT")
        self.assertFalse(result["data"]["matched"])
        self.assertIsNone(result["data"]["cache_count_after"])
        json_mock.assert_not_called()

    def test_execute_raises_when_dnsmasq_not_running(self) -> None:
        from atomic_ops.runner.dns_cache import execute_cache_clear
        from atomic_ops.runner.ssh import ShellCommandResult

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)
            with patch("atomic_ops.runner.dns_cache._run_shell_command",
                       return_value=ShellCommandResult(stdout="", stderr="", exit_code=1)), \
                 patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                with self.assertRaises(RunnerError) as context:
                    execute_cache_clear(
                        base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                        host=None, port=None, credential_env="TEST_FW_CRED", operation="clear",
                        wait_seconds=5, timeout=10.0,
                    )
        self.assertEqual(context.exception.error_code, "STATE_MISMATCH")


class DdnsStatusVerifyTests(unittest.TestCase):
    def test_cli_ddns_status_dry_run_builds_get_request(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "dns", "ddns-status-verify", "--domain", "ddns.example.com",
                 "--expected-state", "success"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_ddns_status")
        self.assertEqual(payload["status"], "dry_run")
        data = payload["data"]
        self.assertEqual(data["request"]["method"], "GET")
        self.assertTrue(data["request"]["url"].endswith("/api/v1/ddnsstatus"))
        self.assertEqual(data["domain"], "ddns.example.com")
        self.assertEqual(data["expected_state"], "success")

    def test_inputs_reject_empty_domain_and_unknown_state(self) -> None:
        from atomic_ops.runner.dns_ddns import validate_ddns_status_inputs
        with self.assertRaises(RunnerError) as context:
            validate_ddns_status_inputs(domain=" ", expected_state="success")
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")
        with self.assertRaises(RunnerError) as context:
            validate_ddns_status_inputs(domain="ddns.example.com", expected_state="online")
        self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_verdict_reports_not_configured(self) -> None:
        from atomic_ops.runner.dns_ddns import ddns_status_verdict
        verdict, _, observed = ddns_status_verdict(
            payload={"data": False}, domain="ddns.example.com", expected_state="success",
        )
        self.assertEqual(verdict, "DDNS_NOT_CONFIGURED")
        self.assertEqual(observed, "")

    def test_verdict_accepts_healthy_states_for_either_expectation(self) -> None:
        from atomic_ops.runner.dns_ddns import ddns_status_verdict
        for observed_status in ("success", "registered"):
            for expected in ("success", "registered"):
                verdict, _, observed = ddns_status_verdict(
                    payload={"data": {"name": "ddns.example.com", "ddns_status": {"status": observed_status}}},
                    domain="ddns.example.com", expected_state=expected,
                )
                self.assertEqual(verdict, "PASS")
                self.assertEqual(observed, observed_status)

    def test_verdict_matches_entries_inside_wrappers_and_lists(self) -> None:
        from atomic_ops.runner.dns_ddns import ddns_status_verdict
        payload = {"data": {"vals": [
            {"name": "other.example.com", "ddns_status": {"status": "failed"}},
            {"domain": "ddns.example.com", "ddns_status": {"status": "success"}},
        ]}}
        verdict, _, _ = ddns_status_verdict(
            payload=payload, domain="ddns.example.com", expected_state="registered",
        )
        self.assertEqual(verdict, "PASS")

    def test_verdict_reports_mismatch_for_other_entries_and_states(self) -> None:
        from atomic_ops.runner.dns_ddns import ddns_status_verdict
        verdict, _, observed = ddns_status_verdict(
            payload={"data": [{"name": "other.example.com", "status": "success"}]},
            domain="ddns.example.com", expected_state="success",
        )
        self.assertEqual(verdict, "DDNS_STATUS_MISMATCH")
        self.assertEqual(observed, "")
        verdict, _, observed = ddns_status_verdict(
            payload={"data": {"name": "ddns.example.com", "ddns_status": {"status": "failed"}}},
            domain="ddns.example.com", expected_state="success",
        )
        self.assertEqual(verdict, "DDNS_STATUS_MISMATCH")
        self.assertEqual(observed, "failed")

    def test_verdict_reports_never_refreshed_for_empty_status(self) -> None:
        from atomic_ops.runner.dns_ddns import ddns_status_verdict
        verdict, _, _ = ddns_status_verdict(
            payload={"data": {"name": "ddns.example.com", "ddns_status": {"status": ""}}},
            domain="ddns.example.com", expected_state="success",
        )
        self.assertEqual(verdict, "DDNS_NEVER_REFRESHED")

    def test_verdict_maps_unreachable_device_to_timeout(self) -> None:
        from atomic_ops.runner.dns_ddns import execute_ddns_status
        with tempfile.TemporaryDirectory() as tmp:
            session_file = Path(tmp) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            with patch("atomic_ops.runner.dns_ddns.request_json",
                       side_effect=RunnerError("RUNNER_DEVICE_UNREACHABLE", "boom", {}, retryable=True)):
                result = execute_ddns_status(
                    base_url="https://192.0.2.1", session_file=session_file,
                    auth_header="Authorization", domain="ddns.example.com",
                    expected_state="success", verify_tls=False, timeout=10.0,
                )
        self.assertEqual(result["data"]["verdict"], "DDNS_TIMEOUT")
        self.assertFalse(result["data"]["matched"])

    def test_execute_reports_pass_and_rejects_non_200(self) -> None:
        from atomic_ops.runner.dns_ddns import execute_ddns_status
        with tempfile.TemporaryDirectory() as tmp:
            session_file = Path(tmp) / "session.json"
            write_session_file(
                session_file, base_url="https://192.0.2.1", username="admin",
                session_value="abc123", source_op_id="fw_login_web_management",
            )
            payload = {"data": {"name": "ddns.example.com", "ddns_status": {"status": "registered"}}}
            with patch("atomic_ops.runner.dns_ddns.request_json", return_value=(200, payload, "{}")) as json_mock:
                result = execute_ddns_status(
                    base_url="https://192.0.2.1", session_file=session_file,
                    auth_header="Authorization", domain="ddns.example.com",
                    expected_state="registered", verify_tls=False, timeout=10.0,
                )
            self.assertEqual(result["data"]["verdict"], "PASS")
            self.assertTrue(result["data"]["matched"])
            self.assertTrue(json_mock.call_args[0][1].endswith("/api/v1/ddnsstatus"))
            with patch("atomic_ops.runner.dns_ddns.request_json", return_value=(500, {"errCode": "e"}, "{}")):
                with self.assertRaises(RunnerError) as context:
                    execute_ddns_status(
                        base_url="https://192.0.2.1", session_file=session_file,
                        auth_header="Authorization", domain="ddns.example.com",
                        expected_state="registered", verify_tls=False, timeout=10.0,
                    )
            self.assertEqual(context.exception.error_code, "RUNNER_RESPONSE_INVALID")


class NgfwHealthTests(unittest.TestCase):
    def test_cli_dry_run_builds_process_and_https_checks(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cli", "verify-ngfw-health", "--install-status-ref", "install-20260928"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_ngfw_health")
        self.assertEqual(payload["status"], "dry_run")
        data = payload["data"]
        self.assertEqual(data["install_status_ref"], "install-20260928")
        checks = {entry["component"]: entry for entry in data["request"]["checks"]}
        self.assertIn("pgrep -f", checks["vpp"]["command"])
        self.assertIn("pgrep -f", checks["agent"]["command"])
        self.assertTrue(checks["https"]["url"].endswith("/api/v1/intf"))
        self.assertEqual(data["request"]["port"], 22)
        self.assertEqual(data["request"]["username"], "root")

    def test_cli_dry_run_honors_explicit_username(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "cli", "verify-ngfw-health", "--username", "netops",
                 "--install-status-ref", "install-20260928"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["data"]["request"]["username"], "netops")

    def test_dry_run_username_defaults_to_session_when_unset(self) -> None:
        from atomic_ops.runner.ngfw_health import build_verify_ngfw_health_dry_run

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)  # username=admin
            result = build_verify_ngfw_health_dry_run(
                base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                host=None, port=None, install_status_ref="install-20260928",
                username=None, timeout=10.0,
            )
        self.assertEqual(result["request"]["username"], "admin")

    def test_validate_rejects_empty_install_status_ref(self) -> None:
        from atomic_ops.runner.ngfw_health import validate_ngfw_health_inputs
        for bad_ref in ("", "   ", None):
            with self.assertRaises(RunnerError) as context:
                validate_ngfw_health_inputs(install_status_ref=bad_ref)
            self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def _write_session(self, tmp: str) -> Path:
        session_file = Path(tmp) / "session.json"
        write_session_file(
            session_file, base_url="https://192.0.2.1", username="admin",
            session_value="abc123", source_op_id="fw_login_web_management",
        )
        return session_file

    def _shell_result(self, stdout: str, exit_code: int) -> "ShellCommandResult":
        from atomic_ops.runner.ssh import ShellCommandResult
        return ShellCommandResult(stdout=stdout, stderr="", exit_code=exit_code)

    def test_execute_reports_passed_when_all_components_healthy(self) -> None:
        from atomic_ops.runner.ngfw_health import execute_verify_ngfw_health

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)
            responses = iter([
                self._shell_result("2249\n", 0),
                self._shell_result("2270\n", 0),
            ])
            with patch("atomic_ops.runner.ngfw_health._run_shell_command",
                       side_effect=lambda **_: next(responses)), \
                 patch("atomic_ops.runner.ngfw_health.request_json",
                       return_value=(200, {"vals": []}, "{}")) as json_mock, \
                 patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                result = execute_verify_ngfw_health(
                    base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                    host=None, port=None, credential_env="TEST_FW_CRED",
                    install_status_ref="install-20260928", timeout=10.0,
                )
        self.assertEqual(result["status"], "success")
        data = result["data"]
        self.assertEqual(data["verification_status"], "passed")
        self.assertTrue(data["matched"])
        self.assertFalse(data["manual_action_required"])
        self.assertEqual(data["install_status_ref"], "install-20260928")
        components = {entry["component"]: entry for entry in data["component_results"]}
        self.assertEqual(components["vpp"]["pid"], "2249")
        self.assertEqual(components["agent"]["pid"], "2270")
        self.assertEqual(components["https"]["status_code"], 200)
        self.assertTrue(data["verification_summary_ref"].startswith("ngfw-health-"))
        self.assertTrue(json_mock.call_args[0][1].endswith("/api/v1/intf"))

    def test_execute_username_override_reaches_shell(self) -> None:
        from atomic_ops.runner.ngfw_health import execute_verify_ngfw_health

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)  # username=admin
            responses = iter([
                self._shell_result("2249\n", 0),
                self._shell_result("2270\n", 0),
            ])
            with patch("atomic_ops.runner.ngfw_health._run_shell_command",
                       side_effect=lambda **_: next(responses)) as shell_mock, \
                 patch("atomic_ops.runner.ngfw_health.request_json",
                       return_value=(200, {"vals": []}, "{}")), \
                 patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                result = execute_verify_ngfw_health(
                    base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                    host=None, port=None, credential_env="TEST_FW_CRED",
                    install_status_ref="install-20260928", username="root", timeout=10.0,
                )
        self.assertEqual({call.kwargs["username"] for call in shell_mock.call_args_list}, {"root"})
        self.assertEqual(result["request"]["username"], "root")

    def test_execute_username_falls_back_to_session_when_unset(self) -> None:
        from atomic_ops.runner.ngfw_health import execute_verify_ngfw_health

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)  # username=admin
            responses = iter([
                self._shell_result("2249\n", 0),
                self._shell_result("2270\n", 0),
            ])
            with patch("atomic_ops.runner.ngfw_health._run_shell_command",
                       side_effect=lambda **_: next(responses)) as shell_mock, \
                 patch("atomic_ops.runner.ngfw_health.request_json",
                       return_value=(200, {"vals": []}, "{}")), \
                 patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                result = execute_verify_ngfw_health(
                    base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                    host=None, port=None, credential_env="TEST_FW_CRED",
                    install_status_ref="install-20260928", timeout=10.0,
                )
        self.assertEqual({call.kwargs["username"] for call in shell_mock.call_args_list}, {"admin"})
        self.assertEqual(result["request"]["username"], "admin")

    def test_execute_reports_failed_when_process_unhealthy(self) -> None:
        from atomic_ops.runner.ngfw_health import execute_verify_ngfw_health

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)
            responses = iter([
                self._shell_result("", 1),
                self._shell_result("2270\n", 0),
            ])
            with patch("atomic_ops.runner.ngfw_health._run_shell_command",
                       side_effect=lambda **_: next(responses)), \
                 patch("atomic_ops.runner.ngfw_health.request_json",
                       return_value=(200, {}, "{}")), \
                 patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                result = execute_verify_ngfw_health(
                    base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                    host=None, port=None, credential_env="TEST_FW_CRED",
                    install_status_ref="install-20260928", timeout=10.0,
                )
        data = result["data"]
        self.assertEqual(result["status"], "success")
        self.assertEqual(data["verification_status"], "failed")
        self.assertFalse(data["matched"])
        self.assertTrue(data["manual_action_required"])
        components = {entry["component"]: entry for entry in data["component_results"]}
        self.assertEqual(components["vpp"]["status"], "failed")
        self.assertEqual(components["vpp"]["error_type"], "VPP_UNHEALTHY")
        self.assertEqual(components["agent"]["status"], "passed")

    def test_execute_reports_failed_on_component_connect_failure(self) -> None:
        from atomic_ops.runner.ngfw_health import execute_verify_ngfw_health

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)
            responses = iter([
                RunnerError("RUNNER_SHELL_CONNECT_FAILED", "boom", {}),
                self._shell_result("2270\n", 0),
            ])

            def _next(**_: object) -> object:
                item = next(responses)
                if isinstance(item, RunnerError):
                    raise item
                return item

            with patch("atomic_ops.runner.ngfw_health._run_shell_command", side_effect=_next), \
                 patch("atomic_ops.runner.ngfw_health.request_json", return_value=(200, {}, "{}")), \
                 patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                result = execute_verify_ngfw_health(
                    base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                    host=None, port=None, credential_env="TEST_FW_CRED",
                    install_status_ref="install-20260928", timeout=10.0,
                )
        components = {entry["component"]: entry for entry in result["data"]["component_results"]}
        self.assertEqual(components["vpp"]["status"], "failed")
        self.assertEqual(components["vpp"]["error_type"], "VPP_UNHEALTHY")
        self.assertEqual(components["vpp"]["detail"], "RUNNER_SHELL_CONNECT_FAILED")

    def test_execute_reports_failed_when_https_probe_fails(self) -> None:
        from atomic_ops.runner.ngfw_health import execute_verify_ngfw_health

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)
            responses = iter([
                self._shell_result("2249\n", 0),
                self._shell_result("2270\n", 0),
            ])
            with patch("atomic_ops.runner.ngfw_health._run_shell_command",
                       side_effect=lambda **_: next(responses)), \
                 patch("atomic_ops.runner.ngfw_health.request_json",
                       return_value=(503, {"errCode": "e"}, "{}")), \
                 patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                result = execute_verify_ngfw_health(
                    base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                    host=None, port=None, credential_env="TEST_FW_CRED",
                    install_status_ref="install-20260928", timeout=10.0,
                )
        components = {entry["component"]: entry for entry in result["data"]["component_results"]}
        self.assertEqual(result["data"]["verification_status"], "failed")
        self.assertEqual(components["https"]["status"], "failed")
        self.assertEqual(components["https"]["error_type"], "HTTPS_UNHEALTHY")
        self.assertEqual(components["https"]["status_code"], 503)

    def test_execute_maps_unreachable_https_probe_to_component_failure(self) -> None:
        from atomic_ops.runner.ngfw_health import execute_verify_ngfw_health

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)
            responses = iter([
                self._shell_result("2249\n", 0),
                self._shell_result("2270\n", 0),
            ])
            with patch("atomic_ops.runner.ngfw_health._run_shell_command",
                       side_effect=lambda **_: next(responses)), \
                 patch("atomic_ops.runner.ngfw_health.request_json",
                       side_effect=RunnerError("RUNNER_DEVICE_UNREACHABLE", "boom", {}, retryable=True)), \
                 patch.dict(os.environ, {"TEST_FW_CRED": "dummy"}):
                result = execute_verify_ngfw_health(
                    base_url="https://192.0.2.1", session_file=session_file, transport="ssh",
                    host=None, port=None, credential_env="TEST_FW_CRED",
                    install_status_ref="install-20260928", timeout=10.0,
                )
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["data"]["verification_status"], "failed")
        components = {entry["component"]: entry for entry in result["data"]["component_results"]}
        self.assertEqual(components["https"]["error_type"], "HTTPS_UNHEALTHY")
        self.assertEqual(components["https"]["detail"], "RUNNER_DEVICE_UNREACHABLE")


class DomainObjectPayloadTests(unittest.TestCase):
    def test_build_config_payload_wraps_val_with_domainaddrs(self) -> None:
        from atomic_ops.runner.domain_object import build_domain_object_payload
        payload = build_domain_object_payload(
            name="阻断对象blocked.example.com",
            domains=["blocked.example.com"],
        )
        self.assertEqual(
            payload,
            {"val": {"name": "阻断对象blocked.example.com", "desc": "",
                     "domainaddrs": [{"domain": "blocked.example.com"}]}},
        )

    def test_build_config_payload_carries_desc_and_multiple_domains(self) -> None:
        from atomic_ops.runner.domain_object import build_domain_object_payload
        payload = build_domain_object_payload(
            name="multi", domains=["a.example.com", "*.example.net"], desc="备注",
        )
        self.assertEqual(payload["val"]["desc"], "备注")
        self.assertEqual(
            payload["val"]["domainaddrs"],
            [{"domain": "a.example.com"}, {"domain": "*.example.net"}],
        )

    def test_wildcard_only_allowed_leading_first_label(self) -> None:
        from atomic_ops.runner.domain_object import validate_domain
        from atomic_ops.runner.errors import RunnerError
        self.assertEqual(validate_domain("*.example.com"), "*.example.com")
        with self.assertRaises(RunnerError):
            validate_domain("www.*.example.com")
        with self.assertRaises(RunnerError):
            validate_domain("*.*.example.com")

    def test_invalid_domain_syntax_is_rejected(self) -> None:
        from atomic_ops.runner.domain_object import validate_domain
        from atomic_ops.runner.errors import RunnerError
        for bad in ("", "  ", ".example.com", "example.com.", "a..b.com", "a" * 64 + ".com"):
            with self.assertRaises(RunnerError):
                validate_domain(bad)
        with self.assertRaises(RunnerError):
            validate_domain("a" * 254)

    def test_delete_payload_uses_name_as_id(self) -> None:
        from atomic_ops.runner.domain_object import build_domain_object_delete_payload
        self.assertEqual(
            build_domain_object_delete_payload(name="blocked.example.com"),
            {"id": "blocked.example.com"},
        )

    def test_validate_config_payload_rejects_empty_name_or_domains(self) -> None:
        from atomic_ops.runner.domain_object import validate_domain_object_payload
        from atomic_ops.runner.errors import RunnerError
        with self.assertRaises(RunnerError):
            validate_domain_object_payload({"val": {"name": "", "domainaddrs": [{"domain": "a.com"}]}})
        with self.assertRaises(RunnerError):
            validate_domain_object_payload({"val": {"name": "n", "domainaddrs": []}})
        with self.assertRaises(RunnerError):
            validate_domain_object_payload({"val": None})

    def test_verify_summary_exposes_ids_names_and_domains(self) -> None:
        from atomic_ops.runner.domain_object import _extract_domain_object_summary
        summary = _extract_domain_object_summary(
            "fw_verify_domain_object",
            {"count": 1, "vals": [{"name": "obj", "domainpool_id": 3, "refcnt": 0,
                                   "domainaddrs": [{"domain": "blocked.example.com"}]}]},
        )
        self.assertEqual(summary["count"], 1)
        self.assertEqual(summary["domain_object_ids"], [3])
        self.assertEqual(summary["domain_object_names"], ["obj"])
        self.assertEqual(summary["domain_objects"][0]["domains"], ["blocked.example.com"])

    def test_request_url_for_delete_uses_query_id(self) -> None:
        from atomic_ops.runner.domain_object import _request_url
        url = _request_url(
            "https://192.0.2.1", "fw_delete_domain_object",
            payload={"id": "blocked.example.com"},
        )
        self.assertTrue(url.endswith("/api/v1/domainpool?id=blocked.example.com"))

    def test_request_url_for_verify_carries_paging_and_name_filter(self) -> None:
        from atomic_ops.runner.domain_object import _request_url
        url = _request_url(
            "https://192.0.2.1", "fw_verify_domain_object",
            payload=None, page=2, size=5, name="blocked",
        )
        self.assertTrue(url.endswith("/api/v1/domainpool?page=2&size=5&name=blocked"))


class DomainObjectCliTests(unittest.TestCase):
    def test_cli_config_posts_val_body(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "domain-object", "config", "--name", "阻断对象blocked.example.com",
                 "--domain", "blocked.example.com"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_config_domain_object")
        self.assertEqual(payload["data"]["request"]["method"], "POST")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/domainpool"))
        self.assertEqual(
            payload["data"]["request"]["payload"]["val"]["domainaddrs"],
            [{"domain": "blocked.example.com"}],
        )

    def test_cli_delete_uses_query_id_and_no_body(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "domain-object", "delete", "--name", "blocked.example.com"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_delete_domain_object")
        self.assertEqual(payload["data"]["request"]["method"], "DELETE")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/domainpool?id=blocked.example.com"))
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_verify_builds_paged_get_without_body(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "domain-object", "verify", "--page", "1", "--size", "10", "--name", "blocked"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_domain_object")
        self.assertEqual(payload["data"]["request"]["method"], "GET")
        self.assertTrue(payload["data"]["request"]["url"].endswith("/api/v1/domainpool?page=1&size=10&name=blocked"))
        self.assertIsNone(payload["data"]["request"]["payload"])

    def test_cli_config_rejection_is_reported_as_validation_failed(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "domain-object", "config", "--name", "n", "--domain", "bad..domain.com"]
            )
        self.assertNotEqual(exit_code, 0)
        payload = json.loads(stderr.getvalue().strip().splitlines()[-1])
        self.assertEqual(payload["error_code"], "RUNNER_VALIDATION_FAILED")


class AclPolicyDomainMatchTests(unittest.TestCase):
    def test_payload_carries_dst_dns_domain_object_name(self) -> None:
        from atomic_ops.runner.acl_policy import build_acl_policy_payload
        payload = build_acl_policy_payload(
            name="阻断域名blocked.example.com", action=0,
            dst_dns="阻断对象blocked.example.com",
        )
        self.assertEqual(payload["val"]["dst_dns"], [{"dns_name": "阻断对象blocked.example.com"}])
        self.assertEqual(payload["val"]["src_dns"], [{"dns_name": "any"}])
        self.assertEqual(payload["val"]["action"], 0)

    def test_payload_defaults_dns_match_fields_to_any(self) -> None:
        from atomic_ops.runner.acl_policy import build_acl_policy_payload
        payload = build_acl_policy_payload(name="permit-all")
        self.assertEqual(payload["val"]["dst_dns"], [{"dns_name": "any"}])
        self.assertEqual(payload["val"]["src_dns"], [{"dns_name": "any"}])

    def test_cli_config_passes_dst_dns(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", "https://192.0.2.1",
                 "acl-policy", "config", "--name", "阻断域名blocked.example.com",
                 "--action", "0", "--dst-dns", "阻断对象blocked.example.com"]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(
            payload["data"]["request"]["payload"]["val"]["dst_dns"],
            [{"dns_name": "阻断对象blocked.example.com"}],
        )


class SystemLogQueryTests(unittest.TestCase):
    """System-log runner：分页/时间窗 URL 与本地校验（2026-11-12 实测 10.113.55.102）。"""

    BASE = "https://192.0.2.1"

    def _session_file(self, temp_dir: str) -> Path:
        path = Path(temp_dir) / "session.json"
        write_session_file(
            path,
            base_url=self.BASE,
            username="admin",
            session_value="abc123",
            source_op_id="fw_login_web_management",
        )
        return path

    def _dry_run(self, **overrides: object) -> dict:
        kwargs: dict = {
            "base_url": self.BASE,
            "auth_header": "Authorization",
            "page": 1,
            "size": 10,
            "timetype": "1h",
            "starttime": None,
            "endtime": None,
            "verify_tls": False,
            "timeout": 10,
        }
        kwargs.update(overrides)
        with tempfile.TemporaryDirectory() as temp_dir:
            kwargs["session_file"] = self._session_file(temp_dir)
            return build_system_log_dry_run(**kwargs)

    def test_dry_run_builds_paginated_url_without_payload(self) -> None:
        result = self._dry_run()
        self.assertEqual(result["op_id"], "fw_query_system_log")
        request = result["request"]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(
            request["url"],
            f"{self.BASE}/api/v1/monitor/systemlog?page=1&size=10&timetype=1h",
        )
        self.assertIsNone(request["payload"])

    def test_custom_window_carries_both_timestamps(self) -> None:
        result = self._dry_run(timetype="custom", starttime=1794000000, endtime=1794003600)
        self.assertEqual(
            result["request"]["url"],
            f"{self.BASE}/api/v1/monitor/systemlog"
            "?page=1&size=10&timetype=custom&starttime=1794000000&endtime=1794003600",
        )

    def test_custom_window_requires_both_timestamps(self) -> None:
        for overrides in (
            {"starttime": 1794000000, "endtime": None},
            {"starttime": None, "endtime": 1794003600},
            {"starttime": None, "endtime": None},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(RunnerError) as context:
                    self._dry_run(timetype="custom", **overrides)
                self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_custom_window_rejects_zero_and_inverted_ranges(self) -> None:
        for starttime, endtime in ((0, 1794003600), (1794000000, 0), (1794000000, 1793990000)):
            with self.subTest(starttime=starttime, endtime=endtime):
                with self.assertRaises(RunnerError) as context:
                    self._dry_run(timetype="custom", starttime=starttime, endtime=endtime)
                self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_invalid_page_size_and_timetype_are_rejected(self) -> None:
        for overrides in ({"page": 0}, {"size": 0}, {"timetype": "bogus"}, {"page": "x"}):
            with self.subTest(overrides=overrides):
                with self.assertRaises(RunnerError) as context:
                    self._dry_run(**overrides)
                self.assertEqual(context.exception.error_code, "RUNNER_VALIDATION_FAILED")

    def test_execute_sends_get_and_adds_entry_count(self) -> None:
        response = {
            "count": 2,
            "vals": [
                {"ID": 2, "message": "完成归档会话日志, 归档条数: 0", "time": 1794423600},
                {"ID": 1, "message": "开始归档会话日志", "time": 1794423500},
            ],
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = self._session_file(temp_dir)
            with patch(
                "atomic_ops.runner.system_log.request_json",
                return_value=(200, response, "{}"),
            ) as request:
                result = execute_system_log(
                    base_url=self.BASE,
                    session_file=session_file,
                    auth_header="Authorization",
                    page=1,
                    size=10,
                    timetype="24h",
                    starttime=None,
                    endtime=None,
                    verify_tls=False,
                    timeout=10,
                    expect_substring="归档会话日志",
                )

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["entry_count"], 2)
        self.assertEqual(result["matched_count"], 2)
        self.assertEqual(result["response"], response)
        args, kwargs = request.call_args
        self.assertEqual(args[0], "GET")
        self.assertEqual(args[1], f"{self.BASE}/api/v1/monitor/systemlog?page=1&size=10&timetype=24h")
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer abc123")
        self.assertIsNone(kwargs["json_payload"])

    def test_execute_expected_substring_mismatch_raises_state_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = self._session_file(temp_dir)
            with patch(
                "atomic_ops.runner.system_log.request_json",
                return_value=(200, {"count": 1, "vals": [{"message": "other"}]}, "{}"),
            ):
                with self.assertRaises(RunnerError) as context:
                    execute_system_log(
                        base_url=self.BASE,
                        session_file=session_file,
                        auth_header="Authorization",
                        page=1,
                        size=10,
                        timetype="1h",
                        starttime=None,
                        endtime=None,
                        verify_tls=False,
                        timeout=10,
                        expect_substring="DHCP",
                    )
        self.assertEqual(context.exception.error_code, "STATE_MISMATCH")

    def test_execute_expected_absent_substring_mismatch_raises_state_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            session_file = self._session_file(temp_dir)
            with patch(
                "atomic_ops.runner.system_log.request_json",
                return_value=(200, {"count": 1, "vals": [{"message": "forbidden text"}]}, "{}"),
            ):
                with self.assertRaises(RunnerError) as context:
                    execute_system_log(
                        base_url=self.BASE,
                        session_file=session_file,
                        auth_header="Authorization",
                        page=1,
                        size=10,
                        timetype="1h",
                        starttime=None,
                        endtime=None,
                        verify_tls=False,
                        timeout=10,
                        expect_absent_substring="forbidden",
                    )
        self.assertEqual(context.exception.error_code, "STATE_MISMATCH")


class SystemLogCliDryRunTests(unittest.TestCase):
    BASE = "https://192.0.2.1"

    def _dry_run(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", self.BASE, "system-log", "query", *argv]
            )
        self.assertEqual(exit_code, 0, stderr.getvalue())
        return json.loads(stdout.getvalue())

    def _dry_run_error(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", self.BASE, "system-log", "query", *argv]
            )
        self.assertNotEqual(exit_code, 0)
        text = stdout.getvalue() if stdout.getvalue().strip() else stderr.getvalue()
        return json.loads(text)

    def test_query_dry_run_url(self) -> None:
        payload = self._dry_run(["--page", "1", "--size", "10", "--timetype", "24h"])
        self.assertEqual(payload["op_id"], "fw_query_system_log")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(
            request["url"],
            f"{self.BASE}/api/v1/monitor/systemlog?page=1&size=10&timetype=24h",
        )
        self.assertIsNone(request["payload"])

    def test_query_custom_requires_timestamps(self) -> None:
        payload = self._dry_run_error(["--timetype", "custom", "--starttime", "1794000000"])
        self.assertEqual(payload["error_code"], "RUNNER_VALIDATION_FAILED")


class IspPoolPayloadTests(unittest.TestCase):
    """ISP address-pool payload: type=7 shape, prefix normalization and batch carrier."""

    def test_config_payload_matches_type7_shape(self) -> None:
        payload = build_isp_pool_payload(
            family="ipv4",
            name="POOL_A",
            desc="d1",
            ranges=["10.0.0.1~10.0.0.9"],
        )
        self.assertEqual(
            payload,
            {
                "val": {
                    "name": "POOL_A",
                    "desc": "d1",
                    "type": 7,
                    "ranges": [{"start": "10.0.0.1", "end": "10.0.0.9"}],
                    "networks": [],
                }
            },
        )

    def test_networks_only_pool_is_accepted(self) -> None:
        payload = build_isp_pool_payload(
            family="ipv4", name="POOL_A", networks=["192.168.1.0/24"]
        )
        self.assertEqual(payload["val"]["ranges"], [])
        self.assertEqual(payload["val"]["networks"], [{"ipaddr": "192.168.1.0", "mask": "24"}])

    def test_v6_payload_accepts_ipv6_ranges(self) -> None:
        payload = build_isp_pool_payload(
            family="ipv6",
            name="POOL6",
            ranges=[{"start": "FEC0::1", "end": "FEC0::9"}],
        )
        self.assertEqual(payload["val"]["ranges"], [{"start": "FEC0::1", "end": "FEC0::9"}])
        self.assertEqual(payload["val"]["type"], 7)

    def test_empty_pool_rejected(self) -> None:
        with self.assertRaises(RunnerError):
            build_isp_pool_payload(family="ipv4", name="POOL_A")

    def test_address_family_mismatch_rejected(self) -> None:
        with self.assertRaises(RunnerError):
            build_isp_pool_payload(family="ipv4", name="POOL_A", ranges=["FEC0::1~FEC0::9"])
        with self.assertRaises(RunnerError):
            build_isp_pool_payload(family="ipv6", name="POOL6", networks=["192.168.1.0/24"])

    def test_range_start_after_end_rejected(self) -> None:
        with self.assertRaises(RunnerError):
            build_isp_pool_payload(family="ipv4", name="POOL_A", ranges=["10.0.0.9~10.0.0.1"])

    def test_update_strips_prefixed_id_and_name(self) -> None:
        payload = build_isp_pool_update_payload(
            family="ipv4",
            entry_id="IPV4_ISPPOOL_A",
            name="IPV4_ISPPOOL_A",
            ranges=["10.0.0.1~10.0.0.9"],
        )
        self.assertEqual(payload["id"], "POOL_A")
        self.assertEqual(payload["val"]["name"], "POOL_A")
        self.assertEqual(payload["val"]["type"], 7)

    def test_batch_delete_uses_single_item_with_prefixed_ids(self) -> None:
        payload = build_isp_pool_batch_delete_payload(
            family="ipv4", entry_ids=["P1", "IPV4_ISPP2"]
        )
        self.assertEqual(
            payload,
            {
                "batch": [
                    {
                        "method": "DELETE",
                        "resource": "/api/v1/ippool",
                        "body": {"id": ["IPV4_ISPP1", "IPV4_ISPP2"]},
                    }
                ]
            },
        )

    def test_v6_batch_delete_uses_ip6pool_resource_and_prefix(self) -> None:
        payload = build_isp_pool_batch_delete_payload(family="ipv6", entry_ids=["P6"])
        self.assertEqual(payload["batch"][0]["resource"], "/api/v1/ip6pool")
        self.assertEqual(payload["batch"][0]["body"]["id"], ["IPV6_ISPP6"])

    def test_validate_batch_rejects_foreign_resource(self) -> None:
        payload = {
            "batch": [
                {"method": "DELETE", "resource": "/api/v1/ip6pool", "body": {"id": ["IPV4_ISPP1"]}}
            ]
        }
        with self.assertRaises(RunnerError):
            validate_isp_pool_payload(
                payload, op_id="fw_delete_batch_isp_ippool", family="ipv4"
            )

    def test_verify_dry_run_queries_type7(self) -> None:
        dry = build_isp_pool_dry_run(
            op_id="fw_verify_isp_ippool",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload=None,
            page=2,
            size=10,
            verify_tls=False,
            timeout=10.0,
            name="POOL_A",
            expect_substring=None,
        )
        self.assertEqual(dry["request"]["method"], "GET")
        self.assertEqual(
            dry["request"]["url"], "https://fw.test/api/v1/ippool?page=2&size=10&type=7"
        )
        self.assertIsNone(dry["request"]["payload"])

    def test_delete_dry_run_prefixes_query_id_without_body(self) -> None:
        dry = build_isp_pool_dry_run(
            op_id="fw_delete_isp_ip6pool",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload={"id": "POOL6"},
            page=1,
            size=40,
            verify_tls=False,
            timeout=10.0,
        )
        self.assertEqual(dry["request"]["method"], "DELETE")
        self.assertEqual(
            dry["request"]["url"], "https://fw.test/api/v1/ip6pool?id=IPV6_ISPPOOL6"
        )
        self.assertIsNone(dry["request"]["payload"])


class IspRefcountTests(unittest.TestCase):
    """ISP pool reference count / referrer detail query (/api/v1/refcount)."""

    BASE = "https://192.0.2.1"

    def _session_file(self, tmp: str) -> Path:
        path = Path(tmp) / "session.json"
        write_session_file(
            path,
            base_url=self.BASE,
            username="admin",
            session_value="abc123",
            source_op_id="fw_login_web_management",
        )
        return path

    def test_dry_run_builds_prefixed_key_url(self) -> None:
        dry = build_isp_pool_refcount_dry_run(
            op_id="fw_verify_isp_ippool_refcount",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            key="gouhonglin",
            page=1,
            size=10,
        )
        self.assertEqual(dry["request"]["method"], "GET")
        self.assertEqual(
            dry["request"]["url"],
            "https://fw.test/api/v1/refcount?module=ippool&key=IPV4_ISPgouhonglin&page=1&size=10",
        )
        self.assertEqual(dry["module"], "ippool")
        self.assertEqual(dry["key"], "IPV4_ISPgouhonglin")
        self.assertIsNone(dry["request"]["payload"])

    def test_ip6_url_uses_ip6pool_module_and_prefix(self) -> None:
        url = build_isp_pool_refcount_url(
            "https://fw.test", family="ipv6", key="IPV6_ISPPOOL6", page=2, size=5
        )
        self.assertEqual(
            url,
            "https://fw.test/api/v1/refcount?module=ip6pool&key=IPV6_ISPPOOL6&page=2&size=5",
        )
        raw = build_isp_pool_refcount_url(
            "https://fw.test", family="ipv6", key="POOL6"
        )
        self.assertIn("key=IPV6_ISPPOOL6", raw)
        self.assertIn("module=ip6pool", raw)

    def test_invalid_key_or_paging_rejected(self) -> None:
        with self.assertRaises(RunnerError):
            build_isp_pool_refcount_url("https://fw.test", family="ipv4", key="bad/name")
        with self.assertRaises(RunnerError):
            build_isp_pool_refcount_url(
                "https://fw.test", family="ipv4", key="POOL_A", page=0
            )
        with self.assertRaises(RunnerError):
            build_isp_pool_refcount_dry_run(
                op_id="fw_verify_isp_ippool_refcount",
                base_url="https://fw.test",
                session_file=Path("/tmp/s.json"),
                auth_header="Authorization",
                key="POOL_A",
                expect_total="many",
            )

    def test_execute_exposes_total_counts_and_referers(self) -> None:
        response = {
            "data": {
                "current_module": "",
                "total": 1,
                "counts": [{"module": "ip4isproute", "count": 1}],
                "vals": [
                    {
                        "id": "2",
                        "refence_module": "ip4isproute",
                        "aliases": "",
                        "count": 1,
                    }
                ],
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._session_file(tmp)
            with patch(
                "atomic_ops.runner.isp_pool.request_json",
                return_value=(200, response, ""),
            ) as mocked:
                result = execute_isp_pool_refcount(
                    op_id="fw_verify_isp_ippool_refcount",
                    base_url=self.BASE,
                    session_file=session_file,
                    auth_header="Authorization",
                    key="gouhonglin",
                    expect_total=1,
                )
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["module"], "ippool")
        self.assertEqual(result["key"], "IPV4_ISPgouhonglin")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["counts"], [{"module": "ip4isproute", "count": 1}])
        self.assertEqual(result["referers"][0]["refence_module"], "ip4isproute")
        self.assertEqual(result["response"], response)
        url = mocked.call_args.args[1]
        self.assertIn("module=ippool", url)
        self.assertIn("key=IPV4_ISPgouhonglin", url)

    def test_execute_normalizes_null_counts_and_vals(self) -> None:
        response = {
            "data": {"current_module": "", "total": 0, "counts": None, "vals": None}
        }
        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._session_file(tmp)
            with patch(
                "atomic_ops.runner.isp_pool.request_json",
                return_value=(200, response, ""),
            ):
                result = execute_isp_pool_refcount(
                    op_id="fw_verify_isp_ip6pool_refcount",
                    base_url=self.BASE,
                    session_file=session_file,
                    auth_header="Authorization",
                    key="POOL6",
                )
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["counts"], [])
        self.assertEqual(result["referers"], [])
        self.assertEqual(result["module"], "ip6pool")
        self.assertEqual(result["key"], "IPV6_ISPPOOL6")

    def test_execute_expect_total_mismatch_raises(self) -> None:
        response = {"data": {"total": 1, "counts": [], "vals": []}}
        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._session_file(tmp)
            with patch(
                "atomic_ops.runner.isp_pool.request_json",
                return_value=(200, response, ""),
            ):
                with self.assertRaises(RunnerError) as context:
                    execute_isp_pool_refcount(
                        op_id="fw_verify_isp_ippool_refcount",
                        base_url=self.BASE,
                        session_file=session_file,
                        auth_header="Authorization",
                        key="POOL_A",
                        expect_total=2,
                    )
        self.assertEqual(context.exception.error_code, "RUNNER_STATE_MISMATCH")

    def test_cli_refcount_dry_run(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                [
                    "run",
                    "--format",
                    "json",
                    "--base-url",
                    self.BASE,
                    "isp-ippool",
                    "refcount",
                    "--name",
                    "gouhonglin",
                    "--expect-total",
                    "1",
                ]
            )
        self.assertEqual(exit_code, 0, stderr.getvalue())
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["op_id"], "fw_verify_isp_ippool_refcount")
        self.assertEqual(payload["data"]["module"], "ippool")
        self.assertEqual(payload["data"]["key"], "IPV4_ISPgouhonglin")
        self.assertIn("module=ippool", payload["data"]["request"]["url"])


class IspRoutePayloadTests(unittest.TestCase):
    """ISP route payload: pool-name selector, forwarding-path exclusivity and id rules."""

    def test_config_payload_carries_health_check(self) -> None:
        payload = build_isp_route_payload(
            name="POOL_A", next_hop_addr="6.6.6.1", preference=1, health_check_name="1"
        )
        self.assertEqual(
            payload,
            {
                "val": {
                    "name": "POOL_A",
                    "is_ip6": False,
                    "preference": 1,
                    "next_hop_addr": "6.6.6.1",
                    "health_check": {"type": "iplink", "name": "1"},
                }
            },
        )

    def test_outgoing_interface_variant_omits_health_check(self) -> None:
        payload = build_isp_route_payload(name="POOL_A", outgoing_interface="Null0")
        self.assertEqual(
            payload["val"],
            {
                "name": "POOL_A",
                "is_ip6": False,
                "preference": 1,
                "outgoing_interface": "Null0",
            },
        )

    def test_exactly_one_forwarding_path(self) -> None:
        with self.assertRaises(RunnerError):
            build_isp_route_payload(name="POOL_A")
        with self.assertRaises(RunnerError):
            build_isp_route_payload(
                name="POOL_A", next_hop_addr="6.6.6.1", outgoing_interface="Null0"
            )

    def test_next_hop_family_must_match_is_ip6(self) -> None:
        with self.assertRaises(RunnerError):
            build_isp_route_payload(name="POOL_A", next_hop_addr="FEC0::1")
        with self.assertRaises(RunnerError):
            build_isp_route_payload(name="POOL6", next_hop_addr="6.6.6.1", is_ip6=True)

    def test_preference_bounds(self) -> None:
        payload = build_isp_route_payload(
            name="POOL_A", outgoing_interface="Null0", preference=255
        )
        self.assertEqual(payload["val"]["preference"], 255)
        for value in (0, 256):
            with self.assertRaises(RunnerError):
                build_isp_route_payload(
                    name="POOL_A", outgoing_interface="Null0", preference=value
                )

    def test_batch_delete_uses_single_item_numeric_ids(self) -> None:
        payload = build_isp_route_batch_delete_payload(entry_ids=["2", "3"])
        self.assertEqual(
            payload,
            {
                "batch": [
                    {
                        "method": "DELETE",
                        "resource": "/api/v1/isproute",
                        "body": {"id": ["2", "3"]},
                    }
                ]
            },
        )

    def test_batch_delete_rejects_non_numeric_id(self) -> None:
        with self.assertRaises(RunnerError):
            build_isp_route_batch_delete_payload(entry_ids=["POOL_A"])

    def test_validate_batch_rejects_foreign_resource(self) -> None:
        payload = {
            "batch": [{"method": "DELETE", "resource": "/api/v1/ippool", "body": {"id": ["2"]}}]
        }
        with self.assertRaises(RunnerError):
            validate_isp_route_payload(payload, op_id="fw_delete_batch_isp_route")

    def test_verify_dry_run_uses_literal_is_ip6_true(self) -> None:
        dry = build_isp_route_dry_run(
            op_id="fw_verify_isp_route",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload=None,
            is_ip6=True,
            verify_tls=False,
            timeout=10.0,
        )
        self.assertEqual(
            dry["request"]["url"], "https://fw.test/api/v1/isproute?is_ip6=true"
        )
        self.assertIsNone(dry["request"]["payload"])

    def test_delete_dry_run_uses_numeric_id_query(self) -> None:
        dry = build_isp_route_dry_run(
            op_id="fw_delete_isp_route",
            base_url="https://fw.test",
            session_file=Path("/tmp/s.json"),
            auth_header="Authorization",
            payload={"id": "2"},
            is_ip6=False,
            verify_tls=False,
            timeout=10.0,
        )
        self.assertEqual(dry["request"]["method"], "DELETE")
        self.assertEqual(dry["request"]["url"], "https://fw.test/api/v1/isproute?id=2")
        self.assertIsNone(dry["request"]["payload"])


class IspCliDryRunTests(unittest.TestCase):
    """ISP CLI dry-run: group wiring, endpoints and prefix handling."""

    BASE = "https://192.0.2.1"

    def _dry_run(self, group: str, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", self.BASE, group, *argv]
            )
        self.assertEqual(exit_code, 0, stderr.getvalue())
        return json.loads(stdout.getvalue())

    def _dry_run_error(self, group: str, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", self.BASE, group, *argv]
            )
        self.assertEqual(exit_code, 49, stderr.getvalue())
        text = stdout.getvalue() if stdout.getvalue().strip() else stderr.getvalue()
        return json.loads(text)

    def test_isp_ippool_config_dry_run(self) -> None:
        payload = self._dry_run(
            "isp-ippool", ["config", "--name", "POOL_A", "--range", "10.0.0.1~10.0.0.9"]
        )
        self.assertEqual(payload["op_id"], "fw_config_isp_ippool")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/ippool")
        self.assertEqual(request["payload"]["val"]["type"], 7)

    def test_isp_ippool_update_strips_prefix(self) -> None:
        payload = self._dry_run(
            "isp-ippool",
            [
                "update",
                "--id",
                "IPV4_ISPPOOL_A",
                "--name",
                "IPV4_ISPPOOL_A",
                "--range",
                "10.0.0.1~10.0.0.9",
            ],
        )
        self.assertEqual(payload["op_id"], "fw_update_isp_ippool")
        request_payload = payload["data"]["request"]["payload"]
        self.assertEqual(request_payload["id"], "POOL_A")
        self.assertEqual(request_payload["val"]["name"], "POOL_A")

    def test_isp_ip6pool_delete_batch_dry_run(self) -> None:
        payload = self._dry_run(
            "isp-ip6pool", ["delete-batch", "--id", "P6A", "--id", "P6B"]
        )
        self.assertEqual(payload["op_id"], "fw_delete_batch_isp_ip6pool")
        request = payload["data"]["request"]
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/batch")
        self.assertEqual(request["payload"]["batch"][0]["resource"], "/api/v1/ip6pool")
        self.assertEqual(
            request["payload"]["batch"][0]["body"]["id"],
            ["IPV6_ISPP6A", "IPV6_ISPP6B"],
        )

    def test_isp_ippool_verify_dry_run(self) -> None:
        payload = self._dry_run(
            "isp-ippool", ["verify", "--page", "1", "--size", "5", "--name", "POOL_A"]
        )
        self.assertEqual(payload["op_id"], "fw_verify_isp_ippool")
        self.assertEqual(
            payload["data"]["request"]["url"],
            f"{self.BASE}/api/v1/ippool?page=1&size=5&type=7",
        )

    def test_isp_ippool_config_requires_name(self) -> None:
        error = self._dry_run_error(
            "isp-ippool", ["config", "--range", "10.0.0.1~10.0.0.9"]
        )
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_isproute_config_dry_run(self) -> None:
        payload = self._dry_run(
            "isproute",
            ["config", "--name", "POOL_A", "--next-hop", "6.6.6.1", "--health-check-name", "1"],
        )
        self.assertEqual(payload["op_id"], "fw_config_isp_route")
        request = payload["data"]["request"]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["url"], f"{self.BASE}/api/v1/isproute")
        self.assertEqual(
            request["payload"]["val"]["health_check"], {"type": "iplink", "name": "1"}
        )

    def test_isproute_config_rejects_both_paths(self) -> None:
        error = self._dry_run_error(
            "isproute",
            [
                "config",
                "--name",
                "POOL_A",
                "--next-hop",
                "6.6.6.1",
                "--outgoing-interface",
                "Null0",
            ],
        )
        self.assertEqual(error["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_isproute_verify_ipv6_dry_run(self) -> None:
        payload = self._dry_run("isproute", ["verify", "--ipv6"])
        self.assertEqual(payload["op_id"], "fw_verify_isp_route")
        self.assertEqual(
            payload["data"]["request"]["url"], f"{self.BASE}/api/v1/isproute?is_ip6=true"
        )

    def test_isproute_delete_dry_run(self) -> None:
        payload = self._dry_run("isproute", ["delete", "--id", "2"])
        self.assertEqual(payload["op_id"], "fw_delete_isp_route")
        self.assertEqual(
            payload["data"]["request"]["url"], f"{self.BASE}/api/v1/isproute?id=2"
        )


class IspBackendVerifyTests(unittest.TestCase):
    """ISP backend read-only ops: etcd keys/values, FRR FIB and kernel routes."""

    BASE = "https://192.0.2.1"

    def _write_session(self, tmp: str) -> Path:
        session_file = Path(tmp) / "session.json"
        write_session_file(
            session_file,
            base_url=self.BASE,
            username="admin",
            session_value="abc123",
            source_op_id="fw_login_web_management",
        )
        return session_file

    def _dry_run(self, argv: list[str]) -> dict:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = cli_main(
                ["run", "--format", "json", "--base-url", self.BASE, "cli", *argv]
            )
        self.assertEqual(exit_code, 0, stderr.getvalue())
        return json.loads(stdout.getvalue())

    def _execute(self, func_name: str, stdout: str, **extra: object) -> dict:
        from atomic_ops.runner import ssh

        with tempfile.TemporaryDirectory() as tmp:
            session_file = self._write_session(tmp)
            with patch.object(
                ssh,
                "_run_shell_command",
                return_value=SimpleNamespace(stdout=stdout, stderr="", exit_code=0),
            ), patch.dict(os.environ, {"PTM_TEST_ISP_CRED": "dummy"}):
                return getattr(ssh, func_name)(
                    base_url=self.BASE,
                    session_file=session_file,
                    transport="ssh",
                    host=None,
                    port=None,
                    username="root",
                    credential_env="PTM_TEST_ISP_CRED",
                    timeout=10.0,
                    **extra,
                )

    def test_fib_dry_run_lists_etcd_keys_by_default(self) -> None:
        payload = self._dry_run(["verify-isp-route-fib"])
        self.assertEqual(payload["op_id"], "fw_verify_isp_route_fib")
        data = payload["data"]
        self.assertEqual(data["request"]["username"], "root")
        command = data["request"]["command"]
        self.assertIn("--keys-only --prefix / | grep ippool", command)
        self.assertNotIn("--print-value-only", command)
        self.assertNotIn("name", data)

    def test_fib_dry_run_with_name_appends_value_query(self) -> None:
        payload = self._dry_run(["verify-isp-route-fib", "--name", "ChinaMobile"])
        command = payload["data"]["request"]["command"]
        self.assertIn("===ISP_POOL_VALUE===", command)
        self.assertIn(
            "--print-value-only /vnf-agent/vpp1/config/vpp/v1/ippool/ChinaMobile", command
        )
        self.assertEqual(payload["data"]["name"], "ChinaMobile")

    def test_fib_dry_run_rejects_unsafe_name(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                [
                    "run",
                    "--format",
                    "json",
                    "--base-url",
                    self.BASE,
                    "cli",
                    "verify-isp-route-fib",
                    "--name",
                    "bad/name",
                ]
            )
        self.assertEqual(exit_code, 49)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_frr_and_stats_dry_run_commands(self) -> None:
        frr = self._dry_run(["verify-isp-route-frr"])
        self.assertEqual(frr["op_id"], "fw_verify_isp_route_frr")
        self.assertEqual(
            frr["data"]["request"]["command"],
            '/opt/dbappsecurity/bin/vtysh -c "show ip fib"',
        )
        stats = self._dry_run(["verify-isp-route-stats"])
        self.assertEqual(stats["op_id"], "fw_verify_isp_route_stats")
        self.assertEqual(stats["data"]["request"]["command"], "ip r")
        self.assertEqual(stats["data"]["request"]["username"], "root")

    def test_fib_execute_reads_keys_and_value(self) -> None:
        stdout = "\n".join(
            [
                "/vnf-agent/vpp1/config/vpp/v1/ippool/ChinaMobile",
                "/vnf-agent/vpp1/config/vpp/v1/refcnt/ippool/ChinaMobile",
                "===ISP_POOL_VALUE===",
                '{ "name": "ChinaMobile","type": "ISP","config_source": 18}',
            ]
        )
        result = self._execute(
            "execute_verify_isp_route_fib",
            stdout,
            name="ChinaMobile",
            expect_substring='"config_source": 18',
        )
        self.assertEqual(result["status"], "success")
        self.assertTrue(result["matched"])
        self.assertEqual(result["name"], "ChinaMobile")
        self.assertIn("--keys-only --prefix / | grep ippool", result["request"]["command"])
        self.assertIn("===ISP_POOL_VALUE===", result["output_raw"])

    def test_fib_execute_fails_when_no_ippool_key_is_returned(self) -> None:
        from atomic_ops.runner.errors import RunnerError

        with self.assertRaises(RunnerError) as context:
            self._execute("execute_verify_isp_route_fib", "no such key")
        self.assertEqual(context.exception.error_code, "STATE_MISMATCH")

    def test_frr_execute_returns_fib_output(self) -> None:
        result = self._execute(
            "execute_verify_isp_route_frr",
            "Codes: K - kernel route\nS>* 192.168.201.0/24 [1/0] via 10.1.1.2",
            expect_substring="192.168.201.0/24",
        )
        self.assertEqual(result["status"], "success")
        self.assertTrue(result["matched"])
        self.assertIn("192.168.201.0/24", result["output_raw"])

    def test_stats_execute_returns_kernel_routes(self) -> None:
        result = self._execute(
            "execute_verify_isp_route_stats",
            "192.168.201.0/24 via 10.1.1.2 dev GE0_2 proto 196 metric 20",
            expect_substring="dev GE0_2",
        )
        self.assertEqual(result["status"], "success")
        self.assertTrue(result["matched"])
        self.assertIn("dev GE0_2", result["output_raw"])

    def test_stats_execute_mismatch_raises_state_mismatch(self) -> None:
        from atomic_ops.runner.errors import RunnerError

        with self.assertRaises(RunnerError) as context:
            self._execute(
                "execute_verify_isp_route_stats",
                "1.1.1.0/24 dev HA proto kernel scope link",
                expect_substring="203.0.113.0/24",
            )
        self.assertEqual(context.exception.error_code, "STATE_MISMATCH")

    def test_route_etcd_dry_run_lists_v2_isproute_keys(self) -> None:
        payload = self._dry_run(["verify-isp-route-etcd"])
        self.assertEqual(payload["op_id"], "fw_verify_isp_route_etcd")
        data = payload["data"]
        self.assertEqual(data["request"]["username"], "root")
        command = data["request"]["command"]
        self.assertIn(
            "--keys-only --prefix /vnf-agent/vpp1/config/vpp/v2/isproute/", command
        )
        self.assertNotIn("--print-value-only", command)
        self.assertNotIn("name", data)

    def test_route_etcd_dry_run_with_prefixed_name_queries_all_key_forms(self) -> None:
        payload = self._dry_run(
            ["verify-isp-route-etcd", "--name", "IPV4_ISPgouhonglin"]
        )
        command = payload["data"]["request"]["command"]
        for key_name in ("IPV4_ISPgouhonglin", "IPV6_ISPgouhonglin", "gouhonglin"):
            self.assertIn(f"===ISP_ROUTE_VALUE:{key_name}===", command)
            self.assertIn(
                f"--print-value-only --prefix /vnf-agent/vpp1/config/vpp/v2/isproute/name/{key_name}/",
                command,
            )
        self.assertEqual(payload["data"]["name"], "IPV4_ISPgouhonglin")

    def test_route_etcd_execute_reads_route_values(self) -> None:
        stdout = "\n".join(
            [
                "===ISP_ROUTE_KEYS===",
                "/vnf-agent/vpp1/config/vpp/v2/isproute/name/ChinaMobile/gw/1.1.1.5Preference/1",
                "===ISP_ROUTE_VALUE:ChinaMobile===",
                '{ "rtype": 1, "is_ip6": false, "name": "ChinaMobile", "next_hop_addr": "1.1.1.5", "preference": 1, "id": 1 }',
            ]
        )
        result = self._execute(
            "execute_verify_isp_route_etcd",
            stdout,
            name="ChinaMobile",
            expect_substring='"next_hop_addr": "1.1.1.5"',
        )
        self.assertEqual(result["status"], "success")
        self.assertTrue(result["matched"])
        self.assertEqual(result["name"], "ChinaMobile")
        self.assertIn("===ISP_ROUTE_KEYS===", result["output_raw"])
        self.assertIn("gw/1.1.1.5Preference/1", result["output_raw"])

    def test_route_etcd_execute_mismatch_raises_state_mismatch(self) -> None:
        from atomic_ops.runner.errors import RunnerError

        with self.assertRaises(RunnerError) as context:
            self._execute(
                "execute_verify_isp_route_etcd",
                "===ISP_ROUTE_KEYS===",
                name="ChinaMobile",
                expect_substring="next_hop_addr",
            )
        self.assertEqual(context.exception.error_code, "STATE_MISMATCH")

    def test_route_vpp_dry_run_normalizes_bare_prefix(self) -> None:
        payload = self._dry_run(
            ["verify-isp-route-vpp", "--prefix", "13.1.1.16"]
        )
        self.assertEqual(payload["op_id"], "fw_verify_isp_route_vpp")
        self.assertEqual(payload["data"]["prefix"], "13.1.1.16/32")
        self.assertEqual(
            payload["data"]["request"]["command"],
            "/opt/dbappsecurity/bin/vppctl show ip fib 13.1.1.16/32",
        )
        v6 = self._dry_run(["verify-isp-route-vpp", "--prefix", "2001:db8::5"])
        self.assertEqual(v6["data"]["prefix"], "2001:db8::5/128")
        self.assertEqual(
            v6["data"]["request"]["command"],
            "/opt/dbappsecurity/bin/vppctl show ip6 fib 2001:db8::5/128",
        )

    def test_route_vpp_dry_run_rejects_invalid_prefix(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = cli_main(
                [
                    "run",
                    "--format",
                    "json",
                    "--base-url",
                    self.BASE,
                    "cli",
                    "verify-isp-route-vpp",
                    "--prefix",
                    "13.1.1.16.161/32",
                ]
            )
        self.assertEqual(exit_code, 49)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["error_code"], "RUNNER_VALIDATION_FAILED")

    def test_route_vpp_execute_returns_fib_output(self) -> None:
        stdout = "\n".join(
            [
                "ipv4-VRF:0, fib_index:0",
                "13.1.0.0/18 fib:0 index:7950 locks:2",
                "  interface refs:1 entry-flags:connected,attached",
                "         TE0_39",
            ]
        )
        result = self._execute(
            "execute_verify_isp_route_vpp",
            stdout,
            prefix="13.1.0.0/18",
            expect_substring="13.1.0.0/18 fib:0",
        )
        self.assertEqual(result["status"], "success")
        self.assertTrue(result["matched"])
        self.assertEqual(result["prefix"], "13.1.0.0/18")
        self.assertIn("TE0_39", result["output_raw"])


if __name__ == "__main__":
    unittest.main()
