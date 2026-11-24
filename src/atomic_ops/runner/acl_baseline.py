"""IPv4 ACL baseline residue check.

One-shot read-only check used by every IPv4 control-policy TE case before its
own steps: custom policies/objects left by an earlier failed case make the next
case fail with duplicate-name / unexpected-match symptoms.  The check reports
``clean: false`` with the offending family/name list so the runner can stop the
case before it mutates anything.

The device ships a small set of system objects (``config_source=18`` plus the
private-address helpers).  Those are allow-listed by name; everything else must
be absent.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.http import request_json
from atomic_ops.runner.ngfw_login import normalize_base_url
from atomic_ops.runner.session import read_session_file

DEFAULT_POLICIES = ("test", "default")
DEFAULT_OBJECTS = (
    "any", "ChinaMobile", "ChinaTelecom", "ChinaUnicom", "Education",
    "private", "内网IPv4地址",
)
DEFAULT_MACS = ("any",)
DEFAULT_ZONES = ("any",)
DEFAULT_DOMAINS = ("any", "TIBLIST")

ENDPOINTS = {
    "address_objects": "/api/v1/ippool",
    "address_groups": "/api/v1/ippool/group",
    "mac_objects": "/api/v1/macpool",
    "service_pools": "/api/v1/servicepool",
    "service_groups": "/api/v1/servicepool/group",
    "time_objects": "/api/v1/timeobject",
    "security_zones": "/api/v1/sfarea",
    "domain_objects": "/api/v1/domainpool",
    "geoip_entries": "/api/v1/geoip/custom",
}


def _session_headers(base_url: str, session_file: Path, auth_header: str) -> dict[str, str]:
    payload = read_session_file(session_file, expect_base_url=normalize_base_url(base_url))
    value = str(payload["session_value"])
    header = f"Bearer {value}" if auth_header == "Authorization" else value
    return {"Content-Type": "application/json", auth_header: header}


def _get(base_url: str, path: str, headers: dict[str, str], *, timeout: float,
         verify_tls: bool, params: dict[str, Any] | None = None) -> dict[str, Any]:
    status, response, _text = request_json(
        "GET", normalize_base_url(base_url).rstrip("/") + path,
        headers=headers, json_payload=None, params=params, timeout=timeout,
        verify_tls=verify_tls,
    )
    if status != 200 or not isinstance(response, dict):
        raise RunnerError(
            "RUNNER_RESPONSE_INVALID",
            "ACL baseline query did not return a success status.",
            {"path": path, "status_code": status,
             "err_code": response.get("errCode") if isinstance(response, dict) else None},
        )
    return response


def _names(response: dict[str, Any]) -> list[str]:
    vals = response.get("vals")
    if not isinstance(vals, list):
        return []
    return [str(v.get("name", "")) for v in vals if isinstance(v, dict) and v.get("name") is not None]


def _check_family(issues: list[dict[str, Any]], counts: dict[str, int], family: str,
                  response: dict[str, Any], allowed: set[str]) -> None:
    names = _names(response)
    counts[family] = len(names)
    extra = sorted({n for n in names if n not in allowed})
    if extra:
        issues.append({"family": family, "names": extra})


def execute_baseline(*, base_url: str, session_file: Path, auth_header: str,
                     allow_policies: set[str], allow_objects: set[str],
                     allow_macs: set[str], allow_zones: set[str],
                     allow_domains: set[str], check_match_mode: bool,
                     credential_env: str, timeout: float,
                     verify_tls: bool) -> dict[str, Any]:
    headers = _session_headers(base_url, session_file, auth_header)
    issues: list[dict[str, Any]] = []
    counts: dict[str, int] = {}

    acl = _get(base_url, "/api/v1/ip4policy/fwaclconf", headers,
               timeout=timeout, verify_tls=verify_tls, params={"page": 1, "size": 1000})
    policies = acl.get("vals") if isinstance(acl.get("vals"), list) else []
    policy_names = [str(p.get("name", "")) for p in policies if isinstance(p, dict)]
    counts["acl_policies"] = len(policy_names)
    extra = sorted({n for n in policy_names if n not in allow_policies})
    if extra:
        issues.append({"family": "acl_policies", "names": extra})
    test = next((p for p in policies if isinstance(p, dict) and p.get("name") == "test"), None)
    default = next((p for p in policies if isinstance(p, dict) and p.get("name") == "default"), None)
    if test is None or not bool(test.get("enable")):
        issues.append({"family": "acl_test_policy", "names": ["test missing or disabled"]})
    if default is None or int(default.get("action", -1)) != 0:
        issues.append({"family": "acl_default_policy", "names": ["default missing or action != deny"]})

    for family, path, allowed in (
        ("address_objects", ENDPOINTS["address_objects"], allow_objects),
        ("address_groups", ENDPOINTS["address_groups"], set()),
        ("mac_objects", ENDPOINTS["mac_objects"], allow_macs),
        ("service_pools", ENDPOINTS["service_pools"], set()),
        ("service_groups", ENDPOINTS["service_groups"], set()),
        ("time_objects", ENDPOINTS["time_objects"], set()),
        ("security_zones", ENDPOINTS["security_zones"], allow_zones),
        ("domain_objects", ENDPOINTS["domain_objects"], allow_domains),
        ("geoip_entries", ENDPOINTS["geoip_entries"], set()),
    ):
        params = {"page": 1, "size": 1000}
        if family == "service_pools":
            params["type"] = "CUSTOM"
        response = _get(base_url, path, headers, timeout=timeout, verify_tls=verify_tls,
                        params=params)
        _check_family(issues, counts, family, response, allowed)

    if check_match_mode:
        try:
            from atomic_ops.runner.ssh import execute_verify_policy_match_mode
            mode_result = execute_verify_policy_match_mode(
                base_url=base_url, session_file=session_file, transport="ssh",
                host=None, port=None, username="root",
                credential_env=credential_env, timeout=timeout,
            )
            mode = int(mode_result.get("match_mode", -1))
            counts["policy_match_mode"] = mode
            if mode != 0:
                issues.append({"family": "policy_match_mode", "names": [str(mode)]})
        except Exception as exc:  # noqa: BLE001 - baseline is diagnostic, report unreadable
            issues.append({"family": "policy_match_mode", "names": [f"unreadable: {exc}"]})

    if issues:
        summary = "; ".join(f"{item['family']}={'/'.join(item['names'])}" for item in issues)
        raise RunnerError(
            "ENV_BASELINE_DIRTY",
            f"IPv4 ACL baseline has residual configuration: {summary}",
            {"issues": issues, "counts": counts},
        )
    return {
        "op_id": "fw_verify_acl_baseline",
        "status": "success",
        "clean": True,
        "issues": [],
        "counts": counts,
        "request": {"method": "GET", "paths": list(ENDPOINTS.values()) + ["/api/v1/ip4policy/fwaclconf"]},
    }
