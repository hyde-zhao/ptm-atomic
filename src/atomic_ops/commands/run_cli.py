"""CLI (SSH/Telnet) runner commands for shell-based verification atoms.

Each subcommand accepts a ``--transport ssh|telnet`` parameter to select the
underlying transport at runtime, defaulting to ssh. The atom's ``transport``
field declares the default; the runtime parameter overrides it.
"""

from __future__ import annotations

import argparse

from atomic_ops.commands import CommandSpec
from atomic_ops.commands.run import (
    _to_run_envelope,
    _write_output,
    resolve_run_context,
)
from atomic_ops.errors import CliError, write_error
from atomic_ops.runner.errors import RunnerError
from atomic_ops.runner.session import resolve_session_file


SUPPORTED_TRANSPORTS = ("ssh", "telnet")
DEFAULT_TRANSPORT = "ssh"
# cli 族操作的凭据与 web 登录共用同一组 admin 凭据，默认键名取 FW_WEB_PASSWORD
DEFAULT_CREDENTIAL_ENV = "FW_SSH_PASSWORD"  # 2026-10-23: cli 族统一 root Linux shell（admin 会落 TGFW CLI）
# Web 会话（admin）凭据键：_default_credential_env 的非 root 回退必须用它，
# 不能复用 DEFAULT_CREDENTIAL_ENV（后者已被 cli 族改成 root 的 SSH 口令）。
WEB_CREDENTIAL_ENV = "FW_WEB_PASSWORD"
# vppctl 相关操作需要 root 权限，root 凭据默认键名取 FW_SSH_PASSWORD（与 web 登录 admin 凭据不同）
MAC_AGE_CREDENTIAL_ENV = "FW_SSH_PASSWORD"


def _resolve_credential_env(credential_env: str | None, *, default: str = DEFAULT_CREDENTIAL_ENV) -> str:
    """Return the effective credential env var name; ``default`` names the fallback key."""
    return credential_env or default


def _default_credential_env(username: str | None) -> str:
    """Derive the default credential key from the effective login identity.

    # 上游台账 §3.3 建议 1：兑现 ``--credential-env`` 的 help 承诺
    # （"defaults to the operation's credential key: FW_WEB_PASSWORD for admin ops,
    # FW_SSH_PASSWORD for root vppctl ops"）。此前实现是「--execute 时必需」，与文案
    # 不符：默认登录身份每变一次，调用方就要全量刷用例（现场 P2-30 把进程类 op 的
    # 默认身份由 admin 改为 root 后，用例侧 credential_env 全部要跟着改）。
    # root（Linux shell / vppctl）-> FW_SSH_PASSWORD；其余（Web 会话 admin，含未声明
    # ``--username`` 的 op）-> FW_WEB_PASSWORD。显式 ``--credential-env`` 始终优先。
    """
    return MAC_AGE_CREDENTIAL_ENV if (username or "").strip() == "root" else WEB_CREDENTIAL_ENV


def _add_transport_args(parser: argparse.ArgumentParser) -> None:
    """Register the shared --transport / --host / --port / --credential-env args."""
    parser.add_argument(
        "--transport",
        choices=SUPPORTED_TRANSPORTS,
        default=DEFAULT_TRANSPORT,
        help="Network transport used by the runner. Defaults to ssh.",
    )
    parser.add_argument(
        "--host",
        help="Target host; defaults to the host parsed from --base-url. Useful when the SSH/Telnet target differs from the management host.",
    )
    parser.add_argument(
        "--port",
        type=int,
        help="TCP port; defaults to 22 for ssh and 23 for telnet.",
    )
    parser.add_argument(
        "--credential-env",
        help="Name of the environment variable holding the password/credential. Loaded from .env; defaults to the operation's credential key (FW_WEB_PASSWORD for admin ops, FW_SSH_PASSWORD for root vppctl ops).",
    )


def build_subtree() -> tuple[CommandSpec, ...]:
    return (
        CommandSpec(
            name="verify-charon-retransmit",
            help="Parse IKE retransmission intervals from /trace/log/charon.log over SSH.",
            description=(
                "Requires debugconf enabled (system config-debug). Reads the tail of "
                "/trace/log/charon.log, filters <policy|sid> lines, and returns retransmit "
                "counts, per-interval milliseconds, giving-up and retry rounds."
            ),
            handler=_run_verify_charon_retransmit,
            add_args=_add_verify_charon_retransmit_args,
        ),
        CommandSpec(
            name="verify-system-version",
            help="Verify NGFW system version over SSH/Telnet (cat /appdata/etc/version).",
            description="Read /appdata/etc/version over SSH or Telnet and optionally assert a version string.",
            handler=_run_verify_system_version,
            add_args=_add_verify_system_version_args,
        ),
        CommandSpec(
            name="check-bvi-interface-config",
            help="Query BVI interface config from etcd over SSH/Telnet (etcdctl get .../bvi<id>).",
            description="Read the BVI interface configuration from etcd over SSH or Telnet.",
            handler=_run_check_bvi_interface_config,
            add_args=_add_check_bvi_interface_config_args,
        ),
        CommandSpec(
            name="check-bridge-domain",
            help="Query VPP bridge-domain table over SSH/Telnet (vppctl show bridge-domain).",
            description="Read the VPP bridge-domain table over SSH or Telnet.",
            handler=_run_check_bridge_domain,
            add_args=_add_check_bridge_domain_args,
        ),
        CommandSpec(
            name="verify-process-state",
            help="Check vpp/dnsmasq/agent/charon process state over SSH (pgrep).",
            description="pgrep the process command line; a numeric pid means the process is running.",
            handler=_run_verify_process_state,
            add_args=_add_process_args,
        ),
        CommandSpec(
            name="verify-process-restart",
            help="Detect snort/vpp process restarts over SSH.",
            description=(
                "Record process PIDs before/after an observation window, list /trace/coredump "
                "core files and check /trace/log/snort_die.log for snort."
            ),
            handler=_run_verify_process_restart,
            add_args=_add_process_restart_args,
        ),
        CommandSpec(
            name="verify-system-resource",
            help="Check memory/CPU/disk usage over SSH.",
            description="Read free/loadavg/top/df over SSH and optionally take a second sample for deltas.",
            handler=_run_verify_system_resource,
            add_args=_add_system_resource_args,
        ),
        CommandSpec(
            name="verify-capture-storage",
            help="Check userdata capture storage over SSH.",
            description="Read /userdata usage, disk space and mount form (with disk / no disk / exdisk).",
            handler=_run_verify_capture_storage,
            add_args=_add_capture_storage_args,
        ),
        CommandSpec(
            name="capture-system-log",
            help="Read system logs and check ACL policy-load keywords.",
            description=(
                "Tail /var/log/messages, /var/log/syslog or journalctl and check the IPv4/IPv6 "
                "control-policy load keywords. IPS config/rule changes take effect immediately; "
                "old sessions are not refreshed and new sessions use the new configuration."
            ),
            handler=_run_capture_system_log,
            add_args=_add_capture_system_log_args,
        ),
        CommandSpec(
            name="kill-process",
            help="Kill vpp/dnsmasq/agent/charon by pid over SSH.",
            description="kill -9 <pid>; the device supervisor restarts the process automatically.",
            handler=_run_kill_process,
            add_args=_add_kill_args,
        ),
        CommandSpec(
            name="install-ca-files",
            help="Place CA cert/key files into demoCA/CAcert and demoCA/localCA over SSH.",
            description=(
                "Test-side workaround for certificate-auth cases: uploads a CA certificate (and optional key) "
                "to /appdata/etc/cert/demoCA/{CAcert,localCA} so the agent/charon can read it by name. "
                "--remove deletes the same paths. Retire once the product fixes CA import."
            ),
            handler=_run_install_ca_files,
            add_args=_add_install_ca_files_args,
        ),
        CommandSpec(
            name="verify-ip-route",
            help="Read kernel route table (ip route show <prefix>) over SSH.",
            description=(
                "Exposes route_output/via/dev/proto/metric/route_present_int for asserting "
                "OSPF vs IPsec RRI route coexistence (VPP FIB only shows the dataplane winner)."
            ),
            handler=_run_verify_ip_route,
            add_args=_add_verify_ip_route_args,
        ),
        CommandSpec(
            name="vpp-trace",
            help="Capture VPP packet trace (node path + L2/L3 decode) over SSH.",
            description=(
                "clear trace -> trace add <node> <count> [l3_ip <ip>] -> wait -> show trace. "
                "Exposes inner_df_present/outer_df_present/esp_present/matched for MTU DF assertions; "
                "the device's physical ports are owned by VPP DPDK so Linux tcpdump cannot see packets."
            ),
            handler=_run_vpp_trace,
            add_args=_add_vpp_trace_args,
        ),
        CommandSpec(
            name="verify-vpp-route",
            help="Read VPP FIB/route entries over SSH (vppctl show ip fib).",
            description=(
                "Optionally filter by CIDR prefix and assert a substring; exposes "
                "route_present and blackhole (dpo-drop) flags."
            ),
            handler=_run_verify_vpp_route,
            add_args=_add_vpp_route_args,
        ),
        CommandSpec(
            name="verify-vpp-adj-mtu",
            help="Read VPP FIB adjacency MTU over SSH (vppctl show ip fib <prefix> detail).",
            description=(
                "Exposes adj_mtu_list/adj_mtu_int/adj_mtu_min/adj_mtu_max for PMTUD "
                "assertions; the only observable PMTU state on this device."
            ),
            handler=_run_verify_vpp_adj_mtu,
            add_args=_add_vpp_adj_mtu_args,
        ),
        CommandSpec(
            name="verify-ipsec-sa-detail",
            help="Read strongSwan SA details (SPI/protocol/bytes) over SSH.",
            description=(
                "Run /opt/dbappsecurity/bin/swanctl --list-sas or --stats and capture the "
                "text output; optional --ike/--child filters and --keyword assertions."
            ),
            handler=_run_verify_ipsec_sa_detail,
            add_args=_add_ipsec_sa_detail_args,
        ),
        CommandSpec(
            name="terminate-sa",
            help="Terminate one IKE SA or Child SA via swanctl over SSH.",
            description=(
                "Run /opt/dbappsecurity/bin/swanctl --terminate --ike <name> or "
                "--child <name>; IKE SA is named after the policy and Child SA as "
                "<policy>-<n>. 2026-11-23 实测可用，用于手动删 SA 类用例。"
            ),
            handler=_run_terminate_ipsec_sa,
            add_args=_add_terminate_sa_args,
        ),
        CommandSpec(
            name="concurrent-policy-write",
            help="Fire two concurrent IPsec policy writes and classify the final state.",
            description=(
                "Baseline-write a policy, then issue two PUTs (A/B) simultaneously and "
                "read back. Returns success/rejected counts and whether the final config "
                "matches A, B, or is mixed (partial write). Used by CFG-LIFE-018."
            ),
            handler=_run_concurrent_policy_write,
            add_args=_add_concurrent_policy_write_args,
        ),
        CommandSpec(
            name="verify-etcd-key",
            help="Read one /vnf-agent/... etcd key over SSH (etcdctl get).",
            description=(
                "Query a single vnf-agent etcd key with the device's client certificates; "
                "optional --expect-substring assertion."
            ),
            handler=_run_verify_etcd_key,
            add_args=_add_etcd_key_args,
        ),
        CommandSpec(
            name="config-dns-diag",
            help="Run DNS resolution diagnostics over SSH (ping/traceroute).",
            description="ping or traceroute a domain from the firewall to verify local DNS resolution.",
            handler=_run_config_dns_diag,
            add_args=_add_dns_diag_args,
        ),
        CommandSpec(
            name="verify-l2fib",
            help="Query the L2FIB table via the tgfw-cli interactive shell over SSH/Telnet (show l2fib all).",
            description="Connect to the device, enter the tgfw-cli interactive shell, run 'show l2fib all', and parse the L2FIB table.",
            handler=_run_verify_l2fib,
            add_args=_add_verify_l2fib_args,
        ),
        CommandSpec(
            name="verify-fib-route",
            help="Query VPP FIB for a prefix over SSH (vppctl show ip fib <prefix>).",
            description="Read the VPP forwarding table for one prefix and report whether the route is installed.",
            handler=_run_verify_fib_route,
            add_args=_add_verify_route_query_args,
        ),
        CommandSpec(
            name="verify-interface-rate",
            help="Query per-egress live rate from the VPP LB policy table over SSH (vppctl show lb-policy all).",
            description=(
                "Read the link load-balance policy table and report each egress interface's live "
                "rate (bit/s) plus its share of the policy total. The rate is a real-time smoothed "
                "value that drops to 0 once traffic stops, so it must be sampled while the stream "
                "is running."
            ),
            handler=_run_verify_interface_statistics,
            add_args=_add_verify_interface_statistics_args,
        ),
        CommandSpec(
            name="verify-bond-member",
            help="Query bond members and their LACP state over SSH (vppctl show bond / show lacp).",
            description=(
                "Read the bond member list with each member's link state and LACP negotiation "
                "state, so member presence and bundle state can be asserted directly."
            ),
            handler=_run_verify_bond_member,
            add_args=_add_bond_args,
        ),
        CommandSpec(
            name="verify-bond-distribution",
            help="Query per-member bond counters over SSH (vppctl show interface) and compute each member's share.",
            description=(
                "Read every bond member's rx/tx packet and byte counters and report its share of "
                "the bond traffic, so load-balance distribution can be judged instead of relying "
                "on total packet loss alone."
            ),
            handler=_run_verify_bond_distribution,
            add_args=_add_bond_args,
        ),
        CommandSpec(
            name="set-mac-age",
            help="Set VPP bridge-domain MAC ageing time over SSH/Telnet (vppctl set bridge-domain mac-age).",
            description="Run 'vppctl set bridge-domain mac-age <id> <mins>' as root and re-read the domain to confirm the Age(min) took effect.",
            handler=_run_set_mac_age,
            add_args=_add_set_mac_age_args,
        ),
        CommandSpec(
            name="verify-mac-age",
            help="Query VPP bridge-domain MAC ageing time over SSH/Telnet (vppctl show bridge-domain <id>).",
            description="Run 'vppctl show bridge-domain <id>' as root and parse the Age(min) column.",
            handler=_run_verify_mac_age,
            add_args=_add_verify_mac_age_args,
        ),
        CommandSpec(
            name="set-policy-match-mode",
            help="Set IPv4 policy match mode (AND/OR) over SSH (bash-cli set policy-match-mode).",
            description=(
                "Run the device bash-cli command 'set policy-match-mode <and|or>' as root, "
                "then read back match_mode from etcd to confirm the switch."
            ),
            handler=_run_set_policy_match_mode,
            add_args=_add_set_policy_match_mode_args,
        ),
        CommandSpec(
            name="verify-policy-match-mode",
            help="Query IPv4 policy match mode from etcd over SSH.",
            description=(
                "Read /vnf-agent/vpp1/config/ip46policy/v1/policy-global-conf and report "
                "match_mode (0=AND, 1=OR)."
            ),
            handler=_run_verify_policy_match_mode,
            add_args=_add_verify_policy_match_mode_args,
        ),
        CommandSpec(
            name="clear-policy-any",
            help="Clear redundant any fields from IPv4 policies over SSH (clear policy-any ip4 <all|id>).",
            description=(
                "Run the device bash-cli command 'clear policy-any ip4 <all|id>' as root; "
                "return exit code and output (failure paths are part of the behavior under test)."
            ),
            handler=_run_clear_policy_any,
            add_args=_add_clear_policy_any_args,
        ),
        CommandSpec(
            name="verify-neighbor-probe",
            help="Query VPP IP neighbor table to verify ARP phase/aging probes over SSH/Telnet.",
            description="Read the VPP IP neighbor table (vppctl show ip neighbor) and optionally assert an IP/interface/phase.",
            handler=_run_verify_neighbor_probe,
            add_args=_add_verify_neighbor_probe_args,
        ),
        CommandSpec(
            name="verify-abf-policy",
            help="Verify a policy route is in effect via the VPP ABF table (vppctl show abf policy).",
            description=(
                "Read the VPP ABF policy table as root and assert the policy-id derived from the policy "
                "route id is present; ipv4 uses the id directly, ipv6 uses 10000 + id."
            ),
            handler=_run_verify_abf_policy,
            add_args=_add_verify_abf_policy_args,
        ),
        CommandSpec(
            name="verify-dns-resolution",
            help="Resolve a domain from the firewall with its python3 DNS client and verify the answer over SSH.",
            description="Send a UDP DNS query through the device python3 standard library and compare the answer against expected IPs, a required rcode, or the documented failure/NODATA semantics.",
            handler=_run_verify_dns_resolution,
            add_args=_add_dns_resolution_args,
        ),
        CommandSpec(
            name="verify-ngfw-health",
            help="Verify vpp/agent processes over SSH plus the web plane probe.",
            description="pgrep vpp and agent over SSH and probe GET /api/v1/intf, reporting per-component results.",
            handler=_run_verify_ngfw_health,
            add_args=_add_verify_ngfw_health_args,
        ),
        CommandSpec(
            name="verify-iplink-etcd",
            help="Query iplink backend etcd config over SSH/Telnet (etcdctl get .../iplink/<name>).",
            description="Read an iplink entry's backend etcd config over SSH or Telnet.",
            handler=_run_verify_iplink_etcd,
            add_args=_add_verify_iplink_etcd_args,
        ),
        CommandSpec(
            name="check-subinterface-config",
            help="Query subinterface config from etcd over SSH/Telnet (etcdctl get .../interfaces/<name>).",
            description="Read a subinterface/interface entry's backend etcd config over SSH or Telnet.",
            handler=_run_check_subinterface_config,
            add_args=_add_check_subinterface_config_args,
        ),
        CommandSpec(
            name="verify-subinterface-vpp",
            help="Verify a subinterface in the VPP interface table over SSH/Telnet (vppctl show interface <name>).",
            description="Read the VPP interface entry for a subinterface over SSH or Telnet.",
            handler=_run_verify_subinterface_vpp,
            add_args=_add_verify_subinterface_vpp_args,
        ),
        CommandSpec(
            name="config-tcp-mss",
            help="Configure TCP MSS clamping via the tgfw-cli interactive shell (set tcp-mss <100-1460>|disable).",
            description="Enter the tgfw-cli (admin lands directly at DAS-TGFW>) and run 'set tcp-mss <value|disable>'.",
            handler=_run_config_tcp_mss,
            add_args=_add_config_tcp_mss_args,
        ),
        CommandSpec(
            name="verify-tcp-mss",
            help="Verify TCP MSS clamp state via root vppctl (show tcp mss -> mss disabled/enabled).",
            description="Read the VPP TCP MSS clamp state as root and optionally assert enabled/disabled.",
            handler=_run_verify_tcp_mss,
            add_args=_add_verify_tcp_mss_args,
        ),
        CommandSpec(
            name="config-frr-daemon",
            help="Enable/disable an frr daemon via /appdata/etc/frr/daemons + frrinit restart (destructive).",
            description="Flip the daemon flag in the daemons file, restart frr, and assert show daemons membership.",
            handler=_run_config_frr_daemon,
            add_args=_add_config_frr_daemon_args,
        ),
        CommandSpec(
            name="config-frr-command",
            help="Run vtysh one-shot commands (config/query channel; running config only, no write memory).",
            description="Execute semicolon-separated vtysh -c commands as root; fail on frr error markers.",
            handler=_run_config_frr_command,
            add_args=_add_config_frr_command_args,
        ),
        CommandSpec(
            name="verify-frr-route",
            help="Verify a zebra route via vtysh (show ip route <network>; present/absent).",
            description="Query the zebra routing table for a prefix and assert presence/absence.",
            handler=_run_verify_frr_route,
            add_args=_add_verify_frr_route_args,
        ),
        CommandSpec(
            name="verify-linkgroup-etcd",
            help="Query iplink-group backend etcd config over SSH/Telnet (etcdctl get .../linkgroup/<name>).",
            description="Read an iplink-group entry's backend etcd config over SSH or Telnet.",
            handler=_run_verify_iplink_group_etcd,
            add_args=_add_verify_iplink_group_etcd_args,
        ),
        CommandSpec(
            name="verify-iplink-status-etcd",
            help="Verify iplink status key (up/down) in etcd over SSH (etcdctl get .../status/iplink/<name>/<state>).",
            description="Verify an iplink entry's reachability status key in etcd over SSH or Telnet.",
            handler=_run_verify_iplink_status_etcd,
            add_args=_add_verify_iplink_status_etcd_args,
        ),
        CommandSpec(
            name="verify-linkgroup-status-etcd",
            help="Verify iplink-group status key (up/down) in etcd over SSH (etcdctl get .../status/iplink/<name>/<state>).",
            description="Verify an iplink-group entry's reachability status key in etcd over SSH or Telnet.",
            handler=_run_verify_iplink_group_status_etcd,
            add_args=_add_verify_iplink_group_status_etcd_args,
        ),
        CommandSpec(
            name="verify-nat-snat-etcd",
            help="Query SNAT44 rule backend etcd config over SSH/Telnet (etcdctl get .../snat44/<id>).",
            description="Read a SNAT44 rule's backend etcd config and optionally assert a substring.",
            handler=_run_verify_nat_snat_etcd,
            add_args=_add_verify_nat_snat_etcd_args,
        ),
        CommandSpec(
            name="verify-nat-snat-vpp",
            help="Query SNAT44 VPP tables over SSH/Telnet (vppctl show nat44 ...).",
            description="Read a SNAT44-related VPP table (acl rule/static mappings/interfaces/addresses/sessions) and optionally assert a substring.",
            handler=_run_verify_nat_snat_vpp,
            add_args=_add_verify_nat_snat_vpp_args,
        ),
        CommandSpec(
            name="verify-nat-dnat-etcd",
            help="Query DNAT44 rule backend etcd config over SSH/Telnet (etcdctl get .../iterate/dnat/<id>).",
            description="Read a DNAT44 rule's backend etcd config and optionally assert a substring.",
            handler=_run_verify_nat_dnat_etcd,
            add_args=_add_verify_nat_snat_etcd_args,
        ),
        CommandSpec(
            name="verify-nat-static-etcd",
            help="Query STATIC NAT rule backend etcd config over SSH/Telnet (etcdctl get .../staticnat44/<id>).",
            description="Read a static NAT rule's backend etcd config and optionally assert a substring.",
            handler=_run_verify_nat_static_etcd,
            add_args=_add_verify_nat_snat_etcd_args,
        ),
        CommandSpec(
            name="verify-nat-dnat44-etcd",
            help="Query server-load backend etcd config over SSH/Telnet (etcdctl get .../dnat44/<id>).",
            description="Read a server-load rule's backend etcd config and optionally assert a substring.",
            handler=_run_verify_nat_dnat44_etcd,
            add_args=_add_verify_nat_snat_etcd_args,
        ),
        CommandSpec(
            name="verify-ippool-etcd",
            help="Query NAT address-pool backend etcd config over SSH/Telnet (etcdctl get .../v1/ippool/<name>).",
            description="Read a NAT address pool's backend etcd config and optionally assert a substring.",
            handler=_run_verify_ippool_etcd,
            add_args=_add_verify_ippool_args,
        ),
        CommandSpec(
            name="verify-ippool-vpp",
            help="Query a NAT address pool over SSH/Telnet (vppctl show ippool name <name>).",
            description="Read a NAT address pool's VPP entry and optionally assert a substring.",
            handler=_run_verify_ippool_vpp,
            add_args=_add_verify_ippool_args,
        ),
        CommandSpec(
            name="verify-policy-analysis-etcd",
            help="Query the automatic policy-analysis config over SSH/Telnet (etcdctl get .../policyanalysis/v1/autopolicyanalysis).",
            description="Read the policy-analysis autoconfig etcd value and optionally assert a substring.",
            handler=_run_verify_policy_analysis_etcd,
            add_args=_add_verify_policy_analysis_args,
        ),
        CommandSpec(
            name="verify-isp-route-fib",
            help="Query the ISP address-library backend etcd keys and value over SSH (etcdctl get .../v1/ippool/...).",
            description=(
                "List the etcd ippool keys (config and refcnt) and optionally read one ISP address "
                "library value."
            ),
            handler=_run_verify_isp_route_fib,
            add_args=_add_verify_isp_route_fib_args,
        ),
        CommandSpec(
            name="verify-isp-route-etcd",
            help="Query ISP route backend etcd keys and values over SSH (etcdctl get .../v2/isproute/...).",
            description=(
                "List the etcd v2/isproute keys and optionally read one ISP route's values "
                "(plain, IPV4_ISP and IPV6_ISP key forms)."
            ),
            handler=_run_verify_isp_route_etcd,
            add_args=_add_verify_isp_route_etcd_args,
        ),
        CommandSpec(
            name="verify-isp-route-vpp",
            help="Query the VPP FIB for a prefix over SSH (vppctl show ip fib <prefix>).",
            description="Read the VPP FIB entry for an IP or CIDR prefix and optionally assert a substring.",
            handler=_run_verify_isp_route_vpp,
            add_args=_add_verify_isp_route_vpp_args,
        ),
        CommandSpec(
            name="verify-isp-route-frr",
            help="Query the effective FRR FIB over SSH (vtysh -c 'show ip fib').",
            description="Read the FRR forwarding table and optionally assert a route substring.",
            handler=_run_verify_isp_route_frr,
            add_args=_add_verify_isp_route_shell_args,
        ),
        CommandSpec(
            name="verify-isp-route-stats",
            help="Query the kernel routing table over SSH (ip r).",
            description="Read the kernel routes and optionally assert a route substring.",
            handler=_run_verify_isp_route_stats,
            add_args=_add_verify_isp_route_shell_args,
        ),
        CommandSpec(
            name="verify-ipmac-etcd",
            help="Query the IP-MAC binding backend etcd table over SSH/Telnet (etcdctl get .../v1/ipmacbilist).",
            description="Read the IP-MAC binding backend etcd table and optionally assert a substring.",
            handler=_run_verify_ipmac_etcd,
            add_args=_add_verify_ipmac_args,
        ),
        CommandSpec(
            name="capture-vpp-drop",
            help="Capture VPP drop counters over SSH/Telnet and assert the delta (vppctl show node counters).",
            description=(
                "Sample a VPP counter twice, match the reason substring, assert the increase. "
                "IP-MAC strict binding denies surface as 'input ACL session deny drops'."
            ),
            handler=_run_capture_vpp_drop,
            add_args=_add_capture_vpp_drop_args,
        ),
        CommandSpec(
            name="verify-ipmac-vpp",
            help="Query IP-MAC bindings via VPP over SSH/Telnet (vppctl show acl-plugin macip acl).",
            description="Read the IP-MAC binding VPP ACL table and optionally assert a substring.",
            handler=_run_verify_ipmac_vpp,
            add_args=_add_verify_ipmac_args,
        ),
        CommandSpec(
            name="trace-clear",
            help="Clear VPP trace buffer over SSH/Telnet (vppctl clear trace).",
            description="Clear the VPP trace buffer before starting a new trace session.",
            handler=_run_trace_clear,
            add_args=_add_trace_basic_args,
        ),
        CommandSpec(
            name="trace-add",
            help="Start VPP packet tracing over SSH/Telnet (vppctl trace add <node> <count> [filters]).",
            description="Add a VPP trace on a node (e.g. dpdk-input) with optional filters.",
            handler=_run_trace_add,
            add_args=_add_trace_add_args,
        ),
        CommandSpec(
            name="trace-show",
            help="Show VPP trace output over SSH/Telnet (vppctl show trace).",
            description="Read the VPP trace output to inspect the packet path through nodes.",
            handler=_run_trace_show,
            add_args=_add_trace_basic_args,
        ),
    )


def _add_verify_system_version_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--expected-version",
        help="Optional version string to assert against the device version file output.",
    )


def _run_verify_system_version(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_system_version_dry_run,
        execute_verify_system_version,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        expected_version = getattr(args, "expected_version", None)
        if not ctx.get("execute"):
            result = build_verify_system_version_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                expected_version=expected_version,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = _resolve_credential_env(getattr(args, "credential_env", None))
            result = execute_verify_system_version(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                credential_env=credential_env,
                expected_version=expected_version,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_check_bvi_interface_config_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--bvi-id",
        required=True,
        help="BVI interface identifier substituted into the etcd key path.",
    )


def _run_check_bvi_interface_config(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_check_bvi_interface_config_dry_run,
        execute_check_bvi_interface_config,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        bvi_id = getattr(args, "bvi_id")
        if not ctx.get("execute"):
            result = build_check_bvi_interface_config_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                bvi_id=bvi_id,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = _resolve_credential_env(getattr(args, "credential_env", None))
            result = execute_check_bvi_interface_config(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                credential_env=credential_env,
                bvi_id=bvi_id,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_check_bridge_domain_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--bridge-domain-id",
        type=int,
        default=None,
        help=(
            "Optional VPP bridge-domain ID (1-4094). When set, only that bridge "
            "domain is queried (vppctl show bridge-domain <id>) and the output must "
            "carry the BD-ID header. Omit to dump the whole bridge-domain table."
        ),
    )


def _add_process_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (process ops run in the Linux shell, "
             "not the FW CLI interactive shell).",
    )
    parser.add_argument(
        "--process",
        choices=("vpp", "dnsmasq", "agent", "charon"),
        required=True,
        help="Process to inspect: vpp, dnsmasq, agent, or charon.",
    )


def _add_kill_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (process ops run in the Linux shell, "
             "not the FW CLI interactive shell).",
    )
    parser.add_argument(
        "--process",
        choices=("vpp", "dnsmasq", "agent", "charon"),
        required=True,
        help="Process being killed (vpp, dnsmasq, agent, or charon) for context.",
    )
    parser.add_argument(
        "--pid",
        required=True,
        help="Process id to kill; obtain it via verify-process-state, or pass 'auto' to "
             "resolve the first pid by --process name (pgrep) at runtime.",
    )


def _add_install_ca_files_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument("--username", default="root", help="SSH/Telnet username; defaults to root.")
    parser.add_argument("--cert-file", help="Local CA certificate file (.crt/.pem) to install.")
    parser.add_argument("--key-file", default="", help="Optional local CA private key file.")
    parser.add_argument("--name", help="Target file name in demoCA (defaults to cert-file basename).")
    parser.add_argument("--remove", action="store_true", default=False, help="Remove the named files instead of installing.")


def _run_install_ca_files(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import execute_install_ca_files

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        if transport != "ssh":
            raise RunnerError("RUNNER_VALIDATION_FAILED", "install-ca-files only supports ssh transport.", {})
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=getattr(args, "host", None),
            port=getattr(args, "port", None),
            username=getattr(args, "username", "root"),
            cert_file=getattr(args, "cert_file", "") or "",
            key_file=getattr(args, "key_file", "") or "",
            name=getattr(args, "name", "") or "",
            remove=bool(getattr(args, "remove", False)),
            timeout=float(ctx.get("timeout", 30.0)),
        )
        if not ctx.get("execute"):
            result = {
                "op_id": "fw_install_ca_files",
                "status": "dry_run",
                "execute_required": True,
                "cert_file": common["cert_file"],
                "key_file": common["key_file"],
                "name": common["name"] or (common["cert_file"].rsplit("/", 1)[-1] if common["cert_file"] else ""),
                "remove": common["remove"],
                "session_file": str(session_file),
            }
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(
                getattr(args, "username", None)
            )
            result = execute_install_ca_files(credential_env=credential_env, **common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_verify_ip_route_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--prefix",
        required=True,
        help="Route prefix in CIDR form (e.g. 192.168.2.0/24).",
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the route output (e.g. 'proto ospf').",
    )


def _run_verify_ip_route(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import build_verify_ip_route_dry_run, execute_verify_ip_route

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        prefix = getattr(args, "prefix")
        expect_substring = getattr(args, "expect_substring", "") or ""
        if not ctx.get("execute"):
            result = build_verify_ip_route_dry_run(
                base_url=ctx["base_url"], session_file=session_file, transport=transport,
                host=host, port=port, username=username, prefix=prefix,
                expect_substring=expect_substring, timeout=float(ctx.get("timeout", 30.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(
                getattr(args, "username", None)
            )
            result = execute_verify_ip_route(
                base_url=ctx["base_url"], session_file=session_file, transport=transport,
                host=host, port=port, username=username, credential_env=credential_env,
                prefix=prefix, expect_substring=expect_substring,
                timeout=float(ctx.get("timeout", 30.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_vpp_trace_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (vppctl runs in the Linux shell).",
    )
    parser.add_argument(
        "--node",
        default="dpdk-input",
        choices=("dpdk-input", "af-packet-input"),
        help="VPP input node to trace (default dpdk-input).",
    )
    parser.add_argument("--count", type=int, default=200, help="Trace buffer packet count (default 200).")
    parser.add_argument("--filter-ip", help="Only trace packets whose src or dst equals this IP (l3_ip filter).")
    parser.add_argument("--network", help="Only trace packets matching this CIDR (l3_ip filter).")
    parser.add_argument("--wait-seconds", type=int, default=3, help="Seconds to let traffic accumulate before show trace (default 3).")
    parser.add_argument("--max-packets", type=int, default=20, help="show trace max N (default 20).")
    parser.add_argument("--expect-substring", help="Substring that must appear in the trace output.")
    parser.add_argument("--expect-absent-substring", help="Substring that must NOT appear in the trace output.")


def _add_vpp_route_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (vppctl runs in the Linux shell).",
    )
    parser.add_argument("--prefix", help="Optional CIDR prefix, e.g. 198.18.1.1/32.")
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the output (e.g. dpo-drop); mismatch raises STATE_MISMATCH.",
    )


def _add_vpp_adj_mtu_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (vppctl runs in the Linux shell).",
    )
    parser.add_argument(
        "--prefix",
        help="Optional IPv4 CIDR prefix, e.g. 198.18.1.1/32 (defaults to full FIB detail).",
    )


def _add_ipsec_sa_detail_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (swanctl runs in the Linux shell).",
    )
    parser.add_argument(
        "--mode",
        choices=("list-sas", "stats"),
        default="list-sas",
        help="swanctl mode: list-sas (default) or stats.",
    )
    parser.add_argument("--ike", help="Filter by IKE SA name (list-sas only).")
    parser.add_argument("--child", help="Filter by Child SA name (list-sas only).")
    parser.add_argument(
        "--keyword",
        action="append",
        default=[],
        help="Expected substring in the swanctl output (repeatable); any missing keyword fails the op.",
    )


def _add_terminate_sa_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (swanctl runs in the Linux shell).",
    )
    parser.add_argument("--ike", help="IKE SA name to terminate (policy name).")
    parser.add_argument("--child", help="Child SA name to terminate (e.g. <policy>-0).")


def _add_concurrent_policy_write_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--id", required=True, help="Target IPsec policy id/name.")
    parser.add_argument("--val-a-json", help="JSON string of write A's val object.")
    parser.add_argument("--val-a-file", help="Path to a JSON file holding write A's val object.")
    parser.add_argument("--val-b-json", help="JSON string of write B's val object.")
    parser.add_argument("--val-b-file", help="Path to a JSON file holding write B's val object.")


def _load_json_source(json_text: str | None, file_path: str | None, label: str) -> dict:
    import json as _json

    if json_text:
        try:
            data = _json.loads(json_text)
        except _json.JSONDecodeError as exc:
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED", f"{label} JSON is invalid.", {"error": str(exc)}
            ) from exc
    elif file_path:
        try:
            data = _json.loads(open(file_path, "r", encoding="utf-8").read())
        except Exception as exc:  # noqa: BLE001
            raise RunnerError(
                "RUNNER_VALIDATION_FAILED", f"{label} file could not be read.", {"file": file_path, "error": str(exc)}
            ) from exc
    else:
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED", f"{label} payload is required.", {"field": label}
        )
    if not isinstance(data, dict):
        raise RunnerError(
            "RUNNER_VALIDATION_FAILED", f"{label} must be a JSON object.", {"field": label}
        )
    return data


def _add_etcd_key_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (etcdctl runs in the Linux shell).",
    )
    parser.add_argument(
        "--key",
        required=True,
        help="etcd key, must start with /vnf-agent/ (e.g. /vnf-agent/vpp1/config/vpp/v1/ipsec/<name>).",
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the etcd value; mismatch raises STATE_MISMATCH.",
    )


def _add_process_restart_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (process ops run in the Linux shell).",
    )
    parser.add_argument(
        "--process-type",
        required=True,
        help="Process type from the mapping table: snort (single process) or vpp (multiple processes).",
    )
    parser.add_argument(
        "--pid-before",
        action="append",
        type=int,
        default=None,
        help="Previously recorded PID. Repeat for multi-process types; when omitted, PIDs are captured at op start.",
    )
    parser.add_argument(
        "--wait-seconds",
        type=int,
        default=0,
        help="Observation window between the before/after PID checks (0-300 seconds).",
    )


def _add_system_resource_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (resource metrics run in the Linux shell).",
    )
    parser.add_argument(
        "--sample-interval-seconds",
        type=int,
        default=0,
        help="Optional second-sample interval for memory/disk deltas (0-60 seconds; 0 takes one sample).",
    )


def _add_capture_storage_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (storage checks run in the Linux shell).",
    )


def _add_capture_system_log_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (system log reads run in the Linux shell).",
    )
    parser.add_argument("--lines", type=int, default=200, help="Number of trailing log lines to read (1-5000).")
    parser.add_argument(
        "--log-path",
        help="Optional log path under /var/log/ or /trace/log/; defaults to messages, syslog or journalctl fallback.",
    )
    parser.add_argument(
        "--keyword",
        action="append",
        default=[],
        help="Expected keyword to match. Repeat for multiple keywords; defaults to the IPv4/IPv6 policy-load keywords.",
    )


def _add_dns_diag_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--domain",
        required=True,
        help="Domain name or IP resolved/reached by the firewall, e.g. www.baidu.com or 198.18.1.1.",
    )
    parser.add_argument(
        "--mode",
        choices=("ping", "traceroute"),
        required=True,
        help="Diagnostic command: ping -c 3 <domain> or traceroute <domain>.",
    )


def _add_dns_resolution_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (the DNS query runs in the Linux shell, not the FW CLI interactive shell).",
    )
    parser.add_argument(
        "--domain",
        required=True,
        help="Domain name resolved by the firewall, e.g. example.com.",
    )
    parser.add_argument(
        "--server",
        help="DNS server queried by the on-device UDP client; omit to use the first nameserver in /etc/resolv.conf.",
    )
    parser.add_argument(
        "--qtype",
        default="A",
        help="Query type: A, AAAA, CNAME, MX, TXT, NS, or PTR. Defaults to A.",
    )
    parser.add_argument(
        "--expected-ip",
        dest="expected_ip",
        help="Comma-separated IPv4 addresses expected in the answer; or one of any, fail, 0.0.0.0, not-static, responsive.",
    )
    parser.add_argument(
        "--expect-rcode",
        dest="expect_rcode",
        help="Require this DNS rcode, e.g. NOERROR, NXDOMAIN, or REFUSED.",
    )
    parser.add_argument(
        "--query-timeout",
        dest="query_timeout",
        type=int,
        default=3,
        help="UDP query timeout in seconds (1-30). Defaults to 3.",
    )


def _add_verify_ngfw_health_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (process checks run in the Linux shell, not the FW CLI interactive shell).",
    )
    parser.add_argument(
        "--install-status-ref",
        dest="install_status_ref",
        required=True,
        help="Non-sensitive reference produced by the installation stage; echoed back as the idempotency key.",
    )


def _run_verify_process_state(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_process_state_dry_run,
        execute_verify_process_state,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        process = getattr(args, "process")
        username = getattr(args, "username", "root")
        if not ctx.get("execute"):
            result = build_verify_process_state_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                process=process,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(
                getattr(args, "username", None)
            )
            result = execute_verify_process_state(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                process=process,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_process_restart(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_process_restart_dry_run,
        execute_verify_process_restart,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        process_type = getattr(args, "process_type")
        pid_before = getattr(args, "pid_before", None)
        wait_seconds = getattr(args, "wait_seconds", 0)
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            username=username,
            process_type=process_type,
            pid_before=pid_before,
            wait_seconds=wait_seconds,
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_verify_process_restart_dry_run(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_process_restart(**common, credential_env=credential_env)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_system_resource(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_system_resource_dry_run,
        execute_verify_system_resource,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        sample_interval_seconds = getattr(args, "sample_interval_seconds", 0)
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            username=username,
            sample_interval_seconds=sample_interval_seconds,
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_verify_system_resource_dry_run(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_system_resource(**common, credential_env=credential_env)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_capture_storage(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_capture_storage_dry_run,
        execute_verify_capture_storage,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            username=username,
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_verify_capture_storage_dry_run(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_capture_storage(**common, credential_env=credential_env)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_capture_system_log(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_capture_system_log_dry_run,
        execute_capture_system_log,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        keywords = getattr(args, "keyword", None) or None
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            username=username,
            lines=getattr(args, "lines", 200),
            log_path=getattr(args, "log_path", None),
            keywords=keywords,
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_capture_system_log_dry_run(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_capture_system_log(**common, credential_env=credential_env)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_vpp_trace(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_vpp_trace_dry_run,
        execute_vpp_trace,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            username=username,
            node=getattr(args, "node", "dpdk-input"),
            count=int(getattr(args, "count", 200)),
            filter_ip=getattr(args, "filter_ip", "") or "",
            network=getattr(args, "network", "") or "",
            wait_seconds=int(getattr(args, "wait_seconds", 3)),
            max_packets=int(getattr(args, "max_packets", 20)),
            expect_substring=getattr(args, "expect_substring", "") or "",
            expect_absent_substring=getattr(args, "expect_absent_substring", "") or "",
            timeout=float(ctx.get("timeout", 30.0)),
        )
        if not ctx.get("execute"):
            result = build_vpp_trace_dry_run(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(
                getattr(args, "username", None)
            )
            result = execute_vpp_trace(credential_env=credential_env, **common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_kill_process(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_kill_process_dry_run,
        execute_kill_process,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        process = getattr(args, "process")
        pid = getattr(args, "pid")
        username = getattr(args, "username", "root")
        if not ctx.get("execute"):
            result = build_kill_process_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                process=process,
                pid=pid,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(
                getattr(args, "username", None)
            )
            result = execute_kill_process(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                process=process,
                pid=pid,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_vpp_route(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_vpp_route_dry_run,
        execute_verify_vpp_route,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            prefix=getattr(args, "prefix", None),
            expect_substring=getattr(args, "expect_substring", None),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_verify_vpp_route_dry_run(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_vpp_route(**common, username=username, credential_env=credential_env)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_vpp_adj_mtu(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_vpp_adj_mtu_dry_run,
        execute_verify_vpp_adj_mtu,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=getattr(args, "transport", DEFAULT_TRANSPORT),
            host=getattr(args, "host", None),
            port=getattr(args, "port", None),
            prefix=getattr(args, "prefix", None),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_verify_vpp_adj_mtu_dry_run(**common)
        else:
            username = getattr(args, "username", "root")
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_vpp_adj_mtu(**common, username=username, credential_env=credential_env)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_ipsec_sa_detail(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_ipsec_sa_detail_dry_run,
        execute_verify_ipsec_sa_detail,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            mode=getattr(args, "mode", "list-sas"),
            ike=getattr(args, "ike", None),
            child=getattr(args, "child", None),
            keywords=getattr(args, "keyword", None) or None,
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_verify_ipsec_sa_detail_dry_run(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_ipsec_sa_detail(
                **common, username=username, credential_env=credential_env
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_concurrent_policy_write(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ipsec_concurrent import (
        build_concurrent_ipsec_policy_dry_run,
        execute_concurrent_ipsec_policy_write,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        policy_id = str(getattr(args, "id", "") or "")
        val_a = _load_json_source(getattr(args, "val_a_json", None), getattr(args, "val_a_file", None), "val_a")
        val_b = _load_json_source(getattr(args, "val_b_json", None), getattr(args, "val_b_file", None), "val_b")
        if not ctx.get("execute"):
            result = build_concurrent_ipsec_policy_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                policy_id=policy_id,
                val_a=val_a,
                val_b=val_b,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_concurrent_ipsec_policy_write(
                base_url=ctx["base_url"],
                session_file=session_file,
                auth_header=ctx.get("auth_header", "Authorization"),
                policy_id=policy_id,
                val_a=val_a,
                val_b=val_b,
                verify_tls=bool(ctx.get("verify_tls")),
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_terminate_ipsec_sa(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_terminate_ipsec_sa_dry_run,
        execute_terminate_ipsec_sa,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            ike=getattr(args, "ike", None),
            child=getattr(args, "child", None),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_terminate_ipsec_sa_dry_run(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_terminate_ipsec_sa(
                **common, username=username, credential_env=credential_env
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_etcd_key(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_etcd_key_dry_run,
        execute_verify_etcd_key,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            key=getattr(args, "key"),
            expect_substring=getattr(args, "expect_substring", None),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_verify_etcd_key_dry_run(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_etcd_key(
                **common, username=username, credential_env=credential_env
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_config_dns_diag(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_dns_diag_dry_run,
        execute_dns_diag,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        domain = getattr(args, "domain")
        mode = getattr(args, "mode")
        if not ctx.get("execute"):
            result = build_dns_diag_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                domain=domain,
                mode=mode,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(
                getattr(args, "username", None)
            )
            result = execute_dns_diag(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                credential_env=credential_env,
                domain=domain,
                mode=mode,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_verify_l2fib_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)


def _run_verify_l2fib(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_l2fib_dry_run,
        execute_verify_l2fib,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        if not ctx.get("execute"):
            result = build_verify_l2fib_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = _resolve_credential_env(getattr(args, "credential_env", None), default="FW_WEB_PASSWORD")
            result = execute_verify_l2fib(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                credential_env=credential_env,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_check_bridge_domain(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_check_bridge_domain_dry_run,
        execute_check_bridge_domain,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        bridge_domain_id = getattr(args, "bridge_domain_id", None)
        if not ctx.get("execute"):
            result = build_check_bridge_domain_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                bridge_domain_id=bridge_domain_id,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = _resolve_credential_env(getattr(args, "credential_env", None))
            result = execute_check_bridge_domain(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                credential_env=credential_env,
                bridge_domain_id=bridge_domain_id,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_verify_abf_policy_args(parser: argparse.ArgumentParser) -> None:
    """Register the ABF policy args: transport + username + policy-route-id + type."""
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (vppctl requires root privileges).",
    )
    parser.add_argument(
        "--policy-route-id",
        type=int,
        required=True,
        help="Business policy route id as returned by fw_config_policy_route.",
    )
    parser.add_argument(
        "--type",
        dest="policy_type",
        choices=("ipv4", "ipv6"),
        default="ipv4",
        help=(
            "Policy route address family. The ABF table lookup id is the route id for ipv4 "
            "and 10000 + route id for ipv6. Defaults to ipv4."
        ),
    )


def _run_verify_abf_policy(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_abf_policy_dry_run,
        execute_verify_abf_policy,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        policy_route_id = int(getattr(args, "policy_route_id"))
        policy_type = getattr(args, "policy_type", "ipv4")
        if not ctx.get("execute"):
            result = build_verify_abf_policy_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                policy_route_id=policy_route_id,
                policy_type=policy_type,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = _resolve_credential_env(
                getattr(args, "credential_env", None), default=_default_credential_env(username)
            )
            result = execute_verify_abf_policy(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                credential_env=credential_env,
                username=username,
                policy_route_id=policy_route_id,
                policy_type=policy_type,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_mac_age_args(parser: argparse.ArgumentParser) -> None:
    """Register the shared mac-age args: transport + username + bridge-domain-id."""
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (vppctl requires root privileges).",
    )
    parser.add_argument(
        "--bridge-domain-id",
        type=int,
        required=True,
        help="VPP bridge-domain ID (1-4094).",
    )


def _add_set_mac_age_args(parser: argparse.ArgumentParser) -> None:
    _add_mac_age_args(parser)
    parser.add_argument(
        "--age-minutes",
        type=int,
        required=True,
        help="MAC ageing time in minutes (0 disables ageing).",
    )


def _add_verify_mac_age_args(parser: argparse.ArgumentParser) -> None:
    _add_mac_age_args(parser)


def _run_set_mac_age(args: argparse.Namespace) -> int:
    return _run_mac_age(args, "fw_config_bridge_domain_mac_age")


def _run_verify_mac_age(args: argparse.Namespace) -> int:
    return _run_mac_age(args, "fw_verify_bridge_domain_mac_age")


def _run_mac_age(args: argparse.Namespace, op_id: str) -> int:
    from atomic_ops.runner.ssh import (
        build_config_bridge_domain_mac_age_dry_run,
        build_verify_bridge_domain_mac_age_dry_run,
        execute_config_bridge_domain_mac_age,
        execute_verify_bridge_domain_mac_age,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        bridge_domain_id = int(getattr(args, "bridge_domain_id"))
        if not ctx.get("execute"):
            if op_id == "fw_config_bridge_domain_mac_age":
                result = build_config_bridge_domain_mac_age_dry_run(
                    base_url=ctx["base_url"],
                    session_file=session_file,
                    transport=transport,
                    host=host,
                    port=port,
                    username=username,
                    bridge_domain_id=bridge_domain_id,
                    age_minutes=int(getattr(args, "age_minutes")),
                    timeout=float(ctx.get("timeout", 10.0)),
                )
            else:
                result = build_verify_bridge_domain_mac_age_dry_run(
                    base_url=ctx["base_url"],
                    session_file=session_file,
                    transport=transport,
                    host=host,
                    port=port,
                    username=username,
                    bridge_domain_id=bridge_domain_id,
                    timeout=float(ctx.get("timeout", 10.0)),
                )
        else:
            credential_env = _resolve_credential_env(
                getattr(args, "credential_env", None), default=MAC_AGE_CREDENTIAL_ENV
            )
            if op_id == "fw_config_bridge_domain_mac_age":
                result = execute_config_bridge_domain_mac_age(
                    base_url=ctx["base_url"],
                    session_file=session_file,
                    transport=transport,
                    host=host,
                    port=port,
                    username=username,
                    credential_env=credential_env,
                    bridge_domain_id=bridge_domain_id,
                    age_minutes=int(getattr(args, "age_minutes")),
                    timeout=float(ctx.get("timeout", 10.0)),
                )
            else:
                result = execute_verify_bridge_domain_mac_age(
                    base_url=ctx["base_url"],
                    session_file=session_file,
                    transport=transport,
                    host=host,
                    port=port,
                    username=username,
                    credential_env=credential_env,
                    bridge_domain_id=bridge_domain_id,
                    timeout=float(ctx.get("timeout", 10.0)),
                )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_policy_match_mode_ssh_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (bash-cli requires root).",
    )


def _add_set_policy_match_mode_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_match_mode_ssh_args(parser)
    parser.add_argument(
        "--mode",
        required=True,
        choices=("and", "or"),
        help="Target IPv4 policy match mode.",
    )


def _add_verify_policy_match_mode_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_match_mode_ssh_args(parser)


def _add_clear_policy_any_args(parser: argparse.ArgumentParser) -> None:
    _add_policy_match_mode_ssh_args(parser)
    parser.add_argument(
        "--scope",
        required=True,
        help="'all' or a numeric IPv4 policy id.",
    )


def _run_set_policy_match_mode(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_config_policy_match_mode_dry_run,
        execute_config_policy_match_mode,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        mode = str(getattr(args, "mode"))
        if not ctx.get("execute"):
            result = build_config_policy_match_mode_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                mode=mode,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = _resolve_credential_env(
                getattr(args, "credential_env", None), default=MAC_AGE_CREDENTIAL_ENV
            )
            result = execute_config_policy_match_mode(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                mode=mode,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_policy_match_mode(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_policy_match_mode_dry_run,
        execute_verify_policy_match_mode,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        if not ctx.get("execute"):
            result = build_verify_policy_match_mode_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = _resolve_credential_env(
                getattr(args, "credential_env", None), default=MAC_AGE_CREDENTIAL_ENV
            )
            result = execute_verify_policy_match_mode(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_clear_policy_any(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_clear_policy_any_dry_run,
        execute_clear_policy_any,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", "root")
        scope = str(getattr(args, "scope"))
        if not ctx.get("execute"):
            result = build_clear_policy_any_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                scope=scope,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = _resolve_credential_env(
                getattr(args, "credential_env", None), default=MAC_AGE_CREDENTIAL_ENV
            )
            result = execute_clear_policy_any(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                scope=scope,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_verify_neighbor_probe_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default=None,
        help="SSH login user; defaults to the web session username (admin). "
             "The FW CLI user is usually 'root'.",
    )
    parser.add_argument(
        "--expected-ip",
        help="Optional neighbor IP to assert present in the VPP neighbor table.",
    )
    parser.add_argument(
        "--expected-interface",
        help="Optional interface to filter the asserted neighbor rows.",
    )
    parser.add_argument(
        "--expected-phase",
        help="Optional phase value to assert on the matched rows (e.g. alive, probing, dead).",
    )


def _run_verify_neighbor_probe(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_neighbor_probe_dry_run,
        execute_verify_neighbor_probe,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        expected_ip = getattr(args, "expected_ip", None)
        expected_interface = getattr(args, "expected_interface", None)
        expected_phase = getattr(args, "expected_phase", None)
        username = getattr(args, "username", None)
        if not ctx.get("execute"):
            result = build_verify_neighbor_probe_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                expected_ip=expected_ip,
                expected_interface=expected_interface,
                expected_phase=expected_phase,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(
                getattr(args, "username", None)
            )
            result = execute_verify_neighbor_probe(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                expected_ip=expected_ip,
                expected_interface=expected_interface,
                expected_phase=expected_phase,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_verify_iplink_etcd_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    # 2026-10-20 houjialin：注册 --username（修复 RUNNER_SHELL_CONNECT_FAILED：
    # 未注册时 parse_known_args 静默吞掉该 flag，handler 回退 session 的 Web 用户名
    # admin 去 SSH，NGFW 设备只允许 root —— etcdctl 必须走 root，与 abf 同型 default）。
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (etcdctl requires root privileges).",
    )
    parser.add_argument(
        "--name",
        required=True,
        help="Iplink name substituted into the etcd key path /vnf-agent/.../iplink/v1/iplink/<name>.",
    )



def _run_verify_iplink_etcd(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_iplink_etcd_dry_run,
        execute_verify_iplink_etcd,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        name = getattr(args, "name")
        if not ctx.get("execute"):
            result = build_verify_iplink_etcd_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                name=name,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None)
            if not credential_env:
                raise RunnerError(
                    "RUNNER_CREDENTIAL_MISSING",
                    "--credential-env is required when using --execute.",
                    {"missing": "credential_env"},
                )
            result = execute_verify_iplink_etcd(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                name=name,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_check_subinterface_config_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (etcdctl requires root privileges).",
    )
    parser.add_argument(
        "--name",
        required=True,
        help="Interface name substituted into the etcd key path /vnf-agent/vpp1/config/vpp/v2/interfaces/<name>.",
    )


def _run_check_subinterface_config(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_check_subinterface_config_dry_run,
        execute_check_subinterface_config,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        name = getattr(args, "name")
        if not ctx.get("execute"):
            result = build_check_subinterface_config_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                name=name,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None)
            if not credential_env:
                raise RunnerError(
                    "RUNNER_CREDENTIAL_MISSING",
                    "--credential-env is required when using --execute.",
                    {"missing": "credential_env"},
                )
            result = execute_check_subinterface_config(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                name=name,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_verify_subinterface_vpp_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (vppctl requires root privileges).",
    )
    parser.add_argument(
        "--name",
        required=True,
        help="Interface name passed to 'vppctl show interface <name>'.",
    )


def _run_verify_subinterface_vpp(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_subinterface_vpp_dry_run,
        execute_verify_subinterface_vpp,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        name = getattr(args, "name")
        if not ctx.get("execute"):
            result = build_verify_subinterface_vpp_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                name=name,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None)
            if not credential_env:
                raise RunnerError(
                    "RUNNER_CREDENTIAL_MISSING",
                    "--credential-env is required when using --execute.",
                    {"missing": "credential_env"},
                )
            result = execute_verify_subinterface_vpp(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                name=name,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )




def _add_config_tcp_mss_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--mss-value",
        required=True,
        help="MSS value 100-1460, or the literal 'disable' to turn clamping off.",
    )


def _run_config_tcp_mss(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_config_tcp_mss_dry_run,
        execute_config_tcp_mss,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        mss_value = getattr(args, "mss_value")
        if mss_value != "disable":
            try:
                if not (100 <= int(mss_value) <= 1460):
                    raise ValueError
            except ValueError:
                raise RunnerError(
                    "RUNNER_VALIDATION_FAILED",
                    "--mss-value must be an integer 100-1460 or the literal 'disable'.",
                    {"mss_value": mss_value},
                )
        if not ctx.get("execute"):
            result = build_config_tcp_mss_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                mss_value=mss_value,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = _resolve_credential_env(
                getattr(args, "credential_env", None)
            )
            result = execute_config_tcp_mss(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                credential_env=credential_env,
                mss_value=mss_value,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_verify_tcp_mss_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (vppctl requires root privileges).",
    )
    parser.add_argument(
        "--expect",
        choices=["enabled", "disabled"],
        default=None,
        help="Optionally assert the clamp state: enabled (mss not disabled) or disabled.",
    )


def _add_config_frr_daemon_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument("--daemon", required=True, choices=["ripd", "bgpd", "ospfd"],
                        help="frr daemon to flip in the daemons file.")
    parser.add_argument("--enable", action="store_true",
                        help="Enable the daemon (omit to disable).")


def _run_config_frr_daemon(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_config_frr_daemon_dry_run,
        execute_config_frr_daemon,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        credential_env = _default_credential_env(username)
        daemon = getattr(args, "daemon")
        enable = bool(getattr(args, "enable", False))
        if not ctx.get("execute"):
            result = build_config_frr_daemon_dry_run(
                base_url=ctx["base_url"], session_file=session_file, transport=transport,
                host=host, port=port, daemon=daemon, enable=enable,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_config_frr_daemon(
                base_url=ctx["base_url"], session_file=session_file, transport=transport,
                host=host, port=port, username=username, credential_env=credential_env,
                daemon=daemon, enable=enable, timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_config_frr_command_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument("--commands", required=True,
                        help="Semicolon-separated vtysh commands.")


def _run_config_frr_command(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_config_frr_command_dry_run,
        execute_config_frr_command,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        credential_env = _default_credential_env(username)
        commands = getattr(args, "commands")
        if not ctx.get("execute"):
            result = build_config_frr_command_dry_run(
                base_url=ctx["base_url"], session_file=session_file, transport=transport,
                host=host, port=port, commands=commands,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_config_frr_command(
                base_url=ctx["base_url"], session_file=session_file, transport=transport,
                host=host, port=port, username=username, credential_env=credential_env,
                commands=commands, timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_verify_frr_route_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument("--network", required=True,
                        help="IPv4 prefix to look up, e.g. 10.30.0.0/24.")
    parser.add_argument("--expect", required=True, choices=["present", "absent"],
                        help="Assert the route is present in / absent from the zebra table.")


def _run_verify_frr_route(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_frr_route_dry_run,
        execute_verify_frr_route,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        credential_env = _default_credential_env(username)
        network = getattr(args, "network")
        expect = getattr(args, "expect")
        if not ctx.get("execute"):
            result = build_verify_frr_route_dry_run(
                base_url=ctx["base_url"], session_file=session_file, transport=transport,
                host=host, port=port, network=network, expect=expect,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            result = execute_verify_frr_route(
                base_url=ctx["base_url"], session_file=session_file, transport=transport,
                host=host, port=port, username=username, credential_env=credential_env,
                network=network, expect=expect, timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_tcp_mss(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_tcp_mss_dry_run,
        execute_verify_tcp_mss,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        expect = getattr(args, "expect", None)
        if not ctx.get("execute"):
            result = build_verify_tcp_mss_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                expect=expect,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = _default_credential_env(username)
            result = execute_verify_tcp_mss(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                expect=expect,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_verify_iplink_group_etcd_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    # 2026-10-20 houjialin：注册 --username（修复 RUNNER_SHELL_CONNECT_FAILED：
    # 未注册时 parse_known_args 静默吞掉该 flag，handler 回退 session 的 Web 用户名
    # admin 去 SSH，NGFW 设备只允许 root —— etcdctl 必须走 root，与 abf 同型 default）。
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (etcdctl requires root privileges).",
    )
    parser.add_argument(
        "--name",
        required=True,
        help="Iplink-group name substituted into the etcd key path /vnf-agent/.../iplink/v1/linkgroup/<name>.",
    )



def _run_verify_iplink_group_etcd(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_iplink_group_etcd_dry_run,
        execute_verify_iplink_group_etcd,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        name = getattr(args, "name")
        if not ctx.get("execute"):
            result = build_verify_iplink_group_etcd_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                name=name,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None)
            if not credential_env:
                raise RunnerError(
                    "RUNNER_CREDENTIAL_MISSING",
                    "--credential-env is required when using --execute.",
                    {"missing": "credential_env"},
                )
            result = execute_verify_iplink_group_etcd(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                name=name,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )



def _add_verify_iplink_status_etcd_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    # 2026-10-20 houjialin：注册 --username（修复 RUNNER_SHELL_CONNECT_FAILED：
    # 未注册时 parse_known_args 静默吞掉该 flag，handler 回退 session 的 Web 用户名
    # admin 去 SSH，NGFW 设备只允许 root —— etcdctl 必须走 root，与 abf 同型 default）。
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (etcdctl requires root privileges).",
    )
    parser.add_argument(
        "--name",
        required=True,
        help="Iplink name substituted into the etcd status key path.",
    )
    parser.add_argument(
        "--state",
        required=True,
        choices=("up", "down"),
        help="Expected state to verify: up (reachable) or down (unreachable).",
    )



def _run_verify_iplink_status_etcd(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_iplink_status_etcd_dry_run,
        execute_verify_iplink_status_etcd,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        name = getattr(args, "name")
        state = getattr(args, "state")
        if not ctx.get("execute"):
            result = build_verify_iplink_status_etcd_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                name=name,
                state=state,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None)
            if not credential_env:
                raise RunnerError(
                    "RUNNER_CREDENTIAL_MISSING",
                    "--credential-env is required when using --execute.",
                    {"missing": "credential_env"},
                )
            result = execute_verify_iplink_status_etcd(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                name=name,
                state=state,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )



def _add_verify_iplink_group_status_etcd_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    # 2026-10-20 houjialin：注册 --username（修复 RUNNER_SHELL_CONNECT_FAILED：
    # 未注册时 parse_known_args 静默吞掉该 flag，handler 回退 session 的 Web 用户名
    # admin 去 SSH，NGFW 设备只允许 root —— etcdctl 必须走 root，与 abf 同型 default）。
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (etcdctl requires root privileges).",
    )
    parser.add_argument(
        "--name",
        required=True,
        help="Iplink-group name substituted into the etcd status key path.",
    )
    parser.add_argument(
        "--state",
        required=True,
        choices=("up", "down"),
        help="Expected state to verify: up (reachable) or down (unreachable).",
    )



def _run_verify_iplink_group_status_etcd(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_iplink_group_status_etcd_dry_run,
        execute_verify_iplink_group_status_etcd,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        name = getattr(args, "name")
        state = getattr(args, "state")
        if not ctx.get("execute"):
            result = build_verify_iplink_group_status_etcd_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                name=name,
                state=state,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None)
            if not credential_env:
                raise RunnerError(
                    "RUNNER_CREDENTIAL_MISSING",
                    "--credential-env is required when using --execute.",
                    {"missing": "credential_env"},
                )
            result = execute_verify_iplink_group_status_etcd(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                name=name,
                state=state,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


# ── NAT44 SNAT 只读校验（etcd / vppctl）──────────────────


NAT_SNAT_VPP_TABLE_CHOICES = (
    "acl-rule",
    "static-mappings",
    "dnat-rule",
    "interfaces",
    "addresses",
    "sessions",
)


def _add_verify_nat_snat_etcd_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (etcdctl requires root privileges).",
    )
    parser.add_argument(
        "--id",
        dest="rule_id",
        required=True,
        help="SNAT44 rule id substituted into /vnf-agent/.../nat/v2/snat44/<id>.",
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the etcd value; mismatch raises STATE_MISMATCH.",
    )


def _run_verify_nat_snat_etcd(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_nat_snat_etcd_dry_run,
        execute_verify_nat_snat_etcd,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        rule_id = getattr(args, "rule_id")
        expect_substring = getattr(args, "expect_substring", None)
        if not ctx.get("execute"):
            result = build_verify_nat_snat_etcd_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                rule_id=rule_id,
                expect_substring=expect_substring,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_nat_snat_etcd(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                rule_id=rule_id,
                expect_substring=expect_substring,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_verify_nat_snat_vpp_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (vppctl requires root privileges).",
    )
    parser.add_argument(
        "--table",
        choices=NAT_SNAT_VPP_TABLE_CHOICES,
        default="acl-rule",
        help="VPP NAT table to read. Defaults to acl-rule.",
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the VPP output; mismatch raises STATE_MISMATCH.",
    )
    parser.add_argument(
        "--expect-absent-substring",
        help="Optional substring that must NOT appear in the VPP output; presence raises STATE_MISMATCH. "
             "Used to assert a deleted/disabled NAT static mapping is gone.",
    )


def _run_verify_nat_snat_vpp(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_nat_snat_vpp_dry_run,
        execute_verify_nat_snat_vpp,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        table = getattr(args, "table", "acl-rule")
        expect_substring = getattr(args, "expect_substring", None)
        expect_absent_substring = getattr(args, "expect_absent_substring", None)
        if not ctx.get("execute"):
            result = build_verify_nat_snat_vpp_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                table=table,
                expect_substring=expect_substring,
                expect_absent_substring=expect_absent_substring,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_nat_snat_vpp(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                table=table,
                expect_substring=expect_substring,
                expect_absent_substring=expect_absent_substring,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_nat_etcd_family(args: argparse.Namespace, kind: str) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_nat_dnat_etcd_dry_run,
        execute_verify_nat_dnat_etcd,
        build_verify_nat_static_etcd_dry_run,
        execute_verify_nat_static_etcd,
        build_verify_nat_dnat44_etcd_dry_run,
        execute_verify_nat_dnat44_etcd,
    )

    funcs = {
        "dnat": (build_verify_nat_dnat_etcd_dry_run, execute_verify_nat_dnat_etcd),
        "static": (build_verify_nat_static_etcd_dry_run, execute_verify_nat_static_etcd),
        "dnat44": (build_verify_nat_dnat44_etcd_dry_run, execute_verify_nat_dnat44_etcd),
    }
    build_fn, execute_fn = funcs[kind]
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        rule_id = getattr(args, "rule_id")
        expect_substring = getattr(args, "expect_substring", None)
        if not ctx.get("execute"):
            result = build_fn(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                rule_id=rule_id,
                expect_substring=expect_substring,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_fn(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                rule_id=rule_id,
                expect_substring=expect_substring,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_nat_dnat_etcd(args: argparse.Namespace) -> int:
    return _run_verify_nat_etcd_family(args, "dnat")


def _run_verify_nat_static_etcd(args: argparse.Namespace) -> int:
    return _run_verify_nat_etcd_family(args, "static")


def _run_verify_nat_dnat44_etcd(args: argparse.Namespace) -> int:
    return _run_verify_nat_etcd_family(args, "dnat44")


def _add_verify_ippool_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (etcdctl/vppctl require root privileges).",
    )
    parser.add_argument(
        "--name",
        required=True,
        help="NAT address-pool name substituted into .../v1/ippool/<name> or show ippool name <name>.",
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the output; mismatch raises STATE_MISMATCH.",
    )


def _add_verify_policy_analysis_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (etcdctl requires root privileges).",
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the etcd value; mismatch raises STATE_MISMATCH.",
    )


def _add_verify_isp_route_fib_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (etcdctl requires root privileges).",
    )
    parser.add_argument(
        "--name",
        default=None,
        help=(
            "Optional ISP address-pool name; when given, the runner also reads the etcd value at "
            ".../v1/ippool/<name>. Without it only the ippool key list is returned."
        ),
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the output; mismatch raises STATE_MISMATCH.",
    )


def _add_verify_isp_route_shell_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (vtysh/ip require root privileges).",
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the output; mismatch raises STATE_MISMATCH.",
    )


def _add_verify_isp_route_etcd_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (etcdctl requires root privileges).",
    )
    parser.add_argument(
        "--name",
        default=None,
        help=(
            "Optional ISP route name, with or without the IPV4_ISP/IPV6_ISP prefix; when given the "
            "runner reads the matching etcd values under .../v2/isproute/name/<name>/."
        ),
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the output; mismatch raises STATE_MISMATCH.",
    )


def _add_verify_isp_route_vpp_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--username",
        default="root",
        help="SSH/Telnet username; defaults to root (vppctl requires root privileges).",
    )
    parser.add_argument(
        "--prefix",
        required=True,
        help="IPv4 or IPv6 address or CIDR prefix to look up in the VPP FIB, e.g. 13.1.0.0/18.",
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the output; mismatch raises STATE_MISMATCH.",
    )


def _add_verify_ipmac_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--path",
        default=None,
        help=(
            "etcd key path. Defaults to /vnf-agent/vpp1/config/vpp/v1/ipmacbilist; "
            "DUT3 (2026-11-10) actually stores per-entry keys under "
            "/vnf-agent/vpp1/config/vpp/v1/ipmacbind/<name> — use --prefix to query them."
        ),
    )
    parser.add_argument(
        "--prefix",
        action="store_true",
        help="Query by prefix (--key-only/--print-value-only + --prefix) instead of an exact key.",
    )
    parser.add_argument(
        "--keys-only",
        action="store_true",
        help="Only list matching etcd keys (implies --prefix).",
    )
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the output; mismatch raises STATE_MISMATCH.",
    )


def _add_capture_vpp_drop_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--command",
        default=None,
        help="vppctl sub-command used to read counters. Defaults to 'show node counters'.",
    )
    parser.add_argument(
        "--expect-substring",
        required=True,
        help=(
            "Counter line substring to match (IP-MAC strict binding denies use "
            "'input ACL session deny drops'; case-insensitive)."
        ),
    )
    parser.add_argument(
        "--delta-gt",
        type=int,
        default=0,
        help="Required increase between two samples (delta must be strictly greater).",
    )
    parser.add_argument(
        "--delta-window-ms",
        type=int,
        default=5000,
        help="Sampling window in milliseconds between the two counter reads.",
    )


def _run_capture_vpp_drop(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_capture_vpp_drop_dry_run,
        execute_capture_vpp_drop,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        username = getattr(args, "username", None)
        common = {
            "base_url": ctx["base_url"],
            "session_file": session_file,
            "transport": transport,
            "host": host,
            "port": getattr(args, "port", None),
            "username": username,
            "command": getattr(args, "command", None),
            "expect_substring": args.expect_substring,
            "delta_gt": int(getattr(args, "delta_gt", 0)),
            "delta_window_ms": int(getattr(args, "delta_window_ms", 5000)),
            "timeout": float(ctx.get("timeout", 10.0)),
        }
        if ctx.get("execute"):
            result = execute_capture_vpp_drop(
                credential_env=getattr(args, "credential_env", None)
                or _default_credential_env(username),
                **common,
            )
        else:
            result = build_capture_vpp_drop_dry_run(**common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details,
                     retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_ipmac_family(args: argparse.Namespace, kind: str) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_ipmac_etcd_dry_run,
        execute_verify_ipmac_etcd,
        build_verify_ipmac_vpp_dry_run,
        execute_verify_ipmac_vpp,
    )

    funcs = {
        "etcd": (build_verify_ipmac_etcd_dry_run, execute_verify_ipmac_etcd),
        "vpp": (build_verify_ipmac_vpp_dry_run, execute_verify_ipmac_vpp),
    }
    build_fn, execute_fn = funcs[kind]
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        expect_substring = getattr(args, "expect_substring", None)
        extra = {}
        if kind == "etcd":
            extra = {
                "path": getattr(args, "path", None),
                "prefix": bool(getattr(args, "prefix", False)),
                "keys_only": bool(getattr(args, "keys_only", False)),
            }
        if not ctx.get("execute"):
            result = build_fn(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                expect_substring=expect_substring,
                timeout=float(ctx.get("timeout", 10.0)),
                **extra,
            )
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_fn(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                expect_substring=expect_substring,
                timeout=float(ctx.get("timeout", 10.0)),
                **extra,
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_ipmac_etcd(args: argparse.Namespace) -> int:
    return _run_verify_ipmac_family(args, "etcd")


def _run_verify_ipmac_vpp(args: argparse.Namespace) -> int:
    return _run_verify_ipmac_family(args, "vpp")


def _add_trace_basic_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument(
        "--expect-substring",
        help="Optional substring that must appear in the trace output; mismatch raises STATE_MISMATCH.")
    parser.add_argument(
        "--not-expect-substring",
        help="Optional substring that must NOT appear in the trace output; presence raises STATE_MISMATCH "
             "(2026-11-11: IPMAC 优先级用例需要断言报文不经过 fwsession/policy 节点).")


def _add_trace_add_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument("--node", default="dpdk-input", help="VPP node to trace (default dpdk-input).")
    parser.add_argument("--count", type=int, default=1000, help="Max packets to trace (default 1000).")
    parser.add_argument("--intf", help="Filter: interface name (intf <name>).")
    parser.add_argument("--l2-mac", help="Filter: L2 MAC (l2_mac <mac>).")
    parser.add_argument("--l3-proto", help="Filter: L3 protocol (l3_proto <proto>).")
    parser.add_argument("--l3-ip", help="Filter: L3 IP (l3_ip <ip>).")
    parser.add_argument("--src-ip", help="Filter: source IP (src_ip <ip>).")
    parser.add_argument("--dst-ip", help="Filter: destination IP (dst_ip <ip>).")
    parser.add_argument("--l4-port", help="Filter: L4 port (l4_port <port>).")
    parser.add_argument("--src-port", help="Filter: source port (src_port <port>).")
    parser.add_argument("--dst-port", help="Filter: destination port (dst_port <port>).")
    parser.add_argument("--pkt-len", help="Filter: packet length range as '<start> <end>'.")


def _run_trace_family(args: argparse.Namespace, kind: str) -> int:
    from atomic_ops.runner.ssh import (
        build_trace_add_dry_run,
        execute_trace_add,
        build_trace_clear_dry_run,
        execute_trace_clear,
        build_trace_show_dry_run,
        execute_trace_show,
    )

    funcs = {
        "clear": (build_trace_clear_dry_run, execute_trace_clear),
        "add": (build_trace_add_dry_run, execute_trace_add),
        "show": (build_trace_show_dry_run, execute_trace_show),
    }
    build_fn, execute_fn = funcs[kind]
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        base_kwargs = {
            "base_url": ctx["base_url"],
            "session_file": session_file,
            "transport": getattr(args, "transport", DEFAULT_TRANSPORT),
            "host": getattr(args, "host", None),
            "port": getattr(args, "port", None),
            "username": getattr(args, "username", None),
            "timeout": float(ctx.get("timeout", 10.0)),
        }
        extra = {}
        if kind == "show":
            extra = {
                "expect_substring": getattr(args, "expect_substring", None),
                "not_expect_substring": getattr(args, "not_expect_substring", None),
            }
        elif kind == "add":
            extra = {
                "node": getattr(args, "node", None) or "dpdk-input",
                "count": int(getattr(args, "count", 1000) or 1000),
                "intf": getattr(args, "intf", None),
                "l2_mac": getattr(args, "l2_mac", None),
                "l3_proto": getattr(args, "l3_proto", None),
                "l3_ip": getattr(args, "l3_ip", None),
                "src_ip": getattr(args, "src_ip", None),
                "dst_ip": getattr(args, "dst_ip", None),
                "l4_port": getattr(args, "l4_port", None),
                "src_port": getattr(args, "src_port", None),
                "dst_port": getattr(args, "dst_port", None),
                "pkt_len": getattr(args, "pkt_len", None),
            }
        if not ctx.get("execute"):
            result = build_fn(**base_kwargs, credential_env=None, **extra)
        else:
            credential_env = (
                getattr(args, "credential_env", None)
                or _default_credential_env(getattr(args, "username", None))
            )
            result = execute_fn(**base_kwargs, credential_env=credential_env, **extra)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_trace_clear(args: argparse.Namespace) -> int:
    return _run_trace_family(args, "clear")


def _run_trace_add(args: argparse.Namespace) -> int:
    return _run_trace_family(args, "add")


def _run_trace_show(args: argparse.Namespace) -> int:
    return _run_trace_family(args, "show")


def _run_verify_ippool_family(args: argparse.Namespace, kind: str) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_ippool_etcd_dry_run,
        execute_verify_ippool_etcd,
        build_verify_ippool_vpp_dry_run,
        execute_verify_ippool_vpp,
    )

    funcs = {
        "etcd": (build_verify_ippool_etcd_dry_run, execute_verify_ippool_etcd),
        "vpp": (build_verify_ippool_vpp_dry_run, execute_verify_ippool_vpp),
    }
    build_fn, execute_fn = funcs[kind]
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        name = getattr(args, "name")
        expect_substring = getattr(args, "expect_substring", None)
        if not ctx.get("execute"):
            result = build_fn(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                name=name,
                expect_substring=expect_substring,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_fn(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                name=name,
                expect_substring=expect_substring,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_ippool_etcd(args: argparse.Namespace) -> int:
    return _run_verify_ippool_family(args, "etcd")


def _run_verify_ippool_vpp(args: argparse.Namespace) -> int:
    return _run_verify_ippool_family(args, "vpp")


def _run_verify_policy_analysis_etcd(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_policy_analysis_etcd_dry_run,
        execute_verify_policy_analysis_etcd,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        expect_substring = getattr(args, "expect_substring", None)
        if not ctx.get("execute"):
            result = build_verify_policy_analysis_etcd_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                expect_substring=expect_substring,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_policy_analysis_etcd(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                expect_substring=expect_substring,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_isp_route_fib(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_isp_route_fib_dry_run,
        execute_verify_isp_route_fib,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            username=username,
            name=getattr(args, "name", None),
            expect_substring=getattr(args, "expect_substring", None),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_verify_isp_route_fib_dry_run(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_isp_route_fib(credential_env=credential_env, **common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_isp_route_shell(args: argparse.Namespace, kind: str) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_isp_route_frr_dry_run,
        execute_verify_isp_route_frr,
        build_verify_isp_route_stats_dry_run,
        execute_verify_isp_route_stats,
    )

    funcs = {
        "frr": (build_verify_isp_route_frr_dry_run, execute_verify_isp_route_frr),
        "stats": (build_verify_isp_route_stats_dry_run, execute_verify_isp_route_stats),
    }
    build_fn, execute_fn = funcs[kind]
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            username=username,
            expect_substring=getattr(args, "expect_substring", None),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_fn(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_fn(credential_env=credential_env, **common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_isp_route_frr(args: argparse.Namespace) -> int:
    return _run_verify_isp_route_shell(args, "frr")


def _run_verify_isp_route_stats(args: argparse.Namespace) -> int:
    return _run_verify_isp_route_shell(args, "stats")


def _run_verify_isp_route_etcd(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_isp_route_etcd_dry_run,
        execute_verify_isp_route_etcd,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            username=username,
            name=getattr(args, "name", None),
            expect_substring=getattr(args, "expect_substring", None),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_verify_isp_route_etcd_dry_run(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_isp_route_etcd(credential_env=credential_env, **common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_isp_route_vpp(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_isp_route_vpp_dry_run,
        execute_verify_isp_route_vpp,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        username = getattr(args, "username", None)
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            username=username,
            prefix=getattr(args, "prefix", None),
            expect_substring=getattr(args, "expect_substring", None),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_verify_isp_route_vpp_dry_run(**common)
        else:
            credential_env = getattr(args, "credential_env", None) or _default_credential_env(username)
            result = execute_verify_isp_route_vpp(credential_env=credential_env, **common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_dns_resolution(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_dns_resolution_dry_run,
        execute_dns_resolution,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        domain = getattr(args, "domain")
        server = getattr(args, "server", None)
        qtype = getattr(args, "qtype")
        expected_ip = _split_csv(getattr(args, "expected_ip", None))
        expect_rcode = getattr(args, "expect_rcode", None)
        query_timeout = getattr(args, "query_timeout", None)
        username = getattr(args, "username", "root")
        if not ctx.get("execute"):
            result = build_dns_resolution_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                domain=domain,
                server=server,
                qtype=qtype,
                expected_ip=expected_ip,
                expect_rcode=expect_rcode,
                query_timeout=query_timeout,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None)
            if not credential_env:
                raise RunnerError(
                    "RUNNER_CREDENTIAL_MISSING",
                    "--credential-env is required when using --execute.",
                    {"missing": "credential_env"},
                )
            result = execute_dns_resolution(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                username=username,
                credential_env=credential_env,
                domain=domain,
                server=server,
                qtype=qtype,
                expected_ip=expected_ip,
                expect_rcode=expect_rcode,
                query_timeout=query_timeout,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _split_csv(raw: str | None) -> list[str] | None:
    if raw is None:
        return None
    return [entry.strip() for entry in str(raw).split(",") if entry.strip()]


def _run_verify_ngfw_health(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ngfw_health import (
        build_verify_ngfw_health_dry_run,
        execute_verify_ngfw_health,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        install_status_ref = getattr(args, "install_status_ref")
        username = getattr(args, "username", "root")
        if not ctx.get("execute"):
            result = build_verify_ngfw_health_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                install_status_ref=install_status_ref,
                username=username,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = getattr(args, "credential_env", None)
            if not credential_env:
                raise RunnerError(
                    "RUNNER_CREDENTIAL_MISSING",
                    "--credential-env is required when using --execute.",
                    {"missing": "credential_env"},
                )
            result = execute_verify_ngfw_health(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                credential_env=credential_env,
                install_status_ref=install_status_ref,
                username=username,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )

def _add_verify_route_query_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument("--prefix", required=True,
                        help="Destination prefix to query, e.g. 80.1.1.0/24.")


def _run_verify_fib_route(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_fib_route_dry_run,
        execute_verify_fib_route,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        prefix = getattr(args, "prefix")
        if not ctx.get("execute"):
            result = build_verify_fib_route_dry_run(
                prefix=prefix,
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = _resolve_credential_env(
                getattr(args, "credential_env", None), default=DEFAULT_CREDENTIAL_ENV)
            result = execute_verify_fib_route(
                prefix=prefix,
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                credential_env=credential_env,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details,
                     retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_verify_interface_statistics_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument("--policy-name", default="",
                        help="Only report this load-balance policy name "
                             "(default: all policies).")


def _run_verify_interface_statistics(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_interface_statistics_dry_run,
        execute_verify_interface_statistics,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        policy_name = getattr(args, "policy_name", "") or ""
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=transport,
            host=host,
            port=port,
            timeout=float(ctx.get("timeout", 10.0)),
        )
        if not ctx.get("execute"):
            result = build_verify_interface_statistics_dry_run(**common)
        else:
            credential_env = _resolve_credential_env(
                getattr(args, "credential_env", None), default=DEFAULT_CREDENTIAL_ENV)
            result = execute_verify_interface_statistics(
                policy_name=policy_name, credential_env=credential_env, **common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details,
                     retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _add_bond_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument("--bond-name", required=True,
                        help="Bond to inspect, e.g. bond1 or BondEthernet0.")


def _run_bond_query(args, build_fn, exec_fn) -> int:
    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        common = dict(
            base_url=ctx["base_url"],
            session_file=session_file,
            transport=getattr(args, "transport", DEFAULT_TRANSPORT),
            host=getattr(args, "host", None),
            port=getattr(args, "port", None),
            timeout=float(ctx.get("timeout", 10.0)),
        )
        bond_name = getattr(args, "bond_name", "") or ""
        if not ctx.get("execute"):
            result = build_fn(bond_name=bond_name, **common)
        else:
            credential_env = _resolve_credential_env(
                getattr(args, "credential_env", None), default=DEFAULT_CREDENTIAL_ENV)
            result = exec_fn(bond_name=bond_name, credential_env=credential_env, **common)
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details,
                     retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )


def _run_verify_bond_member(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_bond_member_dry_run,
        execute_verify_bond_member,
    )
    return _run_bond_query(args, build_verify_bond_member_dry_run, execute_verify_bond_member)


def _run_verify_bond_distribution(args: argparse.Namespace) -> int:
    from atomic_ops.runner.ssh import (
        build_verify_bond_distribution_dry_run,
        execute_verify_bond_distribution,
    )
    return _run_bond_query(args, build_verify_bond_distribution_dry_run,
                           execute_verify_bond_distribution)


def _add_verify_charon_retransmit_args(parser: argparse.ArgumentParser) -> None:
    _add_transport_args(parser)
    parser.add_argument("--policy-name", required=True, help="IPsec policy name; filters lines tagged <policy|sid>.")
    parser.add_argument("--max-lines", type=int, default=2000, help="tail -n lines from charon.log (default 2000).")
    parser.add_argument("--since-seconds", type=int, default=300, help="Only parse lines newer than this window (device clock).")


def _run_verify_charon_retransmit(args: argparse.Namespace) -> int:
    from atomic_ops.runner.charon_log import (
        build_charon_retransmit_dry_run,
        execute_charon_retransmit,
    )

    ctx = resolve_run_context(args)
    output_format = ctx.get("output_format", "yaml")
    try:
        session_file = resolve_session_file(ctx.get("session_file"))
        transport = getattr(args, "transport", DEFAULT_TRANSPORT)
        host = getattr(args, "host", None)
        port = getattr(args, "port", None)
        policy_name = getattr(args, "policy_name")
        max_lines = int(getattr(args, "max_lines", 2000))
        since_seconds = int(getattr(args, "since_seconds", 300))
        if not ctx.get("execute"):
            result = build_charon_retransmit_dry_run(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                policy_name=policy_name,
                max_lines=max_lines,
                since_seconds=since_seconds,
                timeout=float(ctx.get("timeout", 10.0)),
            )
        else:
            credential_env = _resolve_credential_env(
                getattr(args, "credential_env", None), default="FW_SSH_PASSWORD"
            )
            result = execute_charon_retransmit(
                base_url=ctx["base_url"],
                session_file=session_file,
                transport=transport,
                host=host,
                port=port,
                credential_env=credential_env,
                policy_name=policy_name,
                max_lines=max_lines,
                since_seconds=since_seconds,
                timeout=float(ctx.get("timeout", 15.0)),
            )
        _write_output(_to_run_envelope(result), output_format)
        return 0
    except RunnerError as exc:
        return write_error(
            CliError(exc.error_code, exc.message, exc.details, retryable=exc.retryable, suggestion=exc.suggestion),
            output_format,
        )
