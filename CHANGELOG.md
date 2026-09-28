# Changelog

This repository uses two version streams:

- `atoms-vX.Y.Z`: operation data, schema, package manifests, naming rules, and documentation consumed by `ptm-atomic sync`.
- `cli-vX.Y.Z`: CLI package code, command behavior, CLI error handling, and CLI packaging changes consumed by `uv tool upgrade ptm-atomic`.

The two streams are intentionally separate. A schema or operation-library change does not imply a CLI package release, and a CLI bug fix does not imply a new operation-library release.

## Unreleased

### Added

- Add `fw_verify_abf_policy` atom spec, adapter profile mapping, and allowlisted runner support: it reads the VPP ABF policy table as root (`vppctl show abf policy` over SSH/Telnet) and asserts that the policy-id derived from the business policy route id is present, which is the device's own signal that the policy route is in effect. The lookup id is the route id for `ipv4` and `10000 + route id` for `ipv6` (measured 2026-09-21: `policy-id:10001` belongs to route id 1 of the ipv6 family). An absent policy-id raises `STATE_MISMATCH`, so negative cases express "not in effect" with `expected_failure`. Command success accepts `exit_code` 0 or -1 because vppctl does not propagate a standard exit status through the paramiko exec channel on this device (same behaviour already documented for `fw_verify_neighbor_probe`).
- Add TRex read-only port status diagnostics `tg_query_port_status` (POST /api/v1/ops/tg_query_port_status) with atom spec, adapter profile mapping, and the `run tg trex query-port-status` subcommand backed by `runner/trex.py` (dry-run by default, `--execute` for live TG requests). Zero-acquire query of per-port link/status/mac/src_ipv4/gateway_mac; `ports` is optional (defaults to all ports) and no port ownership is created. Field-issue diagnostics channel for 2026-09-09 TG port anomalies (replaces SSH + STLClient manual probing).
- Add UES (unified experience system) atom specs and adapter profile mappings for access config (`fw_verify_ues_access` / `fw_config_ues_access` GET/PUT /api/v1/uesaccess), connection test (`fw_check_ues_connection` POST /api/v1/uesaccess/state), global config (`fw_verify_ues_global` / `fw_config_ues_global` GET/PUT /api/v1/uesglobal), promotion policy CRUD (`fw_verify_ues_ip_policy` / `fw_config_ues_ip_policy` / `fw_update_ues_ip_policy` / `fw_delete_ues_ip_policy` GET/POST/PUT/DELETE /api/v1/uesippolicy), and priority order (`fw_verify_ues_ip_policy_order` / `fw_update_ues_ip_policy_priority` GET/POST /api/v1/uesippolicyorder), with the `run ues` command family backed by `runner/ues.py` and the default HTTP runner (dry-run by default, `--execute` for live device requests). New-policy id is resolved by name query because the create response only returns {"msg":"success"}.
- Add static DNS entry atom specs and adapter profile mappings for `fw_config_static_dns` (POST /api/v1/dns/cache) and `fw_delete_static_dns` (DELETE /api/v1/dns/cache?id=<domain>), with the `run dns static-dns-config` / `static-dns-delete` subcommands backed by `runner/dns_static.py` and the default HTTP runner (dry-run by default, `--execute` for live device requests).
- Add MAC address object full CRUD atom specs, adapter profile mappings, and allowlisted runner support: `fw_config_macpool`, `fw_update_macpool`, `fw_delete_macpool`, `fw_delete_batch_macpool`, and `fw_verify_macpool` over `/api/v1/macpool`, with the `run mac-pool config`/`update`/`delete`/`delete-batch`/`verify` subcommands backed by `runner/macpool.py` (dry-run by default, `--execute` for live device requests).
- Add domain name object full CRUD atom specs, adapter profile mappings, and allowlisted runner support: `fw_config_domainpool`, `fw_update_domainpool`, `fw_delete_domainpool`, `fw_delete_batch_domainpool`, and `fw_verify_domainpool` over `/api/v1/domainpool`, with the `run domain-pool config`/`update`/`delete`/`delete-batch`/`verify` subcommands backed by `runner/domainpool.py` (dry-run by default, `--execute` for live device requests).
- Add file type and file type group atom specs, adapter profile mappings, and allowlisted runner support: `fw_config_filetype`, `fw_update_filetype`, and `fw_delete_filetype` over `/api/v1/appsec/filetype`, plus `fw_config_filetypeobj`, `fw_update_filetypeobj`, `fw_verify_filetypeobj`, and `fw_delete_batch_filetypeobj` over `/api/v1/appsec/filetypeObj`, with the `run filetype config`/`update`/`delete`/`group-config`/`group-update`/`group-verify`/`group-delete-batch` subcommands backed by `runner/filetype.py` (dry-run by default, `--execute` for live device requests).
- Add certificate atom specs, adapter profile mappings, and allowlisted runner support: `fw_config_localcert`, `fw_update_localcert` (including the issue/sign variant as `localcert-issue`), `fw_delete_localcert`, `fw_delete_batch_localcert`, and `fw_verify_localcert` over `/api/v1/cert/localcert`, plus `fw_config_localcacert`, `fw_verify_localcacert`, and `fw_delete_batch_localcacert` over `/api/v1/cert/localcacert`, with the `run cert localcert-config`/`localcert-update`/`localcert-issue`/`localcert-delete`/`localcert-verify`/`localcert-delete-batch`/`localcacert-config`/`localcacert-verify`/`localcacert-delete-batch` subcommands backed by `runner/cert.py` (dry-run by default, `--execute` for live device requests).
- Add custom geoip region object full CRUD atom specs, adapter profile mappings, and allowlisted runner support: `fw_config_geoip`, `fw_update_geoip`, `fw_delete_geoip`, `fw_delete_batch_geoip`, and `fw_verify_geoip` over `/api/v1/geoip/custom` (batch resource `/api/v1/geoip/custom` with string ids), with the `run geoip config`/`update`/`delete`/`delete-batch`/`verify` subcommands backed by `runner/geoip.py` (dry-run by default, `--execute` for live device requests).
- Add the initial atomic operation schema contract in `schemas/atomic-op.schema.yaml`.
- Add the schema field reference in `docs/schema-field-reference.md`.
- Add the naming convention baseline in `docs/naming-convention.md`.
- Add this changelog baseline with `atoms-vX.Y.Z` and `cli-vX.Y.Z` version stream guidance.
- Add TG traffic generator operation atoms:
  `tg_start_traffic_stream`, `tg_capture_traffic_result`,
  `tg_verify_traffic_loss`, `tg_stop_traffic_stream`, and
  `tg_delete_traffic_stream`.
- Add the `traffic` package manifest for TG stream lifecycle and statistics
  verification operations.
- Add schema v1.1 documentation coverage for `risk`, `credential_ref`, `session_ref`, `state_ref`, `gate`, `verification`, and `batch`.
- Add user-facing guidance for `ngfw_installation`, `ngfw_capacity_config`, `ngfw_verification`, and `ngfw_batch_config`.
- Add the CR-004 public adapter profile layer with `schemas/adapter-profile.schema.yaml`, `adapters/ngfw/default.yaml`, and `docs/API-ADAPTER-SPEC.md`.
- Add the read-only `ptm-atomic adapter <op_id>` command for querying a synced atom's referenced adapter profile operation.
- Add the allowlisted `ptm-atomic run` runner for `fw_login_web_management`, `fw_config_object`, and `fw_config_policy_route`, with dry-run by default and explicit `--execute` for live device requests.
- Add OSPFv2 atom specs, adapter profile mappings, and allowlisted runner support for global config, redistribution, network, interface, neighbor, and log endpoints.
- Add OSPFv3 and BFD atom specs, adapter profile mappings, and allowlisted runner support for config, query, delete, session, and log endpoints.
- Add schema v1.1 `transport` field (`http`/`ssh`/`telnet`/`cli`) to `schemas/atomic-op.schema.yaml` and matching `transport`/`shell` block to `schemas/adapter-profile.schema.yaml`, enabling SSH/Telnet/CLI shell-command atom contracts. The default HTTP runner returns `RUNNER_UNSUPPORTED_OP` for non-http transports; a dedicated `runner/ssh.py` and allowlist entry are required before live execution.
- Add the first SSH transport atom `fw_verify_system_version_cli` with adapter profile `transport: ssh` + `shell` block (`cat /appdata/etc/version`), the `run cli verify-system-version` subcommand, and `runner/ssh.py` live execution via the system `ssh` client (subprocess + optional `sshpass`), reading connection inputs from `--base-url` and the session file and credentials from `--credential-env`.
- Add the Telnet transport atom `fw_verify_system_version_telnet` with adapter profile `transport: telnet` + `shell` block (`cat /appdata/etc/version`), the `run cli verify-system-version-telnet` subcommand supporting an independent `--host`/`--port` pair (defaults to host parsed from `--base-url` and port 23), and `runner/ssh.py` telnet live execution via Python stdlib `telnetlib` (interactive login flow + command output capture), reading username from the session file and the credential from `--credential-env`.
- Switch the SSH runner from system `ssh`/`sshpass` subprocess to `paramiko` (pure-Python SSH) for cross-platform password authentication without `sshpass`; add `paramiko` to `pyproject.toml` dependencies. Register `STATE_MISMATCH` (52) in `repository.EXIT_CODES` (previously raised but unmapped, causing `KeyError`).
- Add SSH query atoms `fw_check_bvi_interface_config` (`etcdctl get --print-value-only /vnf-agent/vpp1/config/vpp/v2/interfaces/bvi{{id}}`, param `bvi_id`) and `fw_check_bridge_domain` (`/opt/dbappsecurity/bin/vppctl show bridge-domain`), with adapter profile `transport: ssh` + `shell` blocks, `run cli check-bvi-interface-config`/`check-bridge-domain` subcommands, and a shared `_execute_ssh_query` helper in `runner/ssh.py`.
- Add Telnet query atoms `fw_check_bvi_interface_config_telnet` and `fw_check_bridge_domain_telnet` mirroring the SSH variants with `transport: telnet`, supporting an independent `--host`/`--port` pair (defaults to host parsed from `--base-url` and port 23), reusing the `_execute_telnet_query` helper for live execution via `telnetlib`.
- Add CLI-level error codes `RUNNER_SHELL_CONNECT_FAILED` (50), `RUNNER_SHELL_COMMAND_TIMEOUT` (51), and `RUNNER_SHELL_UNEXPECTED_PROMPT` (52) to `docs/error-codes.md`.
- Add release guidance for repository checks using `uv run ptm-atomic --help`, `uv run ptm-atomic packages`, `uv run --python 3.11 python scripts/validate_schema.py atoms`, `uv run --python 3.11 python scripts/layout_check.py`, and `uv run --python 3.11 python scripts/security_gate_check.py`.
- Add `fw_reset_policy_route_hitcount` and `fw_verify_policy_route_hitcount` atom specs, adapter profile mappings, and allowlisted runner support for clearing and querying policy-route hit counts over IPv4 and IPv6.
- Add iplink, iplink-group, batch-delete, and operation-log atom specs, adapter profile mappings, and allowlisted runner support: `fw_config_iplink`, `fw_update_iplink`, `fw_delete_iplink`, `fw_verify_iplink`, `fw_config_iplink_group`, `fw_update_iplink_group`, `fw_delete_iplink_group`, `fw_verify_iplink_group`, `fw_delete_batch_iplink`, `fw_delete_batch_iplink_group`, and `fw_capture_operation_log`.
- Add IP tunnel atom specs, adapter profile mappings, and allowlisted runner support: `fw_config_iptun`, `fw_update_iptun`, `fw_verify_iptun`, `fw_delete_iptun`, and `fw_delete_batch_iptun` over `/api/v1/iptun`, covering 4over6 (type 15), 6over4 (type 16), and gre (type 11) tunnels with IPv-version endpoint validation.
- Add NAT44 atom specs, adapter profile mappings, and allowlisted runner support: `fw_config_nat_snat` (POST), `fw_update_nat_snat` (PUT), `fw_delete_nat_snat` (DELETE) over `/api/v1/natsnat`; `fw_config_nat_dnat`, `fw_update_nat_dnat`, `fw_delete_nat_dnat` over `/api/v1/iterate/natdnat`; `fw_config_nat_static`, `fw_update_nat_static`, `fw_delete_nat_static` over `/api/v1/natstatic`; hit counter clear `fw_update_nat_hitcount` (PUT `/api/v1/nathitcount`); single-device batch delete `fw_delete_batch_nat` (POST `/api/v1/batch`); and the read-only queries `fw_verify_nat_snat`, `fw_verify_nat_dnat`, `fw_verify_nat_static`. Backed by `runner/nat.py` and the `run nat config-snat`/`update-snat`/`delete-snat`/`verify-snat` (and `-dnat`/`-static`) plus `update-hitcount`/`delete-batch` subcommands (dry-run by default, `--execute` for live device requests). The translation family selects the endpoint and therefore gets one atom per family, while the network protocol is a `--nat-type` parameter (`SUPPORTED_NAT_TYPES` currently `nat44` only) so a future `nat66`/`nat46`/`nat64` needs no new `op_id`. Captured contract asymmetries are preserved verbatim: the rule `id` is a JSON string on create/delete but a JSON integer on update; the payload spells `relate.isIpv6` while the read-back record spells `relate.is_ipv6`; and DELETE carries the id in a JSON body with no query parameter, unlike `fw_delete_iptun`/`fw_delete_interface`. `fw_update_nat_dnat` / `fw_update_nat_static` are read-modify-write and round-trip the device read-back fields through `--val-file`/`--val-json` or `--payload-file`/`--payload-json`.
- Deprecate the abstract NAT placeholder contracts `fw_config_nat`, `fw_verify_nat`, and `fw_config_batch_nat` in favour of the concrete per-family NAT44 operations. `fw_config_nat` is superseded by `fw_config_nat_snat` and `fw_verify_nat` by `fw_verify_nat_snat`; `fw_config_batch_nat` has no replacement because it describes multi-device orchestration while `fw_delete_batch_nat` batches deletions inside one device. The obsolete family aliases (`snat`, `dnat`, `source-nat`, `destination-nat`) were removed from the deprecated atoms so the concrete operations own those terms.
- Add IPsec atom specs, adapter profile mappings, and allowlisted runner support: `fw_config_ipsec_policy` (upsert `PUT /api/v1/ipsec`), `fw_delete_ipsec_policy` (`DELETE /api/v1/ipsec?id=<name>`), `fw_verify_ipsec_policy` (`GET /api/v1/ipsec`), `fw_update_ipsec_port` (`PUT /api/v1/ipsec/port`), `fw_verify_ipsec_port` (`GET /api/v1/ipsec/port`), `fw_verify_ipsec_ikesa` (`GET /api/v1/ipsec/ikesa`) and `fw_verify_ipsec_sa` (`GET /api/v1/ipsec/ipsecsa`) with `page`/`size` query support, plus single-device batch delete `fw_delete_batch_ipsec` (`POST /api/v1/batch`). Backed by `runner/ipsec.py` and the `run ipsec config-policy`/`delete-policy`/`verify-policy`/`update-port`/`verify-port`/`verify-ikesa`/`verify-sa`/`delete-batch` subcommands (dry-run by default, `--execute` for live device requests). The endpoint is an upsert keyed by the policy name, so there is deliberately no `fw_update_ipsec_policy`; because the response is only `{"msg":"success"}` with no object echo-back, the runner reports no `created` flag rather than guessing whether the policy was created or overwritten. Captured contract asymmetries are preserved verbatim: the policy is identified by `name` (list records carry no `id`), the port record is identified by `ip_protocol` with a fixed envelope id of `"0"`, and `DELETE /api/v1/ipsec` carries `?id=<name>` in the query with no body — the opposite of the NAT44 families, so the URL builder dispatches per `op_id` rather than per family. Policy payloads are large and deeply nested (`scene` selects the PTMP/PTP shape), so `--val-file`/`--val-json` is the primary path and flat flags cover only the port fields.

- Extend `fw_update_interface` and `fw_verify_interface` to support `interface-kind tunnel` for tunnel interface configuration over `/api/v1/intf` (PUT and GET only); creating an IP tunnel brings up the associated tunnel interface, which is configured through the interface runner.
- Add business-semantic aliases to `fw_config_interface`, `fw_update_interface`, `fw_verify_interface` (`pppoe`, `dhcp`, `southbound-interface`, `tunnel`, `ipip`, `gre`, `4over6`, `6over4`) and `fw_config_acl_policy`, `fw_verify_acl_policy` (`security-policy`, `ipv4-security-policy`, `control-policy`) so consumers can discover folded operations by business term.
- Add `ptm-atomic list --query <keyword>` for case-insensitive discovery of operations by `op_id`, `aliases`, `tags`, or `description`.
- Extend `ptm-atomic validate` `OP_NOT_FOUND` output with `alias_suggestions` that map a missing business op_id (e.g. `fw_config_pppoe`) to the folded operation via aliases.
- Add configuration import/export and reboot atom specs, adapter profile mappings, and allowlisted runner support: `fw_config_export_file` (3-step async download workflow over `/api/v1/downloadfilehandle` and `/api/v1/downloadfile`), `fw_config_import_file` (4-step async upload workflow over `/api/v1/uploadfile`, `/api/v1/uploadfilehandle`, and `/api/v1/importfile`), and `fw_config_reboot` over `/api/v1/reboot`. `moduletype` is an open string so non-systemconfig modules pass through unchanged.
- Extend `runner/http.py` with `request_bytes` for binary downloads and `request_multipart` for form-data uploads; add `runner/polling.py` `poll_until` for async task polling. Reboot is a terminal destructive action whose runner never issues follow-up requests, so the expected post-reboot disconnect is not misread as `DEVICE_UNREACHABLE`.
- Add HA (high availability) atom specs, adapter profile mappings, and allowlisted runner support: `fw_config_hasync`, `fw_verify_hasynclist`, `fw_config_haconfig`, `fw_config_hainterface`, `fw_verify_hainterface`, `fw_delete_hainterface`, `fw_delete_batch_hainterface`, `fw_config_havrrp`, `fw_update_havrrp`, `fw_verify_havrrp`, `fw_delete_havrrp`, `fw_delete_batch_havrrp`, `fw_config_haiplink`, `fw_verify_haiplink`, `fw_delete_haiplink`, `fw_delete_batch_haiplink`, `fw_config_halinkgroup`, `fw_verify_halinkgroup`, `fw_delete_halinkgroup`, `fw_delete_batch_halinkgroup`. haiplink/halinkgroup use a dedicated runner because their DELETE path (`/api/v1/ha/iplink`) carries an `isGroup` flag that diverges from the iplink pattern; haiplink/halinkgroup do not support PUT.
- Add `fw_delete_object` atom spec, adapter profile mapping, and allowlisted runner support: `DELETE /api/v1/ippool?id=<object-name>` deletes a single NGFW address object by name, with a `restore_snapshot` rollback that recreates the object via `fw_config_object` and confirms via `fw_verify_object`.
- Add `fw_update_object` and `fw_delete_batch_object` atom specs, adapter profile mappings, and allowlisted runner support: `fw_update_object` updates an NGFW address object via `PUT /api/v1/ippool` with a top-level `id` and `val` body mirroring the POST shape; `fw_delete_batch_object` batch-deletes multiple address objects via `POST /api/v1/batch` with `DELETE /api/v1/ippool` items, mirroring the iptun batch pattern.
- Add ACL control-policy and policy-group full CRUD atom specs, adapter profile mappings, and allowlisted runner support: `fw_config_acl_policy`, `fw_update_acl_policy`, `fw_delete_acl_policy`, `fw_delete_batch_acl_policy`, `fw_verify_acl_policy` over `/api/v1/ip{4,6}policy/fwaclconf`, and `fw_config_acl_policy_group`, `fw_update_acl_policy_group`, `fw_delete_acl_policy_group`, `fw_verify_acl_policy_group` over `/api/v1/ip{4,6}policy/group`. IPv4 and IPv6 are selected by `--policy-type`, which only changes the request path; the val body is identical for both families and carries no address-family marker. `fw_config_acl_policy` and `fw_verify_acl_policy` replace the prior abstract contract atoms; the multi-device `fw_config_batch_acl_policy` batch contract is removed in favor of the single-device `fw_delete_batch_acl_policy` over `POST /api/v1/batch`. Control-policy `update` requires the `id` resolved by a `verify` query (the device returns no id on create); policy-group `update` renames via `old_name`/`new_name` with a fixed `id` of `1`.
- Extend `rollbackStrategyContract` in `schemas/atomic-op.schema.yaml` with optional `id_source`, `id_field`, `query_op`, `query_match`, and `query_match_source` fields that declare how an `inverse_op` rollback obtains the target id for its PUT/DELETE. Apply the four id-passing modes: `fw_config_policy_route` (`id_source: response`), `fw_config_object` (`id_source: args`, plus a new `side_effect: state_mutation` + `inverse_op` rollback to `fw_delete_object`), `fw_config_acl_policy` (`id_source: query` via `fw_verify_acl_policy`), and `fw_update_acl_policy_group` (rollback changed from `restore_snapshot` to `inverse_op` rename-back with `id_source: placeholder`).

- Add TG ASTF stateful operation atoms, adapter profile mappings, and allowlisted runner support: `tg_config_stateful_interface` (ASTF port L3 config + ARP + gratuitous ARP announcement of the template IP pool), `tg_apply_stateful_template` (load http/dns/ftp/mixed profiles with tunables), `tg_start_stateful_stream` (CPS multiplier + duration), `tg_verify_stateful_metrics` (zero-traffic guard, flow-count guard, and incremental loss-ratio judgement), `tg_stop_stateful_stream`, and `tg_delete_stateful_template`. Extend the `traffic` package manifest to v1.3.0 with these six operations.

### Changed

- Add an optional `bridge_domain_id` (CLI `--bridge-domain-id`, 1-4094) to `fw_check_bridge_domain`: when supplied the runner narrows the command to `vppctl show bridge-domain <id>` and judges success on the `BD-ID` header anchor instead of the whole-table `\S+` pattern, so a missing bridge domain surfaces as `STATE_MISMATCH` rather than being passed by any non-empty output. Omitting the parameter keeps the previous whole-table command and success pattern byte-for-byte. Field driver: BVI cases express their post-check as `args={bridge_domain_id: N}` ("the bridge domain for BVI N exists"), which had no CLI outlet and was rejected as an unknown parameter (`PARAM_INVALID`) — 7 cases in `exec-20260923-bvi-full` failed on that mapping gap alone.
- Update README, user manual, engineer handbook, and test-case template to reflect the verified schema v1.1, NGFW atom/package, batch contract, security gate, and read-only CLI boundary.
- Replace environment-specific repository address examples with `<ptm-atomic-git-repository-url>` placeholders.
- Align Python command examples with `uv run` and `uv tool` usage.
- Clarify that package manifests are filter views for `op_id` selection only; they do not install, copy, execute, or distribute atoms.
- Record current package integrity facts: 6 manifests, 69 package entries, 68 unique `op_id` values, and all package references resolving to `atoms/fw/*.yaml`.
- Separate working-tree repository checks from synced-cache consumer smoke checks, and document the stale-cache caveat for `list`, `show`, `packages`, and `validate`.
- Align error-code documentation with the current `scripts/security_gate_check.py` behavior and the CLI error object shape, including the optional `suggestion` field.
- Add `adapter_contract_ref` to `fw_config_policy_route` so external generators can consume the public adapter profile instead of reading `.input/capacity`.
- Include `adapters/` in the `ptm-atomic sync` sparse checkout paths so adapter profile queries can work from the local cache.
- Align `fw_config_policy_route` with the executable NGFW API shape: `POST /api/v1/policyroute` and `val.source_network` / `val.dst_network` / `val.forwarding_paths[].next_hop_ip`.
- Clarify that policy route `source_network` and `dst_network` reference address object names by default, with explicit `*_is_group` flags for address group names.
- Make successful `ptm-atomic run` stdout use the fixed envelope `op_id`, `status`, `data`, `error_type`, and `diag_snapshot_ref`; runner-specific request, session, and response details now live under `data`.
- Allow digits in the `op_id` target segment so protocol names such as `ospfv2` can be represented directly.
- Repurpose `fw_verify_object` from a contract-only verification (based on `config_result_ref`) to a device query operation (`GET /api/v1/ippool?page=&size=`) aligned with `fw_verify_iptun`; the `op_id` is unchanged, the `ngfw_verification` package reference is unchanged, and `since_version` remains `1.1.0`.
- Merge the SSH and Telnet shell atoms into unified transport-aware ops: `fw_verify_system_version`, `fw_check_bvi_interface_config`, and `fw_check_bridge_domain`. Each op declares `transport: ssh` as the default in its atom file and exposes a runtime `--transport ssh|telnet` CLI parameter (plus `--host`/`--port` overrides) that routes the runner to `_run_ssh_command` (paramiko) or `_run_telnet_command` (telnetlib) via a shared `_run_shell_command` dispatcher. The legacy `fw_verify_system_version_cli`, `fw_verify_system_version_telnet`, `fw_check_bvi_interface_config_telnet`, and `fw_check_bridge_domain_telnet` op_ids are removed from `atoms/` and mapped in `DEPRECATED_OP_MAP` for backward-compatible CLI dispatch.

### Deprecated

- The per-transport op_ids `fw_verify_system_version_cli`, `fw_verify_system_version_telnet`, `fw_check_bvi_interface_config_telnet`, and `fw_check_bridge_domain_telnet` are deprecated in favor of the unified ops with the `--transport` parameter; they remain dispatchable via `DEPRECATED_OP_MAP` for one to two versions.

### Removed

- Remove the redundant per-transport atom files `atoms/fw/fw_verify_system_version_cli.yaml`, `atoms/fw/fw_verify_system_version_telnet.yaml`, `atoms/fw/fw_check_bvi_interface_config_telnet.yaml`, and `atoms/fw/fw_check_bridge_domain_telnet.yaml` after merging their SSH/Telnet variants into the unified transport-aware ops. Legacy op_ids remain dispatchable through `DEPRECATED_OP_MAP`.

### Fixed

- Fix the idempotent "target already absent" semantics missing across the whole object family (12 delete operations): the device answers a delete of an object that is not there with a plain 400 (`eObjGetNoExist`, or `eRequestParam` "Couldn't found obj-dom-边界-030 from DB"), and nothing in the registry, the atoms, or the runners declared that this reply means the target state is already reached. Measured on the object-manage .52 campaign (`exec-20260924-obj-verify*`, first three rounds: 468 runs): 177 such replies — `fw_delete_ip6pool_object` 89, `fw_delete_ip6pool_group` 50, `fw_delete_customappobj` 25, `fw_delete_domainpool` 9, `fw_delete_ippool_group` 3, plus `fw_delete_object` 1 that the registry already covered. None of them reached `cleanup_failed`: their forward step had not applied a mutation, so the framework took the "nothing to undo" pass-through. The gap is that the reply is indistinguishable from a real failure in the record, so a consumer classifying on the device error code reports residue for an object that is already gone — which is what happens the moment the forward step *does* apply a mutation and something else removes the object first (a case-owned delete step, a re-run, a second cleanup). `fw_delete_domainpool` / `fw_delete_macpool` / `fw_delete_ippool_group` / `fw_delete_ip6pool_group` / `fw_delete_ip6pool_object` / `fw_delete_servicepool` / `fw_delete_servicepool_group` / `fw_delete_customappobj` / `fw_delete_batch_filetypeobj` / `fw_delete_geoip` / `fw_delete_localcert` / `fw_delete_batch_localcacert` now join `IDEMPOTENT_ERROR_TYPES`, their atoms declare `idempotent: true` with `RESOURCE_NOT_FOUND` in `error_types`, and the unified failure branch in `runner/domainpool.py`, `macpool.py`, `ippool_group.py`, `ip6pool_group.py`, `servicepool.py`, `customappobj.py`, `filetype.py`, `geoip.py`, and `cert.py` calls `raise_if_resource_not_found` as `object.py` already did (`fw_delete_ip6pool_object` routes through `object.py`, so it needed registry and atom only). The trigger stays the device explicitly answering "not found" (structured error code, or the generic code with a message marker), so registering an operation never turns a real failure into an idempotent success and unregistered operations stay immune; the runtime error code stays `RUNNER_CONFIG_REJECTED` (exit 48) with the idempotency keys added to `details`. Verified live on 10.113.55.52 from the local source tree: deleting an absent object returns exit 48 with `details.error_type=RESOURCE_NOT_FOUND`, `details.idempotent=True`, `details.idempotent_source=atoms/fw/fw_delete_domainpool.yaml#idempotent`, and the consumer keeps it out of `CLEANUP_FAILED` while marking `data.rollback_idempotent`. `validate_idempotent_registry()` keeps registry, atoms and runners in step. Distinct and not covered here: a transport-level 502 with a non-JSON body carries no structured error code at all (one occurrence in the same campaign, `fw_delete_domainpool`, where the object was already gone) — that class needs a retry-once policy, not an idempotency declaration.
- Fix the idempotent "target already absent" normalization still missing for `fw_delete_interface`, whose rollback reported `cleanup_failed` although the device had explicitly answered "interface unknown" (strategy-config run-20260921-190022: 3 false-positive cleanup errors, cases 028/029/030 — the cleanup step deletes a subinterface that the create-step rollback had already removed). The runner failure branch in `runner/interface.py` now calls `raise_if_resource_not_found` like `nat.py` / `policy_route.py` / `timeobject.py`, `eIntfGetTypeByName` joins `RESOURCE_NOT_FOUND_ERR_CODES`, the op joins `IDEMPOTENT_ERROR_TYPES`, and the atom declares `idempotent: true` with `RESOURCE_NOT_FOUND` in `error_types`. Measured device reply 2026-09-21: 400 `eIntfGetTypeByName` "unknow interface GE0_3.100" (14 occurrences across past runs, every one of the form `unknow interface <bond1|GE0_3.100|bvi1>` with no other wording). Semantics stay conservative: the real-failure counterexample `eIntfisRefed` ("interface is referenced") is a different error code and keeps reporting `CLEANUP_FAILED`, and the unregistered `fw_config_interface` / `fw_update_interface` / `fw_verify_interface` remain immune — the negative "configure a nonexistent interface" case still fails as before. The contract comment in the delete atoms no longer names `fw_delete_interface` as the counterexample, since that op now carries the contract itself.
- Fix the idempotent "target already absent" normalization missing three operations, which made their rollback failures report `cleanup_failed` although the device had explicitly answered "not found" (strategy-config run-20260921-174814: 7 false-positive cleanup errors). `fw_delete_nat_snat` / `fw_delete_nat_dnat` now declare `idempotent: true` with `RESOURCE_NOT_FOUND` in `error_types`, `fw_update_policy_route` gains the same `error_types` entry (its `idempotent: true` was already declared but unusable — no `RESOURCE_NOT_FOUND` enum and no registry entry), all three join `IDEMPOTENT_ERROR_TYPES`, and the shared failure branch in `runner/nat.py` calls `raise_if_resource_not_found` like `policy_route.py` / `timeobject.py` already did. Measured device replies 2026-09-21: NAT 400 `eRequestParam` "Couldn't found 1 from DB"; policy-route update 400 `ePolicyRouteIdNotExist` "策略路由不存在". The runtime error code stays `RUNNER_CONFIG_REJECTED` (exit 48) and only `details` gains the idempotency keys, so negative-case judgement is unchanged; `resource_not_found_error` / `raise_if_resource_not_found` grew an optional `extra_details` so the NAT branch keeps its `response_keys` diagnostic key (append, never replace).
- Fix NAT rule deletion (`fw_delete_nat_snat`, `fw_delete_nat_dnat`, `fw_delete_nat_static`) sending the rule id in a JSON body: the device treats a DELETE without an `id` query value as a delete-all request and rejects it with 400 `eRequestParam` ("Delete all ... not supported in generic delete operation"), so every NAT cleanup step failed. The id now travels as `?id=<string>` with no JSON body, matching `fw_delete_iptun` / `fw_delete_interface` / `fw_delete_ipsec_policy`. Verified on DUT3 2026-09-21: `DELETE /api/v1/iterate/natdnat?id=2` returns 200 `{"msg":"success"}` while the body form returned 400.
- Fix `time-object update --payload-json/--payload-file` dropping the required `id`: the escape-hatch payload was sent verbatim, so `PUT /api/v1/timeobject` received `{"val":{...}}` without `id` and the device rejected it with 400 "请求中没有id字段". The id is now injected from `--id` when the raw payload omits it (still passed through unchanged when it already carries `id`).

### Security

- Document that only the `ptm-atomic run` allowlist can connect to devices or push configuration, while other CLI commands remain cache/query/validation commands.
- Document the sensitive-information boundary for user-facing examples; the only allowed password-policy literal remains `Ngfw@123`.
- Document `.gitignore` hygiene for `.input/`, `process/`, `checkpoints/`, generated local `AGENTS.md`, local agent config, caches, and logs as process/runtime artifacts rather than delivery docs.
- Extend adapter validation and the default security scan to cover `adapters/`, rejecting runtime-sensitive adapter fields or values and hidden `.input/capacity` dependencies.
- Keep runner runtime material out of repository files; login accepts password material only through environment variables and writes session files outside the repo by default.

## atoms-v0.1.0 - 2026-05-13

Initial operation-library contract baseline.

### Added

- Define schema v1 terminology around `op_id`, `device_type`, mapped `parameters`, fixed `returns`, `deprecated_by`, and `since_version`.
- Define the current `op_id` naming pattern: `^(fw|tg|mock|sw)_[a-z]+_[a-z0-9_]+$`.
- Define the controlled verb baseline: `create`, `delete`, `update`, `apply`, `rollback`, `verify`, `start`, `stop`, `reset`, `capture`.
- Define the initial changelog format and release-note categories.

### Changed

- None.

### Deprecated

- Historical schema wording such as `operation_id`, `device`, `parameters` arrays, `output_schema`, `since`, `reason`, and `replaced_by` is retained only as migration context and is not accepted by schema v1.

### Removed

- None.

### Fixed

- None.

### Security

- No credential, token, private key, or production endpoint data is included in the baseline examples.

## cli-v0.1.0 - 2026-05-13

Initial CLI version stream placeholder.

### Added

- Reserve the `cli-vX.Y.Z` tag stream for future `ptm-atomic` package releases.

### Changed

- None.

### Deprecated

- None.

### Removed

- None.

### Fixed

- None.

### Security

- None.

## Maintenance Rules

- Add operation YAML, schema, package, naming, and documentation changes under the next `atoms-vX.Y.Z` section.
- Add CLI command, packaging, dependency, and runtime behavior changes under the next `cli-vX.Y.Z` section.
- Use `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, and `Security` consistently.
- Record `op_id` renames as `Deprecated` for the old operation and `Added` for the replacement.
- Keep `Unreleased` at the top and move entries into a versioned section during release preparation.
