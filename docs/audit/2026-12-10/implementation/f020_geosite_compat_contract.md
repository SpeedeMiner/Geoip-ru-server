# F-020 — GeoIP / Geosite cross-repository compatibility (read-only)

Status: **Addresses F-020, offline contract layer only; runtime client acceptance pending.** No production files, workflows, registries, published artifacts or external repository are modified. No automatic admission or routing change.

## Pinned evidence

Checked on 2026-12-11 UTC (12 December UTC+5), exclusively via GitHub API:

- GeoIP main: [877fede6a15457cb30c3b96abe90171d0ac01eac](https://github.com/SpeedeMiner/Geoip-ru-server/tree/877fede6a15457cb30c3b96abe90171d0ac01eac).
- GeoIP release: [36150d98e0575e2527dda436c950968aa1eae189](https://github.com/SpeedeMiner/Geoip-ru-server/tree/36150d98e0575e2527dda436c950968aa1eae189), schema-3 publication manifest binds that main SHA, [run 48843185586](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/48843185586), attempt 1; build and publish successful.
- Geosite main: [d0898ba83de95c3ddfb54673baae5a25722e1835](https://github.com/SpeedeMiner/Geosite-ru-light/tree/d0898ba83de95c3ddfb54673baae5a25722e1835); release branch: [4c4fbad4394f19d4a544ee8fd4761bac24482493](https://github.com/SpeedeMiner/Geosite-ru-light/tree/4c4fbad4394f19d4a544ee8fd4761bac24482493). These are branch revisions, not proof that rolling assets were fetched or binary-equivalent.
- FINDINGS.tsv F-020 and EVIDENCE.md identify the IP-only routing matrix and missing cross-repo domain-first contract. Confirmed by reading validate_v41_routing_matrix.py:67–98. Existing DNS/client tests are not replaced.
- GeoIP README, Geosite README, v41_release_manifest.py, build_v41_srs.py, build_v41_mrs.py, validate_v41_release_gate.py, F-048 panel and production workflow examined. No large IP dumps, binaries or archives retrieved.

## Four-layer baseline

| Layer | Evidence from pinned baseline | Status |
| --- | --- | --- |
| 1. Artifact / transport | All 8 GeoIP and 9 Geosite exact documented URLs matched the frozen contract via API text comparison. Schema-3 manifest contains all 16 required entries. Client sizes declared: DAT 179773 B, RU SRS 64740 B, PRIVATE SRS 228 B, RU MRS 75598 B. | PASS (documented interface and manifest metadata); actual delivery bytes not independently fetched |
| 2. Binary / equivalence | Production run 48843185586 build step “Compile and verify sing-box and RU-only mihomo rule-sets from the Full DAT” success; code checks interval equality on both AFs. | PASS (existing production CI evidence); independent F-020 decoder run requires local snapshot |
| 3. Routing / boundary | Existing prepublication hard policy gate success; release quality report hard_direct=0 and unprotected=0 for IPv4 and IPv6, gate rejects RU/PRIVATE and effective block overlap. F-048 panel: 22 rows (4 PROXY, 11 PRIVATE, 4 DIRECT, 3 OBSERVE). | ROUTING_CONFLICT_RISK (documented priority difference); independent panel and hard-union execution pending |
| 4. Breaking guard | Frozen contract and standalone offline unit fixtures added. | Requires CI/local execution; no claim of successful new validator run |

No new validator baseline execution was performed in the API-only environment. The static checks above are not substituted for independent binary decoding or an F-048 evaluation. The existing baseline evidence is not evidence of the PR's candidate result. No end-to-end Xray/sing-box/mihomo DNS/sniffing measurement was made.

## Client interface

GeoIP rolling release is `latest-geoip-client-v41`, not the bare tag v41. GitHub download URLs use `releases/download/latest-geoip-client-v41/`, CDN uses `@cdn/`. Geosite rolling DAT is `latest-optimized/geosite_RU.dat`; documented SRS/MRS raw and CDN paths use the Geosite release branch. The exact URL inventory is in the frozen JSON. Tag/tree pointers and rolling assets are not interchangeable; pin both repositories' releases, check hashes, and record source and release commit identities. The release manifest is `geoip_RU_v41_release_manifest.json`, schemas 2 and 3; schema 3 requires the RIS input asset. Client bytes and their checksum sidecars are compared against the manifest; other required asset metadata is checked, not archive contents.

| Client | IP | Domain |
| --- | --- | --- |
| Xray/V2Ray | geoip_RU.dat, wire categories RU and PRIVATE; ext:geoip_RU.dat:ru / :private | geosite_RU.dat, documented ext:geosite_RU.dat:ru / :block |
| sing-box | geoip_RU.srs and geoip_PRIVATE.srs, v1 pure ip_cidr rule-set | geosite_RU.srs / geosite_BLOCK.srs, documented binary v1, domain/domain_suffix |
| mihomo | geoip_RU.mrs, ipcidr, PRIVATE from native MetaCubeX GeoIP | geosite_RU.mrs / geosite_BLOCK.mrs, behavior domain |

PRIVATE MRS and its sidecar are forbidden: existing mihomo reverse conversion has IPv4-mapped IPv6 trouble; native PRIVATE is not asserted interval-equal to GeoIP PRIVATE. Client-side rule-set tags are configuration identifiers, not embedded SRS/MRS category labels. BLOCK is a domain category, not an automatic PROXY/BLOCK action. No assumption that all BLOCK entries must use PROXY or that all domain DIRECT entries must be IP DIRECT.

## Target policy model (both address families)

| Known destination and rule matches | Expected abstract route |
| --- | --- |
| IP in PRIVATE, even with explicit domain match | PRIVATE (client-defined local/direct handling) |
| Known domain explicitly PROXY (including simultaneous explicit DIRECT) | PROXY |
| Known domain explicitly DIRECT, no PROXY match | DIRECT |
| No domain rule; literal/resolved IP in RU | DIRECT |
| No domain rule; IP outside RU/PRIVATE | PROXY |
| DNS failed / name unavailable and no usable IP | PROXY fallback, unless explicit domain rule already matched |

This requested PRIVATE-first matrix is a normative offline model. The current GeoIP README instead documents domain PROXY, domain DIRECT, PRIVATE/RU, then fallback; the audit flags that as ROUTING_CONFLICT_RISK, not a production edit. The model does not prove equivalent real client behavior: DNS, sniffing, QUIC, no-resolve, rule precedence and independent PRIVATE databases can affect it. Domain-only DIRECT must not be promoted to IP DIRECT just to improve apparent recall. F-048 PROXY and PRIVATE sentinels are checked against effective interval scopes (including priority carving by the existing F-048 reader). Shared CDN IP-only access is checked against mandatory hard exclusions and the panel, not inferred from domain labels. DIRECT panel misses are risk findings, not automatic admission.

Classifications: BREAKING_CONTRACT_VIOLATION (missing/renamed/corrupt interface, mismatched intervals, invalid evidence, PRIVATE or hard leak, PROXY/PRIVATE panel conflict); ROUTING_CONFLICT_RISK (documented priority divergence or DIRECT sentinel miss); ADVISORY_DRIFT (additional manifest assets or unbound equivalent exports); COMPATIBLE (evaluated checks agree). Reports contain aggregates and evidence hashes, not CIDR dumps. An unevaluated layer is not PASS.

## Offline gate

Use trusted, local decoder executables for the versions pinned by the snapshot/build. Supply local README copies at the candidate revisions, the release manifest, all four binaries and four checksum sidecars from one pinned GeoIP snapshot, and the effective mandatory hard CIDR union for that same snapshot (explicitly generated from verified production policy inputs, including the full official Telegram feed and other mandatory exclusions). Do not substitute a raw resolver feed or only panel sentinels. The hard gate source distinguishes exemptible Antifilter subnet observations from mandatory hard exclusions; include all effective hard exclusions without inventing exclusions. The caller is responsible for completeness and snapshot provenance of this exported union. No network call is made by the validator; it invokes only explicitly supplied local decoder executables. The Geosite side currently verifies documented interface, not actual Geosite binary content or live DNS.

From repository root, after staging those local inputs:

```bash
python3 -m py_compile .github/scripts/audit_v42_geosite_compat.py .github/scripts/test_audit_v42_geosite_compat.py
ruff check .github/scripts/audit_v42_geosite_compat.py .github/scripts/test_audit_v42_geosite_compat.py
python3 -m unittest discover -s .github/scripts -p 'test_audit_v42_geosite_compat.py' -v
python3 -m unittest discover -s .github/scripts -p 'test_*.py'
python3 .github/scripts/audit_v42_geosite_compat.py \
  --as-of 2026-12-11T19:54:00Z \
  --contract .github/eval/v42-geosite-compat-contract.json \
  --artifacts /path/to/pinned-geoip-assets \
  --manifest /path/to/pinned-geoip-assets/geoip_RU_v41_release_manifest.json \
  --geoip-readme /path/to/pinned-geoip-README.md \
  --geosite-readme /path/to/pinned-geosite-README.md \
  --rolling-tag latest-geoip-client-v41 --geosite-tag latest-optimized \
  --panel .github/eval/v42-ground-truth-panel.tsv \
  --hard-cidrs /path/to/effective-mandatory-hard.txt \
  --sing-box /path/to/pinned/sing-box --mihomo /path/to/pinned/mihomo \
  --json-out /tmp/f020.json --md-out /tmp/f020.md --fail-on-breaking
```

Exit 1: breaking (invalid frozen contract always fails). Exit 2 in strict mode: binary evidence incomplete (or invalid invocation). Exit 0: no breaking finding and no unbound export in strict mode; inspect advisory/risk findings separately. When compilers are unavailable, pass `--ru-srs-json`, `--private-srs-json`, `--ru-mrs-cidrs` instead of the corresponding compiler. These are caller-provided equivalents, not proof of the actual binary's decoded content; strict mode cannot accept them as fully verified. Tests mock only the local external decoder process, use synthetic CIDRs and real DAT encoding/parsing; they require neither network nor installed clients. No workflow is added or manually dispatched.

Before any future Stage 3 or Geosite interface change, compare candidate to frozen contract, rerun offline gate with pinned paired inputs and record both revisions plus artifact hashes. A contract version change must be explicitly reviewed in both projects and must not silently overwrite v41 names. Actual client behavior and paired domain binary tests (domain-known, IP literal, DNS failure, disabled sniffing, shared IP, IPv4/IPv6) remain separate acceptance work. No claim of runtime closure of F-020.

Production coverage: expected delta exactly zero by new-file-only scope, not a measured candidate interval delta. Existing PR CI and pinned-input replay are required to measure regression. HOLD unchanged; no hold/review scheduling code touched. Rollback after a future merge: revert the PR commit(s) in a separate branch using git revert, without touching release/cdn. No merge requested.
