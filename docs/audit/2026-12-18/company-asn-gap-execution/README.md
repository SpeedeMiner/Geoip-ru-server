# Company ASN gap execution (PR #221)

Base `34cdf232ddb3200578b4b4ee355b8f47f149b894`; source PR `faee780ce6e4b659b5cbffdeeaeb14f85bd498f4`. Research-only, no admission authorization.

## Source reconciliation

| Input | Bytes | SHA-256 | Unique ASN |
| --- | ---: | --- | ---: |
| Production registry | 23329 | `9e92d358c1f2351449243307ec2a1b777495f2c1a672ffbb8311b8f35095f17a` | 275 |
| Production policy | 25797 | `e5652c877087f84fef813554f384995d55abcefcbe54eb0c53a4eb44262e9a39` | 275 |
| PR expanded registry | 43577 | `d822c9be0be780465558dadc15180c802c9e203f97768adb57b236143b47a214` | 535 |
| PR expanded policy | 54399 | `5869337906379dcee903677501aabce0941b0f8cfa8294817a5d96b2266f2260` | 535 |
| Candidate inventory | 12066 | `342d62b99c8b1f812e64fdf8d0bf0e51cbdebfe5fc55ab1fcaa4036f42567ac4` | 260 |

Each registry/policy pair has identical ASN sets. The 260 are exactly expanded minus production, with none removed. RU 143, BY 60, KZ 57; proposed CORE 78, SHARED 182, of which 62 LOCAL_CLOUD flags. All are RESEARCH_REQUIRED. No candidate intersects the corporate registry, service overlay or Global Infrastructure Guard ASN list. Four already appear in the loss-monitoring priority list (AS6697, AS9198, AS21299, AS25106), and three of those appear in the additional audit list. These are existing monitoring scopes; they do not establish corporate admission.

The PR registry copy contains one excess hyphen at zero-based byte offset 17838, line 221 (AS42661, `DM LLC (DETSKY-MIR-AS)`). Deleting that byte yields `DM LLC (DETSKYMIR-AS)`, 43576 bytes and SHA-256 `61c3a8b2ac9b3f59b8d10ce0422f30fda93e802320fc838cff490111c24ab97d`, exactly the documented upload digest. The PR snapshot is retained unchanged for provenance. The separate 156-ASN hosting inventory and original delta upload were unavailable. AS44051, AS199524, AS203755, AS215439, AS198037 remain outside the cohort.

## Execution

Authoritative state pull from state branch `59f0fe9a64402abc4c93f2115addd8ee7575c612` (version 17, 176 candidates). AS34533 already had EVIDENCE_INSUFFICIENT; AS51604 and AS57378 were NEW. The local import adds 257 new IDs and annotates provenance on all 260; repeat adds zero. The checked-in seed is not used to replace the authoritative queue.

A controlled `company_gap_research` dispatch uses the fixed inventory and does not call the admission planner or publish a PR. It limits research to 1–50 due imported candidates with 1200-second budget. State publication uses the existing main-only CAS/semantic merge gate. Local execution uses `geoip-ctl maint state-sync pull`, `maint asn-audit --state <local checkpoint> --import-candidates <candidate TSV>`, `maint asn-audit --state <local checkpoint> --research-imported --release-dir <verified release> --max-research 50 --budget-seconds 1200 --output <report>`, then existing `maint state-sync push` and readback. No proposed classification or external TSV text enters independent evidence.

DAT release ref `fa0f499204f0fc297ac5a4963c4438065b405b43`, source `34cdf232ddb3200578b4b4ee355b8f47f149b894`, SHA-256 `26a8aee0fbf39bd6758e2bf2f387b0bee76a12c71b36d9d9a58a0b1e00b980c8` matched its release manifest. Release masks require exact bytes; on Windows the checked-out Telegram TXT had CRLF, and the separate policy snapshot was restored to the Git blob's LF bytes (SHA `3ecd072cedf72eceee6961b18a51e37f905d5ce4a656a5d24cf5fea63e6ec651`). No production input edit.

Native research v3 is advisory and samples at most two prefix WHOIS and RPKI requests. The supplemental offline Go report evaluates every observed origin-prefix pair against the published RIS, RIR and VRP snapshots. Legal ownership and whole-prefix infrastructure purpose still require independent confirmation before admission. A positive uncovered interval is only a measured gap, not proof of eligible DIRECT coverage. The production registry changes in this PR are zero.

## Corroborating route and registration evidence

The current release snapshot `geoip-v41-snapshot-50272080880.1` includes a manifest-bound RIS archive SHA-256 `bc2c0f325deb29ca7a9c977bd5b7331633383211014609ac339f58486b092358` (IPv4 2026-12-18 10:04:05 UTC, IPv6 09:49:28 UTC) and registry archive SHA-256 `c875b0e9e3e7edbfd8653e55ee483dc7662a3cdaf78fe09ff536fd9be98037b1`. The previous published RIS archive `geoip-v41-snapshot-50148393636.1` SHA-256 `ae3c16853ff360cacd44ebc99329b8cc4982519ffe9513161b5cd05994744366` supports a two-snapshot route change comparison. Both snapshot and live RIPEstat originate from RIS and are not independent voting families. [Current release](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-50272080880.1), [previous release](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-50148393636.1).

The public VRP export downloaded from `https://rpki.cloudflare.com/rpki.json` at 11:01:32 UTC was built at 10:42:34 UTC, 109,371,899 bytes, SHA-256 `d48ac3c99365b91065ccbadacb2e9cf486f00fa4282a7711a2042f6af49bb53f`, 1,049,087 unique VRPs. Its metadata reports 88 nonfunctional CAs and 8 failed ROAs. The report evaluates ROV against the available export using the existing native validator; `NOT_FOUND` means absence of a covering VRP within that export. Neither RPKI nor RIS corroborates corporate identity or prefix locality. [Cloudflare public validator source](https://rpki.cloudflare.com/rpki.json).

RIPE NCC public ASN transfer lists were downloaded at 11:08–11:10 UTC: within-RIR `e511957f28aaef5c17dddbbafd0f16d8c137b18f93ad571765958948b496c0c7`, incoming `495b661e4bae5b7b86bde8c614eda8a3a54aa7ef632953aaf85b844c184e4bd7`, outgoing `d7b84d6db0b2e91d71924acea1d59f7920275c6f5e9cacb1ba616db744331405`. No published transfer entry is not proof that no ownership change occurred. [Within-RIR transfers](https://www-static.ripe.net/dynamic/table-of-transfers/asn/transfers-assignments.json), [incoming](https://www-static.ripe.net/dynamic/table-of-transfers/inter-rir/incoming-asn.json), [outgoing](https://www-static.ripe.net/dynamic/table-of-transfers/inter-rir/outgoing-asn.json).

Run the offline audit from the repository root with the manifest-bound archives, exact policy snapshot, public VRP export, RIPE transfer lists and a stable copy of the research checkpoint:

```sh
go run ./docs/audit/2026-12-18/company-asn-gap-execution \
  --release-dir <release-inputs> --previous-release-dir <previous-release> \
  --data-dir <policy-snapshot> --state <research-state.json> \
  --rpki-sha256 d48ac3c99365b91065ccbadacb2e9cf486f00fa4282a7711a2042f6af49bb53f \
  --as-of 2026-12-18T11:01:32Z --out <report-directory>
```

RIPEstat announced-prefixes is an observation-window dataset, and dates for the exact RIS snapshots are recorded above. Live-only differences require exact current route review. The tool writes the per-candidate table, unmodified candidate evidence records, route observations with exact covering VRPs and RIR registration countries, and per-ASN interval counts. This report uses the union of observed live and pinned RIS routes, shows each source separately, and distinguishes a missing interval from admissible or proven future DIRECT space. All zero-gain coverage must be evaluated independently from classification. A shared network cannot independently grow DIRECT.

## Additional exact-prefix findings (11:10–11:12 UTC)

- AS208295 is a material proposed CORE candidate, with two /24s (512 addresses). AituPay and the National Bank of Kazakhstan identify the payments organization; this corroborates its business purpose. The live RIPE ASN RDAP and PeeringDB requests returned 404. Both exact prefixes had live origin AS208295, but their covering RDAP allocation belongs to the Netherlands (LeaderTelecom) and the public VRP export had no covering ROA. Independent evidence binding the whole two /24s to Aitu's local first-party infrastructure is still absent. Hold. [Company](https://aitupay.kz/), [National Bank register](https://nationalbank.kz/en/news/sistemy-elektronnyh-deneg-kazahstana), [RIPE RDAP](https://rdap.db.ripe.net/ip/188.72.99.0/24).
- AS29226 `2a00:a960::/32`: RIPE transfer history explicitly records transfer to JSC Mastertel in January 2025; current exact prefix-overview returned unannounced, the pinned RIS snapshot observed an origin and RDAP only returned broad EU parent coverage. Shared operator with disputed current route and use. Hold. [RIPE transfer history](https://stat.ripe.net/data/transfer-history/data.json?resource=2a00%3Aa960%3A%3A%2F32).
- AS9198 two residual IPv6 fragments under `2a0:12f8:502::` lie in IANA reserved `200::/7`. Live exact prefix checks reported no announcement, RDAP returned 404. This is not valid new local DIRECT space. Keep out. [RIPE prefix overview](https://stat.ripe.net/data/prefix-overview/data.json?resource=2a0%3A12f8%3A502%3A%3A14%2F126).

Supplementary response evidence (selected public registration and routing fields) is recorded in `gap-prefix-primary-evidence.json`. These manual facts do not rewrite the Go engine's evidence or bypass its planner.

## Initial research PR checks

[PR #222](https://github.com/SpeedeMiner/Geoip-ru-server/pull/222), implementation HEAD `e636878323cadb44f79360aae735cc67a0856111`: build, lint, corporate evidence and publish-preflight SUCCESS; publish, repair, CAS dispatch/resolve/seed/verify intentionally SKIPPED. The controlled workflow dispatch [50282404901](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50282404901) on that HEAD with dry_run=true and max_research=1 succeeded; artifact showed exactly one candidate, PARTIAL_LIMIT, no coverage input errors, automatic_admission=false, production_registry_mutation=false. Both publish-managed-pr and persist-managed-state were SKIPPED. This evidence belongs to the stated HEAD.

## Final research result (2026-12-18 UTC)

All 260 candidates were collected exactly once across six bounded research pages (48, 50, 50, 50, 50, 12). No ASN was lost or repeated. Cursor processed count advanced from 58 to 318. Final authoritative state is version **25**, branch SHA `a0f72a7e7b370ed44f59bf50a39aaf8c967a306f`, source state JSON SHA-256 `309124a534b9ea58098ca13adaa0167492972710e6237501507c046062631430`. All 176 original candidates remain present, plus 257 new candidates, for 433 total. The three pre-existing cohort entries retained their first_seen_at and previous evidence sources; due research advanced attempts AS34533 1→2, AS51604 and AS57378 0→1. The stock v3 state loader added `automatic_admission=false` to 173 unrelated entries whose previous record omitted that field; no previous non-cohort lifecycle, evidence, attempt or scheduling field changed. The scoped loader now avoids unrelated normalization.

All 260 live coverage records are EXACT, tied to DAT SHA `26a8aee0fbf39bd6758e2bf2f387b0bee76a12c71b36d9d9a58a0b1e00b980c8` and mask SHA `7d42837f3901a89ab346c95e701ce6ef06e55fbdae282f41729421f0674120e3` (SHA-256 of the data-manifest asset digest, colon, effective-exclusion asset digest). The initial 48 observations had an incomplete local mask because of CRLF; their coverage was recalculated against the exact LF source bytes, without a second network research. The admission IPv4 mask is the regional admission exclusions, and the IPv6 mask is the reviewed IPv6 admission exclusions. Separate effective, mandatory, PRIVATE and conservative Global Guard route overlaps are in `snapshot-coverage.json`. The report additionally shows higher-priority production corporate route overlaps and candidate-to-candidate overlaps.

| Coverage disposition across observed route union | ASN count |
| --- | ---: |
| Fully covered by DIRECT | 246 |
| Partially covered | 9 |
| No existing coverage | 2 |
| No current routes observed in the two research sources | 3 |
| Positive arithmetic residual after masks | 7 |
| Confirmed protection-only changes | 0 |
| Proven new DIRECT admissions | 0 |

| Country proposal | EVIDENCE_INSUFFICIENT | EVIDENCE_CONFLICTING | ALREADY_COVERED (confirmed shared) |
| --- | ---: | ---: | ---: |
| RU | 76 | 67 | 0 |
| BY | 39 | 20 | 1 |
| KZ | 24 | 32 | 1 |
| Total | 139 | 119 | 2 |

Native advisory recommendations: 56 SHARED_INFRA (of these, two sufficiently corroborated), 204 UNKNOWN. No CORE_CORPORATE or LOCAL_CLOUD candidate passed the required independent purpose and locality evidence checks. Mandatory source errors remain for AS14576, AS48839 and AS208295; these are included in their respective lifecycle counts. The three candidates with no observed routes are AS8563, AS21184 and AS48839. All 260 have a next recheck date in `dispositions.json`. The research record distinguishes geometry from verified ownership and purpose, so a fully covered ASN can still have conflicting or incomplete evidence.

### Exact unique interval residuals

| Observed union / source | IPv4 addresses | IPv6 addresses |
| --- | ---: | ---: |
| Live-window and pinned RIS union absent from DIRECT, before masks | 89,785 | 2,634,336,403,673,076,201,280,174,555,148 |
| Combined union after all evaluated masks, arithmetic upper bound | 23,816 | 2,634,336,403,673,076,201,280,174,555,148 |
| RIPEstat announced-prefixes window after masks | 16,640 | 2,634,336,403,599,289,224,985,336,348,672 |
| RIS exact routes with at least five peers after masks | 16,640 | 2,555,108,241,085,024,887,391,792,398,336 |
| Verified eligible production change | 0 | 0 |

The upper bounds are unions of address intervals, with overlapping candidate space counted once. Seven candidates have an arithmetic residual (AS9198, AS14576, AS29226, AS35104, AS35168, AS42244, AS208295). Six are proposed SHARED_INFRA, with shared/foreign/reserved or disputed use and no independently justified widening of DIRECT. AS208295 is proposed CORE_CORPORATE but both the native investigation (RIPE registration unavailable) and additional prefix allocation checks require a hold. See `snapshot-coverage.json` for exact CIDRs, country intersections and per-ASN unique space. None qualifies for production admission.

RIS contains 11,878 origin-prefix observations for the cohort. Adding the RIPEstat observation window yields 11,895 distinct candidate-origin/prefix pairs. The exact RIS observations report 153 multiple-origin/ambiguous origin rows and 646 low-visibility rows. The previous release comparison found two added and zero removed candidate route pairs. ROV in the public export: 8,466 VALID, 2,967 NOT_FOUND, 418 INVALID_LENGTH, 44 INVALID_ASN. The public RIPE transfer lists contain records for 52 cohort ASN. These historical and registration signals alone do not establish real-world server location or reachability through Russia, and unverified claims remain deferred.

### Admission decision and safeguards

The existing planner dry-run initially proposed AS50685 (SHARED_INFRA) with zero IPv4 gain; AS29355 was deferred by its IPv6 volume cap. Both are sufficiently corroborated shared networks and already fully covered: AS29355 Kcell JSC (KZ) and AS50685 United Networks Ltd. (BY). The explicit `--research-imported --finalize-covered-imported --max-research 0` step records `ALREADY_COVERED` for them and keeps the original research records, previous lifecycle, exact DAT/mask binding and a 14-day recheck. This is idempotent. The existing planner dry-run after authoritative readback returned `has_changes=false`, no selected ASNs. The new planner guard additionally refuses automatic selection of external-inventory entries so any future production proposal must be made separately after all independent policy evidence is satisfied. [Planning result](admission-review.json).

No production PR is warranted. Production files, policy and published release are unchanged. There is no verified direct gain or qualifying protective addition in this execution. The verified positive business-purpose signal for AituPay does not clear the current ASN and exact-prefix evidence gaps. No auto-merge or publication was initiated.

### Deliverables

- `candidate-results.tsv` — 260 per-ASN rows including observed legal holder/organization, classification confidence, coverage, sources, recheck and hold dispositions.
- `candidate-evidence.json` — complete native research state entries for the cohort, including raw acquired evidence, lineage and decision records.
- `route-observations.tsv` — prefix-level origin visibility, covering VRPs, ROV, RIR country counts.
- `snapshot-coverage.json` — exact dual-family interval masks, unique residuals, ASN registration and transfer history, comparative RIS observations.
- `dispositions.json` — confirmed covered shared ASN, unconfirmed, exact coverage groups, potential gaps and recheck dates.
- `batch-results.json` — six page SHA-256 digests, exact processing cursors and all 260 unique IDs.
- `admission-review.json` — planning before and after zero-gain classification.
- `summary.json`, `source-manifest.json`, `SHA256SUMS` — reproducibility and integrity. The offline derivation was run twice on the same authoritative state with byte-identical outputs.

The final local Go test suite (`internal/maint`, `cmd/geoip-ctl`, `internal/ciguard`, and audit report compilation) passed. Final exact-HEAD GitHub CI will be recorded in the PR after it completes.
