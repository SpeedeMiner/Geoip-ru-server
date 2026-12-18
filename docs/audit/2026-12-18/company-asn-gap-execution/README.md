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

Each registry/policy pair has identical ASN sets. The 260 are exactly expanded minus production, with none removed. RU 143, BY 60, KZ 57; proposed CORE 78, SHARED 182, of which 62 LOCAL_CLOUD flags. All are RESEARCH_REQUIRED.

The PR registry copy contains one excess hyphen at zero-based byte offset 17838, line 221 (AS42661, `DM LLC (DETSKY-MIR-AS)`). Deleting that byte yields `DM LLC (DETSKYMIR-AS)`, 43576 bytes and SHA-256 `61c3a8b2ac9b3f59b8d10ce0422f30fda93e802320fc838cff490111c24ab97d`, exactly the documented upload digest. The PR snapshot is retained unchanged for provenance. The separate 156-ASN hosting inventory and original delta upload were unavailable. AS44051, AS199524, AS203755, AS215439, AS198037 remain outside the cohort.

## Execution

Authoritative state pull from state branch `59f0fe9a64402abc4c93f2115addd8ee7575c612` (version 17, 176 candidates). AS34533 already had EVIDENCE_INSUFFICIENT; AS51604 and AS57378 were NEW. The local import adds 257 new IDs and annotates provenance on all 260; repeat adds zero. The checked-in seed is not used to replace the authoritative queue.

A controlled `company_gap_research` dispatch uses the fixed inventory and does not call the admission planner or publish a PR. It limits research to 1–50 due imported candidates with 1200-second budget. State publication uses the existing main-only CAS/semantic merge gate. Local execution uses `geoip-ctl maint state-sync pull`, `maint asn-audit --state <local checkpoint> --import-candidates <candidate TSV>`, `maint asn-audit --state <local checkpoint> --research-imported --release-dir <verified release> --max-research 50 --budget-seconds 1200 --output <report>`, then existing `maint state-sync push` and readback. No proposed classification or external TSV text enters independent evidence.

DAT release ref `fa0f499204f0fc297ac5a4963c4438065b405b43`, source `34cdf232ddb3200578b4b4ee355b8f47f149b894`, SHA-256 `26a8aee0fbf39bd6758e2bf2f387b0bee76a12c71b36d9d9a58a0b1e00b980c8` matched its release manifest. Release masks require exact bytes; on Windows the checked-out Telegram TXT had CRLF, and the separate policy snapshot was restored to the Git blob's LF bytes (SHA `3ecd072cedf72eceee6961b18a51e37f905d5ce4a656a5d24cf5fea63e6ec651`). No production input edit.

Research is in progress. Native research v3 is advisory, RPKI and prefix WHOIS sample at most two routes, and MOAS, complete transfer history and infrastructure-purpose verification require more evidence before admission. A positive uncovered interval is only a measured gap, not proof of eligible DIRECT coverage. The production registry changes in this PR are zero.
