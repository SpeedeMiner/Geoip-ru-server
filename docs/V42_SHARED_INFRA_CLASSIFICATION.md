# v42 SHARED_INFRA classification-only

Ordinary SHARED_INFRA is inventory and provenance only. It cannot admit an IP
merely because the origin is in the company registry. Regional ASN admission
uses the frozen RIR RU/BY/KZ ASN registries, independently of company class;
regional resource registration, reviewed static/operator routes, CORE_CORPORATE,
LOCAL_CLOUD, BYOIP and VERIFIED_SERVICE_OVERLAY retain their existing policy.
LOCAL_CLOUD is an attribute of SHARED_INFRA and retains its existing protection.
PRIVATE and mandatory exact/Telegram blocks keep precedence. No thresholds or
client publication paths change. The legacy fallback is unchanged.

The raw ASN inventory is retained in existing sidecars; the v42 manifest binds
the selected origins, both regional ASN registries, company registry/policy
and static overrides by SHA-256. Automated ASN research (`v42_asn_research.py`)
classifies regional ISPs, hostings, and transit providers as ordinary `SHARED_INFRA`
(`classification-only-v1`), never granting standalone `DIRECT` authority. DIRECT provenance includes a separate
shared-infrastructure-classification layer for surviving ordinary SHARED_INFRA
addresses (not an admission layer). Independent overlay/release validation
reconstructs the new admission union; historical manifests continue to use
their original classification semantics in provenance audits.

The PR-only offline A/B audit replays the prior main and the candidate against
the same retained inputs, review date and tools. It reports exact removed CIDRs,
ordinary shared ASN/company, delegated RIR/country evidence (registration, not
geolocation), and checks DIRECT golden fixtures. Provider attribution alone
does not prove service availability; any critical-provider loss requires review.
