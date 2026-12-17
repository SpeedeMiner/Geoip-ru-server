# Wave 15C.1 — минимальный независимый Discovery MVP (review-only)

**Актуализированный план 17.12.2026.** Заменяет прежний чек-лист; [исторический план](https://github.com/SpeedeMiner/Geoip-ru-server/blob/87965d0af9552fa3df2cfe744da3c29c481b09b8/docs/audit/2026-12-10/implementation/wave15c-discovery-adapters.md) сохранён по SHA. Сверено с main `fb06e75219819671fa6c77f1843a8654415dc12d` (исходная ветка behind=47), F-017/F-022. Это R0 изменение задания, не реализация.

**Addresses F-017/F-022; будущая реализация R0** при неизменной production-семантике. #160 merged. Discovery не блокирует #163, #165 или #166. Активация новых live adapters — только после подтверждённой изоляции #165.

## Реализация
- [ ] Переиспользовать текущий Go advisory/quality tooling и имеющиеся observation/lineage/ROV types; добавить минимальную review-only запись source/revision/digest/lineage/AF/time/scope/status и needs_review, только если отсутствует. Не создавать универсальный adapter framework и не менять admission, registry или HOLD.
- [ ] Начать с одного уже доступного и разрешённого источника (например Hydra или W1ZARDZ) и pinned release. Exact union вне RU/PRIVATE/mandatory; учитывать AF, containment и more-specific, не допускать широких supernet по одному more-specific. Сохранить availability/UNKNOWN, lineage и source attribution. Если требуется ROV/geofeed, переиспользовать существующий валидатор по prefix/origin/maxLength, учитывать scope, freshness и MOAS; unknown/mixed не объявлять INVALID.
- [ ] Fail-closed boundary: никакие Discovery observations/candidates не становятся AUTO_APPROVED, Core/HOLD inputs или policy. Публичный output только allowlisted нереконструируемый aggregate, без rows/IP/CIDR/ASN keys/raw provenance payload/credentials. Для ограниченных, смешанных и неизвестных lineage запрет raw и реконструируемых derived в public artifacts/cache/logs/issues/releases/CDN/CAS, включая вложенные archives/manifests. При IPinfo Lite/IPLocate — version/source/CC BY-SA 4.0 attribution, secret redaction; никакого live подключения до проверки лицензии, egress и export policy.
- [ ] Отложить отдельными follow-up без блокировки MVP: IPinfo Lite/IPLocate live pilot, новые geofeed adapters, Cloudflare/AWS/Google/Fastly/Azure/Oracle/BGP pilots, расширенные holdout/precision@K/recall/unique leads, v2fly/BY/ipsum comparison и retire. Уже действующие диагностические источники не удалять без отдельного подтверждения их guard/discovery ценности.

## Приёмка
- [ ] Native targeted fixture tests (positive/negative, v4/v6, interval clipping, unknown/lineage, secret/export denial, отсутствие пути в admission/HOLD); штатный exact-HEAD PR CI PASS. Показать один reproducible review-only aggregate из разрешённого источника/fixture; live pilot и quality yield без данных = NOT_MEASURED, не PASS.
- [ ] Нет отдельного R2 A/B, если дифф действительно R0; текущие production tests/gates остаются обязательными. Никаких новых API credentials, внешних сервисов или недельного ожидания как критерия Ready.

## Общая процедура (для всех четырёх PR)
Перед реализацией проверить текущие main/HEAD, зависимости, behind_by и F-ID; синхронизировать свою ветку один раз при начале работы, без force и без повторных rebase ради изменения base. Использовать GitHub MCP, atomic Git Data commits, expected_sha, штатный PR CI точного HEAD. Локальные target tests только при доступной среде; не разворачивать заново Go и архивы. Не ждать CI polling. Сохранять принятые доказательства с SHA/run ссылками; повторять только изменённый путь, обязательные CI/gates и требуемую R2 приёмку. Scope, blockers, PASS/Ready фиксировать в PR; merge только по разрешению. Production v42, клиентский контракт v41, RU∩PRIVATE=0, RU∩mandatory=0, точная AF parity DAT/SRS/MRS, PRIVATE DAT=SRS, HOLD≤48ч без продления и приоритет hard/PRIVATE неизменны.


## Wave 15C.1 — offline positive gap implementation

Addresses F-017/F-022/F-025/F-028 (partial, not closure of all audit findings). R0: existing production workflow, admission, HOLD, registries and client artifacts untouched. #214 already recovered 70,144 IPv4; that admission is not repeated.

- [x] Shared exact AF interval arithmetic using ipset; eight allowlisted category slots (v2fly RU/BY/KZ, Loyalsoldier RU/BY, Hydra DIRECT/WHITELIST, W1ZARDZ). Missing or corrupt slots UNKNOWN; combined and source-exclusive results are partial when any slot is unavailable. v2fly checksum pair verified; release manifest, DAT and mandatory masks bound to pinned inputs.
- [x] Offline scoped RIS route index input with independent file digest, most-specific clipping, deduplicated origin set, MOAS UNKNOWN, exact in-memory prefix/source attribution; known ASNs are not filtered. All positive-feed lineages remain unresolved, never independent locality claims.
- [x] Aggregate-only CLI `geoip-ctl audit discovery-gaps`; no network, output path, state write, credentials or workflow changes. Exact observations/candidates deliberately excluded from JSON. No new license/export authorization; no restricted/live datasets added.
- [x] Fixture tests of Hydra and v2fly paths, IPv4/IPv6, partial masks, duplicates, unique/union, UNKNOWN, MOAS and aggregate export. Execution pending exact-HEAD CI.
- [ ] Prefix-level locality/ROV evidence verification and Tier 1/Tier 3 classification for eligible leads (not the same as excluded P/H intervals); integrate with existing maint review state and due recheck only after exact evidence/lineage/export authorization. Currently unambiguous BGP leads are Tier 2, other leads UNKNOWN. No automatic approval or confirmed gain.
- [ ] Real pinned snapshot run, source license/lineage review before any row export, validated source yield and actual acquisition cost; NOT_MEASURED until measured. Regular execution via #165, not here.

Offline invocation: use the existing restored, independently verified release DAT/data manifest/hard input, same-generation registry inputs, upstream raw directory and provenance TSV pinned by SHA-256, and capture time. Optional RIS inputs are existing scoped `ris_routes_v4.tsv` / `ris_routes_v6.tsv` and independent digests; without them all eligible leads are UNKNOWN. The CLI reports aggregate metrics only. Fixture reproduction: `go test ./internal/audit -run TestPositiveDiscovery -v`. No live adapters, no new workflow. Full MVP acceptance pending.
