# v42 — снятие фиксированных лимитов reviewed operator prefixes и проверка пробелов известных ASN

Дата: 2026-12-18. Base: `59dc7820ee10f58c276d788799b86554505656d8`. Риск реализации: R2 (изменение допустимых входов admission), ожидаемая production-дельта на неизменном реестре 0/0. Начальный plan-only commit — R0, не реализация.

## Цель и подтверждённый контекст

Точность DIRECT/PROXY, а не рост количества CIDR. Снять искусственные ограничения /23 IPv4 и /64 IPv6 только для вручную проверяемого реестра `.github/data/v41-reviewed-operator-prefixes.tsv`, затем выяснить, какое обоснованное покрытие ранее не получило защиту из-за лимитов. Не расширять production в этом PR: любые новые записи — отдельный R2 после review.

Addresses F-025/F-028 (проверка известных ASN и net-new gain); F-008/F-009/F-026 — связанные ограничения доказательств, не заявляется их закрытие. Сверено с FINDINGS.tsv и main: оба `policy_input.go` (internal/policy и .github/scripts/geoip-v37-builder), строки 170–219, ограничивают именно reviewed-operator, содержат 33 точных исключения IPv4. Ошибочная строка приводит к ошибке реестра, а не молчаливому обрезанию сети. Отдельный ASN extraction не подчиняется этому конкретному лимиту. Исторический документ политики явно оставил подтверждённый на тот момент `38.180.36.0/22` вне таблицы по размеру (ARIN follow-up); текущее покрытие/назначение ещё нужно установить. #213 B23 подготовил 30 пар (+18688 IPv4/0 IPv6 потенциально), 7 широких пар; #214 уже merged. Не повторять принятые исследования #213, не считать старую дельту актуальной без сверки release. PR #213 Ready; его merge не является зависимостью для снятия лимита.

## План и чек-лист

### A. Минимальное изменение валидаторов (R2)
- [x] Сверены точный base `59dc7820ee10f58c276d788799b86554505656d8`, кодовый HEAD `d630725fa2bb660fda999b53b301411b688cb61b`, родитель `36d743c0d044aa7db0a5521014fc43a0a74a4765`, diff, тесты и review threads.
- [x] В обоих readers удалены только отдельные ограничения `/23` IPv4 и `/64` IPv6 для `reviewed-operator`, а также 33 точных исключения, разрешавших отдельные широкие IPv4-префиксы.
- [x] Сохранён общий `validPolicyServiceRoute` (включая прежние границы `/8` IPv4 и `/24` IPv6), запрет `/0`, каноничность, regional country, canonical ASN, непустой реестр, SHA-256, дубликаты и overlap. Другие реестры и guards не затронуты.
- [x] В обоих тестовых наборах добавлены positive cases для IPv4 `/22`, `/18`, `/23` и IPv6 `/32`, `/48`, `/64`; negative/boundary cases для IPv4 `/7`, IPv6 `/23`, обоих `/0`, malformed/non-canonical CIDR, не-региональной страны, ASN 0, duplicate и overlap.
- [x] Обновлена норма в `docs/GEOIP_RU_V41_POLICY.md`. Клиентский контракт v41, Global Infrastructure Guard, mandatory hard exclusions, PRIVATE, HOLD и корпоративные классы не менялись.

### B. Review-only исследование пропущенного покрытия
- [x] Переиспользованы итог B23 и готовый R2-пакет #213 (30 exact pairs, +18 688 IPv4 / 0 IPv6 потенциально на snapshot #213), а также уже merged #214 (33 exact pairs, +70 144 IPv4 / 0 IPv6). Ни один из этих пакетов повторно не предложен.
- [x] Сравнены опубликованный production RU из baseline artifact и candidate exact-HEAD build по нормализованным интервалам. Региональный selected route set: 23 819 уникальных prefix (21 640 IPv4, 2 179 IPv6); корпоративный route set: 5 305 prefix (4 891 IPv4, 414 IPv6), являющийся подмножеством регионального набора. Отдельно проверен CORE subset: 484 IPv4 + 121 IPv6.
- [x] Для каждого AF получены FULL/PARTIAL/NONE counts и адресные gaps; corporate и CORE рассмотрены отдельно. UNKNOWN оставлен как отдельный класс, где назначение/актуальность доказательств недостаточны; полной классификации UNKNOWN не требовалось.
- [x] Причины остатка разделены: exact reviewed-RKN host exclusions, four pinned foreign IPv6 /48, текущая видимость RIS ниже порога, historical assignment/hosting uncertainty, а также разница входных source snapshots. Ни один gap автоматически не объявлен ошибкой PROXY.
- [x] Проверены исторические широкие кандидаты `38.180.36.0/22 AS58061`, `2a02:1e1::/32 AS42065`, изменение `2a09:7c47::/32 AS33993` и географические исключения AS218750. Для широких/конфликтных диапазонов оценивались origin, RPKI/RIR, more-specific/MOAS и assignment evidence по необходимости.
- [x] Установлен компактный review-only результат с FULL/PARTIAL/NONE/UNKNOWN, gap, возможным net-new, exclusions и решением. Ни один новый CIDR/ASN не добавлен в production.

### C. Приёмка
- [x] Production registries и policy inputs побайтно неизменны между base и кодовым HEAD; проверены SHA-256 blob обоих refs для reviewed-operator, company ASN registry/policy, regional и IPv6 admission exclusions, Global Infrastructure ASN, RKN IP records, static overrides, legacy retention и Telegram CIDRs.
- [x] Смоделирован прежний predicate на всех 213 строках текущего reviewed-operator registry: все 213 уже проходили старую проверку; 33 wide IPv4 — это ровно старые exact exceptions; новых ранее отклонявшихся строк нет. Поэтому accepted set текущего ручного реестра BASE/HEAD эквивалентен.
- [x] Строгое Locked Inputs CAS BASE/HEAD A/B не выполнено: PR-triggered CAS workflow запускал regression job, а resolve/seed/verify были skipped по штатной event policy. Вместо этого зафиксировано ограничение и использовано доказательство нулевого эффекта по неизменным production inputs + совпадению accepted set текущего реестра. Candidate-vs-release delta ниже — отдельный source snapshot comparison, не BASE/HEAD A/B.
- [x] Go interval check подтверждает RU ∩ PRIVATE = 0 в обоих AF; exact candidate output parity: DAT RU = SRS RU = MRS RU и DAT PRIVATE = SRS PRIVATE, отдельно IPv4/IPv6.
- [x] Штатный offline replay: `all_passed=true`, `final_disjoint_private`, `final_disjoint_hard_blocks`, `final_disjoint_mandatory`, `final_disjoint_admission` и `stage_digests_match_summary` — true. Global Infrastructure Guard PASS; protected CORE_CORPORATE/LOCAL_CLOUD missing=0; unconfirmed added=0; lost DIRECT/PRIVATE sentinels=0.
- [x] Go tests/race, builder tests, lint, Full Build, PR evidence, offline replay, production gates и остальные обязательные workflows точного кодового HEAD: 5/5 SUCCESS. Publish и dispatch jobs штатно SKIPPED для PR; публикации/merge не было.
- [x] Diff ограничен двумя readers, двумя test files, действующей policy и audit/checkpoint документацией; production data/registry файлы не менялись. Необъяснённого изменения accepted production space не выявлено.

## Вне scope

Не добавлять в этом PR ни 30 пар #213, ни новые ASN/CIDR, не менять selection, источники, protected layers, Global Infrastructure Guard, mandatory hard exclusions, recovery/HOLD, v41 форматы. Не перепроверять все существующие 213 записей: неизменный список и интервальная приёмка достаточны. Не создавать новую подсистему discovery/CI или рефакторинг. Результат B — кандидаты, не production. Последующий отдельный R2 допускает только обоснованные exact prefixes после проверки текущего release и всех gates.

## Результат реализации и review-only анализ — 2026-12-18 UTC

### Изменения кода
Кодовая реализация — commit `d630725fa2bb660fda999b53b301411b688cb61b` (parent `36d743c0d044aa7db0a5521014fc43a0a74a4765`). В обоих readers удалены исключительно `/23` и `/64` reviewed-operator caps и 33 индивидуальных IPv4 exceptions. Существующий service-route predicate и все остальные проверки/защиты сохранены. Норма политики обновлена. Производственные CIDR, ASN, masks, exclusion lists и клиентский контракт не изменялись.

### Production inputs и нулевая дельта самого изменения
Все следующие production/input blobs имеют одинаковые SHA на base и кодовом HEAD:
- `v41-reviewed-operator-prefixes.tsv`: `2ce4c25e2cadd113201345f2236b076b909ed724` (213 строк: 212 IPv4, 1 IPv6).
- `geoip_RU_company_asns.tsv`: `4c8464f29ae3ce5c354e8379b7f9edc840f469c0`; `geoip_RU_company_asn_policy.tsv`: `a3e13f034cbb2a0112818fc4295a203cab043878`.
- `v41-regional-admission-exclusions.tsv`: `897cf0a84afac1fabc013e241800dabcac43f7ae`; `v41-reviewed-ipv6-admission-exclusions.tsv`: `aed66aeb6f4e7cc66cd6004ad2b64239bb183bdc`.
- `v41-global-infrastructure-asns.tsv`: `4de3603426a5eb0b627c19dd29e3924ebdefadde`; `v41-reviewed-rkn-ip-records.tsv`: `7e1dc1e0f9f3708a1dd65958e048fc369630c9ec`.
- `v41-static-overrides.tsv`: `56b9b4763031e45898a7e3c6f40e19f4be19265b`; `v41-legacy-retention.tsv`: `84bafdea7a89a24a5f6b180b1b490786a09b2379`; `v41-telegram-official-cidrs.txt`: `0512b4b0ab625b9d7e8c31f9f2b4b659e96f584e`.

Replay of the old registry predicate over all 213 current rows: all 213 pass the old rules; exactly 33 wider IPv4 rows pass through the previous 33-entry CIDR+origin switch. There are zero current rows that were rejected before and become accepted now. Thus reviewed-operator input accepted set is unchanged on the production registry; the code change removes a future artificial obstacle for newly reviewed entries but admits nothing by itself.

Strict locked-input BASE/HEAD CAS was not run. On the PR event the CAS workflow ran its regression job successfully while resolve/seed/verify were intentionally skipped. The zero-delta conclusion is based on unchanged production input blobs and exact old/new accepted-set equivalence, corroborated by current production gates; it must not be described as a fresh end-to-end BASE/HEAD replay.

### Coverage analysis: published production release vs exact-HEAD candidate
Baseline release commit `8d800e0c5721958c334d2b18fb07b63b432ded86`, baseline DAT SHA-256 `c1100243b297a08872ddc1c09cb1c6fea8a6b9a20b21c00ff17eba23ccea1f23`. Candidate DAT SHA-256 `26a8aee0fbf39bd6758e2bf2f387b0bee76a12c71b36d9d9a58a0b1e00b980c8`; candidate artifact SHA-256 `272ed2e04f1dd302503848ab4247bba864cdc32ce27d69c6b9711922ec91b2dc`. The candidate's RIS IPv4/IPv6 inputs were fetched at `2026-12-18T05:59:21Z` / `05:59:20Z`; this is a fresh source snapshot and not the same frozen input set as the prior release.

Exact Go interval comparison of 23 819 unique regional selected-route prefixes:

| Family / snapshot | FULL | PARTIAL | NONE | Uncovered addresses |
| --- | ---: | ---: | ---: | ---: |
| IPv4 / published production | 21 612 | 24 | 4 | 2 056 |
| IPv4 / current candidate | 21 618 | 22 | 0 | 520 |
| IPv6 / published production | 2 176 | 1 | 2 | 4 835 703 278 458 516 698 824 704 (= 4 × /48) |
| IPv6 / current candidate | 2 176 | 1 | 2 | 4 835 703 278 458 516 698 824 704 (= 4 × /48) |

Corporate selected route set: 5 305 unique prefixes (4 891 IPv4, 414 IPv6). Production and candidate status are identical: IPv4 4 887 FULL / 4 PARTIAL / 0 NONE with only five uncovered addresses; IPv6 414 FULL / 0 PARTIAL / 0 NONE. All five uncovered IPv4 hosts are exact `reviewed-rkn-ip-record` /32 blocks. CORE subset (484 IPv4 + 121 IPv6 prefixes) is fully covered in both families. Corporate route prefixes add no separate residual beyond the regional set.

The 520 IPv4 candidate gap addresses are exactly the intersection with current `reviewed-rkn-ip-record` hard exclusions (520/520; residual after these exclusions 0; PRIVATE overlap 0). This includes the five corporate uncovered hosts and the remaining small operator-route fragments. It is deliberate mandatory block coverage, not a candidate for restoring DIRECT. DNS-derived resolver-only exclusions are empty in this candidate snapshot; Global Infrastructure Guard removed 0 IPv4/IPv6 addresses. The 4 835 703 278 458 516 698 824 IPv6 addresses equal exactly four manually reviewed foreign-assignment /48s of selected origin AS218750: `2a0b:4e07:6300::/48` NL, `2a0b:4e07:6310::/48` DE, `2a0b:4e07:63f0::/48` KP, `2a0b:4e07:63f1::/48` IN (RDAP + pinned geofeed, checked 2026-11-15). No PRIVATE or hard-block overlap. Hence no unprotected regional/corporate residual remains in the current candidate.

For transparency, current candidate vs prior release DAT is **not zero** because upstream inputs changed:
- IPv4: added 11 264, removed 2 048, net +9 216. Six route portions account for +1 536: `5.230.184.0/24 AS218421`, `37.235.253.0/24 AS218261`, `45.196.115.0/24 AS199037`, `170.168.54.0/24 AS208626` (previously NONE, now FULL), plus `31.59.190.0/23 AS219506` and `217.60.132.0/22 AS219506` (previously PARTIAL, now FULL by one /24 each). Three RIR-only additions account for +9 728: `77.92.64.0/19` KZ, `157.228.100.0/23` RU, `174.128.220.0/22` KZ; these are not admitted-ASN candidates. The removed 2 048 are ranges no longer present in the current selected route/RIR source snapshot (including former route rows for AS210751, AS198130, AS213497, AS51842 and AS200515), not a validator rejection attributable to this PR.
- IPv6: added 0, removed `2a09:7c47::/32` AS33993 (2^96 addresses). Current RIS index contains only one peer for this exact route, below the configured five-peer visibility threshold; the prefix is absent from the current regional selected-origin set. The global infrastructure and unobserved-non-regional IPv6 guards both report zero removed addresses. This is source visibility/selection drift, not an artificial /64 cap. Mark WATCH/UNKNOWN; do not restore based on stale production presence alone.
- PRIVATE: exact normalized intervals unchanged, IPv4 and IPv6 (Go comparison); delta artifact also reports `private_changed=false` in both families.

This release-to-candidate delta must not be attributed to the reviewed-prefix validator change. The deterministic zero-effect check for this PR is the unchanged production input set plus the all-213-rows old-predicate replay above.

### Исторические и спорные candidates — решение
| Prefix / origin | Coverage in published production → current candidate | Evidence and reason for gap | Potential net-new / exclusions | Decision |
| --- | --- | --- | --- | --- |
| `38.180.36.0/22 AS58061` | NONE → NONE (0/1 024) | Exact RIS origin observed (380 peers), exact /22 RPKI Valid. ARIN shows reassignment to CLOUD-NETWORK-KZ / 3NT Solutions LLP; available network context describes customer-managed hosting/transit and says the provider does not use the block itself. Historical geofeed/KZ indication is not enough to prove local use for the entire /22; no current selected regional route pair. [ARIN RDAP](https://rdap.arin.net/registry/ip/38.180.36.12), [route/assignment context](https://layer3intel.com/context/38.180.36.0/24). | Theoretical ceiling 1 024; supported net-new now 0. No PRIVATE or mandatory-hard intersection found; geography/use evidence unresolved. | HOLD. Recheck actual tenant/operator purpose and whole-prefix locality before an R2 proposal. |
| `2a02:1e1::/32 AS42065` | NONE → NONE (0/2^96) | Exact route origin in RIS (336 peers), ROA/IRR valid; however parent assignment `2a02:1e0::/29` is registered through a GlobalNet LIR with non-RU/AG registration, and no geofeed or evidence of RU/KZ local use for the whole /32. ASN identity alone is not sufficient. [RIPEstat WHOIS](https://stat.ripe.net/data/whois/data.json?resource=2a02%3A1e1%3A%3A%2F32), [route object](https://bgp.he.net/net/2a02%3A1e1%3A%3A/32). | Theoretical ceiling 2^96; supported net-new 0. No PRIVATE or mandatory-hard overlap detected; geographic assignment evidence remains insufficient. | HOLD. Do not restore the /32 without whole-prefix assignment/local-use evidence and current more-specific/MOAS review. |
| `2a09:7c47::/32 AS33993` | FULL → NONE | One current RIS peer (< min_peers=5), absent from current selected regional origin set; no evidence that the current route remains sufficiently visible. Guards did not remove it. | Candidate source delta −2^96; not a positive admission candidate. | WATCH / UNKNOWN; no re-admission based on old release alone. |
| `2a0b:4e07:6300::/47`, `2a0b:4e07:6310::/48`, `2a0b:4e07:63f0::/47` AS218750 | PARTIAL / NONE / NONE | Four exact /48s in pinned RDAP + operator geofeed are assigned NL, DE, KP and IN; these explain the full IPv6 residual. | No net-new. No private/hard overlap; exclusion records intentionally take precedence over regional ASN label. | KEEP EXCLUDED; no R2 candidate. |

No new exact pair outside the current #213 (30-pair package) or already merged #214 (33-pair package) has both demonstrated regional whole-prefix use and positive uncovered net-new after mandatory exclusions. No new CIDR/ASN is proposed by this PR. Remaining ambiguous or incomplete UNKNOWN rows are recorded as review-only, not treated as errors or completion blockers.

### Exact-HEAD CI and production invariants
Code HEAD `d630725fa2bb660fda999b53b301411b688cb61b` has all five pull_request workflows completed SUCCESS:
- [Locked inputs CAS regression](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50236058774) — SUCCESS (resolve/seed/verify skipped for PR event).
- [Corporate CDN ASN evidence](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50236058839) — SUCCESS.
- [Wave 0 read-only source LOO](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50236058778) — SUCCESS.
- [Workflow syntax/source lint](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50236058805) — SUCCESS; root Go race tests and builder test suite passed.
- [Full Build v41](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50236058921) — SUCCESS, including baseline, tests, assemble, candidate, PR evidence, offline replay and publication preflight. Publish/dispatch/repair jobs were correctly skipped for this PR.

Independent Go exact-interval verification of the downloaded candidate:
- DAT RU = SRS RU = MRS RU, exact intervals equal for IPv4 and IPv6.
- DAT PRIVATE = SRS PRIVATE, exact intervals equal for IPv4 and IPv6.
- RU ∩ PRIVATE = 0 for both families.
- Offline replay summary: `all_passed=true`; `final_disjoint_private`, `final_disjoint_hard_blocks`, `final_disjoint_mandatory`, `final_disjoint_admission`, `stage_digests_match_summary` all true.
- Global Infrastructure Guard PASS; protected CORE_CORPORATE and LOCAL_CLOUD missing addresses = 0 for both AF; `unconfirmed_added=0`, `lost_direct_sentinels=0`, `lost_private_sentinels=0`.

### Ограничения измерений
- No strict end-to-end BASE/HEAD Locked Inputs A/B was run; the current CI's CAS resolve/seed/verify jobs were skipped under the normal PR event. We did not alter CI or bypass any gate.
- Candidate-vs-release DAT comparison uses a fresh 2026-12-18 source snapshot; source feed drift is explicitly separated above from the effect of this code change.
- UNKNOWN is not fully classified. This was not required for completion and no unsupported candidate was admitted.
- CI and artifact evidence applies to the code HEAD `d630725...`; any documentation-only follow-up commit must be checked as the current PR head before moving to Ready.

## Статус

Реализация A завершена; B выполнено в требуемом practically useful scope (known regional/corporate routes, historical candidates and exact exclusions; UNKNOWN residual is non-blocking). Current production registries remain unchanged. The code HEAD passed 5/5 mandatory workflows and all reported protection/parity gates. Strict Locked Inputs BASE/HEAD A/B remains an explicitly recorded limitation, not claimed as completed.

After this audit/checkpoint-only commit is pushed, re-read the exact PR head and its checks. Mark Ready only if required checks for the resulting head are satisfied. Merge/publication are not authorized.
