# Политика маршрутизации GeoIP DIRECT RU, BY и KZ (production v42 и история v41)

> **Статус документа:** верхняя часть фиксирует **действующую production-политику v42** (`V42_PIPELINE_MODE=v42`, основной источник истины по коду и реестрам — [`internal/policy/policy.go`](../internal/policy/policy.go), [`internal/policy/build.go`](../internal/policy/build.go) и CLI [geoip-ctl](../cmd/geoip-ctl/main.go), [паспорт сборки](Geoip-ru-server_v41_passport.md)). Разделы ниже отметки `Исторические материалы v41 и legacy fallback` сохранены для воспроизводимости и режима `legacy`.

## Действующая production-политика v42

### 1. Основания допуска (Authoritative Core и защищённые классы)

1. **Authoritative Core:** делегированные ресурсы RIR (RU/BY/KZ) и IANA, выбранные региональные origin ASN (RU/BY/KZ) из закреплённого снимка ipverse, статические overrides ([`v41-static-overrides.tsv`](../.github/data/v41-static-overrides.tsv)) и проверенные операторские префиксы ([`v41-reviewed-operator-prefixes.tsv`](../.github/data/v41-reviewed-operator-prefixes.tsv), непустой реестр без количественного лимита; без отдельного порога `/23` для IPv4 и `/64` для IPv6; сохраняются действующие проверки service-route, каноничности, происхождения, страны и пересечений).
2. **Корпоративные классы ([`geoip_RU_company_asns.tsv`](../.github/data/geoip_RU_company_asns.tsv), [`geoip_RU_company_asn_policy.tsv`](../.github/data/geoip_RU_company_asn_policy.tsv)):**
   Автоматическое включение новых корпоративных и инфраструктурных ASN выполняется детерминированным контуром [`internal/maint/asn/asn_research.go`](../internal/maint/asn/asn_research.go) + [`internal/maint/planning/admission_plan.go`](../internal/maint/planning/admission_plan.go) + [`internal/maint/pr/pr_orchestrator.go`](../internal/maint/pr/pr_orchestrator.go) только при наличии достаточных независимых доказательств (`>= 2` семейств, возраст `<= 14` дней), отсутствии конфликтов, прохождении локальных проверок и обязательных production gates через PR с `AUTO_ADMISSION_TOKEN` (см. [V42_QUALITY_AUTOMATION.md](V42_QUALITY_AUTOMATION.md)). Корректирующие действия по результатам мониторинга и review schedule формируются через [`internal/maint/daily_maintenance.go`](../internal/maint/daily_maintenance.go) без изменения защищённых неизменяемых файлов (`v41-global-infrastructure-asns.tsv`, `v41-legacy-retention.tsv`, `v41-reviewed-rkn-ip-records.tsv`).
   - **`CORE_CORPORATE`:** защищённый корпоративный допуск (переопределяет внешние subnet-маски и DNS-производные блокировки; обязательные точные IP-исключения, Telegram и `PRIVATE` сохраняют приоритет).
   - **`LOCAL_CLOUD`:** защищённый облачный допуск (атрибут `SHARED_INFRA`); переопределяет внешние subnet-маски, но остаётся подчинённым явным географическим admission-исключениям, обязательным точным блокировкам, Telegram и `PRIVATE`.
   - **Обычный `SHARED_INFRA`:** работает в режиме **`classification-only-v1`** (см. [V42_SHARED_INFRA_CLASSIFICATION.md](V42_SHARED_INFRA_CLASSIFICATION.md)) — служит только классификацией и provenance и **не** даёт самостоятельного допуска в `RU`. Адрес обычного `SHARED_INFRA` попадает в `RU` только при наличии независимого основания (RIR RU/BY/KZ, региональный origin ASN, проверенный операторский маршрут или `VERIFIED_SERVICE_OVERLAY`).
   - **Проверенный `BYOIP` ([`v41-reviewed-corporate-byoip.tsv`](../.github/data/v41-reviewed-corporate-byoip.tsv)):** защищённый префиксный класс (в текущем снимке реестр пуст).
3. **Verified Service Overlay ([`v42-verified-service-overlay.tsv`](../.github/data/v42-verified-service-overlay.tsv)):** кураторский допуск для шести российских сервисных инфраструктур на зарубежных ASN (`AS200449`, `AS209671`, `AS211112` — Qrator Labs; `AS202614` — Kinescope; `AS59796` — StormWall; `AS59692` — DDoS-Guard / IQWeb с точечным исключением шести сторонних зарубежных `/24` через `excluded_prefixes`). Префиксы извлекаются из закреплённых BGP-инвентарей (ipverse и RISwhois с порогом видимости пиров `>= 5`).

### 2. Advisory-источники (без самостоятельного допуска)

- **Выведенные из Core-only (`v42-core-v2`) сторонние фиды:** Hydra (`DIRECT`/`WHITELIST`), W1ZARDZ, `v2fly-geoip.dat`, `loyalsoldier-*.dat`, `antifilter-ip.lst`, `antifilter-ipresolve.lst`, `antifilter-ipsum.lst` и исторический v38-блок-бейзлайн полностью выведены из production-сборки (`v42-core-v2`); `PRIVATE` строится напрямую из IANA Special-Purpose Registries и RFC-констант, а активные блок-входы ограничены `antifilter-subnet.lst`, `v41-reviewed-rkn-ip-records.tsv` и официальными CIDR Telegram.
- **Выведенные из production-каталога v42:** `Digne`, `Golukon`, `Kirill`, `HXEHEX`, `Kyoresuas Standard`, `Escapingworm` и кворум `Grimbird/Davoyan` исключены из сокращённого профиля v42 (сохраняются только в `legacy`).

### 3. Исключения, защитные механизмы и приоритеты конфликтов

Порядок приоритетов (от высшего к низшему):
1. **`PRIVATE`** — абсолютный приоритет над `RU` и всеми классами допуска; категории `RU` и `PRIVATE` в `geoip_RU.dat` строго не пересекаются.
2. **Официальный Telegram ([`v41-telegram-official-cidrs.txt`](../.github/data/v41-telegram-official-cidrs.txt)) и подтверждённые точные IP/CIDR-блокировки РКН ([`v41-reviewed-rkn-ip-records.tsv`](../.github/data/v41-reviewed-rkn-ip-records.tsv))** — обязательные точные исключения; не могут быть переопределены ни одним классом защиты. Категоризованная проверка в [`internal/maint/asn/findings.go`](../internal/maint/asn/findings.go) проверяет фактическое присутствие в `geoip_RU.dat` и фиксирует любую утечку `mandatory_hard`, `telegram` или `private` как `POLICY_VIOLATION` (`HIGH`), даже для `CORE_CORPORATE`.
3. **Внешний `subnet.lst` (Antifilter):** для автоматического вычитания запись должна быть не шире `/16` (IPv4) или `/112` (IPv6); `CORE_CORPORATE`, проверенный `BYOIP` и `LOCAL_CLOUD` сохраняют допустимое покрытие.
4. **Географические admission-исключения и IP-недоступность:**
   - [`v41-regional-admission-exclusions.tsv`](../.github/data/v41-regional-admission-exclusions.tsv) и [`v41-reviewed-ipv6-admission-exclusions.tsv`](../.github/data/v41-reviewed-ipv6-admission-exclusions.tsv) — точные иностранные назначения (применяются к региональному допуску и `LOCAL_CLOUD`).
   - [`v41-reviewed-unreachable.tsv`](../.github/data/v41-reviewed-unreachable.tsv) — подтверждённая IP/гео-недоступность с обязательным доказательством и сроком пересмотра (защищённое ядро исключается).
   - [`v41-reviewed-reachable-cdn.tsv`](../.github/data/v41-reviewed-reachable-cdn.tsv) — точечный допуск `/32` или `/128` для измеренных CDN-хостов из проверенной сети РФ.
5. **Global Guard ([`internal/policy/policy.go`](../internal/policy/policy.go) и [`internal/policy/policy_bgp.go`](../internal/policy/policy_bgp.go)):**
   - Единый модуль [`internal/policy/policy.go`](../internal/policy/policy.go) (PR #96) безусловно запрещает `AS714` и все ASN с политикой `DENY_GEOIP_ONLY` из [`v41-global-infrastructure-asns.tsv`](../.github/data/v41-global-infrastructure-asns.tsv).
   - Точки применения валидации: сборка корпоративных префиксов ([`internal/policy/policy_bgp.go`](../internal/policy/policy_bgp.go)), классификация политики ([`internal/policy/policy_input.go`](../internal/policy/policy_input.go)), ревью корпоративных префиксов ([`internal/gate/corporate_review.go`](../internal/gate/corporate_review.go)), извлечение RU ASN ([`internal/policy/policy_bgp.go`](../internal/policy/policy_bgp.go)), `Verified Service Overlay` ([`internal/policy/policy_bgp.go`](../internal/policy/policy_bgp.go)) и автоматический аудит ([`internal/maint/asn/asn_audit.go`](../internal/maint/asn/asn_audit.go)).
6. **Unobserved non-regional IPv6 guard ([`internal/policy/policy.go`](../internal/policy/policy.go)):** удаляет только полные канонические нерегиональные IPv6 CIDR без пересечений в закреплённых ipverse, RISwhois (игнорируя маршруты короче `/12`), RIR RU/BY/KZ и защищённых слоях.
7. **Ограничения на широкие IP-допуски и доменные правила клиента:** целые глобальные CDN/облачные ASN и чужие страновые категории целиком не импортируются. На клиентах (Xray, sing-box, mihomo) порядок правил сверху вниз: **домены `PROXY` → домены `DIRECT` → `PRIVATE` и `RU` через `DIRECT` → остальное через `PROXY`** (см. [README](../README.md#4-порядок-правил-в-xray-sing-box-и-mihomo)).

### 4. Legacy retention (вместо временного production-retention)

- В `V42_PIPELINE_MODE=v42` реестр временного production-retention ([`v41-temporary-release-retention.tsv`](../.github/data/v41-temporary-release-retention.tsv)) сейчас пуст. Старый формат (`prefix`, `previous_release`, `review_on`) сохраняется; одна строка сама по себе не разрешает DIRECT и не блокирует carve обязательных исключений.
- HOLD не является независимым основанием DIRECT. Для точных публичных IPv4 /24 требуется явно одобренная запись в `.github/data/v42-temporary-hold-policy.json`, совпадающая со scope и `previous_release` временного реестра. Перед сборкой проверяются манифест и DAT первоначального опубликованного snapshot и последнего подтверждённого release, точное интервальное включение всей сети в обоих, неизменяемый UTC `first_failed_at` из durable review-state, допустимый временный сбой и свежесть всех обязательных scope-bound свидетельств. Границы HOLD: от 0 до 48:00:00 включительно, после — отказ. Отсутствие доказательств, изменение timestamp, подтверждённый конфликт или expiry — отказ, независимо от review_on. Повторный сбой не обновляет evidence или timestamp. HOLD проходит обычные PRIVATE, hard, geographic и Global Guard masks и не считается independent admission. Legacy окно review_on остаётся диагностическим [00:00 UTC, +48h), не даёт разрешения HOLD. Текущий policy ledger пуст; production scope не расширяется.
- В review-approved HOLD ledger (schema 1) ключ — canonical /24, значения: `previous_release`, `snapshot_tag`, `previous_manifest_sha256`, `first_failed_at`, `mandatory_evidence`. Три обязательных утверждения (`prefix-overview`, `rir-stats-country`, `direct-purpose`) имеют точный `scope`, HTTPS `reference`, UTC `verified_at` и `valid_until`; conservative TTL соответственно 48h, 14d, 30d. Проверка предыдущего DAT — отдельное обязательное доказательство. Утверждения требуют ручного подтверждения по содержанию свидетельств; сборщик проверяет их контракт, scope и срок, но не выдает автоматической оценки содержимого URL. Действующие mandatory source gates не ослаблены. Изменение или добавление такой записи — отдельный проверяемый PR, не автоматическая реакция на повторный сбой.
- Шесть исторических `/24` (`156.224.80.0/24`, `156.241.186.0/24`, `177.122.107.0/24`, `177.122.160.0/24`, `177.166.21.0/24`, `177.29.246.0/24`, всего 1536 IPv4) сохранены в [`v41-legacy-retention.tsv`](../.github/data/v41-legacy-retention.tsv) с датой пересмотра **`2026-12-17`** (`review_on`) исключительно для режима `V42_PIPELINE_MODE=legacy` и исторической воспроизводимости.
- По итогам автоматического пересмотра ([`internal/maint/daily_maintenance.go`](../internal/maint/daily_maintenance.go)) в постоянном состоянии `v42-review-state.json` фиксируется статус `HISTORICAL_REVIEW_COMPLETED` без изменения исторического TSV, без возврата префиксов в production и без бесконечных повторных предупреждений.

### 5. Автоматический пересмотр 10 реестров и Yandex Turkey (`AS212066`)

- Все 10 датированных реестров из `DATE_SPECS` обслуживаются индивидуальными обработчиками в [`internal/maint/daily_maintenance.go`](../internal/maint/daily_maintenance.go) (при сбое источника применяется backoff `1 -> 3 -> 7 -> 14` дней без удаления правил; для temporary retention повторная проверка ограничена абсолютным 48h deadline).
- Записи `45.148.65.0/24` и `2a14:48c6::/48` (`AS212066`) закреплены в [`v41-static-overrides.tsv`](../.github/data/v41-static-overrides.tsv) со сроком планового пересмотра **`2027-02-16`** (`review_after`).
- Автоматический пересмотр запускается за 14 дней (`DUE_SOON` с `2027-02-02`) и оценивает необходимость override (`RETAIN_AND_RENEW`, `REDUNDANT_OVERRIDE`, `EVIDENCE_INSUFFICIENT`, `OWNERSHIP_CHANGED`) с сохранением правила при недостатке данных и без автоматического удаления по дате.

---

## Исторические материалы v41 и legacy fallback

> Разделы ниже относятся к исторической политике v41, сокращённому переходу к v42 и режиму `V42_PIPELINE_MODE=legacy`. При расхождении с разделом «Действующая production-политика v42» выше применяются правила v42. [Краткий changelog v41](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/V41_EXECUTION_JOURNAL.md).

## v42 reduced input profile

The frozen #458 leave-one-out audit measured zero unique final addresses for Kyoresuas Standard, Escapingworm, the Grimbird/Davoyan quorum and six temporary retentions. v42 drops these admissions and their service masks together. P03 stays empty. Digne, Golukon, Kirill and HXEHEX are excluded from the production catalog and extraction. The full catalog and original retention table remain available to legacy rollback and PR-only reference builds. Earlier descriptions of these feeds below apply to that historical path.

Source health requires 22 files instead of 28. Extraction reads eight instead of fourteen. PRIVATE, Telegram, W1ZARDZ, regional and corporate policy remain unchanged. Hydra DIRECT and WHITELIST belong to the historical profile. The resolver snapshot can share live bytes only on a pinned SHA-256 match. A different or unavailable live feed requires the independent v38 download. Both attribution labels survive replay.

Individual zero contributions do not prove joint equivalence. The pruning PR checks the live candidate and #458 against full legacy builds and compares all four client binaries and their checksum files offline.

## Исторические правила Direct by Reachability (v41)

1. **Допуск в `RU`.** Категория задаёт маршрутизацию, а не географию. Используются страновые категории RU/BY/KZ, ресурсы RIR, выбранные региональные и кураторские origin ASN, отдельные подтверждённые операторские префиксы и явно настроенные сервисные источники. Посторонние страновые категории, произвольные upstream-списки и целые глобальные CDN ASN автоматически не импортируются. RIR, BGP, DNS и имя ASN сами по себе не доказывают доступность из РФ.
2. **Явные маршруты Hydra (историческая роль v41).** `DIRECT` и `WHITELIST` — отдельный вклад намерения маршрутизации. Они не создают защиту от resolver-only или жёстких блокировок. Global CDN/Cloud Guard проверяет `DIRECT` наравне с географическими входами: глобальная сеть без независимого подтверждения удаляется. `WHITELIST` сохраняет прежнюю роль независимого намерения маршрутизации. Escapingworm — отдельный операторский источник, подчиняющийся правилам допуска и исключений.
3. **Жёсткие приоритеты.** `PRIVATE`, официальный Telegram и отдельно проверенные IP/CIDR РКН вычитаются из `RU` даже для защищённых маршрутов. Внешние подсети Antifilter не вычитают `CORE_CORPORATE`, проверенный BYOIP и адреса локальных облаков; все пересечения фиксируются. Для автоматического вычитания запись `subnet.lst` должна быть не шире `/16` для IPv4 или `/112` для IPv6. Конечные категории `RU` и `PRIVATE` не пересекаются.
4. **Защита от вычитания по DNS.** `ip.lst`, `ipresolve.lst` и неподтверждённые исторические записи v38 входят в слой resolver-only. Из этого слоя исключается покрытие делегированных ресурсов RU/BY/KZ, их выбранных origin, обоих корпоративных классов, проверенных операторских и предусмотренных сервисных масок. `ipsum.lst`, community и Re-filter — только для ревью. Отдельной общей маски публичных DNS-резолверов нет.
5. **Точный конфликт допуска не равен IP-блокировке.** Проверенное иностранное назначение исключается только в границах записи реестра. В историческом профиле независимый вклад Hydra, отдельно измеренного CDN-хоста, `CORE_CORPORATE` или проверенного BYOIP может сохранить точное перекрытие. [Реестр CDN](../.github/data/v41-reviewed-reachable-cdn.tsv) допускает одиночный `/32` или `/128` по источнику провайдера и опубликованному положительному замеру из проверенной российской сети для того же IP и семейства. Нужны ASN выхода, дата замера и дата пересмотра. Соседние IP и целый ASN не допускаются по одному измерению.
6. **IP-недоступность проверяется отдельно.** [Реестр недоступности](../.github/data/v41-reviewed-unreachable.tsv) различает `ORDINARY`, уступающий защищённому ядру, и `VERIFIED_IP_LAYER`, который исключает точный подтверждённый диапазон из ядра. Оба уровня сохраняют приоритет PRIVATE и обязательных блокировок. Поле `scope` задаёт `HOST` для одного IP или `PREFIX` для сети. Для сетевого исключения нужны подтверждённая политика всей выделенной сети и независимые проверки её границ и влияния. Строгий уровень требует независимых RF-проб с разными ASN, коллекторами и выходами, действующих доказательств и неистёкшего `review_after` на дату снимка. Некорректная запись останавливает сборку. DNS-ошибка, отказ на уровне отдельного SNI или тайм-аут до TLS не доказывают IP-блокировку.
7. **Доменные правила клиента выше IP-категорий.** Сначала домены через PROXY, затем явно разрешённые домены через DIRECT, затем `PRIVATE` и `RU` через DIRECT, остальное через PROXY. IP-правило не различает сервисы на общем CDN-адресе. [Примеры для Xray, sing-box и mihomo](../README.md#4-порядок-правил-в-xray-sing-box-и-mihomo)

## Исторический ручной пересмотр шести /24 (legacy retention)

В [`v41-legacy-retention.tsv`](../.github/data/v41-legacy-retention.tsv) закреплены шесть точных IPv4 `/24` из предыдущего релиза с датой пересмотра `2026-12-17` (в production v42 не применяются):

- `156.224.80.0/24`
- `156.241.186.0/24`
- `177.122.107.0/24`
- `177.122.160.0/24`
- `177.166.21.0/24`
- `177.29.246.0/24`

Сохранение в legacy не является свежим BGP-наблюдением или подтверждением доступности. `review_on` — дата перепроверки, а не TTL; префиксы не возвращаются в production и не переводятся в исключения автоматически.

## Контроль сборки и публикации

PR-сборки не публикуют файлы. Контрольные проверки связывают манифест и входы по SHA-256, сверяют DAT, SRS и RU MRS и сравнивают кандидата с закреплённым `release`. Отчёты ASN, провайдеров и Hydra помогают ревью, но не меняют маршруты. В `@cdn` находятся четыре клиентских бинарника и контрольная сумма RU MRS. Для восстановления предназначены версионированные снимки GitHub, а не rolling-ссылки.

## Preservation of v39 and v40

v41 branches from PR #12's corrected v39 head, preserving:
- Corrected Russian-company ASN registry (removes 13 falsely attributed or unverified ASN names).
- RIR-RU **selected-origin** routes from the pinned ipverse observation file, not loose GeoIP geolocation assumptions.
- Kyoresuas Standard and Escapingworm operator-service DIRECT inputs.
- W1ZARDZ is a service-intent feed, not geographic evidence. Its v41 overlay
  contribution excludes seven individually reviewed gaming-catalog entries.
  This is source-scoped, not a global denylist. Other independently admitted
  coverage is unchanged. Existing RIR limits still apply to W1ZARDZ protection
  masks, not to general service admission. The original feed remains archived.
- Approved Antifilter ip.lst / ipresolve.lst / bounded subnet.lst and curated Telegram sources, with `ipsum.lst` review-only.
- v37 base GeoIP RU/PRIVATE, PRIVATE precedence, full provenance and independent read-back validation.
- Corrected v37 quality-report source for the prefix-audit workflow; that audit's 57-versus-56 target selection remains a separate unresolved issue.

v41 imports from v40:
- Version-controlled two-class ASN policy `CORE_CORPORATE` and `SHARED_INFRA`.
- Source-separated exact/hard and resolver-only blocked-address datasets.
- Pinned v38 approved blocked baseline. The earlier v40 policy treated unclassified rows as hard. In current v41, unverified historical records belong to resolver-only.
- Deterministic exact-origin class extractor, class-specific origin sidecars, independent protobuf/policy validator.
- Seven additional corrected company ASN registry rows available in the v40 review work; verified candidates remain reviewable as source records.

## Historical profile — explicit precedence for conflicts

The historical rules below describe v41 replay and rollback. Active Core v42
uses the reduced input profile described above.

1. PRIVATE always wins. The pinned official Telegram set remains non-exempt.
2. Current bounded Antifilter `subnet.lst` entries are external masks: CORE_CORPORATE, reviewed BYOIP and LOCAL_CLOUD retain eligible coverage. Separately reviewed direct IP/subnet registry records and official Telegram are mandatory and cannot be overridden by any protection class. The subnet feed is an upstream signal, not a verified direct lookup of every row in the official registry.
3. Antifilter [documents](https://antifilter.download/) `ip.lst` and `ipresolve.lst` as DNS-derived. They, and unverified historical v38 entries, remain in the source union and advisory layer. They cannot carve selected RU/BY/KZ origins, registered RU/BY/KZ resource ranges, corporate/shared origins, the existing service resolver masks, or the exact reviewed operator CIDRs. Outside those protections, prior resolver filtering still applies. `ipsum.lst` remains review-only.
4. `.github/data/v41-reviewed-rkn-ip-records.tsv` accepts only manually reviewed direct IP or subnet records with canonical CIDR, review date and evidence URL. Domain/URL-only evidence is not sufficient. The 2026-11-13 [reviewed evidence extract](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/integration/v41-pr26-direct-ip-evidence-20261113.json) ties the exact host rows to individual decision metadata in a dated registry mirror snapshot. The extract is not an official signed export, and the snapshot is not a rolling build input. Automatic size limits stay in place.
5. REG.RU AS197695 is classified as SHARED_INFRA and is admitted only by the existing regional ASN selection, not by its new classification. The same class already covers the reviewed origins of Timeweb, Selectel and DDoS-Guard. No recursive import of peer/upstream/tenant ASNs. Registration is routing evidence, not a per-tenant reachability guarantee.

The v37 base and approved-union filenames remain unchanged. The base still subtracts the full union. The v41 overlay restores eligible regional/service coverage against advisory evidence and re-applies the effective exclusions. No source is removed, no GeoSite policy is edited and no checked domain is treated as a direct IP block. The historical raw feeds are retained for attribution, not as current confirmation.

## HXEHEX mobile-whitelist diagnostics

The pinned HXEHEX `ipwhitelist.txt` remains available for comparison and source
provenance. Its `.1` representatives are not evidence of named service
endpoints. It supplies neither standalone DIRECT routes nor exceptions to
resolver-derived blocks. The companion `cidrwhitelist.txt` stays diagnostic
in the v37 base. Coverage independently admitted by other sources is not
removed simply because an address also appears in HXEHEX.

## Historical Hydra DIRECT / WHITELIST expansion

- The upstream `hydraponique/roscomvpn-geoip` file already enters the v37 builder, but its `direct` and `whitelist` categories were previously counted only as diagnostic candidates.
- Both categories are now explicitly admitted in the v41 overlay as **routing intent**, not as RU geolocation, first-party corporate origin, or unconditional block exemption.
- The source is the same fetched `hydra-geoip.dat` used by the base builder. Its SHA-256, category counts, source-level metrics and exact prefix provenance are recorded.
- The original rollout subtracted reviewed regional assignments from the Hydra contribution. Under the current precedence above, Hydra is an independent admission source for the exact overlap, but it does not override PRIVATE, effective blocking or reviewed IP-layer unreachability.
- The independent validator checks full eligible Hydra address-space inclusion in the final `geoip:RU`, including IPv4 and IPv6, and verifies the source hash. Missing categories or a default route fail closed.
- Because Hydra may contain non-RU/CDN routing intent, this policy broadens the meaning of the RU routing bucket deliberately; review the exact resulting address delta before production rollout.

## Data and validation contracts

The active `geoip_RU.dat` candidate must contain only RU and PRIVATE, with zero overlap. The resulting RU and effective non-protected blocked sets must be disjoint. Separate masks must be SHA-256 pinned to their source files; source file handles and all output sidecars must be validated independently.

All received but unverified `RPKI/RDAP/IRR` audit candidates remain review-only. PR #5 and `feature/reachability-full-ru-kz-by` are excluded entirely from this task.

## Publication boundary

The existing v41 production workflow runs on main pushes and a daily schedule. Pull-request builds cannot publish. Main builds compare the candidate independently with the prior release before updating the rolling artifact and creating a run-specific snapshot. Use a run-specific snapshot, not the rolling link, for rollback.

## Reviewed operator prefixes and geography-only inputs

The exact CIDRs in [the reviewed operator table](../.github/data/v41-reviewed-operator-prefixes.tsv) are independently reviewed regional routes. They receive resolver-only protection, not an ASN-wide exemption. Confirmed direct IP/subnet evidence, official Telegram ranges, PRIVATE and explicit regional admission exclusions still take precedence. Both validators check the table's SHA-256 and require coverage of every eligible reviewed address.

v2fly and Loyalsoldier country labels alone do not create a resolver exemption. The v37 geographic baseline and the v41 regional and service restoration layers are distinct. Restoring all geography-only coverage would change DIRECT policy and could restore foreign/shared networks. Review exact assignments separately.

Six exact reviewed entries recover 110 IPv4 addresses in the 2026-11-13 fixed-input replay. No address beyond the explicit rows is restored.

| Prefix | Origin | Independent registration and routing evidence | IPv4 restored |
|---|---|---|---:|
| `2.26.8.0/24` | `AS207957` | [Exact RU assignment](https://rdap.db.ripe.net/ip/2.26.8.0/24), [RIS](https://stat.ripe.net/data/routing-status/data.json?resource=2.26.8.0%2F24) | 2 |
| `31.76.71.0/24` | `AS207957` | [Exact RU assignment](https://rdap.db.ripe.net/ip/31.76.71.0/24), [RIS](https://stat.ripe.net/data/routing-status/data.json?resource=31.76.71.0%2F24) | 1 |
| `77.239.107.0/24` | `AS207957` | [Exact RU assignment](https://rdap.db.ripe.net/ip/77.239.107.0/24), [RIS](https://stat.ripe.net/data/routing-status/data.json?resource=77.239.107.0%2F24) | 4 |
| `178.250.186.0/24` | `AS207957` | [Exact RU assignment](https://rdap.db.ripe.net/ip/178.250.186.0/24), [RIS](https://stat.ripe.net/data/routing-status/data.json?resource=178.250.186.0%2F24) | 2 |
| `193.109.246.0/23` | `AS204343` | [Exact RU assignment](https://rdap.db.ripe.net/ip/193.109.246.0/23), [RIS](https://stat.ripe.net/data/routing-status/data.json?resource=193.109.246.0%2F23) | 48 |
| `195.216.243.0/24` | `AS204343` | [Exact RU assignment](https://rdap.db.ripe.net/ip/195.216.243.0/24), [RIS](https://stat.ripe.net/data/routing-status/data.json?resource=195.216.243.0%2F24) | 53 |


The [SERV.HOST geofeed](https://status.serv.host/geofeed/subnet.csv) corroborates the four AS207957 entries. The two Compubyte ranges are exact RU assignments to the origin holder, with the UCOZ-NET /23 covered by two same-origin /24s and COMPUBYTE-NET announced as a /24. The larger historical ipverse aggregates do not widen the approved scope.

The [second prefix review](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/asn/v41-geo-only-operator-evidence-20261114.json) adds 22 exact RU rows (HOSTKEY, FIRSTSERVER, IHOR/PSERVERS and TIME-HOST). Every row has an exact RU registry object and a matching RIS announcement with no conflicting observed origins. The first three operators have matching exact geofeed entries. TIME-HOST has exact assignments to ORG-TH111-RIPE and matching RIS origins. No ASN-wide action. Keep the conflicting IHOR `94.142.141.0/24` and `193.124.191.0/24` out of this exception table. The existing exact hard entry `185.174.138.82/32` still takes precedence inside the reviewed FIRSTSERVER /24.

The [third prefix review](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/asn/v41-geo-only-operator-followup-20261114.json) adds 16 exact RU assignments (six FIRSTSERVER and ten IHOR/PSERVERS). Each assignment is corroborated by a registry-linked operator geofeed and a matching exact RIS route or same-origin more-specifics that cover the complete assignment. The current delta is +19 IPv4, all from the original review cohort. At that checkpoint the operator table allowed at most 64 rows, with the existing canonical, non-overlap and prefix-size rules unchanged. This is a cap for manually reviewed entries, not an automated import.

The [fourth prefix review](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/asn/v41-geo-only-operator-rukz-20261114.json) fills the 16 available slots under the unchanged 64-row cap with exact RU/KZ assignments. The checked evidence is RIPE RDAP, the registry-linked operator geofeed and an exact same-origin RIS route. It restores 59 IPv4 addresses already in the DNS-only review cohort. The evidence file also records 14 separately verified /24s that were initially deferred. The CY-assigned 194.67.193.0/24, mixed-country records and non-exact assignment ranges do not receive protection.

The release admits all 14 deferred /24s from that same evidence file. The table has 78 manually reviewed rows under a limit of 80. The additional rows only exempt DNS-derived exclusions, never hard evidence, PRIVATE, Telegram, or explicit regional admission exclusions. The remaining unconfirmed geography-only candidates are not admitted.

The [post-release review](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/asn/v41-geo-only-operator-post-release-20261114.json) and [its follow-up](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/asn/v41-geo-only-operator-deferred-confirmation-20261114.json) verify eight further exact RU assignments. The reviewed candidate has 86 rows under a limit of 96. Only exact assignments receive resolver-only protection, and all hard, PRIVATE, Telegram and regional admission rules retain precedence.

Later draft reviews cover [Gcore and EDIS](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/asn/v41-geo-only-operator-gcore-edis-20261114.json), [mixed-origin operator networks](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/asn/v41-geo-only-operator-mixed-origin-20261114.json), and [four further exact assignments](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/asn/v41-geo-only-operator-ripe-rescreen-20261114.json). The draft table has 103 rows under the 112-row limit. In particular, only MivoCloud's Moscow `5.252.176.0/24` is protected. The operator's neighboring /24s within the same pinned BGP aggregate are geofeeded to US, RO and DE and receive no protection from this row.

The [ARIN follow-up](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/asn/v41-geo-only-operator-arin-kz-20261114.json) adds eight exact Kazakhstan /24 reassignments to 3NT with a linked Almaty geofeed and exact AS58061 RIS announcements. This is the same exact-assignment policy applied to a different registry. The registrant's office country does not override the assignment evidence. The corroborated `38.180.36.0/22` stays outside the table because it exceeds the existing /23 maximum scope for IPv4.

The [queue closeout](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/asn/v41-geo-only-queue-closure-20261114.json) rechecked the frozen 614-address remainder and recorded a [decision for each address](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/asn/v41-geo-only-queue-decisions-20261114.tsv). For `193.162.143.0/24`, two disjoint RIPE child /25 assignments to the same operator cover the entire /24. Both children appear in the linked Moscow geofeed and the exact AS205090 /24 route is RPKI-valid and has no alternative origin in the checked RIS BGP state. This supports exactly that /24, independently of the parent registry country. A regional child under only a covering route, a partial registration, or a multi-origin route does not qualify under this review.

## Reviewed regional admission conflicts

The v41 overlay excludes exact IPv4 prefixes in [the reviewed admission table](../.github/data/v41-regional-admission-exclusions.tsv) from the emitted RU category after candidate assembly. This does not modify RIR inventories, select or reject an entire ASN, add an output category, or alter RKN, Telegram or resolver block inputs and masks. The list is local and reviewed. It is not populated by a country feed or automated geographic filtering. A regional parent allocation alone is not enough for the listed cases because exact or more-specific assignment records and the observed origin point outside the region.

- `185.49.68.0/22` has BY delegated registration. Its six [more-specific RIPE assignments](https://rdap.db.ripe.net/ip/185.49.70.0/25) cover the whole block and show DE. [RIPE RIS](https://stat.ripe.net/data/routing-status/data.json?resource=185.49.68.0%2F22) sees AS28753 for the /22 and all four /24s.
- `185.17.120.0/22` and `195.54.32.0/23` have RU delegated registration. Their exact [RDAP /22](https://rdap.db.ripe.net/ip/185.17.120.0/22) and [RDAP /23](https://rdap.db.ripe.net/ip/195.54.32.0/23) objects show DE and [RIPE RIS](https://stat.ripe.net/data/prefix-overview/data.json?resource=195.54.32.0%2F23) observes AS28753 for the /23, as for the /22. This is prefix-specific operational evidence, not physical geolocation of every IP.
- Inside RU-delegated `145.249.0.0/16`, exact RIPE records for [`145.249.0.0/18`](https://rdap.db.ripe.net/ip/145.249.0.0/18) and [`145.249.64.0/19`](https://rdap.db.ripe.net/ip/145.249.64.0/19) identify Syrian Telecom and country SY. [RIPE RIS](https://stat.ripe.net/data/routing-status/data.json?resource=145.249.0.0%2F18) observes four adjacent /20s from AS29256 covering the /18. The [/19](https://stat.ripe.net/data/routing-status/data.json?resource=145.249.64.0%2F19) is announced by AS29256 directly.
- Exact [RDAP for `145.249.96.0/21`](https://rdap.db.ripe.net/ip/145.249.96.0/21) identifies Media Broadcast Satellite GmbH in DE. [RIPE RIS](https://stat.ripe.net/data/routing-status/data.json?resource=145.249.96.0%2F21) observes AS211095 for the /21 and the observed /24 child. The rest of `145.249.0.0/16` is not excluded, including the `145.249.128.0/17` Kazakhstan route.
- Inside the RU-delegated `31.204.0.0/18`, [exact RIPE RDAP](https://rdap.db.ripe.net/ip/31.204.8.0/21) shows `31.204.8.0/21` as `US-FIXED`, country US, with a WS Telecom technical contact and no registered child assignments. [RIPE RIS](https://stat.ripe.net/data/routing-status/data.json?resource=31.204.8.0%2F21) observes only AS209372 on the exact /21 and no more-specific routes. Keep other ranges, including [`31.204.2.0/24`](https://rdap.db.ripe.net/ip/31.204.2.0/24), an RU assignment with the same origin. Do not use AS209372 as a country-wide exclusion.
- Inside the KZ-delegated `109.238.160.0/20`, [exact RIPE RDAP](https://rdap.db.ripe.net/ip/109.238.168.0/21) shows `109.238.168.0/21` sub-allocated to IPXO with country US. Its two covering child assignments [`109.238.168.0/22`](https://rdap.db.ripe.net/ip/109.238.168.0/22) and [`109.238.172.0/22`](https://rdap.db.ripe.net/ip/109.238.172.0/22) also record US. [RIPE RIS](https://stat.ripe.net/data/routing-status/data.json?resource=109.238.168.0%2F21) observes only AS26548 ([PureVoltage](https://www.peeringdb.com/asn/26548)) on the exact /21 and no more-specific routes. Do not expand the exclusion to the other /21 or to the ASN.
- [RIPE RDAP](https://rdap.db.ripe.net/ip/31.204.16.0/21) records the exact `31.204.16.0/21` as US-FIXED with New York remarks and no more-specific assignments. The two [RIPE RIS child routes](https://stat.ripe.net/data/routing-status/data.json?resource=31.204.16.0%2F21) are both AS213541 and cover the /21.
- RIPE RDAP records `31.204.32.0/20` and `31.204.56.0/21` as [WSAU /20](https://rdap.db.ripe.net/ip/31.204.32.0/20) and [WSAU /21](https://rdap.db.ripe.net/ip/31.204.56.0/21), both AU, with no registered child assignments. The [WS Telecom geofeed](https://ws-sdn.net/feed/wssdnfeed.csv) corroborates AU for both exact ranges. [RIPE RIS](https://stat.ripe.net/data/routing-status/data.json?resource=31.204.32.0%2F20) sees AS9009 at the /20 and both /21 child routes from AS213541, covering the /20. The [separate /21](https://stat.ripe.net/data/routing-status/data.json?resource=31.204.56.0%2F21) is originated directly by AS213541. The table stores the origin covering the full ranges at longest match, not an assertion of exclusive origin across less-specific routes.
- Within the RU-delegated MnogoByte `212.124.96.0/19`, exclude only [`212.124.106.0/24`](https://rdap.db.ripe.net/ip/212.124.106.0/24), an exact US DIGITALONE-NET assignment with no registered children and an exact [AS47328 RIS route](https://stat.ripe.net/data/routing-status/data.json?resource=212.124.106.0%2F24). Other covering routes returned only the parent RDAP allocation, with a DE country value and a RU registrant. No exclusion of the parent, adjacent `212.124.107.0/24` or whole ASN.
- `31.204.28.0/22` stays in DIRECT for this revision. Its exact US assignment and foreign origin are noted, but the holder remains RU-associated and the operator geofeed does not cover it. Retain the rest of the unresolved queue without a bulk change.

The [additional-source follow-up](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/asn/v41-additional-reviewed-operator-release-20261114.json) admits nine exact RU operator /24s only after independent RIPE assignment, operator geofeed, exact RPKI-valid RIS and matching frozen ipverse origin evidence. One-source GeoIP membership is discovery evidence, not a new admission rule. On the fixed release inputs these rows recover only 15 exact resolver-excluded IPv4 addresses. At that checkpoint the table was bounded to 121 rows, with hard, Telegram, PRIVATE and reviewed admission exclusions unchanged.

### Exact IPv6 admission exceptions

The [separate IPv6 table](../.github/data/v41-reviewed-ipv6-admission-exclusions.tsv) is limited to individually reviewed public /48s. It records the observed origin ASN, the country of each exact assignment, and links to its exact RIPE RDAP object and registry-linked geofeed. The origin is evidence of the admission path, not an instruction to exclude an ASN or a runtime matching condition. The ASN's country and the parent resource delegation are different facts and are not substituted for the exact assignment.

Four exact AS218750 assignments are excluded. The exact RIPE RDAP records and the linked operator geofeed agree on `2a0b:4e07:6300::/48` (NL), `2a0b:4e07:6310::/48` (DE), `2a0b:4e07:63f0::/48` (KP) and `2a0b:4e07:63f1::/48` (IN). The geography of a parent range or the origin ASN do not decide the child assignment. In particular, ipverse's `2a0b:4e07:6300::/47` contains both the NL /48 and the retained `2a0b:4e07:6301::/48` (RU). The latter and the `2a0b:4e07:63ff::/48` anycast route stay untouched. The v41 overlay subtracts only the four exact CIDRs from final RU/DIRECT, after all admission sources are combined. It leaves the v37 base, PRIVATE, IPv4, ASN/RIR inputs, and Telegram and RKN masks unchanged. No other route of AS218750 is excluded. Neither geofeed nor RPKI proves physical location or reachability. Recheck any reassignment before updating the exact list.

The input hash and rows are recorded in the v41 manifest and checked by both build validators. See the [verification journal](https://github.com/SpeedeMiner/Geoip-ru-server/blob/064cf929feeeb157b56dfb2ee382d74d7e88d3f4/docs/archive/v41/ipv6/V41_IPV6_ADMISSION_JOURNAL_20261115.md) for the evidence, frozen inputs and measured routing delta.

## Historical profile — Global Guard: Hydra DIRECT

В дополнение к GeoIP-only исключается Hydra DIRECT-only пересечение с закреплённым перечнем глобальных ASN (ipverse + RIS с прежним порогом видимости). Дополнительная маска ограничена уже допустимой RU и не добавляет адресов. Независимые региональные/корпоративные/сервисные источники, BYOIP, LOCAL_CLOUD, overrides, измеренные CDN-хосты, Hydra WHITELIST и точное/более специфичное конфликтующее происхождение сохраняются; PRIVATE и обязательные исключения имеют прежний приоритет. Прежняя политика отдельных reviewed foreign admission masks не меняется. Аудит по каждому провайдеру различает сырое пересечение, ранее допустимое пространство, исключённые и сохранённые CIDR; суммы провайдеров могут перекрываться. Дополнительная проверка не допускает удаления DIRECT golden fixtures и официальных APNs-диапазонов (https://support.apple.com/en-ie/102266); это контроль, а не новый допуск. Сетевую доступность сервисов из РФ этот аудит не доказывает. PR сохраняет точный TSV и JSON для текущего и закреплённого post-PR68 snapshot, проверяет полное offline replay.

## v41 — дополнительные источники и IPv6

DigneZzZ и Golukon на снимке после PR #70 полностью дублируют покрытие
Loyalsoldier. Роль обоих — advisory-no-routing-change. Сохраняются входные
счётчики и пересечения, но в объединении и кворуме участвуют только Grimbird
и Davoyan. Это исключает ложный кворум даже при будущем расхождении копий.
Правила PRIVATE и приоритеты исключений не меняются.

v41-ipv6-bgp-evidence.tsv показывает full/partial/none для объединённых
интервалов каждого источника. Маршруты RIS короче /12 исключаются до построения
обоих индексов. ignored_overbroad_routes в JSON считает уникальные пропущенные
префиксы после разбора дампа (null при недоступном RIS). Любое оставшееся пересечение учитывается в порядке RIS
≥5 пиров, RIS 1–4, только ipverse, UNOBSERVED_BOTH. Числа пиров разных
origin не суммируются. Без валидного RIS статус UNKNOWN. Пересечение
даже с частью защищённого слоя исключает весь CIDR из оценки экономии.
GeoIP-only означает отсутствие перечисленных независимых оснований.
Оценка DAT — 22 байта на обычную IPv6-запись protobuf без поправки на длину
внешнего сообщения. Отчёт не изменяет маршруты и не доказывает недоступность.


### Unobserved non-regional GeoIP-only IPv6 guard

After the existing Global Infrastructure Guard, remove only complete canonical IPv6 CIDRs with no interval intersection in frozen ipverse or RISwhois at any positive visibility (ignore RIS routes shorter than /12), no intersection with any RU/BY/KZ record from all five delegated RIR snapshots, and no intersection with independent admissions, corporate/core/shared/local-cloud/BYOIP, overrides, reviewed operators, service protection, Hydra DIRECT/WHITELIST, or golden fixtures. Partial intersection preserves the entire CIDR. No additions, no IPv4 or PRIVATE changes, no client format changes. Missing, unbound or malformed evidence skips this guard and records zero removals in quality and manifest; existing mandatory source-integrity checks elsewhere are not weakened. Absence from these snapshots is not proof of global unroutability. The same guard is recomputed at the build validation and release gates, and on frozen offline replay. RIR group counts and exact address-space delta are recorded in the manifest. Publication bounds remain 1% for IPv6; if exceeded, review the exact candidate and use the existing workflow_dispatch reviewed_geoip_sha256 input only for that exact DAT SHA-256. A new build with different inputs must be reviewed again. No automatic override.


### v41 gate hardening (production 458 baseline)

- DigneZzZ, Golukon and Kirill are advisory for v41 source health. Missing downloads use a provenance-bound diagnostic placeholder; low size produces a warning, not a mandatory source-health failure. All other required source integrity and publication bounds remain enforced. No policy changes to v39, which is now manual compatibility only.
- Release gate independently measures eligible CORE_CORPORATE, reviewed BYOIP and LOCAL_CLOUD coverage and rejects nonzero loss. PRIVATE and mandatory reviewed IP/Telegram win; LOCAL_CLOUD is also subject to explicit geographic admission exclusions. The pinned v38 baseline is always combined with current approved evidence, not only when ipresolve fails; unverified historical rows are external/resolver-only.
- Snapshot-policy fixtures are regression checks, never new admission or guard exemptions. PRIVATE is checked as a distinct category and routes DIRECT in the isolated client. Eight added addresses were verified on production #458 (artifact 15981622868; BGP evidence #453 and #458). The pinned PR replay checks all four client binaries and all four sidecars byte-for-byte against #458, in addition to live-candidate replay.
- jsDelivr public read-back retries only pending files on delays 0/5/15/30/60/120 seconds. Purge is separate and never repeated by read-back; failures log expected/actual SHA-256, HTTP and cache headers. V41_REQUIRE_CDN_READBACK defaults to 0.

### v42 publication and rollback source health

The snapshot staging inventory follows the selected pipeline: the legacy-only raw inputs and v37 provenance are mandatory only in `legacy`; v42 retains its normalized manifest instead. PR CI stages the downloaded validated artifact locally without publishing. On a rollback after a reduced v42 release, the previous v42 manifest must bind the previous provenance. Only the six completely absent retired required source sizes are restored from the immutable [snapshot #458 provenance](https://github.com/SpeedeMiner/Geoip-ru-server/blob/ff9e8e38380adc61fe671535c13548eb735c222e/geoip_RU_input_provenance.tsv), SHA-256 `a91953f10b9ba4153ce626d020c5539393ecbfd1b206181fcd12c084efdbba31`. The checked-in copy is hash-verified; partial retired inventories, missing active inputs, and candidate shrinkage remain blocking. The legacy policy and its full input catalog remain unchanged.
