# Аудит пробелов покрытия v2fly RU — v42 Authoritative Core

Дата: 18 декабря 2026 UTC. Риск R0 (advisory, только этот отчёт и TSV). **Интервальный учёт полный; независимая проверка назначения всех UNKNOWN не завершена.** Не источник автоматического допуска. Production и клиентский v41 неизменны. F-008/F-009/F-025/F-026/F-028 — контекст, не закрытие.

## Ускоренный режим AI-assisted review (решение владельца, 18.12.2026)

Цель — максимальное обоснованное покрытие DIRECT, а не исчерпывающий аудит всех адресов. Go/CI выполняют детерминированную математику и проверки контракта; ИИ по запросу владельца исследует кандидатов и готовит отдельный R2 PR. Не разрабатывать автоматический admission, скоринг, отдельную БД, новый workflow или универсальный сборщик доказательств для этой задачи.

**Достаточность доказательств зависит от риска.** Для обычного регионального ISP с однозначным origin, точным подтверждением принадлежности/назначения диапазона и отсутствием конфликтов достаточно актуального BGP и достоверного свидетельства операторского/регионального назначения (официальный операторский инвентарь, подходящая точная RIR assignment вместе с подтверждённой деятельностью оператора или эквивалентное scoped evidence). Переиспользовать уже проверенную идентичность и назначение известного ASN; проверить именно новый префикс, а не повторять всё исследование ASN. Для нового ISP установить идентичность и деятельность оператора. Для LOCAL_CLOUD, корпоративных и сервисных кандидатов подтвердить точное допустимое назначение по соответствующему классу. RIR country, ASN label, GeoIP majority, RPKI VALID и отдельная доступная IP-точка сами по себе недостаточны.

Дополнительные RPKI/RouteViews/Geofeed/PeeringDB/RDAP/Atlas/проверки достижимости — по необходимости, а не обязательный универсальный чек-лист. Для MOAS, противоречий, международных CDN/transit, shared hosting/tenant, иностранной регистрации с региональными claims и неопределённой IPv6 locality — целевой углублённый review; не игнорировать известный ROV Invalid или другие существенные конфликты. Не расширять scope по одному more-specific, IP или общей принадлежности ASN. Группировать запросы и анализ по оператору/ASN/типу сети, сохраняя точные scope, ссылки и даты. Если достаточное доказательство уже есть — прекратить дополнительный сбор.

Это упрощение методики исследования, **не изменение production admission policy**: независимость evidence, guards, PRIVATE, mandatory exclusions, HOLD и v41 контракт неизменны. Действующие canonicality, valid-service-route, country/origin, duplicate/overlap и остальные обязательные validators сохраняются. PR #218 снял только прежние reviewed-operator IPv4 `/23` и IPv6 `/64` length caps и удалил 33 точечных wide-prefix exceptions; никакие другие проверки не ослаблялись. Tier 1 — обоснованный lead для ручного R2, не автоматический допуск. Неподтверждённые Tier 2/UNKNOWN остаются review-only, не становятся hard exclusions. R2: точное вычитание запрещённых интервалов, дельта IPv4/IPv6, защищённое покрытие, штатный CI/gates и разрешение владельца на merge. Не повторять уже принятые проверки неизменённых механизмов.

**Ближайший приоритет #213:** использовать уже подготовленные 8445 disjoint rows, B17–B21 group triage и закреплённые evidence без нового массового RIB/RPKI/RIR/Atlas сбора. Начать с региональных ISP и новых точных префиксов известных операторов, где отсутствует лишь одно существенное подтверждение. Перепроверить актуальное покрытие main/release перед R2, чтобы не повторять уже принятый #214 и другие admission. Ранее подтверждённые пары и B17–B21 evidence сохранить; не считать Tier 1 исследовательского snapshot новым покрытием текущего release. Уже опубликованные 33 пары исключить из повторного admission. При достаточных доказательствах формировать следующую связанную группу Tier 1 для отдельного R2 PR без ожидания завершения всех остаточных исследований. Windows collector, полная классификация UNKNOWN, полный RIB join и дополнительные активные измерения — необязательны для закрытия R0; использовать только если они решают конкретный значимый пробел. При отсутствии новых доказательств завершить R0 на основании точного учёта, существующего подтверждённого результата, явно задокументированных остаточных UNKNOWN/Tier 2 и зелёного exact-HEAD CI. Не продолжать новые волны только ради количества проверок.

**Актуальный результат §5.18:** 33 exact pairs уже FULL в production после #214. После переоценки относительно актуального main после #218 к отдельному R2 подготовлены 28 пар (+16640 IPv4 / 0 IPv6); 9 из них — новые exact /24 AS197287. Две арендуемые /22 AS209641 (+2048 IPv4) оставлены Tier 2 до подтверждения действующего lease. R0 не меняет production; остаточные Tier 2/UNKNOWN не блокируют его завершение.

## 1. Закреплённые входы

- main `4ae43a383c19b4c4b34511c24977d87fbb47d157`, release `484c3fddbf5b18816e450baa2314fa2287934494`. [PR #212](https://github.com/SpeedeMiner/Geoip-ru-server/pull/212) merged, [post-merge push 50058012879](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50058012879) SUCCESS, exact source HEAD; snapshot [geoip-v41-snapshot-50058012879.1](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-50058012879.1), опубликован 13:02:25 UTC, tag -> release SHA выше. [Release manifest](https://github.com/SpeedeMiner/Geoip-ru-server/blob/484c3fddbf5b18816e450baa2314fa2287934494/geoip_RU_v41_release_manifest.json), SHA-256 `bd709b32f948702a1704e2d769580cf3a4e1bf824f2b2ae9cb17bbd4e45610ba` по API и release commit. DAT совпадает с принятым кандидатом #212, включая +43 008 IPv4, 0 IPv6; результаты #211/#212 не переисследованы.
- B/P: `geoip_RU.dat`, 179885 bytes, SHA-256 `e812734a827ef0e5ffe9e758293b9aea665bfd91019e36461c5e7174ee50fe56`. Git blob `62e228c5e744125b9e2764d9c5f619425dc21b9d`. Сформирован с reproducible timestamp 2026-12-17T00:00:00Z ([quality](https://github.com/SpeedeMiner/Geoip-ru-server/blob/484c3fddbf5b18816e450baa2314fa2287934494/geoip_RU_quality_report.txt)), asset updated 13:02:11 UTC.
- A: оригинальный многокатегорийный `geoip.dat` из последнего стабильного [v2fly/geoip 202612050636](https://github.com/v2fly/geoip/releases/tag/202612050636), опубликован 2026-12-05T06:36:27Z, 23429025 bytes, SHA-256 `abfb82e23d03573848fd58c2504813a95ad409abec6e2b234f287a69bae54579`, git tag source `dcb3001639b418c8cacbfb9a8b9422db12839cb7`, release branch commit `29cda5eb468fa4bd5b3750dccd04c2c78c26d629`, blob `82e25e89bbbb27c1beec97567dc4d0d25b7c4c7b`. Время публикации, не установленное внутреннее время формирования. Эти bytes также закреплены в [production input provenance](https://github.com/SpeedeMiner/Geoip-ru-server/blob/484c3fddbf5b18816e450baa2314fa2287934494/geoip_RU_input_provenance.tsv).
- Оба полных DAT получены GitHub MCP Contents API в base64 по закреплённым Git SHA, SHA-256 вычислен программно по декодированным bytes и совпал с release asset digest и checksum sidecar. Не скачивали через недоступный DNS. В первом проходе исходные DAT декодированы напрямую (253 upstream categories, 2 production), затем доказано интервальное равенство RU из полного upstream и [dat/ru.dat](https://github.com/v2fly/geoip/blob/29cda5eb468fa4bd5b3750dccd04c2c78c26d629/dat/ru.dat), blob `e5432a5bf94e4c55272d0774cbbd75aa2f9fb923`, 356402 bytes: symmetric difference 0/0. Повторная генерация TSV использует этот доказанно равный отдельный DAT; никакого смешения снимков.
- H: [эффективная маска](https://github.com/SpeedeMiner/Geoip-ru-server/blob/484c3fddbf5b18816e450baa2314fa2287934494/geoip_RU_v41_blocked_ip_exclusions.txt), [checksum](https://github.com/SpeedeMiner/Geoip-ru-server/blob/484c3fddbf5b18816e450baa2314fa2287934494/geoip_RU_v41_blocked_ip_exclusions.txt.sha256sum), Git blob `3909e220cefc728c83f04d8febb6fb3964231194`, checksum sidecar Git blob `ac1ede8cc6510c3c44024a8ebf8d9e07068e641a`, содержащий SHA-256 маски `3745eb9bce5c729fee472f45950f2e9b2f88fb82ded477228cf7310dc73ece08`. В маске 416 IPv4 и 4 IPv6 CIDR; не приравниваем каждую запись к абсолютной mandatory: union официального Telegram и reviewed direct IP/subnet — 11754 IPv4 и 79232998217542796110242775040 IPv6, extra effective mask 376992 IPv4 и 0 IPv6. Все 27 missing IPv4 в H подтверждены пересечением с reviewed registry R, а не extra mask. Для консервативного Tier 1 проверяется весь H.
- Политика: [GEOIP_RU_V41_POLICY.md](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/docs/GEOIP_RU_V41_POLICY.md), [паспорт](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/docs/Geoip-ru-server_v41_passport.md), [FINDINGS](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/docs/audit/2026-12-10/FINDINGS.tsv), [#211](https://github.com/SpeedeMiner/Geoip-ru-server/pull/211). S = selected regional/company-origin sidecar, Q = региональные RIR-префиксы, BGP90 = union всех ipverse prefixes (окно до 90 дней). Эти три набора использованы для всего остатка; отсутствие в BGP90 не означает отсутствие глобальной маршрутизации.

## 2. Точные интервальные результаты

A, B, P, H — определения задания. IPv4/IPv6 отдельно. Целочисленные half-open intervals [start,end), сортировка, merge смежных/пересекающихся, вычитание, двухуказательное пересечение; CIDR из диапазона максимальными выровненными степенями 2. В IPv6 использован BigInt, проценты округлены только после точного целочисленного деления.

| Метрика | IPv4 | IPv6 |
|---|---:|---:|
| Всего адресов v2fly RU | 46481001 | 1029494802661394879146456059478016 |
| Всего адресов нашей RU | 52058812 | 922877826698431224956769441677312 |
| Общее покрытие A ∩ B | 45672091 | 771231843495406242679283595083776 |
| Покрытие v2fly, % | 98.259698 | 74.913622 |
| Отсутствующая доля v2fly, % | 1.740302 | 25.086378 |
| Дополнительное B − A | 6386721 | 151645983203024982277485846593536 |
| Дополнительная доля B, % | 12.268280 | 16.431859 |
| Отсутствует A − B | 808910 | 258262959165988636467172464394240 |
| Совокупное A ∪ B | 52867722 | 1181140785864419861423941906071552 |
| SymDiff | 7195631 | 409908942369013618744658310987776 |
| PRIVATE (A − B) ∩ P | 0 | 0 |
| Эффективная hard mask (A − B) ∩ H | 27 | 0 |
| Остаток после P ∪ H | 808883 | 258262959165988636467172464394240 |
| Покрытие v2fly после P ∪ H, % | 98.259755 | 74.913622 |
| Прочие обоснованные исключения (глобальные сети, не mandatory) | 38784 | 0 |
| Tier 1 | 86784 | 0 |
| Tier 2 | 533968 | 92948912881695362126395421491200 |
| Tier 3 (включает mandatory) | 38811 | 0 |
| UNKNOWN | 149347 | 165314046284293274340777042903040 |
| Потенциальное покрытие после Tier 1, % | 98.446406 | 74.913622 |
| После Tier 1 и P ∪ H, % | 98.446464 | 74.913622 |

Нормализованные CIDR (не метрика равенства):

| Набор | IPv4 | IPv6 |
|---|---:|---:|
| A | 13129 | 10232 |
| B | 12043 | 2562 |
| A ∩ B | 11978 | 3916 |
| A − B | 1708 | 6534 |
| B − A | 3306 | 1129 |
| A ∪ B | 13110 | 8825 |

Проверены опубликованные B/P counts против quality report: 52058812/922877826698431224956769441677312, P 592708862/4325545831231176725068219651071148031. RU ∩ PRIVATE = 0/0, RU ∩ effective hard = 0/0 независимо при этом декодировании. Форматный parity и protected coverage приняты из зелёного production #212 и quality report, не повторяли сборку. HOLD и клиентский контракт не изменены. Никакого production delta в R0.

## 3. Классификация всего A − B

| Причина | IPv4 | IPv6 |
|---|---:|---:|
| PRIVATE | 0 | 0 |
| MANDATORY_HARD | 27 | 0 |
| TELEGRAM | 0 | 0 |
| GLOBAL_INFRASTRUCTURE | 38784 | 0 |
| REGIONAL_ADMISSION_DENIED | 0 | 0 |
| FOREIGN_ORIGIN | 0 | 0 |
| STALE_OR_UNANNOUNCED | 71168 | 2535301200456458802993406410752 |
| V2FLY_GEOLOCATION_ERROR | 0 | 0 |
| POLICY_GAP | 88832 | 0 |
| REVIEW_REQUIRED | 460752 | 90413611681238903323402015080448 |
| UNKNOWN | 149347 | 165314046284293274340777042903040 |

[Полный TSV](v2fly-ru-coverage-gap.tsv): 1791 IPv4 и 6654 IPv6 непересекающихся строк (CIDR могут быть дополнительно разбиты по доказательству, origin или признаку). Повторно нормализованный union TSV равен A − B в обоих направлениях, sum(length rows) = union(length), попарные пересечения 0. Tier 1 ∩ B/P/H = 0/0, Tier 1 − (A − B) = 0/0. Проверка не по строкам и не только по количеству адресов. UNKNOWN остаётся учтённой категорией, а не доказанным PROXY.

Всесетевой scan: остаток после P/H не пересекает S, Q и G (точные региональные IPv4 и reviewed IPv6 exclusions) в обоих AF; пересечение с reviewed operator registry до удаления H — 1 IPv4, уже обязательное исключение. Отсутствие в S/Q объясняет отсутствие обычного regional/RIR admission, но не устанавливает индивидуальную первопричину для каждого UNKNOWN. BGP90 покрывает 588624 IPv4 / 90413614099090542552660364492800 IPv6 из остатка; без наблюдения 220259 / 167849345066898093914512099901440. В остаточном UNKNOWN с наблюдением 1024 / 2417851639229258349412352, без наблюдения 148323 / 165314043866441635111518693490688. Неанонсируемые в текущем RIS (порог 10 full-feed peers) и RouteViews крупные проверенные участки отнесены к STALE_OR_UNANNOUNCED только при отсутствии в BGP90; это Tier 2, не доказанное зарубежное назначение. Где историческая видимость конфликтует с текущей — REVIEW_REQUIRED.

Нет доказанных новых ошибочных mandatory exclusions в исследованном gap: 27 IPv4 соответствуют R, однако актуальность каждого решения регулятора заново не проверена. Не обнаружено G-совпадений. Не заявляем, что все существующие исключения правильны. FOREIGN_ORIGIN и V2FLY_GEOLOCATION_ERROR оставлены 0, поскольку для такой категоричной классификации нужны точные доказательства, не только ASN/страна регистрации.

## 4. Tier 1 — точные кандидаты потенциального R2

### 4.1. AS42065 (ранее принятые evidence)

Global Network Management Inc / еТелеком, оператор Санкт-Петербурга и Ленинградской области. **30 точных IPv4 origin/prefix записей, 66560 уникальных IPv4, 0 IPv6**. RIR delegation AG (RIPEstat 2026-12-15), но официальный geofeed [etelecom.ru/files/geofeed.csv](https://etelecom.ru/files/geofeed.csv) содержит эти exact routes либо покрывающий RU/Saint-Petersburg диапазон (83.243.64.0/21 и 95.161.96.0/21). [Официальный сайт услуг](https://etelecom.ru/internet-podkluchenie/admiraltejskij-rabochij_per), [описание оператора](https://etelecom.ru/vakansii), [документы АО ЭлектронТелеком](https://b2b.etelecom.ru/dokumenty/politika-cookie/). Для семи крупных префиксов также RIPE WHOIS: RU, geoloc 59.94 30.34, geofeed, ORG-GNMI1-RIPE; eTelecom-Customers 95.161.0.0/18. RIR AG не равен месту эксплуатации. Origin подтверждён текущим RIS 08:00 UTC (точные маршруты и parent more-specific для 95.161.95/96–104/125/127), RouteViews exact origin; RPKI Valid на фактических маршрутах (RIPEstat для 7 крупных, RouteViews для остальных). Для 95.161.0.0/18 — 323/323 RIS, 186 RouteViews reporting peer entries (не независимые ASN; timestamps в ответах могут различаться); для других крупных 322–323/323 RIS; для дополнительно проверенных 186 RV entries. Источники наблюдались 17 декабря примерно 13:08–13:18 UTC, RIB RIS 08:00 UTC. На запросах широких маршрутов отсутствуют видимые more-specific с другим origin; `95.140.92.0/24` и `95.140.94.0/24` — exact AS42065 с покрывающим `95.140.80.0/20` AS31500, не включать /20. `95.161.98.0/23` — exact AS31500, оставлен Tier 2, не присвоен AS42065. Остаток `95.161.94.0/24` и неанонсируемые части /19 не включены.

| Exact CIDR | Origin | IPv4 |
|---|---|---:|
| 46.19.184.0/21 | AS42065 | 2048 |
| 77.239.224.0/19 | AS42065 | 8192 |
| 83.243.64.0/22 | AS42065 | 1024 |
| 83.243.68.0/24 | AS42065 | 256 |
| 83.243.70.0/23 | AS42065 | 512 |
| 91.108.0.0/22 | AS42065 | 1024 |
| 91.108.24.0/21 | AS42065 | 2048 |
| 91.108.32.0/23 | AS42065 | 512 |
| 91.108.52.0/24 | AS42065 | 256 |
| 92.62.48.0/20 | AS42065 | 4096 |
| 94.124.176.0/22 | AS42065 | 1024 |
| 94.229.96.0/20 | AS42065 | 4096 |
| 95.140.92.0/24 | AS42065 | 256 |
| 95.140.94.0/24 | AS42065 | 256 |
| 95.161.0.0/18 | AS42065 | 16384 |
| 95.161.88.0/22 | AS42065 | 1024 |
| 95.161.95.0/24 | AS42065 | 256 |
| 95.161.96.0/23 | AS42065 | 512 |
| 95.161.100.0/23 | AS42065 | 512 |
| 95.161.102.0/23 | AS42065 | 512 |
| 95.161.104.0/23 | AS42065 | 512 |
| 95.161.125.0/24 | AS42065 | 256 |
| 95.161.127.0/24 | AS42065 | 256 |
| 185.26.74.0/24 | AS42065 | 256 |
| 185.51.60.0/22 | AS42065 | 1024 |
| 188.65.64.0/21 | AS42065 | 2048 |
| 193.218.140.0/22 | AS42065 | 1024 |
| 212.232.64.0/20 | AS42065 | 4096 |
| 213.21.0.0/19 | AS42065 | 8192 |
| 213.21.48.0/20 | AS42065 | 4096 |

В будущем R2 сохранить точные origin/prefix; реестр уже достиг cap 180. Потребуются явное изменение cap и строго точные исключения для wide routes, как в #212 (не ASN-wide). Не делить агрегаты на синтетические /23 для обхода валидатора: ROA maxLength ряда агрегатов равен исходному prefix length. Проверить фактический production admission на фиксированных входах, exact delta AS42065 +66560/−0 IPv4, +0/−0 IPv6, protected coverage, gates и format parity. Это ожидаемая дельта на данном снимке, не фактическая дельта сборки. Не добавлять 2a02:1e1::/32 вместе с IPv4: RIR AG, RIPE WHOIS ETELECOM-IPv6/RU/geoloc, 314/315 RIS и 170 RV entries, RPKI Valid, но отсутствует в прочитанном IPv4 geofeed; требуется подтверждение точного IPv6 назначения.

### 4.2. AS48573 — VIDNOENET, дополнительные 3584 IPv4

[PeeringDB AS48573](https://www.peeringdb.com/api/net?asn=48573): NFS Telecom, website vidnoe.net, Regional, Cable/DSL/ISP. [Действующий сайт](https://vidnoe.net/), [новости ноября 2026](https://vidnoe.net/news), [описание](https://vidnoe.net/about) подтверждают услуги в Видном и Ленинском округе. Текущее WHOIS AS48573: VIDNOENET, ORG-PPD3-RIPE, PHAETON-MNT; пять рассмотренных префиксов WHOIS country RU при делегации SI. Все пять exact RIS 08:00 UTC, 323/323 peers, exact RV 177–178 peer entries, RPKI Valid, все видимые same-origin more-specific (8 /24) проверены ROV Valid. ANN:48573 (13 маршрутов) пересекает остаток в этих пяти строках; дополнительных gaps этого ASN в TSV не обнаружено.

Ключевой новый независимый от RIR/BGP признак — реально действующие DNS-записи инфраструктуры оператора (запросы Google Public DNS 17.12). Оба NS-домена ns1/ns2.vidnoenet.ru и ns1/ns2.vidnoe.net дают соответственно 31.185.0.8 и 37.27.64.97. Reverse NS каждой /24 в трех нижеследующих префиксах — ns1.vidnoenet.ru и ns2.vidnoenet.ru. В сочетании с текущим WHOIS, узким региональным профилем ISP и согласованными exact BGP/RPKI это достаточное evidence для Tier 1 **как кандидата**, не утверждение физического местоположения всех адресов.

| Exact prefix | Origin | IPv4 | Reverse /24 zones | Дополнительное evidence |
|---|---|---:|---:|---|
| 31.185.0.0/21 | AS48573 | 2048 | 8/8 | dhcp.vidnoe.net и static.vidnoe.net → 31.185.0.100; 31.185.7.100 PTR cgnat-pool.31.185.7.100.vidnoe.net |
| 185.43.8.0/22 | AS48573 | 1024 | 4/4 | 185.43.8.1 PTR gw-vl400.vidnoenet.ru |
| 193.29.230.0/23 | AS48573 | 512 | 2/2 | 193.29.230.1 PTR gw.vidnoe.net |

В предыдущем проходе не допускали 94.143.40.0/21 (7/8 reverse zones; 40.143.94.in-addr.arpa NXDOMAIN) и 95.215.136.0/23 (обе reverse zones NXDOMAIN) целиком по ASN. Это был Tier 2 (см. новое независимое доказательство §4.3), отсутствие reverse DNS не означает foreign. Проверены exact route, RIR, RV и ROV также для этих двух. DNS — evidence назначения, не hard exclusions и не самостоятельный автоматический admission. `VIDNOE` evidence: [official DHCP instructions](https://dhcp.vidnoe.net/), [PeeringDB](https://www.peeringdb.com/api/net?asn=48573), [forward DNS](https://dns.google/resolve?name=dhcp.vidnoe.net&type=A), [reverse NS example](https://dns.google/resolve?name=0.185.31.in-addr.arpa&type=NS), [CGNAT PTR](https://dns.google/resolve?name=100.7.185.31.in-addr.arpa&type=PTR). Повторить NS для каждого указанного /24, PTR — на перечисленных IP.

Три exact route/prefix дают +3584 IPv4 / 0 IPv6 потенциального покрытия, на момент того прохода общий Tier 1 33 пары, 70144 IPv4 / 0 IPv6. Интервальные границы исходного TSV неизменны; каждый новый Tier 1 был в ранее проверенном A−B и вне P/H; отдельно проверено отсутствие IPv4 пересечений каждого с 416 CIDR фактического H из закрепленного release blob. Декодирование B/P и H SHA-256 заново не выполнялись. Для R2 необходима отдельная авторизация и actual gates/delta; не менять реестр этим PR.

### 4.3. Независимые измерения назначения и exact geofeed (17.12.2026 UTC)

Новый Tier 1: **5 exact primary prefix/origin pairs, +8960 IPv4 / 0 IPv6**. Это кандидаты отдельного R2, не admission. Публичные измерения IPinfo Probenet ниже получены при чтении exact ASN/prefix pages 17.12; дата самого scan не показана, не выдаём их за собственные live пробы или исчерпывающий тест каждого адреса. RTT порядка 1 ms из Москвы независимо поддерживает локальное использование, в сочетании с exact WHOIS assignments, узким назначением маршрутов и ранее подтверждёнными RIS/RV/RPKI. Не распространяем географию на весь ASN.

| Exact prefix | Origin | IPv4 | New locality corroboration |
|---|---|---:|---|
| 94.143.40.0/21 | AS48573 | 2048 | IPinfo Moscow probe in all eight /24 |
| 95.215.136.0/23 | AS48573 | 512 | IPinfo Moscow probe in both /24 |
| 2.153.248.0/24 | AS31500 | 256 | Exact operator Moscow geofeed + independent Moscow probe |
| 194.67.208.0/20 | AS209641 | 4096 | Exact RU hosting assignment + Moscow probe in every /24 |
| 5.63.128.0/21 | AS49813 | 2048 | Both /22 RU assignments + Moscow probe across both + active official gaming service |
| **New total** | | **8960** | |

**VIDNOENET** — [94.143.40.0/21](https://ipinfo.io/AS48573/94.143.40.0/21): 208 responding IPs; Moscow samples 94.143.40.2 (.74 ms), .41.29 (.90), .42.238 (.92), .43.195 (.97), .44.132 (.89), .45.101 (.95), .46.241 (1.04), .47.198 (.98). [95.215.136.0/23](https://ipinfo.io/AS48573/95.215.136.0/23): 40 responding, 95.215.136.161 (1.30 ms), 95.215.137.17 (.98 ms). Prior exact RIS 323/323, exact RV 178/177 entries, ROV Valid and exact same-origin more-specific checks, SI delegation/RU WHOIS and official local ISP evidence in §4.2 reused. Missing reverse zones no longer block either exact aggregate because independent measurements cover each constituent /24. VIDNOE_PROBE = these two prefix pages. AS48573 now 5 primary pairs, 6144 IPv4; no new ASN-wide scope.

**GlobalNet AS31500** — [operator geofeed](https://gblnet.net/ipaddress/geofeed.csv) retrieved 17.12 contains exactly five entries; 2.153.248.0/24 and 2.153.249.0/24 RU/Moscow, other entries 95.140.80.0/24 NL/Amsterdam, 95.140.83.0/24 FI/Helsinki, 94.124.182.0/24 NL/Amsterdam. [Operator site](https://gblnet.net/) explicitly international. Both candidate /24 exact WHOIS NET_DATAHALL ASSIGNED PA RU, mnt-ag-globalnet-1/MNT-GLOBAL-NET and geofeed; RIR AG (parent 2.153.0.0/16, result 15.12). RIS 08:00 exact AS31500 and no visible conflicting more-specific. 2.153.248.0/24: 323/323 RIS, [RV](https://api.routeviews.org/prefix/2.153.248.0/24) 190 exact entries, ROV Valid by exact /24 ROA maxLength 24; [IPinfo](https://ipinfo.io/AS31500/2.153.248.0/24) 118 responding, 2.153.248.48 1.16 ms Moscow. **2.153.249.0/24 remains Tier 2:** 45/323 RIS; [RV](https://api.routeviews.org/prefix/2.153.249.0/24) 39 exact entries Invalid, 151 covering /21 Valid; RIPE ROV invalid_length (covering ROA maxLength 21). Parent authorization does not validate exact /24. RPKI invalid is not a new mandatory hard exclusion. Split former 2.153.248.0/23 TSV row into its two actual /24 without coverage change. GNM_PROBE = geofeed, exact lookup and probe sources here.

**IHOR AS209641** — [194.67.208.0/20](https://ipinfo.io/AS209641/194.67.208.0/20): 242 responding, samples from all sixteen /24 (third octets 208–223), Moscow 0.99–1.06 ms. Exact WHOIS PSERVERS-CLOUD-HOSTING RU/Moscow and VG parent RIR allocation, exact RV earlier, [RIS](https://stat.ripe.net/data/routing-status/data.json?resource=194.67.208.0/20&timestamp=2026-12-17T08:00:00) 323/323, no more-specific or alternate origin visible; [ROV](https://stat.ripe.net/data/rpki-validation/data.json?resource=AS209641&prefix=194.67.208.0/20) Valid maxLength 20. Alternative geofeed https://ihor.online/geo/ih_geofeed.csv returned HTML cookie page, not CSV; no claim of geofeed verification. IHOR operates in both Russia and Europe; independent samples across every /24 resolve locality for this exact assignment only. IHOR_PROBE = sources here and prior §5. Other IHOR routes remain Tier 2.

**Innova AS49813** — [5.63.128.0/21](https://ipinfo.io/AS49813/5.63.128.0/21): 31 responding, samples 5.63.128.112, .131.136, .132.147, .133.42, .134.43, .135.142 from Moscow 0.36–0.69 ms, both /22 assignments represented; .129 and .130 no specific sample established. Prior WHOIS first /22 Innova RU Infrastructure, second /22 Innova Infrastructure RU, AE RIR, exact RIS/RV and ROV Valid. RIS 322/323 sole visible same-origin more-specific 5.63.131.0/24; [RV](https://api.routeviews.org/prefix/5.63.131.0/24) exact AS49813 195 entries Valid, [ROV](https://stat.ripe.net/data/rpki-validation/data.json?resource=AS49813&prefix=5.63.131.0/24) Valid under /21 maxLength 24. Actual service DNS [4game.com A](https://dns.google/resolve?name=4game.com&type=A) = 5.63.131.34 on 17.12, [inn.ru A](https://dns.google/resolve?name=inn.ru&type=A) and [4gstatic.com A](https://dns.google/resolve?name=4gstatic.com&type=A) = 109.105.139.48. Together exact corporate assignment, same-origin route checks, both-half measured Moscow use and live service evidence support regional gaming use of this /21, not all Innova infrastructure. Other routes (especially 109.105.138.0/24 MOAS) remain Tier 2; [109.105.128.0/20 probe page](https://ipinfo.io/AS49813/109.105.128.0/20) supports further exact-route review but not blanket admission. INNOVA_PROBE = sources here.

**Exact checks:** all five new primary candidates contained wholly in previous A−B partition, hence B and P disjoint by pinned prior proof; rechecked against all 420 H CIDR from Git blob 3909e220cefc728c83f04d8febb6fb3964231194, overlap 0/0. No repeated DAT decode or checksum claim. Old Tier 1 unchanged byte-for-byte; split exactly one row into two canonical /24; normalized union before/after identical separately IPv4/IPv6 and disjointness PASS. 8436 rows (1782/6654). Tier 1 now **38 primary pairs, 79104 IPv4 / 0 IPv6**, AS42065 30 / 66560, AS48573 5 / 6144, AS31500 1 / 256, AS209641 1 / 4096, AS49813 1 / 2048. Potential recall 98.429883% / 74.913622%. R0 actual production delta 0/0; separate R2 must validate exact registry semantics, locked inputs, gates, protected coverage and all client formats. No ASN-wide promotion or live reachability guarantee.

### 4.4. CITIC/Kaspersky customer route and IHOR exact regional assignments (17.12.2026 UTC)

Seven new exact primary route/origin candidates, +5120 IPv4/0 IPv6. All seven have RIS 08:00 323/323, sole expected origin, no visible more-specific at the RIS >=10 full-feed-peer threshold; independent RouteViews exact routes and RIPE ROV Valid at query time. RIR delegation dated 15.12; registration outside RU is not location evidence. Public IPinfo ProbeNet prefix pages read 17.12, ICMP scan date not specified; accompanying traceroutes dated 11.12. These are independent published measurements, not our own live tests or proof for each individual address.

| Exact CIDR | Origin | RIR delegation | Assignment | RV entries / ROA maxLength | Independent Moscow probes |
|---|---|---|---|---|---|
| 62.128.100.0/23 | AS3327 | NL /19 | exact LINX-MOW-DIA-KASPERSKY-LAB ASSIGNED PA RU | 189 / 23 | 15 responding; .100.252 1.00 ms, .101.254 1.32 ms |
| 194.67.196.0/22 | AS209641 | VG /19 | exact PSERVERS-CLOUD-HOSTING RU | 204 / 22 | 357; .196.1 1.26, .197.4 1.76, .198.77 1.12, .199.210 1.04 ms |
| 194.67.202.0/24 | AS209641 | VG /19 | PSERVERS-CLOUD-HOSTING RU, 202–207 assignment | 204 / 24 | 43; .202.78 1.00 ms |
| 194.67.203.0/24 | AS209641 | VG /19 | same assignment | 204 / 24 | 145; .203.41 0.98 ms |
| 194.67.204.0/22 | AS209641 | VG /19 | same assignment | 204 / 22 | 788; .204.163 0.99, .205.120 1.00, .206.217 0.94, .207.112 0.98 ms |
| 72.56.144.0/22 | AS209641 | US /16 | exact Lease-2026 SUB-ALLOCATED PA RU | 204 / 24 | 1013; .144.1 1.26, .145.9 1.74, .146.87 1.72, .147.41 1.75 ms |
| 72.56.152.0/22 | AS209641 | US /16 | exact Lease_2026 SUB-ALLOCATED PA RU | 204 / 24 | 1013; .152.1 1.24, .153.245 1.75, .154.205 1.74, .155.205 1.76 ms |

CITIC_LOCAL: official [geofeed](https://gf.data.ee/geofeed.csv), generated 17.12 06:01:32 UTC, exact 62.128.100.0/23 RU Moscow; [IPinfo](https://ipinfo.io/AS3327/62.128.100.0/23) additionally traceroute to .100.99 1.539 ms from Moscow 11.12, plus exact WHOIS and BGP/ROV links in §6. AS3327 is a multinational carrier, **not** a new whole-ASN DIRECT proposal. This is a named Kaspersky customer assignment, distinct from first-party AS41983 reviewed earlier; route-specific scope only.

IHOR_LOCAL2: [IHOR](https://ihor.online/), exact prefix probe pages https://ipinfo.io/AS209641/<prefix> and §6 RIS/RV/WHOIS/ROV/RIR links. The four 194.67 routes (2560 IPv4) are named PSERVERS-CLOUD-HOSTING / PSERVERS Enterprise Network, ORG-IP78-RIPE, ASSIGNED PA RU; WHOIS points to the previously inaccessible power-servers geofeed, not relied on as retrieved evidence. The two 72.56 routes (2048 IPv4) are exact Russian suballocations, ORG-WTI4-RIPE [WS Telecom Inc](https://rest.db.ripe.net/ripe/organisation/ORG-WTI4-RIPE.json), US LIR. Independent Moscow examples across each constituent /24 and matching exact route authorization support regional deployment even with US delegation. Lease end date is unknown; **revalidate actual suballocation, origin and locality at separate R2 and maintenance**, do not treat as permanent ownership or approve the parent /16. Other IHOR routes not admitted; see §5.9.

All seven actual routes are entire existing gap rows. Previous A−B/P proof inherited; all 420 H CIDRs rechecked from pinned blob 3909e220cefc728c83f04d8febb6fb3964231194, overlap 0/0. No fresh DAT decoding or H checksum recomputation. Old Tier 1 byte-for-byte unchanged; all 8436 triples unchanged, disjoint both AF and BigInt counts PASS. Total Tier 1 **45 exact primary pairs, 84224 IPv4/0 IPv6**, potential recall 98.440898%/74.913622%. No actual production change. R2 separate authorization and gates required.

### 4.5. IHOR named regional assignments, third exact-route pass (17.12.2026 UTC)

Eight additional actual /24 AS209641, +2048 IPv4 / 0 IPv6. All eight exact RIPE WHOIS ASSIGNED PA RU, PSERVERS-CLOUD-HOSTING, ORG-IP78-RIPE, BGP sole exact origin in pinned RIS 08:00, no visible more-specific at >=10 RIS full-feed peers, independent RV exact same origin Valid and independent RIPE ROV Valid. IPinfo exact prefix pages retrieved 17.12 provide independent Moscow RTT examples and high responding counts; scan date unspecified, associated traceroutes dated 11.12. No own probes or guarantee for every address.

| Exact /24 | RIS visibility | RV entries | RIR delegation (15.12) | Responding IPs | Moscow example |
|---|---:|---:|---|---:|---|
| 45.8.211.0/24 | 323/323 | 205 | VG 45.8.208.0/22 | 149 | 45.8.211.219 0.99 ms |
| 45.133.247.0/24 | 323/323 | 204 | VG 45.133.244.0/22 | 174 | 45.133.247.26 0.98 ms |
| 46.243.7.0/24 | 323/323 | 204 | AE 46.243.0.0/21 | 231 | 46.243.7.64 0.97 ms |
| 91.217.80.0/24 | 323/323 | 204 | not retrieved | 195 | 91.217.80.208 0.99 ms |
| 94.142.138.0/24 | 322/323 | 206 | not retrieved | 216 | 94.142.138.238 0.97 ms |
| 94.232.248.0/24 | 322/323 | 206 | not retrieved | 184 | 94.232.248.74 0.97 ms |
| 95.81.76.0/24 | 322/323 | 206 | not retrieved | 177 | 95.81.76.11 0.98 ms |
| 95.81.115.0/24 | 323/323 | 204 | not retrieved | 167 | 95.81.115.220 0.99 ms |

IHOR_LOCAL3 = exact [IPinfo prefix pages](https://ipinfo.io/AS209641) (https://ipinfo.io/AS209641/<prefix>) and §6 RIS/RV/ROV/WHOIS/RIR links. For 95.81.76.0/24 the covering /22 AS39308 is independently RV Valid (one entry) and RIS less-specific, not same-prefix MOAS; exact /24 AS209641 dominates, no admission for the /22. Three RIR delegated-country results retrieved for promoted routes (VG/AE covering allocations); remaining five delegated-country lookups unavailable after external quota exhausted. Exact RIPE WHOIS assignments were successfully verified for all eight and constitute registry assignment evidence, not a claim of verified delegation country. No unverified country values inserted. The alternative RF geofeed returned an anti-bot error; not relied on. All eight are full existing gap rows, B/P proof inherited, pinned effective H blob 3909e220cefc728c83f04d8febb6fb3964231194 (420 CIDRs) rechecked, overlap 0/0. No new DAT decoding. Previous Tier 1 unchanged; total **53 exact primary pairs, 86272 IPv4/0 IPv6**, recall 98.445305%/74.913622%. No whole-ASN admission; separate R2 approval and gates required.

## 5. Tier 2 и прочие категории

- **IHOR Hosting AS209641:** просмотрен весь список 106 announced-prefixes из RIS 08:00, найдено пересечение с gap в IPv4/IPv6. В TSV отмечены exact либо частичные пересечения, не утверждается единственный longest origin для всех. `194.67.208.0/20` (4096 IPv4) — 323/323 RIS, exact RV, RPKI Valid, RIR VG (parent /19), RIPE assignment PSERVERS-CLOUD-HOSTING RU/Moscow, но [geofeed](https://geofeed.power-servers.net/ih_geofeed.csv) недоступен (antibot), [сайт IHOR](https://ihor.online/datacenter) подтверждает смешанную сеть ЦОД Москвы и Европы. Не допускать весь ASN. В §4.3 этот exact /20 впоследствии подтверждён; у остальных префиксов требуется точная RIR, RPKI, more-specific/MOAS и локальность.
- **AWS AS16509:** covering `57.87.0.0/16`, 322/323 RIS, 176 RV entries, RPKI Valid, RIR US, нет видимых более специфичных RIS; применён действующий [Global Guard registry](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/.github/data/v41-global-infrastructure-asns.tsv) DENY_GEOIP_ONLY. В TSV только A − B часть, не весь /16. **Zenlayer AS21859** `23.90.128.0/20` 321/323 RIS, 186 RV entries, Valid, RIR US, [PeeringDB](https://www.peeringdb.com/net?asn=21859) и [официальная глобальная сеть](https://www.zenlayer.com/global-network/performance/). Tier 3 без независимых точных оснований DIRECT; это не mandatory и не запрет на будущий доказанный локальный сервис.
- **Alibaba AS45102**, **Huawei AS136907**, **Orange AS51964**, **Saudi Telecom AS25019**, **Serverel AS50245**, **Innova AS49813/AS51497**, **Sesameware AS41268/mixed**: exact researched scope в TSV; локальность/назначение не доказано, Tier 2. Alibaba `8.209.128.0/18` APNIC assignment ALICLOUD-RU при делегации SG, оба видимых /19 AS45102; нельзя считать это безусловно зарубежным. Innova `109.105.138.0/24` MOAS отделён от /20; не распространяем RPKI parent на оба exact origins. `37.235.128.0/20` покрывающий AS41268, 16 более специфичных, неоднозначность, origin поле оставлено пустым. RIR/ROV по просмотренным точным маршрутам — в TSV; статус RIPEstat unknown интерпретирован как NotFound только для этих ROV-ответов (не как Valid). Для IHOR иных строк пустые значения намеренные.
- Для перечисленных no-route scope RIPE RIS 08:00 не имеет exact, less-specific или more-specific с >=10 peers; RouteViews prefix query не вернул non-default route. Отсутствие этих наблюдений не доказательство отзыва/foreign, а причина не допускать сейчас без дальнейшей проверки. Нельзя переносить вывод на соседние префиксы.
- В v6 высокий вес неанонсируемых /29; сравнение числа адресов не мера пользователей. Tier 1 выбраны прежде всего реальные массовые региональные ISP, не крупнейшая цифра IPv6.

### 5.1. Продолжение live research (17.12.2026 UTC)

В предыдущем проходе (HEAD d09bdd84) проверены 37 ранее UNKNOWN строк без изменения их CIDR/границ. Запросы RIPEstat на RIB 08:00 UTC, RIR result_time 15.12; RouteViews live read (peer entries, не число независимых ASN). Не повторяли #211/#212 и принятый Tier 1. Для всех 32 IPv6 строк проверены exact RIS, RIR, RouteViews, ROV для основного origin и ANN; см. evidence keys и flags каждой строки. Default routes игнорировались.

- AS30788 Seven Digital Network Services LLC: 18 exact routes (12 /29 и 6 /32), RIR AE, 314/315 RIS, 172/173 RV entries; 11 Valid, 7 NotFound. Для /32 RIR covering /29, не отдельная делегация. WHOIS двух проверенных /29 содержит RU при AE delegation, не подтверждает эксплуатацию всех блоков в RU. No visible conflicting more-specific at RIS >=10 peers; независимая локальность для каждого назначения не доказана.
- AS61164 LIR Limited: 9 exact /29, RIR AE, 314/315 RIS, 172 RV entries, все Valid; WHOIS 2a01:5f20::/29 содержит RU при AE delegation. No visible more-specific conflict; конечное назначение не доказано. Оба ASN остаются Tier 2, не mandatory exclusions и не ASN-wide DIRECT.
- AS9304 HGC: 5 exact /29, RIR SC, 66/315 RIS; RV для каждого показывает AS9304 Valid (39 peer entries) и AS65007 Invalid (4 peer entries). Это наблюдаемый конфликт, который RIS threshold скрывает; AS65007 не считать самостоятельным подтверждённым владельцем. WHOIS 2a07:a300::/29 — SC-RAPIDSEEDBOX, country HK. [Оператор предлагает аренду IPv6](https://help.rapidseedbox.com/en/articles/9922950-ip-rental-process-guide); [geo/routing guidance](https://help.rapidseedbox.com/en/articles/12062574-how-can-i-manage-geographic-targeting-and-routing-for-rapidseedbox-ip-ranges). Для других 4 holder отдельно не подтверждён. Tier 2, не автоматически foreign/mandatory.
- 5.63.128.0/21 AS49813 Innova: AE RIR / RU WHOIS, 322/323 RIS, 188 RV entries, Valid; 5.63.131.0/24 same origin. [Peering/IRR](https://bgp.he.net/AS49813) описывает Moscow и международные подключения; [EU service](https://eu.4game.com/legal/4game/2/) существует отдельно. На тот момент Tier 2; exact /21 впоследствии подтверждён в §4.3.
- 31.25.224.0/21 AS56528 BIG MMO GAME: CY RIR/WHOIS; exact /21 withdrawn from observed RIS since 2024-01-16; все восемь /24 (224–231) видимы с этим origin. Для .224/24 RV exact 178 entries и ROV NotFound, остальные семь отдельно не проверены. Не синтезировать объявление /21, Tier 2.
- 31.185.0.0/21 AS48573 PHAETON PLUS: SI RIR, RU WHOIS, exact 323/323 RIS, 178 RV entries, Valid, три same-origin /24 (.0,.4,.5). [VIDNOE.NET](https://vidnoe.net/about) действительно местный ISP; [transfer](https://ipctl.io/as/48573) в 2022 от NFS Telecom к PHAETON PLUS и [спор о товарном знаке](https://base.garant.ru/65467839/) требуют подтвердить актуальную связь конкретного блока с местным оператором. Приоритетный Tier 2, не Tier 1 по одному старому имени.
- 34.99.48.0/21: only covering 34.99.48.0/20 AS396982 Google, RV exact 189 entries, ROV Valid для /20, RIR US covering /10. [GGL = действующий Global Guard](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/.github/data/v41-global-infrastructure-asns.tsv) DENY_GEOIP_ONLY; +2048 IPv4 в Tier 3, не mandatory.
- 162.62.16.0/20: SG RIR / RU WHOIS ACEVILLEPTELTD-SG, no BGP90, RIS exact/less/more-specific отсутствуют, RV only defaults. Tier 2 STALE_OR_UNANNOUNCED, не доказательство foreign.

Решение предыдущего прохода: не повышать кандидатов до Tier 1 без независимого доказательства регионального назначения (AS48573 впоследствии уточнён в §4.2). Интервальный набор TSV неизменен (все 8435 строк: family/prefix/addresses byte-for-byte, прежний Tier 1 неизменен), пересчитаны все категории и ASN totals точными BigInt. В UNKNOWN осталось 550707 IPv4 / 238059771680222132307672883527680 IPv6; live research всё ещё частичен.

### 5.2. Дополнительный целевой проход (17.12.2026 UTC)

- AS48573: см. §4.2, три exact Tier 1, два Tier 2. 
- AS49813/AS51497: ANN:49813 (10 routes), ANN:51497 (2 routes); найдены четыре ранее UNKNOWN строки в 109.105.144.0/21 (RIR covering /19 AE, WHOIS RU, RIS 322/323, RV exact 188, ROV Valid, same-origin more-specific 109.105.150.0/24). Размечены только имеющиеся gap intervals, не весь covering /21. 109.105.138.0/24: RIS exact MOAS, RV 119 entries AS51497 и 71 AS49813, оба exact ROA Valid. MOAS не доказательство foreign, но не основание автоматического DIRECT. 5.63.131.0/24 WHOIS covering 5.63.128.0/22 INNOVA / Innova RU Infrastructure, а 5.63.132.0/22 — Innova Infrastructure country RU без явного RU purpose. [INNOVA-RU](https://bgp.he.net/net/5.63.131.0/24) подтверждает named RU assignment и связанные сервисы, но весь /21 не подтверждён независимо. На тот момент Tier 2 оставлен без повышения; см. §4.3 для 5.63.128.0/21.
- AS56528: ANN (8 routes) и независимые RV/RIPE ROV запросы по каждому 31.25.224–231.0/24 (`BIGMMO8` = RV:<exact /24> и ROV:<exact /24>, AS56528). Все восемь exact /24 ROV NotFound, RV 177–179 entries каждого. WHOIS CY aggregate не объясняет конечное назначение каждого /24. Не подменяем восемь реальных маршрутов синтетическим /21. Tier 2.
- AS42065 IPv6: exact 2a02:1e1::/32 в ANN (32 routes), RIPE WHOIS ETELECOM-IPv6 RU/geoloc; [PeeringDB](https://www.peeringdb.com/api/net?asn=42065) заявляет Regional Cable/DSL/ISP, 2 IPv6 prefixes. Публичные AAAA etelecom.ru, www.etelecom.ru, my.etelecom.ru, ns1.etelecom.ru, ns2.etelecom.ru не дали адресов. Независимого точного IPv6 assignment не установлено; Tier 2 без повышения.

Изменены evidence/classification 13 строк, включая 8 ранее UNKNOWN. Интервальные triples всех 8435 строк идентичны, прежние 30 Tier 1 AS42065 не изменены. UNKNOWN теперь 544811 IPv4 / 238059771680222132307672883527680 IPv6. Все категории и ASN totals пересчитаны BigInt. Production delta 0/0, никакого изменения admission. Снимок B/P/H прежний, live evidence имеет отдельную дату.

### 5.3. Групповой проход RIS ANN (17.12.2026 UTC)

От крупнейших наблюдаемых IPv4 gap seed routes перешли к полным ANN спискам ASN (RIS RIB 08:00 UTC, start=end). Программно пересекли каждый фактический маршрут с полным остатком UNKNOWN/Tier 2, отдельно IPv4/IPv6. Таблица показывает **точное объединение пересечений внутри ASN**, не размеры целых строк с частичным пересечением. ASN totals могут пересекаться между собой; не суммировать их как прирост. Для всех ANN-совпадений в UNKNOWN сохранены actual route scopes в TSV. Если объединение найденных маршрутов покрывает всю строку, она получает Tier 2 REVIEW_REQUIRED; частичные совпадения остаются UNKNOWN, с указанием точного пересечения и без присвоения origin всему CIDR. Это evidence-level triage, не подтверждение единственного origin, MOAS, RPKI или региональности. Ранее классифицированные Tier 2 не изменены. Никакой новый Tier 1.

| ASN | ANN routes | Matched rows (UNKNOWN/T2) | UNKNOWN intersection IPv4 | UNKNOWN intersection IPv6 | Tier 2 intersection IPv4 | Tier 2 intersection IPv6 |
|---|---:|---:|---:|---:|---:|---:|
| AS12479 Orange Espagne | 8058 | 4 | 3072 | 0 | 0 | 0 |
| AS17561 Larus | 6078 | 38 | 20480 | 0 | 0 | 0 |
| AS41983 Kaspersky Lab Switzerland | 3 | 25 | 2560 | 39609245553853710280073150464 | 0 | 0 |
| AS44546 ALFA TELECOM | 14 | 14 | 8960 | 0 | 0 | 0 |
| AS44559 IT Hostline | 1540 | 165 | 52224 | 79228162514264337593543950336 | 0 | 0 |
| AS54994 Meteverse | 1333 | 24 | 7680 | 2417851639229258349412352 | 0 | 0 |
| AS197287 DonSatTV | 10 | 2 | 2304 | 0 | 0 | 0 |
| AS203020 HostRoyale | 1771 | 15 | 11264 | 0 | 0 | 0 |
| AS209372 WS Telecom | 284 | 20 | 6400 | 1822247737828079764651510857728 | 0 | 0 |
| AS218638  | 36 | 8 | 2304 | 0 | 3584 | 0 |

Объединение пересечений между ASN: UNKNOWN 117248 IPv4 / 1941087563747837041783477370880 IPv6; Tier 2 3584 / 0. Изменены 314 UNKNOWN строк: 307 полностью покрытых → Tier 2, 7 частичных остаются UNKNOWN. Tier 2 +113664 / +1941087563747837041783477370880; UNKNOWN −113664 / −1941087563747837041783477370880. Tier 1/3 неизменны. Точный interval union до/после идентичен (8435 идентичных family/prefix/addresses triples; disjoint обе AF); статистика BigInt. Потенциал подтверждённого Tier 1 остаётся +70144 IPv4 / 0 IPv6. Production delta 0/0.

Новые перспективные группы: [AS41983 Kaspersky](https://bgp.he.net/AS41983) — 3 маршрута, нужна проверка конкретного назначения (Swiss holder не доказательство foreign); [AS197287 DonSatTV](https://bgp.he.net/AS197287) — узкий оператор, RIR UA при различающихся справочных данных RU, требуется exact locality и ROV для каждого действительного /24 и /21. [AS44559 IT Hostline](https://asnbase.com/AS44559) — крупный hosting origin, [AS17561 Larus](https://bgp.ip.net/AS17561) — крупная сеть, [AS203020 HostRoyale](https://ipin.pw/AS203020), [AS54994 Meteverse](https://bgp.he.net/AS54994), [AS209372 WS Telecom](https://asnbase.com/AS209372), [AS44546 ALFA TELECOM](https://asnbase.com/AS44546), [AS12479 Orange Espagne](https://asnbase.com/AS12479) — не выводить RU/foreign из holder/ASN; нужны точные assignments. Приоритет: сначала DonSatTV/Kaspersky и точные региональные customer assignments, затем смешанные hosting networks. IHOR geofeed вновь недоступен (antibot), не считаем отрицательным evidence.

Seed RIS: 46.150.240.0/21 и 176.103.88.0/21 — восемь /24 AS44559 каждый; 153.43.152.0/21 — восемь /24 AS54994; 154.200.64.0/21 и 154.200.216.0/21 — восемь /24 AS17561 каждый; 176.53.216.0/21 — семь /24 AS203020 и 176.53.223.0/24 AS207990; 37.235.144.0/21 — covering 37.235.128.0/17 AS41268, more-specific 37.235.146.0/23 AS60404, 37.235.144.0/24 AS218638, 37.235.145.0/24 AS50049. RV covering /17 reports RPKI Invalid (AS0 ROA); это конфликт/недостаточность evidence, не mandatory. Дополнительный ANN поиск AS207990/60404/50049 выявил только частичные пересечения (не основание повышать целые /21); их точный interval join и независимая проверка остаются follow-up. ANN не заменяет независимый RV и route-level ROV/WHOIS. Ни одного нового допуска.

### 5.4. Exact-route corroboration and second grouped pass (17.12.2026 UTC)

**AS41983 Kaspersky:** все три actual routes из ANN проверены по RIS 08:00 UTC, RV и RIPE ROV; exact 91.103.64.0/21 и 93.159.224.0/23 (322/323 RIS, 185 RV entries each, exact Valid, no visible RIS more-specific), 2a03:2480::/33 (315/315 RIS, 175 RV entries, exact Valid). RIR result 15.12 CH (соответственно exact /21, covering /21 и /32). WHOIS exact KL-NET4 93.159.224.0/23 country RU; 91.103.64.0/21 CH-KL-20061123 CH; IPv6 WHOIS covering CH-KL-20110819 /32 CH. В /33 четыре conflicting-origin more-specific 2a03:2480:68::/48, :69::/48, :70::/48, :80::/48 AS200107; exact RV Valid, 179/189/176/192 peer entries respectively. Same organization does not prove identical regional use. [DB-IP](https://db-ip.com/as41983-kaspersky-lab-switzerland-gmbh) maps Moscow but [official corporate report](https://esg.kaspersky.com/download/full-reports/ar_en_pages_kaspersky_2023.pdf) describes Swiss infrastructure; independent precise local-use evidence insufficient, all 25 existing gap rows remain Tier 2 (2560 IPv4, 39609245553853710280073150464 IPv6). Priority exact 93.159.224.0/23, not whole ASN. KL_ROUTE_REVIEW = these route-level checks, not synthetic ROA for carved rows.

**AS197287 DonSatTV:** both exact IPv4 routes (78.31.176.0/24 and 178.213.104.0/21) RIS 323/323, RV 195 entries each, RIPE ROV unknown/no ROAs = NotFound; all eight actual more-specific 178.213.104–111.0/24 independently RV exact AS197287 NotFound, 195 entries each, same RIS origin (earlier seed). WHOIS both DSTV-NET RU, RIR UA exact 15.12. [Operator site](https://donsat.tv/) identifies Donetsk, [HE /24](https://bgp.he.net/net/178.213.110.0/24) has operator PTR example, but live DNS donsat.tv and donsattv.ru both resolve to 37.140.192.243 outside candidates. Geographic assignment evidence strengthened; no Tier 1 because exact whole-route use and treatment under RU/BY/KZ policy remain unresolved (NotFound is not Invalid or mandatory). Both gap rows (2304 IPv4) retained Tier 2. DSTV_ROUTE_REVIEW = above exact route evidence. No automatic geography conclusion for disputed territory.

Second systematic ANN pass: 15 RIS seed queries (08:00 UTC), 14 complete ANN lists successfully parsed; exact union joins against all UNKNOWN/Tier 2, no individual route admission. Same conservative classification as §5.3; full-row match → REVIEW_REQUIRED, partial stays UNKNOWN. New origins only candidates, not exclusive or MOAS proof.

| ASN | ANN routes | Matched rows UNKNOWN/T2 | UNKNOWN intersection IPv4 | UNKNOWN intersection IPv6 | T2 intersection IPv4 | T2 intersection IPv6 |
|---|---:|---:|---:|---:|---:|---:|
| AS203273 | 328 | 26 | 10240 | 1208925819614629174706176 | 0 | 0 |
| AS204997 | 81 | 33 | 11264 | 15716035654990179271180288 | 0 | 0 |
| AS45102 | 1364 | 3 | 1024 | 0 | 24576 | 0 |
| AS134963 | 265 | 1 | 256 | 0 | 0 | 0 |
| AS43317 | 7 | 14 | 4688 | 554597137599850363154807652352 | 0 | 0 |
| AS50867 | 103 | 7 | 2816 | 0 | 0 | 0 |
| AS50098 | 23 | 16 | 5376 | 0 | 0 | 0 |
| AS3257 | 2106 | 22 | 6400 | 1208925819614629174706176 | 0 | 0 |
| AS43523 | 1 | 1 | 1024 | 0 | 0 | 0 |
| AS44027 | 7 | 4 | 2560 | 0 | 0 | 0 |
| AS9131 | 1 | 1 | 1024 | 0 | 0 | 0 |
| AS41161 | 3 | 3 | 2048 | 0 | 0 | 0 |
| AS197335 | 2 | 2 | 1536 | 0 | 0 | 0 |
| AS200107 | 70 | 0 | 0 | 0 | 0 | 0 |

Union (not sum across ASNs): UNKNOWN 50000 / 554615271487144582592428244992, Tier 2 24576 / 0. 130 UNKNOWN rows annotated, 128 promoted to Tier 2, 2 partial; additionally 27 previously grouped Kaspersky/DonSatTV rows corroborated. Tier 2 +49744 IPv4 / +554600764377309207042331770880 IPv6, UNKNOWN inverse. Exact triples all 8435 unchanged, disjointness both AF PASS, BigInt totals; previous Tier 1 byte-for-byte unchanged. Production delta 0/0, potential Tier 1 +70144/0. Full independent evidence for newly discovered groups remains pending.

### 5.5. AS41983 — проверка корпоративного допуска (17.12.2026 UTC)

Уточнение к §5.4: Kaspersky уже является разрешённой корпоративной группой, а не новым неизвестным оператором. В [company registry](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/.github/data/geoip_RU_company_asns.tsv) AS209030 = AO Kaspersky Lab, AS200107 = Kaspersky Lab Switzerland GmbH (global KSN/update origin ASN); обе записи CORE_CORPORATE в [policy table](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/.github/data/geoip_RU_company_asn_policy.tsv), AS41983 отсутствует как в закреплённой базе, так и в main при текущей проверке. По [policy](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/docs/GEOIP_RU_V41_POLICY.md) RU — DIRECT, а не физическая геолокация; регистрация CH не дисквалифицирует корпоративный first-party origin. Но [classification criteria](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/docs/V42_QUALITY_AUTOMATION.md#автоматическое-исследование-и-допуск-asn) требуют независимого подтверждения владельца, региональной принадлежности и назначения. Отдельная review необходима для каждого нового ASN.

**Корпоративная идентичность подтверждена.** RIPE WHOIS [AS41983](https://stat.ripe.net/data/whois/data.json?resource=AS41983) KL-AS и [AS200107](https://stat.ripe.net/data/whois/data.json?resource=AS200107) KL-EXT имеют один org ORG-KLSG1-RIPE, KL-MNT; [ORG-KLSG1-RIPE](https://rest.db.ripe.net/ripe/organisation/ORG-KLSG1-RIPE.json) Kaspersky Lab Switzerland GmbH. [AS209030](https://stat.ripe.net/data/whois/data.json?resource=AS209030) KL-KDP / [ORG-KL28-RIPE](https://rest.db.ripe.net/ripe/organisation/ORG-KL28-RIPE.json) AO Kaspersky Lab также KL-MNT. [HE IRR](https://bgp.he.net/AS41983) показывает export only AS41983 к AS57304/9002/2854; [BGPAtlas](https://bgp.ip.net/AS41983) характеризует сеть как enterprise/stub без существенного транзитного конуса. Это поддерживает first-party interpretation, но IRR policy и классификация не являются гарантией отсутствия каждого customer assignment. [Official data-processing policy](https://www.kaspersky.com/about/data-protection) подтверждает распределённую корпоративную инфраструктуру, в том числе Russia/Switzerland; [official relocation release](https://www.kaspersky.com/about/press-releases/kaspersky-completes-its-data-processing-relocation-to-switzerland-and-opens-new-transparency-center-in-north-america) подтверждает фактическое зарубежное назначение части KSN, не привязывая его к этим трём CIDR. Прямой доступ к корпоративным сервисам может быть обоснован независимо от физической страны.

**Точные назначения:** [RIPE REST KL-NET4](https://rest.db.ripe.net/ripe/inetnum/93.159.224.0%20-%2093.159.225.255.json) — ASSIGNED PA RU, KL-MNT, не просто country делегации. [91.103.64.0/21](https://rest.db.ripe.net/ripe/inetnum/91.103.64.0%20-%2091.103.71.255.json) ALLOCATED PA CH, ORG-KLSG1-RIPE; [IPv6 parent /32](https://rest.db.ripe.net/ripe/inet6num/2a03:2480::/32.json) ALLOCATED-BY-RIR CH, тот же holder. [Official product network settings](https://support.kaspersky.com/KESWin/11.4.0/ru-RU/202507.htm) и [KSMG](https://support.kaspersky.com/KSMG/2.0/en-US/209630.htm) описывают activation/update/KSN endpoints. Google Public DNS A queries 17.12 для 10 документированных/связанных имён (activation-v2, activate.activation-v2, dc1.ksn, ksn-file-geo, ksn-verdict-geo, s00.upd, s09.upd, cm.k, ds, downloads.upd) не вернули IP в исследуемых IPv4 CIDR; примеры [activation](https://dns.google/resolve?name=activation-v2.kaspersky.com&type=A) → 80.239.154.151, [dc1 KSN](https://dns.google/resolve?name=dc1.ksn.kaspersky-labs.com&type=A) → 37.203.128/129, [updates](https://dns.google/resolve?name=downloads.upd.kaspersky.com&type=A) → другие адреса. Reverse NS 224.159.93 и 225.159.93.in-addr.arpa, PTR 93.159.224.1 и 93.159.225.1: NXDOMAIN; это отсутствие конкретного corroboration, а не доказательство неиспользования. Только A DNS, без географического ECS или теста доступности из РФ; не распространять результат на IPv6 или все сервисы. RDAP parse и more-specific REST search не дали дополнительных пригодных данных; exact REST objects подтверждены.

| Actual route | Addresses | Exact pinned A−B intersection | Outside A−B | Effective H intersection (whole route) |
|---|---:|---:|---:|---:|
| 91.103.64.0/21 | 2048 | 2048 | 0 | 0 |
| 93.159.224.0/23 | 512 | 512 | 0 | 0 |
| 2a03:2480::/33 | 39614081257132168796771975168 | 39609245553853710280073150464 | 4835703278458516698824704 | 0 |

Для /33 четыре AS200107 more-specific /48 (уже CORE_CORPORATE) не пересекают остаток; из gap не выводится принадлежность complement к B без отдельного A/B join. Проверен весь effective H из закреплённого blob 3909e220cefc728c83f04d8febb6fb3964231194 (420 CIDR), exact overlap whole routes 0/0; предыдущий P/gap proof сохранён. Это не новая полная проверка B/P или checksum. Потенциальный прирост при доказанном corporate admission в пределах A−B: 2560 IPv4 / 39609245553853710280073150464 IPv6, не прогноз полного выхода ipverse и не фактический R2 delta. Приоритет exact 93.159.224.0/23 +512 IPv4. AS41983 — сильный **CORE_CORPORATE candidate**, но в рамках данного исследования все 25 строк оставлены Tier 2: недостаточно независимой точной привязки назначения/локального использования к actual routes, а зарубежная часть инфраструктуры подтверждена на уровне компании. Не расширять ASN автоматически и не исключать по CH. KL_CORPORATE = источники и проверка этого раздела. Tier 1 +70144/0 без изменений; production delta 0/0; все 8435 triples и категории сохранены.

### 5.6. Third grouped ANN pass and exact assignment triage (17.12.2026 UTC)

25 routing-status seed lookups (RIS 08:00 UTC); 15 complete ASN ANN lists parsed, intersected against **all remaining UNKNOWN intervals**. Only intersecting routes retained for the join. No new full Tier 2 join in this pass. Parent matches are candidates, not evidence of the longest origin: e.g. 37.235.144.0/21 has covering AS41268 /17 and more-specific AS60404 /23, AS218638 /24 and AS50049 /24. No automatic attribution of the entire aggregate to one customer. Some seeds returned no visible route (including 95.161.112.0/21); they remain unresolved unless independently intersected by ANN. No conclusion of unreachability or foreign use.

| ASN | ANN routes | UNKNOWN rows intersected | IPv4 intersection | IPv6 intersection |
|---|---:|---:|---:|---:|
| AS60404 | 160 | 1 | 512 | 0 |
| AS50049 | 64 | 2 | 512 | 0 |
| AS13002 | 11 | 13 | 2656 | 0 |
| AS2118 | 14 | 13 | 3584 | 0 |
| AS31500 | 53 | 57 | 7992 | 79222117885166264447670419456 |
| AS214238 | 345 | 1 | 256 | 0 |
| AS205634 | 17 | 1 | 256 | 0 |
| AS58272 | 150 | 19 | 5376 | 0 |
| AS41268 | 4 | 25 | 12288 | 79228162514264337593543950336 |
| AS24429 | 954 | 5 | 2048 | 0 |
| AS198784 | 1 | 1 | 1024 | 0 |
| AS151196 | 11 | 3 | 768 | 0 |
| AS37518 | 20 | 36 | 15616 | 0 |
| AS15169 | 1451 | 10 | 3136 | 1208925819614629174706176 |
| AS218638 | 36 | 3 | 1024 | 0 |

Union across ASNs: 55256 IPv4 / 158451489325250216670389075968 IPv6; 185 rows (149/36 IPv4/IPv6) annotated, 184 (148/36 IPv4/IPv6) moved to Tier 2 REVIEW_REQUIRED, 1 partial remain UNKNOWN (154.90.68.0/23). Tier 2 +55000/+158451489325250216670389075968, UNKNOWN inverse. All 8435 family/prefix/address triples identical and pairwise disjoint (BigInt); previous Tier 1/2/3 records untouched. Tier 1 potential +70144/0, actual production delta 0/0.

Exact route corroboration (query 17.12, RV reporting timestamps vary; RV ROV status not independently repeated against RIPE ROV):
- AS198784 [193.0.172.0/22](https://api.routeviews.org/prefix/193.0.172.0/22) exact RIS/RV, RV NotFound; WHOIS EasternProperty-net, ASSIGNED PI RU, ORG-JEPI1-RIPE. [Independent ASN listing](https://whois.ipip.net/AS198784) CH holder; exact regional use still unresolved. 1024 IPv4 remain Tier 2.
- AS2118 [194.87.5.0/24](https://api.routeviews.org/prefix/194.87.5.0/24) exact RIS/RV, RV NotFound; WHOIS RELCOM_HOST, ASSIGNED PA, Moscow RU, ORG-RHL16-RIPE; [HE prefix](https://bgp.he.net/net/194.87.5.0/24) confirms operator association, not independent full-route locality. Other 13 intersecting /24s are separate assignments and require separate review.
- AS214238 [170.168.5.0/24](https://api.routeviews.org/prefix/170.168.5.0/24) exact RIS/RV, RV Valid maxLength 24; WHOIS RU-PROLINE ASSIGNED PA RU, ORG-PIL26-RIPE. [Exact route profile](https://layer3intel.com/context/170.168.5.0/24); [sibling DE assignment](https://layer3intel.com/context/170.168.25.0/24) has same holder, so no ASN-wide geography inference. 256 IPv4 remain Tier 2, independent local-use evidence pending.
- AS13002 [213.159.96.0/19](https://api.routeviews.org/prefix/213.159.96.0/19) covering RIS/RV, RV Valid maxLength 19, WHOIS UK-ISIX-20021010 ALLOCATED PA GB; this is parent evidence only; /24 more-specific 213.159.127.0/24 requires separate verification. No RPKI status assigned to carved TSV rows. [Individual IP profile](https://ipwhoisinfo.com/ip/213.159.96.0) is a lead, not whole-route locality proof.

Priorities for next pass: AS2118 individual assignments, AS31500 exact customer routes (not broad transit aggregates), AS13002 exact regional assignments, AS214238 geofeed/independent purpose. AS15169 and AS37518 broad covering matches remain Tier 2 pending conflicting more-specific review, not mandatory exclusions. All new groups lack complete route-level locality or conflict evidence; no new Tier 1. RIS ANN sources use §6 links; WHOIS lookups use exact route strings above.

### 5.7. AS2118 — точные назначения и измерения (17.12.2026 UTC)

По всем 14 actual /24, пересекающим gap (13 TSV rows, 3584 IPv4), ранее установлен ANN origin AS2118. Для 13 ещё не проверенных exact /24 прочитаны WHOIS и RV: все 13 exact AS2118, 185 reporting entries each, RPKI NotFound; 194.87.5.0/24 evidence reused from §5.6. WHOIS RU for all 14, but 11 assigned PA ORG-RHL16-RIPE (Relcom Host) and 3 allocated PA ORG-RCS23-RIPE (Czech Relcom); no blanket local-use conclusion. [Russian operator](https://relcom.host/) offers hosting, VPS and IP rental, office Moscow; [Czech operator](https://relcom.com/) advertises Prague infrastructure. Registry and commercial role not sufficient alone. RV NotFound is neither Invalid nor a mandatory hard exclusion; no independent RIPE ROV repeat or full conflict scan in this group.

| Exact /24 | WHOIS assignment | IPinfo responding | Moscow example RTT ms |
|---|---|---:|---|
| 193.124.23.0/24 | R_HOST | 9 | 1.08 |
| 193.124.34.0/24 | R_HOST | 4 | 1.10 |
| 193.124.50.0/24 | CZ-RELCOM-19930901 | — | — |
| 193.124.60.0/24 | CZ-RELCOM-19930901 | — | — |
| 194.58.82.0/24 | RELCOM HOSTING | 254 | 1.16 |
| 194.58.83.0/24 | RELCOM HOSTING | 251 | 1.08 |
| 194.58.246.0/24 | CZ-RELCOM-19940613 | — | — |
| 194.87.5.0/24 | RELCOM_HOST Moscow (prior) | — | — |
| 194.87.50.0/24 | RELCOM_HOST Moscow | 12 | 1.24 |
| 194.87.241.0/24 | RHOST-NET clients Moscow | 10 | 1.11 |
| 194.87.247.0/24 | RELCOM_HOST Moscow | 55 | 1.20 |
| 194.87.249.0/24 | RELCOM_HOST | 245 | 1.16 |
| 194.135.35.0/24 | Relcom-NOC-LAN | — | — |
| 195.133.87.0/24 | RELCOM_HOST Moscow | — | — |

RELCOM_REVIEW = actual route RV/WHOIS links §6 and exact prefix measurement URLs https://ipinfo.io/AS2118/<prefix> for eight measured /24. Dash = not measured in this pass. Samples support local use of those specific ranges but do not establish non-mixed rental scope or independent current competing-origin checks. All remain Tier 2; no mandatory exclusion, no ASN-wide admission. 12 existing rows enriched (one contains two /24; prior 194.87.5.0/24 unchanged).

IPv6 AS42065 [2a02:1e1::/32](https://ipinfo.io/AS42065/2a02:1e1::/32) lists RU and WHOIS geoloc; no responding ICMP samples reported. IPINFO6 = that page. No independently measured IPv6 locality; still Tier 2, not evidence of unreachability. AS56528 aggregate probe page yielded no usable evidence; do not classify eight actual /24 from aggregate. UNKNOWN categories unchanged this pass; priority was converting established route candidates into justified DIRECT recommendations, not more ANN-only labels.

### 5.8. Fourth grouped ANN pass and exact assignment leads (17.12.2026 UTC)

20 residual IPv4 seed queries on RIS 08:00 UTC, selected from the largest remaining /16 groupings. Eight candidate ASN ANN lists joined against all residual UNKNOWN and Tier 2 intervals; existing Tier 2 records were not rewritten. Lists retrieved with fixed start=end 08:00 UTC; full-row intersection is triage only, not exclusive origin, regional assignment or admission. Partial matches remain UNKNOWN. Empty routing-status seed observations are not proof of unreachability or foreign use. The previous Tier 1 is not re-investigated.

| ASN | ANN routes | Matched UNKNOWN/T2 rows | UNKNOWN intersection IPv4 | UNKNOWN intersection IPv6 | T2 intersection IPv4 | T2 intersection IPv6 |
|---|---:|---:|---:|---:|---:|---:|
| AS46844 | 422 | 3 | 768 | 0 | 0 | 0 |
| AS201002 | 52 | 3 | 768 | 0 | 0 | 0 |
| AS21859 | 1914 | 39 | 13824 | 4952969082961135728771203072 | 0 | 0 |
| AS3327 | 50 | 9 | 2048 | 1208981159846850303361024 | 0 | 0 |
| AS212238 | 4819 | 2 | 256 | 1208925819614629174706176 | 0 | 0 |
| AS18074 | 2 | 12 | 2112 | 0 | 0 | 0 |
| AS136907 | 665 | 5 | 1536 | 618970019642690137449562112 | 8192 | 0 |
| AS201284 | 7 | 1 | 512 | 0 | 0 | 0 |

Union across ASNs: UNKNOWN 21824 / 5574357009583287345698832384, Tier 2 8192 / 0. 72 formerly UNKNOWN rows annotated (65/7); 72 fully matched rows moved to Tier 2 (65/7); 0 partial rows remain UNKNOWN. 2 prior Tier 2 rows intersected without category or evidence changes. Tier 2 +21824 / 5574357009583287345698832384, UNKNOWN inverse. Tier 1/3 unchanged. New UNKNOWN 304579 / 235400057505762152554830986477568. Exact 8436 family/prefix/address triples unchanged; pairwise disjoint both AF, BigInt totals. No new DIRECT recommendation or production delta; Tier 1 potential +79104/0 remains.

Exact corroboration retrieved 17.12 (RouteViews peer timestamps vary, RIPE ROV at query time):
- AS201284: actual 31.130.208.0/24 and 31.130.209.0/24, RV exact NotFound, independent RIPE ROV unknown, WHOIS covering 31.130.208.0/21 ORG-DA1139-RIPE ASSIGNED PI GB. No whole-route local-use proof.
- AS3327: 62.128.96.0/24 exact RIS/RV, Valid in RV and RIPE ROV. WHOIS covering /19 NL-CITICTEL-CPC-20010910 advertises multiple country codes including RU and [geofeed](https://gf.data.ee/geofeed.csv), retrieved (generated 06:01:32 UTC 17.12); exact regional coverage not evaluated in this pass. [IPinfo](https://ipinfo.io/AS3327/62.128.96.0/24) reports no ICMP replies in its scan, not proof of unreachability. CITIC_REVIEW = sources here.
- AS201002: 138.249.26.0/24 exact RIS/RV, RV and RIPE ROV Valid. RV also lists a ROA for AS212027, not by itself observed MOAS. WHOIS exact RU-NELEEL-20251205 LEGACY RU ORG-OCL42-RIPE; [IPinfo](https://ipinfo.io/AS201002/138.249.26.0/24) country RU, not independent local-use proof.
- AS46844: 170.168.14.0/24 exact RIS/RV, RV and RIPE ROV Valid; WHOIS exact RU-NELEEL-20260205 ASSIGNED PA RU same ORG-OCL42-RIPE; [IPinfo](https://ipinfo.io/AS46844/170.168.14.0/24) country RU. NELEEL_REVIEW = these two IPinfo profiles. Mixed origins for related allocations require specific review; no ASN-wide admission.
- Innova 109.105.128.0/20: [IPinfo](https://ipinfo.io/AS49813/109.105.128.0/20) reports RU and Moscow assignment but claims no smaller announced prefix, contrary to earlier exact MOAS evidence at 109.105.138.0/24. Do not override observed conflict or promote based on aggregate profile. [IPIP](https://whois.ipip.net/cidr/109.105.130.0/24) reports ps.4game.ru at 109.105.130.13 on 26.11; historical service lead only. All existing Innova tiers unchanged.

RV/WHOIS/ROV references follow §6 exact actual routes. Remaining priorities: local-use and conflict checks for these groups, especially NELEEL exact assignments and CITIC geofeed intersection; AS2118 and IHOR mixed hosting, Innova MOAS and IPv6 locality. No mandatory exclusion or ASN-wide admission from these observations.

### 5.9. Full CITIC geofeed join, NELEEL contradictions and further IHOR review (17.12.2026 UTC)

Parsed 1527 rows of the operator geofeed (zero parse rejects; bare addresses normalized to /32 or /128). Programmatically intersected all rows with the full pinned 8436-row gap, unioned by AF and RU/BY/KZ versus other country labels. Seven rows matched, all already Tier 2 AS3327; regional intersection 956 IPv4 / 110680464442257309696 IPv6, other-country intersection 0/0. Unlisted addresses are unresolved, not evidence of foreign use. No new UNKNOWN classification in this pass.

| Gap row | Regional geofeed intersection | Exact assignment/route result |
|---|---:|---|
| 62.128.100.0/23 | 512/512 | Tier 1 §4.4 |
| 62.128.104.0/23 | 122/512 | RU Saint Petersburg partial, exact RV/ROV Valid |
| 62.128.126.0/24 | 224/256 | RU Moscow partial, exact RV/ROV Valid |
| 217.28.247.0/24 | 98/256 | RU Moscow/SPb partial, RIS/RV exact and ROV Valid |
| 2001:ad0:c20:1::/64 | 18446744073709551616/18446744073709551616 | RU Moscow, actual observed mixed-country /32 |
| 2001:ad0:2200::/48 | 55340232221128654848/1208925819614629174706176 | three RU /64 (:1,:50,:51), not entire /48 |
| 2001:ad0:2201::/63 | 36893488147419103232/36893488147419103232 | two RU /64, actual observed mixed-country /32 |

Two other AS3327 gap rows 62.128.96.0/24 and 212.27.231.0/24 have no geofeed match; no negative inference. 212.27.231.0/24 RIS 323/323 sole AS3327 no visible more-specific, RV 171 exact Valid, RIPE ROV Valid, WHOIS /19 EE/EU. For 217.28.247.0/24 RIS 323/323, RV 189 exact Valid, RIPE ROV Valid, WHOIS multinational /20. 62.128.104.0/23 and 62.128.126.0/24 RV 189 exact entries each and RIPE ROV Valid; WHOIS covering multinational /19. IPv6 actual 2001:ad0::/32 RIS 315/315, one same-origin /40 outside these rows, RV 176 exact entries Valid, RIPE ROV Valid /32, WHOIS multinational ORG-LTB1-RIPE. Regional labels for small carved IPv6 ranges are useful evidence, not separately advertised routes or independent local-use proof; leave all three Tier 2, no /32 or /48 promotion. No splitting for geofeed-only partial evidence; exact covered subranges are available in source. No new mandatory exclusions.

NELEEL_LOCAL: [ORG-OCL42-RIPE](https://rest.db.ripe.net/ripe/organisation/ORG-OCL42-RIPE.json) = Online Connect Ltd, London UK. Four additional exact /24 independently checked RV and RIPE ROV Valid, WHOIS exact RU-NELEEL assignments; use exact IPinfo probe pages https://ipinfo.io/<ASN>/<prefix> (traceroute 11.12):
| Prefix | Origin | RV entries | Measured traceroute |
|---|---|---:|---|
| 138.249.32.0/24 | AS201002 | 174 | London → .32.1 22.29 ms |
| 138.249.40.0/24 | AS201002 | 174 | London → .40.104 7.737 ms |
| 138.249.250.0/24 | AS46844 | 182 | Amsterdam → .250.116 0.255 ms |
| 170.168.46.0/24 | AS46844 | 182 | Amsterdam → .46.57 0.273 ms |

AS201002 PebbleHost and AS46844 Sharktech: the low European RTT for three samples directly contradicts treating RU WHOIS or IPinfo country field as proof of local Russian operation. No blanket foreign inference or automatic hard exclusion; all six related gap rows (1536 IPv4) remain Tier 2, including the two previously corroborated routes not newly measured here. Independent measurements for each actual deployment are necessary.

IHOR further leads (not promoted): 185.117.152.0/22 exact RIS 323/323, RV 204 Valid, ROV Valid, RIR AE exact, WHOIS AE-IPMARKET-20150916 ALLOCATED PA ORG-IMF1-RIPE. [IPinfo](https://ipinfo.io/AS209641/185.117.152.0/22) 791 responding, Moscow examples all four /24 0.97–0.99 ms; exact downstream assignment still missing. 185.125.216.0/23 is a gap fragment of actual /22 AS209641 (RIS 323/323, RV 204 Valid, RIPE ROV Valid /22, RIR VG exact /22). Both /23 assignments WHOIS PSERVERS-CLOUD-HOSTING RU, [IPinfo](https://ipinfo.io/AS209641/185.125.216.0/22) 772 responding, Moscow examples in all four /24 0.93–0.98 ms. The gap /23 itself is not separately announced, hypothetical ROV invalid_length is not an invalid observed route; sibling .218/23 visible same origin, independent sibling ROV not checked here. Keep Tier 2 pending actual route and policy scope review, no synthetic /23 admission.

23 prior Tier 2 rows investigated/annotated, including seven promoted exact IPv4 routes (§4.4). Tier 1 +5120 IPv4, Tier 2 −5120 IPv4; all IPv6 categories and UNKNOWN/Tier 3 unchanged; total Tier 1 84224/0. Same pinned inputs, exact all 8436 triples unchanged, production delta 0/0. Further residual grouping and independent review of remaining Tier 2 still needed.

### 5.10. IHOR sparse use and AS44559 proxy/hosting triage (17.12.2026 UTC)

Six other IHOR exact /24, all valid exact RIS/RV/ROV and named WHOIS RU assignments, remain Tier 2. Published ICMP scan reports only one responding address (.1) in each; Moscow RTT supports local network equipment but does not independently establish use across the assignment. No negative inference from low response. Alternative RF geofeed https://geofeed.power-servers.net/rf_pws_geofeed.csv returned document_antibot; not a valid CSV result.

| Actual /24 | RIS | RV entries | WHOIS assignment | RIR | Moscow .1 RTT |
|---|---:|---:|---|---|---:|
| 45.128.176.0/24 | 323/323 | 204 | 45.128.176.0/23 PSERVERS-CLOUD-HOSTING RU | VG 45.128.176.0/22 | 1.28 ms |
| 45.128.177.0/24 | 323/323 | 204 | 45.128.176.0/23 PSERVERS-CLOUD-HOSTING RU | VG 45.128.176.0/22 | 1.24 ms |
| 45.128.178.0/24 | 323/323 | 204 | 45.128.178.0/23 PSERVERS-CLOUD-HOSTING RU | VG 45.128.176.0/22 | 1.28 ms |
| 45.128.179.0/24 | 323/323 | 204 | 45.128.178.0/23 PSERVERS-CLOUD-HOSTING RU | VG 45.128.176.0/22 | 1.16 ms |
| 91.200.14.0/24 | 322/323 | 205 | 91.200.14.0/24 PSERVERS-CLOUD-HOSTING-VS RU | AE 91.200.12.0/22 | 1.27 ms |
| 91.200.15.0/24 | 322/323 | 205 | 91.200.15.0/24 PSERVERS-CLOUD-HOSTING-VS RU | AE 91.200.12.0/22 | 1.50 ms |

92.62.119.0/24: RIS 322/323, RV exact 206 Valid, RIPE ROV Valid, WHOIS AE-IPMARKET-20250114 ALLOCATED PA AE ORG-IMF1-RIPE; IPinfo 218 responding, .71 1.03 ms Moscow. No named downstream assignment, remain Tier 2. 95.81.123.0/24 RIS 322/323 sole exact AS209641 no visible more-specific; other lookups were not retrieved due to quota. 95.81.124.0/24 unverified, unchanged. No automatic inference from siblings.

**AS44559 IT Hostline:** group has 163 Tier 2 rows, 51712 IPv4 / 79228162514264337593543950336 IPv6; full earlier ANN intersection reused, not a full new prefix-level verification. ASN WHOIS ITHOSTLINE ORG-IHL32-RIPE; [ORG-IHL32-RIPE](https://rest.db.ripe.net/ripe/organisation/ORG-IHL32-RIPE.json) and [ORG-PIL26-RIPE](https://rest.db.ripe.net/ripe/organisation/ORG-PIL26-RIPE.json) both identify IT Hostline Ltd in Cyprus. [Official site](https://ithostline.com/) describes networking services and Nicosia address matching ORG-PIL26-RIPE. PeeringDB exact ASN query returned empty data. Independent public profiles link the ASN to proxy rental: [Layer3 ASN](https://layer3intel.com/context/AS44559), [ProxyLine operator profile](https://layer3intel.com/context/operator/proxyline), [HProxy investigation](https://hproxy.com/blog/proxyline) (web search excerpts, full pages not retrievable in this pass). These are group-level purpose leads, not proof that all addresses are proxies or foreign; neither foreign registration nor proxy use is a mandatory hard exclusion. No automatic denial or admission.

| Gap row | Sampled /24 | WHOIS RU-PROLINE assignment | Responding in sampled /24 | Moscow traceroute 11.12 |
|---|---|---|---:|---|
| 46.150.240.0/21 | 46.150.240.0/24 | 46.150.240.0/22 ASSIGNED PA | 254 | 46.150.240.146 0.306 ms |
| 176.103.88.0/21 | 176.103.88.0/24 | 176.103.88.0/22 ASSIGNED PA | 254 | 176.103.88.54 0.301 ms |
| 153.80.0.0/24 | 153.80.0.0/24 | 153.80.0.0/24 LEGACY | 254 | 153.80.0.154 0.303 ms |
| 135.106.2.0/24 | 135.106.2.0/24 | 135.106.2.0/24 LEGACY | 253 | 135.106.2.146 0.593 ms |

HOSTLINE_REVIEW = those WHOIS and exact [IPinfo AS44559](https://ipinfo.io/AS44559) prefix pages (https://ipinfo.io/AS44559/<sampled prefix>), above holder and public purpose sources. All sampled assignments ORG-PIL26-RIPE RU; RTT supports local termination of sampled endpoints, not final tenant/service role or whole /21. 2a0d:1ac3::/32 WHOIS exact RU-NET-1AC3 AGGREGATED-BY-LIR RU same holder; IPinfo reports 55481 responding, no recent traceroute. No independent current RV/ROV checks for these AS44559 samples in this pass. Keep entire group Tier 2 pending actual route and local purpose checks; do not turn group-level proxy leads into hard exclusions. Further exact reviews should prioritize other regional services and assess AS44559 route-level purpose rather than blindly importing proxy allocations.

21 prior Tier 2 rows updated (16 IHOR including 8 promoted, five AS44559 sampled rows). Tier 1 +2048/0; Tier 2 inverse; all UNKNOWN and Tier 3 unchanged. All 8436 interval triples and disjointness preserved; exact category and reason totals recalculated from TSV, not historical report totals. External Firecrawl daily quota exhausted during later lookups; direct web RIPE JSON endpoints inaccessible. Successful evidence persisted; no invented results or retry loop. Remaining UNKNOWN and Tier 2 not complete. Actual production delta 0/0.

### 5.11. Альтернативный групповой join по ASN (17.12.2026 UTC)

Поскольку Firecrawl quota исчерпана и прямые RIPEstat/RouteViews JSON недоступны, использован отдельный, неизменяемый [ipverse/as-ip-blocks snapshot 1f58dccc5145139e665f19c68044dd6260f4d22e](https://github.com/ipverse/as-ip-blocks/tree/1f58dccc5145139e665f19c68044dd6260f4d22e), commit 02:31:09 UTC (update 02:30). Это агрегированные исторические блоки, **не** exact RIS ANN 08:00 UTC, не независимый источник от BGP90 и не доказательство географии. Закреплённые A/B/P/H и RIS snapshot предыдущих проходов не заменены. По девяти новым ASN seeds из публичных BGP-профилей выполнен полный интервальный join с каждым UNKNOWN и Tier 2 в TSV; никаких выводов об остальной части ASN. Источники IPV17:<asn> = https://github.com/ipverse/as-ip-blocks/blob/1f58dccc5145139e665f19c68044dd6260f4d22e/as/<asn>/aggregated.json.

| ASN | Blocks | UNKNOWN rows IPv4/IPv6 | UNKNOWN intersection IPv4/IPv6 | Blob SHA |
|---|---:|---:|---:|---|
| AS51601 | 3 | 1/0 | 1024/0 | `0ddba3b375ff4f199c0f9ca1cc7294aff9242aa3` |
| AS20842 | 2 | 2/0 | 1536/0 | `8625f70750ebd3f0bf54e34cc86a968cfe78cc46` |
| AS202225 | 2 | 1/0 | 1024/0 | `1983aef1c456c67501c93d04baa5e8f5a0b7139f` |
| AS201812 | 1 | 1/0 | 1024/0 | `c076f9906824503e21964ca6a43eb6d5291caca4` |
| AS205090 | 48 | 34/16 | 11776/79226953588444722964369244160 | `573088943c4a8260511ec4eeaabca60d13456960` |
| AS50113 | 19 | 9/29 | 3584/158793615332201156726830923776 | `58baa5890519eb3e0564603174af7a122e68aab7` |
| AS35928 | 49 | 1/0 | 1024/0 | `0fd28790dca64ebb3e104bf816d7567c74823551` |
| AS207375 | 51 | 1/0 | 1024/0 | `086238d4405e3b923511d329240bfb9690b8d415` |
| AS41095 | 141 | 0/0 | 0/0 | `af0419a4abdb657686a9415243c9fa42bcc3cda4` |

Объединение пересечений UNKNOWN по всем ASN (без двойного счёта): 22016 IPv4 / 238020568920645879691200167936 IPv6, 94 строк (49/45). Пересечения Tier 2: 0 / 0. Исторические атрибуции внесены в evidence/flags, без заполнения origin_asn для неподтверждённых строк UNKNOWN. В Tier 2 переведены только три полностью покрытые строки с дополнительными опубликованными route observations; это не новый exact live RIS/RV pass.

- IPTP51601: [RouteViews-derived list 25.11](https://www.infobyip.com/as51601.html), [BGP profile 06.12](https://ipin.pw/AS51601), [HE](https://bgp.he.net/AS51601), [IPinfo Moscow measurement June](https://ipinfo.io/AS41095/195.189.120.0/22), [ASNBase contradictory visibility](https://asnbase.com/AS51601). 195.189.120.0/22 +1024 IPv4 in Tier 2, older RPKI Valid indications not current ROV. [AS20842 HE](https://ipv4.bgp.he.net/AS20842) indicates global invisibility since 23.12.2024; both AS20842 gap rows remain UNKNOWN, not confirmed stale or foreign. Related AS41095 list has no gap intersection.
- FS50113: [IPctl ASN](https://ipctl.io/as/50113), [RRC00 search result](https://bgp.internet-registry.net/?dir=asc&p=1&qa=50113&sort=prefix_len), [192.162.100](https://ipctl.io/prefix/192.162.100.0/24), [101](https://ipctl.io/prefix/192.162.101.0/24), [102](https://ipctl.io/prefix/192.162.102.0/24), [103](https://ipctl.io/prefix/192.162.103.0/24), [91.217.77](https://ipctl.io/prefix/91.217.77.0/24). Recent indexed observations: four /24 within 192.162.100.0/22 (not actual /22) and 91.217.77.0/24; +1280 IPv4 Tier 2, exact current ROV/RV/assignment and locality unresolved. Partial 193.0.200.0/22 and 193.168.226.0/23 remain UNKNOWN; do not infer missing sibling origin.
- AS205090: [RIR transfer tracker](https://rirtracker.com/asn/205090/) and [HE indexed aut-num](https://bgp.he.net/AS205090) indicate holder transfer 13.11.2026 to AI DATACENTER LIMITED. [bgp.tools](https://bgp.tools/as/205090) indexed profile updated 05.12, older HE opened copy from July, differing visibility in [ASNBase](https://asnbase.com/AS205090). [InternetData](https://internetdata.io/AS205090) and [HE prefix observation](https://ipv4.bgp.he.net/ip/2a09%3A5302%3Affff%3A%3A1fe8) indicate historical MOAS AS205090/AS35196 on 2a09:5302::/32, not exclusive origin (both reported Valid in older HE). [Registry assignment](https://www.bgp.cat/as/205090) points to Andwase covering /29. Keep all AS205090 rows UNKNOWN until fresh actual route joins and purpose review, including IPv6. No inference from company registration.
- Other seeds: [AS202225 covering /21](https://internetdata.io/AS197569/167.104.221.0/24), [AS201812 HE](https://bgp.he.net/AS201812), [AS201812 DataIX indexed view](https://lg.dataix.eu/routeservers/rs2-gbl-v4/protocols/as35598_2164/routes?ne=1&pn=2&pr=6), [AS35928 RouteViews-derived profile](https://ip-as.net/asn/35928), [AS207375 conflicting visibility](https://asnbase.com/AS207375), [AS207375 older ROV](https://pikonetwork.com/asn/AS207375). All stay UNKNOWN, historical attribution only.
- GNM6_WEB: [PeeringDB](https://www.peeringdb.com/asn/42065), [DB-IP](https://db-ip.com/as42065-global-network-management-inc), [InternetData](https://internetdata.io/AS42065), [HE exact prefix](https://bgp.he.net/net/2a02%3A1e1%3A%3A/32). RU/St Petersburg geolocation labels and regional IPv6 peering are corroborative only; PeeringDB IPv6 exchange address is outside the /32, no independent measured local-use evidence inside it. AS42065 IPv6 remains Tier 2.

Indexed web observations were retrieved 17.12 UTC; source observation dates vary and several pages were available only as search excerpts. No invented peer counts, RIR country or ROV results. 95 rows annotated total including one prior Tier 2 IPv6 row; 3 UNKNOWN rows moved to Tier 2 (+2304 IPv4 / 0 IPv6). UNKNOWN 302275 / 235400057505762152554830986477568, Tier 1/3 unchanged. All 8436 interval triples identical; exact normalized interval union and disjointness PASS separately for both AF, BigInt category/ASN totals. No new Tier 1; R0 production delta 0/0. Priority next: actual RIS/RV for IPTP and FIRST SERVER / AI DATACENTER routes (including changed holder and MOAS), exact local purpose, existing Tier 2 and further UNKNOWN. No merge or admission.

### 5.12. Массовый локальный RIB/VRP/NRO join всего остатка (17.12.2026 UTC)

BATCH17 — предоставленный владельцем PR архив geoip-gap-evidence.zip, SHA-256 `b02b36a927d151ee90da398f2d30b54b0cb7252eda4049fcd58989f95a60de56`, получен локальным Windows runner (script SHA-256 `70a0395ce4575ddf5add85852169e655c538358386d9b45af3498438ed0e0375`, pybgpkit-parser 0.24.0), run 16:23:31–16:38:02 UTC. Архив не добавлен в PR (scope два файла); сохраняется отдельно у владельца. Exact input HEAD `f4e8f5135ee0cd8e82ea85b7aa823821dccc4251`, TSV Git blob `4ecf6d4c59dc4ac6b615183487872cdaa0c2cadc`, TSV SHA-256 `0f6aa4e45d6a1ee0100ec04d5874f927b52563f8f81622fcc9be91f018c81eca` from runner. Проверена идентичность всех 8347 остаточных family/prefix/address/old-tier строк из архива с MCP HEAD (ordered FNV64 fd4a7e6624fd19fa; archive identity SHA-256 02b59aef84cbd30a47eb6114d46faf21234654b61b628305589494c181492a41); все 8 output SHA-256 и script digest совпали. Закреплённые production A/B/P/H не менялись. Это анализ сохранённых локальных наблюдений, не новый live query.

| Источник | Объект | SHA-256 из manifest |
|---|---|---|
| [RIS rrc00](https://data.ris.ripe.net/rrc00/2026.12/bview.20261217.0800.gz) | 08:00 RIB, 437714673 bytes, 56360130 elements, 1876 matched observations | 3f9d0c294fb0d7f33760d5cdd9dda83ea7973940685270db679c3e25450a8d9e |
| [RV route-views2](https://archive.routeviews.org/bgpdata/2026.12/RIBS/rib.20261217.0800.bz2) | 08:00 RIB, 80345492 bytes, 18727670 elements, 1579 matched | 1d4d524fc6f4b49ffd57dcd659a38a3f1a5c1019561c9fb04baf0e5877e09080 |
| [RV route-views6](https://archive.routeviews.org/route-views6/bgpdata/2026.12/RIBS/rib.20261217.0800.bz2) | 08:00 RIB, 22768001 bytes, 4642881 elements, 464 matched | c63634ea93034d71bc70c4f96b6f0f8d35bbaf885ac88b2b6083b50dda3359f3 |
| RIS rrc01 | Incomplete HTTP body; not parsed | N/A |
| [NRO 20261215](https://ftp.ripe.net/pub/stats/ripencc/nro-stats/20261215/nro-delegated-stats) | 335139 delegated records, 8167 gap intersections, 8166 distinct gap rows with overlap, 474 distinct nonempty opaque IDs | 885563fd513b9ff19c958d72d4f4c3330baad79fc24e25d0c11ac314180c5469 |

[Daily VRP archive](https://ftp.ripe.net/rpki/) 2026/12/17, all 5 TALs parsed (1,048,713 records from manifest); last-modified 05:03–05:28 UTC, **not** contemporaneous 08:00 validator state.

| TAL | Source SHA-256 from manifest |
|---|---|
| afrinic | 806d4487d6ca841cbd0222f92a9d984bcd0e3b7ac56cadd637ee2a097a19a80d |
| apnic | 2edcbbb12325c0fcaddfda8b6d7b2031ccc5fd0ff8ef23a98e456e368c2138b7 |
| arin | 9be3074c5ad4b492ec49a32fdf5b9cad83251a2a155905ae7e4f3d0a9bddd248 |
| lacnic | 1d1d883b9da169792dc450c1ecb03bd15c6e990d13a9b2cd1dc51c1b815dc70a |
| ripencc | bd4b20ecc013b23775d4fbf70158bb1ddf2e1b3a22573117e6ad294509f5f638 |

No independent redownload of raw RIB/VRP/NRO or verification of raw archive completeness beyond runner checks. Independently recomputed from provided outputs: all 2052 actual prefix/origin ROV and collector provenance records, 7711 route-gap intersections (complete join over supplied observed routes), 8167 NRO intersections and 8347 row summaries. 2040 actual prefixes, 430 ASNs, 3919 observation records, 12 exact multi-origin routes and 225 differing nested origin pairs. Sampled RIS/RV peers may overlap; no full-feed visibility threshold applied. Missing collector and absence of route in sample are not negative admission evidence. RIR delegation is not downstream WHOIS assignment or geography.

| Residual BGP stage | IPv4 rows | IPv4 addresses | IPv6 rows | IPv6 addresses |
|---|---:|---:|---:|---:|
| Total | 1693 | 683827 | 6654 | 258262959165988636467172464394240 |
| Any sampled non-default route union | 1395 | 501968 | 3437 | 90572075259822349686364151218176 |
| Fully covered by same-route/origin in both projects | 1260 | 463056 | 3429 | 90413611681238903323402015080448 |
| Full + partial same-route/origin dual-project union | — | 463824 | — | 90413611681238903323402015080448 |
| No sampled route overlap | 298 | 180835 | 3217 | 167690883906166286780808313176064 |
| Different nested and/or exact multiple origins | 126 | — | 2335 | — |

ROV count by actual route/origin: Valid 1664, NotFound 320, Invalid_asn 67, Invalid_length 1; subset observed in both projects: Valid 1583, NotFound 277, Invalid_asn 6, Invalid_length 1. NotFound is not invalid. The broad RIS-only 2000::/6 AS29632 (NotFound) is not specific regional evidence: 2248 gap fragments of 2001:470::/32 have AS6939 exact parent Valid in both projects, while AS29632 is a covering observation, not exact MOAS on those fragments. Further 452 HE fragments match AS6939's 2600:7000::/24 covering route. These thousands of IPv6 rows can be reviewed by allocation/actual route, not one query per gap fragment.

**Classification rule:** move UNKNOWN to Tier 2 REVIEW_REQUIRED only where the entire gap row is covered by the union of same actual prefix/origin pairs observed in both projects, irrespective of whether locality, ROA status or competing origins remain unresolved. This is positive routing-evidence triage, not permission to route DIRECT. 605 IPv4 and 3310 IPv6 UNKNOWN rows promoted to Tier 2; 135/8 remaining UNKNOWN rows have incomplete corroboration, 287/3213 lack sample observation. All existing Tier 2 rows remain Tier 2. All Tier 1 and Tier 3 rows unchanged byte-for-byte.

**TSV evidence key BATCH17:** each residual row receives compact flag `B17=U` (no overlapping non-default route in sampled collectors) or `B17=<state><ROV status set>:<comma-separated observed ASN candidates>`. F = full coverage by union of same actual prefix/origin pairs in both projects; P = some sampled overlap, incomplete dual-project same-pair coverage. Optional C = differing nested and/or exact multiple origins observed (not synonymous with exact MOAS). ROV status set on overlapping **actual** route/origin pairs: V Valid, N NotFound, A Invalid_asn, L Invalid_length; e.g. FCNV = full + conflict + NotFound and Valid among overlapping route/origin pairs. This is not a hypothetical ROA test for the carved gap CIDR. Existing origin/RPKI/evidence fields preserved; for newly promoted rows previously empty origin_asn holds the observed ASN candidate set, not necessarily exact origin or MOAS. Archive routes.tsv/route_gap.tsv/observations.tsv retain exact route/collector/peer/ROV association; NRO overlaps retained in delegations.tsv. No new downstream assignment claimed. To reproduce compact flag extraction, for each gap join route_gap.tsv actual_route and origins to routes.tsv actual_route and origin_asn; use gap_summary.tsv addresses, both_same_route_origin_union, observed_union, observed_asns, flags; use union not sum for overlapping intervals.

| Priority group | Actual route/origin pairs observed | Both projects | Daily ROV | Next evidence |
|---|---:|---:|---|---|
| AS42065 | 1 | 1 | 1 Valid | exact 2a02:1e1::/32 independent IPv6 local use |
| AS48573 | 1 | 0 | 1 Valid | 95.215.138.0/23 RV-only in sample; no new Tier 1 |
| AS49813/AS51497 | 9 | 9 | 9 Valid | 109.105.138.0/24 exact MOAS; five other fully residual conflict-free exact AS49813 routes need assignment/locality |
| AS56528 | 8 | 8 | 8 NotFound | all 31.25.224–231 /24, local gaming use evidence |
| AS209641 | 31 | 30 | 31 Valid | 24 fully residual conflict-free dual-project Valid routes incl. 2 IPv6; local vs overseas tenant review |
| AS31500 | — | — | — | 25 fully residual conflict-free dual-project Valid routes, including 2a03:5f80::/46; operator geofeed and customer assignments |
| AS2118 | 14 | 14 | 14 NotFound | existing regional assignment evidence; reconcile actual /24 and local use |
| AS30788 | 38 | 38 | 29 Valid, 9 NotFound | 27 fully residual conflict-free dual-project Valid IPv6 routes; purpose not established |
| AS61164 | 9 | 9 | 9 Valid | nine exact /29, AE delegation; local assignments, not ASN-wide |
| AS207957 | 19 | 19 | 19 Valid | 16 fully residual conflict-free dual-project Valid /24; tenant geography, not ASN-wide |
| AS50113 / AS205090 | — | — | — | 23 / 46 fully residual conflict-free dual-project Valid routes; 2a09:5302::/32 mixed origin group must be reviewed separately |
| AS51601 | 1 | 1 | 1 Valid | 195.189.120.0/22, GB delegation; prior regional evidence not enough for whole-route local use |

Separate priority queue from supplied route table: 1154 actual routes (907 IPv4/247 IPv6, 204 ASNs) fully within residual, Valid in daily VRP, observed in both projects, no observed exact multiple origin, ambiguous path, or differing nested origins involving the route. Exact union of shortlist 284160 IPv4 / 52813226442972800452660457111552 IPv6 (same-origin nested routes may overlap). This is a routing/authorization shortlist, **not** Tier 1 or a potential DIRECT estimate. Focus on exact downstream assignment and service geography; global carriers, proxies, CDN and IPv6 tunnel allocation fragments must not be blanket-admitted. Example additional exact targets: AS31500 95.161.98.0/23, 94.124.180.0/23, 109.239.128–131 /24; AS49813 109.105.128.0/24, 109.105.134.0/23, 109.105.137.0/24, 109.105.139.0/24, 109.105.150.0/24; AS209641 185.117.152.0/22, 95.81.123.0/24, 95.81.124.0/24. AS61164 nine actual /29 routes all delegated AE in NRO; no geography inferred. The shortlist can be regenerated by filtering actual route/origin records as above, and using union of overlaps to check entire route lies within residual. No new Tier 1. Remaining UNKNOWN after original three-collector run 149603 / 165314046284293274340777042903040. Tier 2 increase 152672 / 70086011221468878214053943574528, inverse UNKNOWN. No production changes; exact gap coverage preserved.

## 5.13. Повторный локальный RIB join: восстановлен RIS rrc01 (17.12.2026 UTC)

B18 — второй архив владельца `geoip-gap-evidence(1).zip`, SHA-256 `40454e704cae5feac33a0d3df793ad77888658f07fd388bba598155a7b0d7dcf`, parser 0.24.0, manifest script SHA-256 `06ef28930c0f3ab812cd106366f44e74968b7ed7c574da967414e17ab8b25eb3` (новая версия; исходник скрипта не приложен, digest не пересчитан независимо). Run 17:11:30–17:11:37 UTC, source cache timestamps in manifest. Проверены ZIP и SHA-256 всех восьми output TSV. Исходный HEAD и blob совпадают с §5.12: `f4e8f5135ee0cd8e82ea85b7aa823821dccc4251`, `4ecf6d4c59dc4ac6b615183487872cdaa0c2cadc`; ordered FNV64 residual family/prefix/address/old-tier = fd4a7e6624fd19fa, identity SHA-256 из локального gap_summary = 02b59aef84cbd30a47eb6114d46faf21234654b61b628305589494c181492a41. Сравнение исходного и текущего Git TSV: все 8436 triples identical; 8347 residual triples FNV64 0413b0f451f7caf5 совпадает с архивом. A/B/P/H unchanged.

Все 4/4 RIB, 5/5 VRP TAL и NRO present, errors empty, complete_requested_inputs=true, complete_vrp=true по manifest. [RIS rrc01](https://data.ris.ripe.net/rrc01/2026.12/bview.20261217.0800.gz), SHA-256 `c931809f8677875d04090f3550b434aeeded28fc1f0bd19e80a83d6c6ba0481d`, 330075243 bytes, 42133197 parsed elements, 1875 matching observations, 77/60 IPv4/IPv6 peer sessions. Other RIB, VRP and NRO source digests unchanged vs §5.12. Raw source bytes not included or independently redownloaded; completeness is runner-reported, not global visibility.

Local replay of supplied records with/without rrc01 reproduces original 1154-route shortlist and original overlap totals. 5794 observations (+1875), 2040 actual prefixes (unchanged), 2055 prefix/origin pairs (+3), 431 ASNs (+1), 15 exact MOAS (+3), 225 differing nested pairs (unchanged), 7711 route-gap intersections and 8167 RIR intersections (unchanged counts). ROV: Valid 1666 (+2), NotFound 320, Invalid_asn 68 (+1), Invalid_length 1. Eight existing pairs gain independent project corroboration, but only one additional fully covered gap row. Recomputed all 8347 per-row sampled and same-pair dual-project interval unions from route-gap and collector records; any-observed coverage unchanged 501968 / 90572075259822349686364151218176; fully dual-project covered 1261 IPv4 rows (463312 IP), 3429 IPv6 rows (90413611681238903323402015080448 IP); total dual-project union 464080 / 90413611681238903323402015080448.

- 5.180.136.0/23: two actual /24 now exact MOAS AS207569 / AS50113 (both daily Valid, new AS50113 RIS-rrc01 only); Tier 2 unchanged, remove both routes from clean shortlist.
- 154.213.0/24: exact MOAS AS44559 Valid / AS134548 Invalid_asn (new RIS-rrc01 only); Tier 2 unchanged, remove from clean shortlist.
- 154.90.188.0/24: AS9009 now same actual route/origin in RIS and RV, daily Invalid_asn; UNKNOWN → Tier 2 REVIEW_REQUIRED, no regional or admission conclusion.
- B17 flags updated for these three rows only; B18 notes identify the additional evidence. Original origin fields on two preclassified rows retain previous attribution; B17/B18 explicitly document conflicting origins. No newly observed route/origin pair lies outside the three exact IPv4 /24 above, all within residual, so no new direct contradiction on prior Tier 1. Archive excludes Tier 1/3 as research targets; not a new global revalidation.

Updated priority shortlist: **1151 actual routes, 204 ASNs**, 904 IPv4/247 IPv6; exact unique union 283392 IPv4 / 52813226442972800452660457111552 IPv6. Removed three routes (768 IPv4), added zero. Regional assignment/purpose still required. Priority counts for named §5.12 groups unchanged except AS44559 194 → 193; queue is not an admission proposal. Tier 2 +256/0, UNKNOWN −256/0, Tier 1/3 unchanged. Tier counts 53 / 4705 / 36 / 3642. Potential Tier 1 +86272/0; actual production delta 0/0. No new geography evidence; next step local mass RDAP/WHOIS/geofeed/PeeringDB evidence collection using existing RIB outputs without downloading RIB again.

Группировка по указанному ASN (reported origin candidates included; categories not equivalent to admission; empty ASN separate):

| ASN | IPv4 | IPv6 |
|---|---:|---:|
| AS72 | 512 | 0 |
| AS174 | 256 | 0 |
| AS174,AS132471 | 256 | 0 |
| AS174,AS138915 | 256 | 0 |
| AS174,AS154177 | 768 | 0 |
| AS174,AS54600 | 256 | 0 |
| AS174,AS63139 | 256 | 0 |
| AS209,AS13787 | 256 | 0 |
| AS1273 | 512 | 0 |
| AS1273,AS29632 | 0 | 79228162514264337593543950336 |
| AS1299 | 1408 | 0 |
| AS1759 | 1248 | 0 |
| AS2118 | 3584 | 0 |
| AS2686 | 1536 | 0 |
| AS2914,AS140666 | 512 | 0 |
| AS2914,AS154177 | 768 | 0 |
| AS2914,AS40676 | 256 | 0 |
| AS3223 | 256 | 0 |
| AS3257 | 6400 | 1208925819614629174706176 |
| AS3266 | 256 | 0 |
| AS3320 | 128 | 0 |
| AS3327 | 2048 | 1208981159846850303361024 |
| AS3356 | 1216 | 0 |
| AS3356,AS13335 | 1024 | 0 |
| AS3549 | 744 | 0 |
| AS3549,AS10753 | 256 | 0 |
| AS4593 | 256 | 0 |
| AS4809 | 512 | 0 |
| AS5065 | 256 | 0 |
| AS5432 | 152 | 0 |
| AS5531 | 512 | 0 |
| AS6079 | 0 | 9903520314283042199192993792 |
| AS6453 | 24 | 4722366482869645213696 |
| AS6703 | 64 | 0 |
| AS6775 | 0 | 309485009821345068724781056 |
| AS6775,AS29632 | 0 | 309485009821345068724781056 |
| AS6939 | 0 | 757996488898372492540772352 |
| AS6939,AS29632 | 0 | 3160132074025896588972392448 |
| AS7979 | 1024 | 0 |
| AS8075 | 256 | 0 |
| AS8544 | 1536 | 0 |
| AS8851 | 256 | 0 |
| AS8851,AS213633 | 256 | 0 |
| AS9009 | 2560 | 3626777458843887524118528 |
| AS9009,AS29632 | 0 | 2417851639229258349412352 |
| AS9031 | 0 | 3706566562938453049649135616 |
| AS9098 | 0 | 1208925819614629174706176 |
| AS9131 | 1024 | 0 |
| AS9304,AS65007 | 0 | 3169126500570573503741758013440 |
| AS10099 | 256 | 0 |
| AS10111 | 256 | 0 |
| AS10122 | 256 | 0 |
| AS10929 | 16 | 0 |
| AS11967 | 0 | 20551738933448695970004992 |
| AS12479 | 3072 | 0 |
| AS12578 | 256 | 0 |
| AS12586,AS218008 | 256 | 0 |
| AS12586,AS402976 | 256 | 0 |
| AS12703 | 256 | 0 |
| AS12989 | 512 | 0 |
| AS13002 | 2656 | 0 |
| AS13043,AS21180 | 512 | 0 |
| AS13116 | 256 | 0 |
| AS13150 | 256 | 0 |
| AS13335 | 2816 | 1060767547959673938021187584 |
| AS14576 | 1792 | 0 |
| AS14576,AS50113 | 1024 | 0 |
| AS15169 | 3136 | 1208925819614629174706176 |
| AS15895 | 584 | 0 |
| AS16276 | 1268 | 0 |
| AS16347 | 192 | 0 |
| AS16509 | 32640 | 0 |
| AS17012 | 512 | 0 |
| AS17561 | 20224 | 0 |
| AS17561,AS151196 | 512 | 0 |
| AS18041 | 0 | 19342813113834066795298816 |
| AS18074 | 2112 | 0 |
| AS20860 | 256 | 0 |
| AS20940 | 1792 | 7547614464966779010547712 |
| AS20940,AS36183 | 2048 | 7253554917687775048237056 |
| AS21497 | 160 | 0 |
| AS21738 | 0 | 1208925819614629174706176 |
| AS21840 | 512 | 0 |
| AS21859 | 17920 | 4952969082961135728771203072 |
| AS22363 | 256 | 0 |
| AS22427 | 512 | 0 |
| AS22616 | 512 | 0 |
| AS22616,AS62044 | 512 | 0 |
| AS23352,AS30081 | 256 | 0 |
| AS23764 | 256 | 0 |
| AS24429 | 2048 | 0 |
| AS24861 | 0 | 554597137599850363154807652352 |
| AS25019 | 4096 | 0 |
| AS25198 | 256 | 0 |
| AS25198,AS212238,AS218499 | 512 | 0 |
| AS25795 | 240 | 0 |
| AS26383 | 256 | 0 |
| AS29632,AS205563 | 0 | 1208925819614629174706176 |
| AS29632,AS212913 | 0 | 1208925819614629174706176 |
| AS29632,AS30738 | 0 | 1208925819614629174706176 |
| AS29802 | 1024 | 0 |
| AS29863 | 256 | 0 |
| AS30058 | 256 | 0 |
| AS30088 | 256 | 0 |
| AS30788 | 0 | 11091942751997007263096153047040 |
| AS30938 | 171 | 0 |
| AS31103 | 128 | 0 |
| AS31368 | 768 | 0 |
| AS31500 | 8504 | 79222117885166264447670419456 |
| AS31549,AS213915 | 256 | 0 |
| AS31715 | 512 | 0 |
| AS31715,AS137517 | 512 | 0 |
| AS31898 | 0 | 1208925819614629174706176 |
| AS32097 | 64 | 0 |
| AS33070 | 32 | 0 |
| AS34567 | 0 | 24085362613262178243066535608320 |
| AS34579 | 256 | 0 |
| AS34775 | 0 | 79228162514264337593543950336 |
| AS34968 | 256 | 0 |
| AS35196 | 0 | 237685696468612627409806557184 |
| AS35196,AS205090 | 0 | 79226953588444722964369244160 |
| AS35624 | 768 | 0 |
| AS35680 | 240 | 0 |
| AS35713 | 256 | 0 |
| AS35753,AS43766 | 256 | 0 |
| AS35830,AS50556 | 512 | 0 |
| AS35916,AS135377 | 512 | 0 |
| AS35916,AS138915 | 256 | 0 |
| AS35916,AS139057 | 256 | 0 |
| AS35916,AS44559 | 1536 | 0 |
| AS35928 | 1024 | 0 |
| AS36351 | 192 | 0 |
| AS37518 | 15616 | 0 |
| AS38854 | 256 | 1208925819614629174706176 |
| AS39150 | 0 | 79228162514264337593543950336 |
| AS39248 | 256 | 0 |
| AS39356 | 704 | 0 |
| AS39605 | 128 | 0 |
| AS39798 | 0 | 1208925819614629174706176 |
| AS40676 | 256 | 2417851639229258349412352 |
| AS41041 | 0 | 8462480737302404222943232 |
| AS41047 | 0 | 19342813113834066795298816 |
| AS41161 | 2048 | 0 |
| AS41268 | 8704 | 79228162514264337593543950336 |
| AS41268,AS218638 | 1536 | 0 |
| AS41983 | 2560 | 39609245553853710280073150464 |
| AS42065 | 66560 | 79228162514264337593543950336 |
| AS42244 | 256 | 9903520314283042199192993792 |
| AS42375 | 0 | 13627243952453466066089559457792 |
| AS42473 | 272 | 1209036500079071432015872 |
| AS42938 | 256 | 0 |
| AS43009 | 256 | 1208925819614629174706176 |
| AS43317 | 4688 | 554597137599850363154807652352 |
| AS43357 | 0 | 309485009821345068724781056 |
| AS43444 | 1024 | 0 |
| AS43523 | 1024 | 0 |
| AS44027 | 2560 | 0 |
| AS44051 | 0 | 2417851639229258349412352 |
| AS44066 | 256 | 0 |
| AS44324 | 0 | 159578208189131051061215232 |
| AS44546 | 8960 | 0 |
| AS44559 | 51712 | 79228162514264337593543950336 |
| AS45102 | 24576 | 0 |
| AS45102,AS134963 | 1024 | 0 |
| AS46844 | 768 | 0 |
| AS47270 | 256 | 0 |
| AS47768 | 256 | 0 |
| AS47786 | 256 | 0 |
| AS48018 | 2048 | 0 |
| AS48207 | 256 | 0 |
| AS48235 | 1792 | 0 |
| AS48456 | 0 | 10378889289368628224754257494016 |
| AS48573 | 6144 | 0 |
| AS49111 | 0 | 3802951800684688204490109616128 |
| AS49121 | 256 | 0 |
| AS49273 | 256 | 0 |
| AS49282 | 512 | 0 |
| AS49813 | 7688 | 0 |
| AS49813,AS51497 | 256 | 0 |
| AS50049 | 256 | 0 |
| AS50053 | 2816 | 0 |
| AS50098 | 5376 | 0 |
| AS50113 | 2560 | 158484130322379811658106142720 |
| AS50113,AS204997 | 0 | 309485009821345068724781056 |
| AS50113,AS205090 | 512 | 0 |
| AS50245 | 4096 | 0 |
| AS50529 | 0 | 6972078301255261708231867629568 |
| AS50833 | 0 | 246620867201384351640059904 |
| AS50867 | 2816 | 0 |
| AS51297 | 0 | 1208925819614629174706176 |
| AS51297,AS59655 | 256 | 0 |
| AS51601 | 1024 | 0 |
| AS51722 | 0 | 1188422437713965063903159255040 |
| AS51964 | 8192 | 0 |
| AS54113 | 256 | 7253554917687775048237056 |
| AS54994 | 7680 | 2417851639229258349412352 |
| AS56440 | 512 | 0 |
| AS56442 | 256 | 0 |
| AS56528 | 2048 | 0 |
| AS56630 | 1024 | 9903520314283042199192993792 |
| AS57160 | 256 | 0 |
| AS57169 | 768 | 2417851639229258349412352 |
| AS57578 | 1536 | 168373143526827478307202662400 |
| AS57586 | 256 | 0 |
| AS57695 | 0 | 1208925819614629174706176 |
| AS57858 | 256 | 0 |
| AS58061 | 0 | 79402247832288844194701639680 |
| AS58065 | 768 | 0 |
| AS58272 | 5376 | 0 |
| AS58285 | 0 | 633825300114114700748351602688 |
| AS58326 | 253 | 0 |
| AS59888 | 376 | 0 |
| AS60068 | 256 | 309485009821345068724781056 |
| AS60144 | 512 | 0 |
| AS60266 | 0 | 309485009821345068724781056 |
| AS60404,AS50049,AS41268,AS218638 | 2048 | 0 |
| AS60728 | 0 | 309485009821345068724781056 |
| AS60735 | 256 | 0 |
| AS60781 | 0 | 713053462628379038341895553024 |
| AS60781,AS210550 | 0 | 1208925819614629174706176 |
| AS61087 | 256 | 19342813113834066795298816 |
| AS61164 | 0 | 5704427701027032306735164424192 |
| AS62563 | 256 | 0 |
| AS63023 | 256 | 0 |
| AS63139 | 512 | 1208925819614629174706176 |
| AS63258 | 768 | 0 |
| AS63902 | 512 | 0 |
| AS64096 | 256 | 4951760157141521099596496896 |
| AS131444 | 256 | 0 |
| AS131909 | 720 | 0 |
| AS132337 | 0 | 1881668859713778017846668820480 |
| AS132839 | 256 | 0 |
| AS135377 | 4864 | 1208925819614629174706176 |
| AS135402 | 512 | 0 |
| AS136258 | 256 | 1208925819614629174706176 |
| AS136809 | 512 | 0 |
| AS136907 | 9728 | 618970019642690137449562112 |
| AS137235 | 256 | 0 |
| AS137280 | 512 | 0 |
| AS137517 | 256 | 0 |
| AS138915 | 1024 | 1208925819614629174706176 |
| AS139057 | 1536 | 1208925819614629174706176 |
| AS140666 | 0 | 1208925819614629174706176 |
| AS141180 | 1536 | 0 |
| AS142002 | 512 | 0 |
| AS142146 | 512 | 0 |
| AS151196 | 512 | 0 |
| AS151373 | 256 | 1208925819614629174706176 |
| AS152179 | 256 | 0 |
| AS153371,AS205489 | 256 | 0 |
| AS154305 | 256 | 0 |
| AS197139 | 256 | 0 |
| AS197287 | 2304 | 0 |
| AS197335 | 1536 | 0 |
| AS197789 | 256 | 0 |
| AS198308 | 512 | 0 |
| AS198362 | 256 | 0 |
| AS198784 | 1024 | 0 |
| AS198920 | 256 | 0 |
| AS198972 | 256 | 0 |
| AS199406 | 0 | 1208925819614629174706176 |
| AS199412 | 512 | 0 |
| AS199417 | 0 | 1208925819614629174706176 |
| AS199524 | 768 | 0 |
| AS199742 | 0 | 18133887294219437620592640 |
| AS200250 | 0 | 4951760157141521099596496896 |
| AS200313 | 256 | 0 |
| AS200546 | 0 | 1208925819614629174706176 |
| AS200823 | 256 | 0 |
| AS200927 | 0 | 309485009821345068724781056 |
| AS201002 | 768 | 0 |
| AS201284 | 512 | 0 |
| AS201387 | 512 | 0 |
| AS201812 | 1024 | 0 |
| AS202225 | 1024 | 0 |
| AS202479 | 0 | 1208925819614629174706176 |
| AS202656 | 2560 | 0 |
| AS202831 | 768 | 4835703278458516698824704 |
| AS202910 | 384 | 0 |
| AS202934 | 0 | 1208925819614629174706176 |
| AS202952 | 256 | 0 |
| AS203020 | 9472 | 0 |
| AS203020,AS207990 | 2048 | 0 |
| AS203061 | 512 | 0 |
| AS203142 | 256 | 0 |
| AS203273 | 10240 | 1208925819614629174706176 |
| AS203656 | 256 | 0 |
| AS203660 | 256 | 0 |
| AS204343 | 512 | 0 |
| AS204832 | 256 | 0 |
| AS204997 | 11008 | 1208925819614629174706176 |
| AS204997,AS205090 | 512 | 0 |
| AS205090 | 11264 | 0 |
| AS205125 | 0 | 237684487542793012780631851008 |
| AS205163 | 0 | 1208925819614629174706176 |
| AS205486 | 0 | 79228162514264337593543950336 |
| AS205489 | 256 | 0 |
| AS205489,AS396026 | 256 | 0 |
| AS205504 | 256 | 0 |
| AS205544 | 256 | 0 |
| AS205634 | 256 | 0 |
| AS205646 | 256 | 0 |
| AS205719 | 0 | 2417851639229258349412352 |
| AS206134 | 1024 | 4951760157141521099596496896 |
| AS206804 | 256 | 0 |
| AS207208 | 0 | 316912650057057350374175801344 |
| AS207375 | 1024 | 0 |
| AS207461 | 256 | 0 |
| AS207461,AS207957 | 512 | 0 |
| AS207569 | 768 | 0 |
| AS207704 | 256 | 0 |
| AS207957 | 4096 | 0 |
| AS207957,AS219429 | 256 | 0 |
| AS208223 | 0 | 2417851639229258349412352 |
| AS208295 | 512 | 0 |
| AS208398 | 1440 | 2417851639229258349412352 |
| AS208765 | 256 | 0 |
| AS209183 | 0 | 79228162514264337593543950336 |
| AS209372 | 6400 | 1822247737828079764651510857728 |
| AS209604 | 256 | 0 |
| AS209641 | 17664 | 633831344743212773894225133568 |
| AS210403 | 256 | 0 |
| AS210457 | 0 | 3626777458843887524118528 |
| AS210550 | 768 | 0 |
| AS211708 | 0 | 20551738933448695970004992 |
| AS211914 | 768 | 0 |
| AS211970 | 256 | 0 |
| AS212232 | 0 | 1208925819614629174706176 |
| AS212238 | 256 | 1208925819614629174706176 |
| AS212310 | 768 | 0 |
| AS212318 | 0 | 1208925819614629174706176 |
| AS212793 | 0 | 1208925819614629174706176 |
| AS212913 | 1280 | 0 |
| AS213035 | 768 | 0 |
| AS213409 | 0 | 1208925819614629174706176 |
| AS213887 | 256 | 1237940039285380274899124224 |
| AS213915 | 1024 | 0 |
| AS213954 | 512 | 0 |
| AS214238 | 256 | 0 |
| AS214242 | 0 | 2417851639229258349412352 |
| AS214669 | 0 | 19342813113834066795298816 |
| AS214833 | 512 | 0 |
| AS215540 | 256 | 0 |
| AS215590 | 1280 | 0 |
| AS215620 | 256 | 0 |
| AS216024 | 256 | 0 |
| AS216070 | 512 | 79226953588444722964369244160 |
| AS216086,AS216400 | 512 | 0 |
| AS216127 | 256 | 19342813113834066795298816 |
| AS217916 | 768 | 0 |
| AS218116 | 256 | 0 |
| AS218245 | 768 | 0 |
| AS218462 | 256 | 0 |
| AS218465 | 256 | 18133887294219437620592640 |
| AS218491 | 256 | 0 |
| AS218638 | 1280 | 0 |
| AS218643 | 0 | 2417851639229258349412352 |
| AS218702 | 512 | 0 |
| AS218737,AS219425 | 0 | 1208925819614629174706176 |
| AS218830 | 0 | 2417851639229258349412352 |
| AS218858 | 256 | 0 |
| AS218916 | 1792 | 158456325028528675187087900672 |
| AS218964 | 768 | 0 |
| AS219010 | 256 | 0 |
| AS219095 | 256 | 0 |
| AS219268 | 256 | 0 |
| AS219283 | 0 | 309485009821345068724781056 |
| AS219310 | 0 | 2417851639229258349412352 |
| AS219412 | 0 | 1208925819614629174706176 |
| AS219436 | 254 | 0 |
| AS219443 | 256 | 0 |
| AS219464 | 0 | 1208925819614629174706176 |
| AS328543 | 768 | 1267650600228229401496703205376 |
| AS328703 | 768 | 0 |
| AS393942 | 512 | 0 |
| AS394089 | 1630 | 0 |
| AS395374 | 256 | 0 |
| AS395793 | 256 | 0 |
| AS396982 | 3072 | 38685626227668133590597632 |
| AS397651 | 256 | 0 |
| AS399073 | 256 | 0 |
| AS401776 | 256 | 0 |
| AS402931 | 0 | 1208925819614629174706176 |


## 5.14. B19 — массовый региональный evidence join (17.12.2026 UTC)

Архив владельца `geoip-regional-evidence.zip`, SHA-256 `1b2dbc09aa1e94986e8b136e69c0339c9d085dd8e11ed9a22b1477dfa003a0f9`, collector 1.1.0 fast mode, script digest from manifest `5b3c4fe1332a83ec83a42767fe6e72756636d57d2e379fd1d25695b529faac16` (исходник не приложен, независимая проверка digest скрипта невозможна). Run 18:48:22–19:23:31 UTC; parent archive digest, input HEAD/blob/SHA-256 и все 10 source identities соответствуют §5.13. Не загружались заново RIB/VRP/NRO. Проверены все 4921 manifest output SHA-256, включая 4909 raw bodies; все 4909 response SHA-256 совпали. 3286 successful, 85 not_found, 1538 errors (1537 HTTP 429 RDAP, один geofeed transport error). По сохранённому retrieved_utc 2099 ответов предшествуют старту fast run (2017 ok, 82 not_found; reuse/cache), 2810 не предшествуют (1269 ok, 3 not_found, 1538 errors). 5052 planned resource-query rows / 4803 unique IDs, все выполненные ID имеют raw response; 475 deferred rows / 472 distinct IDs (338 Atlas, 134 WHOIS), unplanned=0; deferred не ошибка или negative evidence. Complete_queries=false.

| Source kind | OK | Not found | Error |
|---|---:|---:|---:|
| RIPEstat WHOIS | 1709 | 0 | 0 |
| RDAP | 305 | 1 | 1537 |
| RIPEstat ASN | 207 | 0 | 0 |
| PeeringDB | 125 | 82 | 0 |
| Geofeed | 100 | 2 | 1 |
| Atlas metadata | 837 | 0 | 0 |
| IANA bootstrap | 3 | 0 | 0 |

Все JSON успешных non-geofeed ответов распарсены. Повторный exact interval join всех 1175 actual route/origin записей с 3637 уникальными gap rows и 587 NRO CIDR воспроизвёл заявленные gap_rows/gap_addresses для **каждого** маршрута. Queue: 1151 priority routes (904/247, 204 ASN, Valid, RIS/RV, no observed nested conflict, single origin, fully residual), exact unique union 283392 / 52813226442972800452660457111552; 24 supplement (22 NotFound, 2 Valid including one nested conflict) AS2118/56528/6939. Total 926 IPv4 / 249 IPv6, 207 ASN, union of selected gap rows 292352 / 52817150616164822794887843807232. NRO registration remains distinct from network assignment. No assertion that 207 ASN or their complete allocations are eligible.

Registry parsing: 1576 distinct queried resources have parseable IP-network records (WHOIS inetnum/inet6num/network or RDAP startAddress/endAddress); 913/1175 actual routes have at least one record whose interval equals the route, 774 have only RU in the exact-record country set; 262 lack an exact record, and 289 have no explicit country in exact records (includes absent exact record). This counts exact network objects, not proof of independently verified downstream tenancy; parent coverage alone is not exact. 207 ASN overview records (one empty holder), 125 PeeringDB profiles; type/scope/site is a purpose lead, not whole-route locality. Maintainer/org/netname preserved in archive raw records. 506 geofeed declarations (415 actual-route, 81 delegation, 10 ASN query scope), 103 unique feeds; 100 HTTP OK, 87 no parser error, 8 partial, 5 no valid records; declared parser totals 220789 parsed, 3699 rejected. Independently verified all 1354 exported geofeed-gap intersections (725 unique gap CIDR) against raw CSV records and exact integer bounds. This verifies supplied intersections, not independent completeness of all rejected records. For route grouping, join records only from feeds declared by route or linked NRO delegation queries, intersect actual route and gap, union separately by country. Query linkage does not prove authority over entire declared scope; an ASN-only declaration is not promoted to route scope. 353 actual routes have full RU/BY/KZ claim with no other country in query-linked records; two additional cross-feed conflicts (138.249.17.0/24 AS205634 and 45.131.163.0/24 AS214833, RS/RU) reduce conservative full-claim shortlist to 351. Remaining: 804 no query-linked claim, 11 nonregional-only, 4 partial regional, 3 full regional with another/blank country in linked feeds. No geography inferred from missing/error responses. Conflicts explicitly review-only; e.g. AS213887 2a14:7583:ac00::/38 RU/AL, AS218465 31.77.222.0/24 RU and NL /32, AS39798 2a0a:c802:4::/48 RU and blank. No new exclusion.

Atlas: 837 returned pages, 41 report additional pages, 3195 leads / 3147 distinct measurement IDs, 505 route prefixes and 435 gap rows with matching target metadata, 338 deferred. Earliest/latest start 2013-12-04 to 2026-12-17; only 273 routes have a lead starting on/after 2026-06-20 UTC. Neither actual trace results, probe positions at measurement epoch nor reachability verified. No active probing. 351 full nonconflicting query-linked claim routes / 66 ASN (292/59) touch 278 gap rows (77056 IPv4 / 644135019503788258350245871616 IPv6; full gap-row sum, not admitted or necessarily fully covered by a single route). 130 of these priority routes / 32 ASN (122/8) additionally have exact RU record and Atlas metadata on the same route; touch 109 rows (34048 / 638786731677813138881345748992). 72 routes / 29 ASN (66/6) have newer metadata (start >= 2026-06-20); touch 65 rows (20992 / 638784313826173909622996336640). **All three are research queues, not Tier 1 or estimates of DIRECT gain.** Very large IPv6 address counts are not a substitute for locality/purpose evidence.

| Priority group (all selected actual routes) | Routes | Full linked regional claim (before cross-feed filter) | Exact registry scope | Atlas lead routes | Decision / purpose |
|---|---:|---:|---:|---:|---|
| AS205090 AI Datacenter | 46 | 46 | 36 | 26 | FIRSTSERVER / FIRST-SERVER-MNT / shared hosting; exact tenant/service and independent trace evidence |
| AS204997 AI Datacenter | 45 | 44 | 45 | 23 | FirstByte/FirstServer cloud; one VG exact record, no whole-ASN admission |
| AS203273 NetCrafters | 29 | 27 | 28 | 23 | Customers / hosting; 18 recent combined leads |
| AS30788 Seven Digital | 27 | 0 | 27 | 7 | RU exact IPv6 objects include RU-PROXY; AE delegation and tenant purpose not resolved |
| AS31500 GlobalNet | 25 | 1 | 17 | 16 | 83.243.69.0/24 linked regional claim, no exact record; other customer/infra assignments mixed RU/AG/US |
| AS209641 IHOR | 24 | 20 | 20 | 11 | PSERVERS, RU/AE assignments; 6 combined leads, no automatic promotion |
| AS50113 First Server | 23 | 14 | 20 | 14 | NTX/FirstServer hosting, IPv6 customers; 10 combined leads |
| AS207957 ServHost | 16 | 15 | 16 | 8 | RU/LV registration, exact tenant purpose pending; 7 combined leads |
| AS61164 LIR | 9 | 0 | 9 | 3 | 9 exact RU records vs AE NRO, /29 scope not proven local |
| AS49813 Innova | 5 | 0 | 1 | 0 | 109.105.150.0/24 forG_net2 RU; four lack exact record, gaming endpoints and independent evidence needed |
| AS42065 eTelecom | 1 | 0 | 1 | 1 | 2a02:1e1::/32 ETELECOM-IPv6 RU; two historic Atlas metadata leads only |
| AS51601 IPTP | 1 | 0 | 1 | 1 | 195.189.120.0/22 IPTP-NET RU vs GB delegation; 25 metadata leads |
| AS56528 BIG MMO | 8 | 0 | 1 | 6 | NotFound, gaming service review; only one exact RU object |
| AS2118 Relcom | 14 | 0 | 14 | 9 | NotFound, R_HOST/RELCOM_HOST RU assignments vs CZ registration; not immediate Valid shortlist |
| AS41983 Kaspersky | 2 | 0 | 2 | 2 | KL-NET4 RU / CH-KL; first-party scope and exact service use still unresolved |
| AS6939 HE | 2 | 0 | 2 | 1 | Actual covering routes only, global tunnel/transit; see below |
| AS44559 Hostline | 193 | 19 | 177 | 40 | RU exact objects but shared hosting/proxy purpose |
| AS21859 Zenlayer | 31 | 21 | 18 | 11 | Global CDN/cloud, CN/EU/RU exact countries; locality alone insufficient |
| AS13335 Cloudflare | 19 | 8 | 4 | 14 | Global CDN; BYOIP/customer ownership and policy, not automatic DIRECT |
| AS48018 Fornex RU | 8 | 8 | 8 | 5 | exact RU hosting leads, purpose/independent evidence pending |
| AS17561 LARUS | 75 | 4 | 38 | 0 | leasing / mixed allocations, do not infer service geography |

Corporate/service leads AS41983/49813/56528, regional ISP eTelecom/IPTP/Relcom and specific GNM assignments, shared hosting/cloud/BYOIP candidates (including FirstServer/IHOR/ServHost/Hostline), global CDN/transit/proxy leads and conflicting or incomplete records are separated by purpose review rather than by ASN geography. 804 no-linked-claim routes remain unresolved, not foreign. AS6939: two actual ARIN RDAP exact objects HURRICANE-IPV6 and HURRICANE-IPV6-24, no scoped regional claim, 2001:470::/32 covers 2248 gap fragments / 3160132074025896588972392448 addresses, 2600:7000::/24 covers 452 / 757996488898372492540772352. Nine Atlas metadata leads on latter only, none on former; review specific downstream assignments if later evidence appears, not 2700 individual queries and not entire allocations.

**Evidence binding / compact TSV BATCH19:** archive `queue.tsv` joins actual route/origin with `delegation_links.tsv` (gap and delegation), `resource_queries.tsv` (resource/scope/kind/URL/ID), `responses.json` (ID, URL, actual timestamp, hash), `raw/<id>.bin`, `geofeed_declarations.tsv`, `geofeed_gap_intersections.tsv`, `atlas_measurement_leads.tsv`. For each selected gap row, flag B19=<hex byte> is OR over overlapping selected actual routes: bit 0 (01) full linked regional claim without any conflicting exported country; bit 1 (02) exact record includes RU; bit 2 (04) matching Atlas metadata on route; bit 3 (08) partial regional/nonregional/contradictory claim; bit 4 (10) exact registry record any country; bit 5 (20) routing priority; bit 6 (40) bits 01/02/04/20 on **same** route; bit 7 (80) bit 40 and Atlas start >= 2026-06-20. Atlas bit is route-level, not claim all addresses in gap measured. OR does not imply evidence for same route except explicit bits 40/80. B19=H1/H2 are HE covering routes above. 937 non-HE rows flags + 2700 HE; non-HE bit counts 278/655/432/32/778/923/109/65. Local archive-to-HEAD transfer exact selected prefix+flag ordered FNV64 `187c39baeac3cd89` (937) and HE prefix+1/2 `391cfe6a9a4b27c6` (2700) verified against MCP TSV, no hash collisions. Previous B17/B18 evidence, tier and classification preserved; no route-level claim invented in existing origin/RPKI fields.

Examples with raw evidence ID prefixes (full ID/URL/timestamp/hash in response index):
- AS205090 185.102.139.0/24 [WHOIS](https://stat.ripe.net/data/whois/data.json?resource=185.102.139.0%2F24) d7e46ec0b75b at 19:18:26Z; [FirstServer geofeed](https://geofeed.first-server.net/fb_geofeed.csv) 4eacfb39d209 19:22:54Z; measurement 169969984 / 188654595 metadata.
- AS207957 94.156.181.0/24 [WHOIS](https://stat.ripe.net/data/whois/data.json?resource=94.156.181.0%2F24) 4cdd2919f04a 17:57:08Z; [ServHost geofeed](https://status.serv.host/geofeed/subnet.csv) 7e7c052e3a74 19:23:12Z; measurement 149048107/153384613.
- AS42065 [WHOIS 2a02:1e1::/32](https://stat.ripe.net/data/whois/data.json?resource=2a02%3A1e1%3A%3A%2F32) c005f160ab6a 19:21:25Z; [Atlas 169798687](https://atlas.ripe.net/api/v2/measurements/169798687/), 170157263.
- AS51601 [WHOIS 195.189.120.0/22](https://stat.ripe.net/data/whois/data.json?resource=195.189.120.0%2F22) b39e0c16cd33 19:20:18Z, measurements 160212112/160212118/160212141 (metadata).
- AS41983 [WHOIS 93.159.224.0/23](https://stat.ripe.net/data/whois/data.json?resource=93.159.224.0%2F23) c1a5b2392195 17:57:59Z, KL-MNT, measurements 204855862/207141899/210487207.
- AS6939 [2001:470::/32 RDAP](https://rdap.arin.net/registry/ip/2001:470::/32) 1c33ac8905b2 18:54:51Z; [2600:7000::/24 RDAP](https://rdap.arin.net/registry/ip/2600:7000::/24) e8df8d0b3073 18:54:58Z.
- AS213887 conflicting geofeed [one](https://raw.githubusercontent.com/DarkReapa/geofeed/main/geofeed.csv) 71f7e9539b34 19:23:10Z / [two](https://geofeed.shihabsoft.com) f6d9f8736f42 19:23:15Z; no resolution.

No additional Tier 1: no independent actual trace/probe results in supplied archive and service/assignment proof still incomplete. Prior 53 exact Tier 1 +86272 IPv4 / 0 IPv6 preserved. Category delta 0/0 for all tiers, 8436 unchanged disjoint CIDR/address triples (1782/6654), pinned A/B/P/H unchanged and prior Tier 1/3 bytes unchanged. Potential recall 98.445305% / 74.913622%; actual production delta 0/0, no production code, registry, contract, workflow or hard exclusions changed. Next targeted offline collection: 72 newer combined leads plus 56 selected regional/service actual routes (AS42065/51601/41983/31500/49813/56528/2118), 128 total, only missing exact lookup / deferred Atlas discovery + bounded historical measurement results and probe metadata; no repeat 1175-route collection, no active measurements, no RIB download. Separate output outside repository. Current scope remains R0 Draft; no R2 or merge.

## 5.15. B20 — actual traceroute results and historical probe evidence (17.12.2026 UTC)

Archive `geoip-b20-evidence.zip` SHA-256 `0a634e623127bdb17fa8059fd80acc2b674c0afa77e26fa95ab11d78ebc3157c`, collector 1.0.0; manifest script SHA-256 `5b62e3f512872c541987c3d82a9f27ff4cccdc122b9b7b65b106513cb61905ee` (source not supplied; digest manifest-only). B19 input digest matches §5.14 exactly. Run 19:54:02–19:56:12 UTC, 755/755 manifest output hashes and 751/751 raw-response hashes and sizes PASS, no unlisted files except manifest. 751 distinct response IDs: 318 Atlas result requests OK, 400 probe metadata OK, 14 measurement-list requests OK, 19 RDAP HTTP 429; total 732 OK/0 not_found/19 errors. None of these 751 stored response timestamps precedes B20 start; B19 cache reuse is not independently countable from B20 alone. 128 unique actual-route targets / 36 ASN (120 IPv4, 8 IPv6), reason split 72 recent combined leads + 56 service/region review; 106 priority Valid, 22 supplemental NotFound; all 128 overlap prior B19-annotated gap rows. 120 routes have selected result queries (318 distinct IDs), eight lack selected measurement; 14 additional discovery pages, 81 target-matching leads, one additional page indicated. 2520 unique result probe IDs exactly partition into 400 fetched and 2120 explicitly deferred; no missing unaccounted IDs. 19 RDAP failures are unresolved, not negative evidence. Original B19 archive not supplied in this turn; route queue checked by B19 digest, reasons and overlap, not by independent recreation of original B19 route-level selection. No RIB/VRP/NRO or existing trace result redownload.

**All results parsed:** 71,895 traceroute records (no duplicate measurement/probe/time/destination/type tuples). Normalize numeric string measurement IDs; use actual URL start/stop, not metadata lifetime (five ongoing measurements have no stop_time). All target IPs equal selected target and are inside actual route, all measurement IDs match; 951 records outside requested window excluded, 70,944 in-window (68,984 since 2026-06-20). 13 empty responses, not failure evidence. Reach requires exact destination among final responding hop IPs with nonnegative RTT; no promotion from last non-target hop (232 have in-route last hop but not target), two destination_ip_responded flag disagreements resolved using actual hop replies. 834 traces have no answering hop, 8242 have MPLS ICMP extensions; no inference from partial paths or MPLS labels. 58,073 in-window traces do not reach target; 12,871 reach target (124 measurement IDs, 103 target IPs, 68 actual routes, 1795 distinct probes), including 18 self-target traces (not independent). Of reached: 1652 pre-cutoff, 11219 newer on 48 routes, including 15 newer self traces. Newer reached partition: 10503 lack probe metadata (896 distinct probes, incl. 15 self traces), 48 with metadata lack exact source address/connection epoch/country/ASN binding, 668 source-bound to currently reported address and connection lifetime (273 RU/BY/KZ, 395 other; 45 regional probes/38 current ASNs/23 measurement IDs; 18 other probes/18 ASNs/12 IDs). Current metadata is only a triage lead, NOT historical location; 14 regional and one other such records have current disputed-geolocation tag. 157 unique regional route/target/probe/ASN tuples before historical qualification. Repeated same probe/ASN/time series are not independent networks. Hop IPs and RTT checked from trace payload; ASN of intermediate hops not established without historical hop-to-AS mapping; no invented path origin or claim that target reply proves application reachability.

| Priority ASN | Result queries | In-window traces | Exact destination reached (includes self) |
|---|---:|---:|---:|
| AS42065 | 2 | 1 | 0 |
| AS31500 | 64 | 4473 | 3007 |
| AS209641 | 6 | 31 | 2 |
| AS205090 | 23 | 4255 | 384 |
| AS204997 | 3 | 18 | 9 |
| AS203273 | 54 | 28836 | 1212 |
| AS50113 | 17 | 2991 | 761 |
| AS207957 | 11 | 4340 | 909 |
| AS48018 | 8 | 3343 | 1 |
| AS49813 | 10 | 230 | 1 |
| AS56528 | 15 | 93 | 56 |
| AS2118 | 18 | 64 | 15 |
| AS41983 | 5 | 16 | 1 |
| AS51601 | 3 | 10 | 2 |
| AS30788 / AS61164 | 0 | 0 | 0 |

**New exact Tier 1 candidate (not production admission): AS31500 109.239.128.0/24, +256 IPv4.** B20 target is B18 priority Valid, exact registry yes; B18 dual-project, single-origin, no observed nested conflict and fully residual criteria retained. [RIPEstat exact WHOIS](https://stat.ripe.net/data/whois/data.json?resource=109.239.128.0%2F24) freshly returned at 20:02:24Z (query 20261217200224-1fe78c6f-fdb4-4738-84a9-937234d77c0f): exact RU ASSIGNED PA, MNT-GLOBAL-NET, K12 customer network, geoloc in SPb; exact IRR AS31500 customer P2P route, AG parent delegation independently shown by [HE](https://bgp.he.net/net/109.239.128.0/24) (also 18 indexed PTRs across subnet, operator gateway, NAT/IPAM, eTelecom and media infrastructure; indexed reverse records not live forward lookup). [Official GlobalNet IP-transit service](https://gblnet.ru/ru/services/internet) explicitly identifies K12 in St Petersburg. This is scoped regional operator customer infrastructure, not an ASN-wide or anonymous hosting allocation. Actual [measurement 225742211](https://atlas.ripe.net/api/v2/measurements/225742211/) endpoint 109.239.128.11, raw response ID prefix 5a720fa576c1, 2026-10-21 09:10 UTC; 551 exact reached records; 29 regional source-bound records among the 551. [Same-day historical Atlas snapshots](https://atlas.ripe.net/api/v2/probes/archive/?date=2026-10-21&probe=6583,7072,6335,3721,6733,7066,3804,3717), snapshot_datetime 1792635305, returned eight connected RU records with source address matching trace, ASNs 20764/57578/47764/3216/8985/49558/28738/48293. Probe 7072 explicitly disputed geoloc, exclude it from independent locality evidence. Remaining seven distinct RU probe/ASN pairs: 6583 1.721ms, 6335 2.574, 6733 2.964, 3804 3.371, 3721 4.955, 7066 5.735, 3717 6.311. Their locations/RTT do not establish a single physical city; virtual anchors, route optimization/anycast and inaccurate coordinates remain possible. Separate endpoint 109.239.128.1 [measurement 198825821](https://atlas.ripe.net/api/v2/measurements/198825821/), raw ID prefix 6b5abdfe11a9, 2026-08-10 02:47:33Z, probe 6538 AS49673 57.435ms; [historical snapshot](https://atlas.ripe.net/api/v2/probes/archive/?date=2026-08-10&probe=6538) snapshot_datetime 1786414509, connected RU, matching source IP, no disputed tag. Eight non-disputed same-day source-bound observations across eight ASNs, two targets/two independent measurement IDs. Same-day snapshots are not continuous proof of location and RTT alone is not country evidence. Exact named customer assignment + operator service purpose + distributed endpoint evidence justify this exact candidate, not other GlobalNet ranges. Prior B/P proof inherited from gap, effective H checked against pinned blob (420 CIDR) overlap zero. No live probes performed.

**Other leads retained:** 109.239.134.0/24 AS31500: exact [RIPE WHOIS](https://stat.ripe.net/data/whois/data.json?resource=109.239.134.0%2F24) at 20:03:08Z named Butlerova 7 Moscow customer network; measurement 220947527 2026-10-09 to .1 reached from 28 probes, [historical day snapshot](https://atlas.ripe.net/api/v2/probes/archive/?date=2026-10-09&probe=1000280,1002259,1008486,1009048,1010647,1010798,1011015,1011198,1011199,1011262,1011458,1011459,1011460,1012857,1013076,1013303,1013319,1013323,1013822,1013939,1013944,1014375,1016327,1016328,1016574,1017337,1017900,1017986) snapshot 1791598505, all 28 country codes nonregional, mostly AS9009 (not 28 independent networks); no regional corroboration. 95.161.98.0/23 AS31500 exact WHOIS returned GNM-US/US at 20:03:08Z, not automatic exclusion; traces to .1 with KZ probe high RTT, no justified regional promotion. AS51601 195.189.120.0/22 two reached endpoints both in 195.189.121.0/24, measurements 234148677/234128746, 2026-11-07; [historical snapshot](https://atlas.ripe.net/api/v2/probes/archive/?date=2026-11-07&probe=11357,1014555) snapshot 1794104107, FR/CA AS35540/401387, not regional proof and not whole /22. AS42065 /32 only one valid trace, neither destination reached; no IPv6 promotion. IPv6 AS202831 2a0c:b641:610::/48 one newer reached trace is self-target (probe 1013419, measurement 230914222); 2a0c:b641:612::/48 single target with 8 current source-bound nonregional observations, historical scope unresolved. Neither is /48-wide evidence. AS203273 82.148.240.0/24 71 regional current-source observations, two destinations (.56/.87; measurements 246948414/246828098, 2026-12-01, raw ID prefixes 868eeba47233/4b64c5fa2a97); self traces and hosting/changed holder (indexed [registry history](https://wbdt.ru/82.148.240.0/24)) require exact tenant purpose; no admission. AS205090 45.95.202.0/24 34 regional current-source observations of one .127 target, measurement 206810596, 2026-09-01, raw ID 2c6dbb4e334f; historical holder/tenant ambiguity, no broad hosting admission. AS218462 212.192.5.0/24 two regional target leads but shared hosting/customer and [indexed competing-origin lead](https://ipctl.io/as/218462) need resolution. AS328543 45.150.236.0/23 one endpoint only, [mixed holder/route evidence](https://bgp.he.net/net/45.150.236.0/23); no admission. AS202831 2.152.87.0/24 one target, IP broker/customer use not established. Remaining AS203273/205090/204997/50113/207957/48018/IHOR hosting, Innova/BIG MMO gaming, Relcom, Kaspersky, Seven Digital/LIR: exact endpoint or registration alone not scope/purpose evidence; no new Tier 1 except K12. No new hard exclusions or inferred foreign geography. 39 historical probe records additionally retrieved in four same-day snapshots (nine K12 including disputed, 28 GlobalNet .134, two IPTP); only eight corroborative K12 observations used for promotion, no claim of full historical verification of all 668 current-source leads. Historical snapshots via official Atlas archive API; Firecrawl returned structured content, no raw network byte hash independently retained for these live queries.

**BATCH20 binding:** `targets.tsv` actual route/asn/scope + `selected_measurements.json` exact measurement ID/target/time window URL + `responses.json` full URL, retrieved_utc, response ID, SHA-256 + `raw/<id>.bin`; full IDs and all probe IDs/timestamps remain in the pinned external ZIP. B20=<hex byte> on each intersecting gap row is OR of route flags: 01 result request selected; 02 raw result nonempty (before window filtering); 04 in-window actual destination reply (may include self/old); 08 newer reached; 10 newer source-bound current regional probe metadata; 20 newer source-bound current other probe metadata; 40 newer reached with missing probe metadata; 80 RDAP 429. These bits are leads, not historical locality or admission. B20=00 still indicates a targeted route without results. Route-level flags (128 exact targets; OR at row level, not blanket assertion):
```
109.105.128.0/24=83 109.105.134.0/23=83 109.105.137.0/24=80 109.105.139.0/24=87 109.105.150.0/24=03 109.239.128.0/24=5f 109.239.129.0/24=03 109.239.130.0/24=07 109.239.131.0/24=07 109.239.133.0/24=07 109.239.134.0/24=4f 109.239.138.0/24=03 109.239.141.0/24=2f 109.239.142.0/24=03 171.22.129.0/24=07 171.22.130.0/24=03 178.18.232.0/24=87 178.253.55.0/24=4f 179.254.174.0/24=4f 185.102.139.0/24=03 185.112.101.0/24=03 185.174.139.0/24=4f 185.204.3.0/24=4f 185.26.75.0/24=83 191.217.242.0/24=7f 192.144.50.0/24=03 192.162.100.0/24=4f 192.162.102.0/24=4f 193.0.200.0/24=4f 193.118.34.0/23=2f 193.124.23.0/24=4f 193.124.34.0/24=03 193.124.50.0/24=00 193.124.60.0/24=03 193.168.224.0/24=4f 193.168.226.0/24=4f 193.187.92.0/24=07 193.187.95.0/24=03 194.124.236.0/24=4f 194.135.35.0/24=00 194.53.53.0/24=4f 194.58.246.0/24=00 194.58.82.0/24=07 194.58.83.0/24=07 194.63.141.0/24=4f 194.87.241.0/24=03 194.87.247.0/24=07 194.87.249.0/24=00 194.87.5.0/24=07 194.87.50.0/24=03 195.133.87.0/24=00 195.189.120.0/22=4f 195.47.250.0/24=03 2.152.87.0/24=5f 2.26.104.0/24=03 2.26.119.0/24=03 2.26.89.0/24=03 212.192.208.0/24=07 212.192.5.0/24=7f 217.177.74.0/24=4f 2a01:ecc0:7000::/36=07 2a02:1e1::/32=03 2a03:5f80::/46=03 2a0c:b641:610::/48=4f 2a0c:b641:612::/48=6f 2a11:ef40::/30=03 2a14:a087:5::/48=03 2a14:a087:7::/48=03 31.25.224.0/24=87 31.25.225.0/24=83 31.25.226.0/24=87 31.25.227.0/24=87 31.25.228.0/24=80 31.25.229.0/24=80 31.25.230.0/24=81 31.25.231.0/24=07 31.77.232.0/24=4f 37.230.247.0/24=4f 45.128.24.0/24=03 45.140.144.0/24=4f 45.15.185.0/24=03 45.150.236.0/23=7f 45.195.222.0/24=4f 45.196.198.0/24=03 45.86.70.0/24=03 45.86.75.0/24=5f 45.86.79.0/24=03 45.88.161.0/24=5f 45.88.162.0/24=5f 45.88.176.0/24=5f 45.88.177.0/24=4f 45.88.182.0/24=4f 45.9.75.0/24=4f 45.92.161.0/24=03 45.92.162.0/24=03 45.95.202.0/24=5f 45.95.203.0/24=4f 46.23.96.0/24=4f 48.102.213.0/24=1f 48.102.216.0/24=03 48.102.48.0/24=7f 72.56.55.0/24=4f 80.247.210.0/24=03 80.247.213.0/24=03 82.115.222.0/24=03 82.148.240.0/24=5f 82.148.241.0/24=03 82.148.242.0/24=4f 82.148.243.0/24=03 83.243.69.0/24=83 87.119.34.0/24=4f 9.247.81.0/24=5f 91.103.64.0/21=07 91.108.40.0/24=03 91.108.50.0/24=83 91.200.13.0/24=07 91.217.77.0/24=4f 93.159.224.0/23=03 94.124.180.0/23=03 94.124.183.0/24=03 95.140.81.0/24=03 95.140.88.0/24=83 95.140.89.0/24=83 95.140.90.0/24=83 95.140.91.0/24=83 95.140.93.0/24=07 95.140.95.0/24=03 95.161.98.0/23=7f
```

All 106 original intersecting rows updated (108 resulting rows); one /22 split into three canonical intervals, exact old and new unions equal and disjoint separately IPv4/IPv6; old Tier 1 and Tier 3 rows unchanged. Result 8438 rows (1784/6654), Tier 1 54, Tier 2 4706, Tier 3 36, UNKNOWN 3642. Tier 1 +256/0, Tier 2 −256/0, other tiers unchanged; 54 exact pairs across six ASNs, AS31500 now 2 / 512 IPv4; total +86528/0 potential (AS42065 66560, AS48573 6144, AS31500 512, AS209641 10752, AS49813 2048, AS3327 512). Potential recall 98.445855% / 74.913622%; production delta 0/0. Separate R2 only after approval and gates, not part of this PR. Further work: historic probe snapshots by date/probe for useful reached candidates, specifically scoped purpose/assignment and corroboration, not repeat 128-route collection or all 2120 deferred probes. Keep Draft, no merge.

## 5.16. B21 — historical probe join and exact hosting assignment review (17.12.2026 UTC)

Reused B20 reached records (no repeated bulk trace, RIB/VRP/NRO or DAT download). For each remaining recent non-self IPv4 endpoint with a reply <35 ms, selected up to three distinct day/probe pairs by RTT, excluding already reviewed 109.239.128.0/24, 109.239.134.0/24 and 195.189.120.0/22. RTT is only a query-prioritization heuristic, not location evidence; no conclusion about unselected or slower probes. 23 grouped official Atlas archive queries, 54 distinct day/probe pairs; 22 nonempty snapshots with 51 records, all connected, none tagged disputed; 2026-12-17 archive empty (three IDs 1008940,61124,7072), no negative inference. Same-day snapshot is not continuous location proof. Raw B20 trace bytes/IDs remain in existing archive; new API responses were parsed via cloud scraper, not independently byte-hashed. Local join of all recent exact-target reached B20 records (not only selection samples) with these snapshots: 266 records across 29 actual routes / 12 target ASN. Partition: 154 regional source-address-matched different-origin-AS observations (22 source ASN, 29 probes, 22 measurement IDs, 18 target addresses, 52 day/probe/target/measurement tuples, 14 routes); 31 nonregional different-origin-AS observations (3 source ASN, 5 probes, 9 measurement IDs, 9 targets, 13 tuples, 9 routes); 69 missing/mismatched public source addresses (including null NAT address), 5 same-origin-AS, 5 AS13335 source-bound observations excluded conservatively from regional inference (cloud/anycast address), 2 self-target. Different source AS does not prove distinct physical operators/locations. All remain endpoint-level corroboration, no automatic whole-route geography or foreign-purpose inference.

Historical snapshot key: official URL https://atlas.ripe.net/api/v2/probes/archive/?date=2026-MM-DD&probe=comma-separated-IDs . Each line date, snapshot_datetime, probe ID, public IPv4 (or '-'), ASN and country. These are extracted public metadata, not raw response bodies; B20 measurement result source IP/timestamp and target must agree. Same day snapshot can be later than measurement, not proof against movement within day.

```
07-04 1783217709 1015523,141.105.66.89,50867,RU 162,-,24638,RU
07-27 1785204907 1006277,193.109.79.21,204997,RU
07-29 1785377708 162,-,24638,RU
08-28 1787969706 1013744,51.103.251.220,8075,CH
09-01 1788315307 1010796,185.125.217.143,209641,RU 1016444,5.129.195.241,9123,RU 19093,89.249.248.146,31370,RU
10-02 1790993705 1009502,62.60.153.207,203273,IR
10-09 1791598505 1000885,195.211.77.72,49825,RU 1009980,185.255.76.14,209283,BY 25351,-,48379,RU
10-14 1792030506 1005938,37.27.138.151,24940,FI 1017911,37.27.216.202,24940,FI
10-19 1792462506 1012901,176.99.131.74,35598,RU 13251,95.220.66.49,12714,RU 55597,85.235.184.146,8359,RU
10-20 1792548906 1000876,46.53.251.118,42772,BY
10-22 1792721708 1003804,95.165.78.239,25513,RU 1016448,94.29.33.171,25513,RU 54994,-,8402,RU
11-02 1793672108 1000963,104.28.197.13,13335,RU
11-03 1793758507 1016448,94.29.33.171,25513,RU 11098,109.173.124.229,42610,RU 54213,46.73.126.84,12714,RU 55270,188.32.111.65,42610,RU 55597,85.235.184.146,8359,RU
11-08 1794190507 1015855,95.165.152.20,25513,RU 13251,95.220.66.49,12714,RU 55270,188.32.111.65,42610,RU
11-09 1794276906 1010787,192.144.37.86,59615,RU 1010928,178.237.199.182,215438,RU 25351,-,48379,RU
11-10 1794363305 52574,158.51.112.20,396503,US 60388,158.51.112.18,396503,CA
11-11 1794449706 3721,81.222.129.135,3216,RU
11-15 1794795306 1010842,45.87.246.79,212165,RU 1013861,178.22.48.100,44943,RU 1015558,109.120.152.85,216246,RU
11-20 1795227305 1018600,82.148.240.56,203273,RU
11-23 1795486505 1013628,45.129.2.234,51659,RU 1017019,201.34.131.42,9123,RU 11448,62.140.247.82,51369,RU
12-01 1796177705 1000963,104.28.197.14,13335,RU 1015558,109.120.152.85,216246,RU 1017848,92.246.138.149,216246,RU 1018598,82.148.240.87,203273,RU 1018600,82.148.240.56,203273,RU
12-15 1797387306 1010844,45.87.246.154,212165,RU 1011521,46.23.96.229,50053,RU 1013419,31.77.232.152,202831,RU
```

18 exact-scope RIPEstat WHOIS queries, all JSON OK, 17 exact network objects, one parent only (87.119.18.0/23 -> 87.119.0.0/18 SG). URL https://stat.ripe.net/data/whois/data.json?resource=<prefix> ; retrieved 20:18:40–20:19:15Z. 17 exact RU records are registration/assignment, not universal DIRECT eligibility. In particular:

- AS141180 87.119.34.0/24: named Huawei-Cloud-RU, ALLOCATED NON-PORTABLE, MAINT-HIPL-SG, exact RU assignment at 20:18:51Z, RIR SG parent /18 (query 20:19:30Z, result 16.12), [exact ROV](https://stat.ripe.net/data/rpki-validation/data.json?resource=AS141180&prefix=87.119.34.0%2F24) Valid maxLength 24 at 20:19:34Z, B18 priority. Four independent historical regional AS observations to two addresses: .37 measurement 224558863 19.10 probes 1012901 AS35598 0.805 ms, 55597 AS8359 1.897 ms, 13251 AS12714 2.024 ms (raw e485dfaeedb3); .36 measurement 225295324 20.10 probe 1000876 AS42772 BY 12.322 ms (raw a2da2b31e51d). Strong localized cloud lead; no exact public-cloud region/tenant/service evidence beyond provider assignment and B19 geofeed claim; current [provider feed](https://res-static.hc-cdn.cn/cloudbu-site/china/zh-cn/IP-location/google-geo-feed.csv) blocked by scraper, current [Cloud Connect region documentation](https://support.huaweicloud.com/intl/en-us/productdesc-cc/cc_01_0004.html) does not establish these exact routes' service scope. Not an approved LOCAL_CLOUD policy row at pinned main. Keep Tier 2 pending precise purpose, do not treat global Huawei ASN as local. 87.119.17.0/24 exact Huawei-Cloud RU but no independent B21 trace; 87.119.18.0/23 parent only; neither promoted.
- AS203273: eight exact NetCrafters RU objects, ORG-NO63-RIPE: 178.253.55.0/24, 45.86.75.0/24, 45.88.161.0/24, 45.88.162.0/24, 45.88.176.0/24, 45.88.182.0/24 ASSIGNED PA; 82.148.240.0/24 and 82.148.242.0/24 SUB-ALLOCATED PA (QWARTA/ATLASIO maintainers). [Declared geofeed](https://netcrafters.tech/geofeed.csv) retrieval blocked; B19 retained. 45.86.75.0/24 strongest: 7 independent ASN source matches across two targets .23/.39, IDs 231429354/253398036 (raw 033bc155c3e8/1ff94d504e51), 03.11/15.12. For 82.148.240.0/24 four observations to .56/.87 reduce to one independent source ASN 216246; two same-AS and two self records excluded. 82.148.242.0/24 three regional ASNs to .41, IDs 238100745/238157521 (raw acc12664ae7a/5c4c30cf21be). 45.88.161/162/176/182 each single target, 4/4/4/3 source ASNs (IDs 231439713/231449853/231461907/234478006). 178.253.55.0/24 one external regional match (186720962) plus same-AS IR and null source. 45.88.177.0/24 same-origin only. [Hosting network](https://www.ipregistry.co/AS203273), no exact downstream service/tenant identity. Preserve Tier 2, including strong local endpoint results; no blanket AS or allocation admission.
- AS219443 191.217.242.0/24 exact ASCELLA-IPv4-RU, Ascella Network Moscow, SUB-ALLOCATED PA, 60 matched repeated traces to .1 from two ASN (215438/59615), measurements 235065295/235094304 (raw 6d7cf3eba52e/da56fbe5dc90). Not 60 independent observations. Tenant and network purpose remain unresolved.
- AS202831 2.152.87.0/24 exact PACKET-LOSS-LTD SUB-ALLOCATED PA; 4 observations, three ASN, .1 only, 242925316/242950635 (raw 8b4120c96bf7/ebcd674d4140). 31.77.232.0/24 exact msk-sh-2, different org ORG-MS900-RIPE, no eligible B21 trace. Same organization/declared feed is not tenant proof.
- AS218462 212.192.5.0/24 exact generic Customer, INTERLIR-MNT, [declared notbad.cloud feed](https://notbad.cloud/geofeed.csv); 52 source matches but three ASN across .1/.3 (220857589/220877016/226514031, raw 4fddf2616898 and bcaf6fcde07e for examples), not enough for unnamed shared customer and conflicting-origin lead. AS205090 45.95.202.0/24 exact FIRSTSERVER ORG-FSSL4-RIPE, three source ASN to .127 only (206810596), hosting tenant unresolved.
- AS207957 48.102.213.0/24 exact AS210546-iPv4 (ORG-MG337-RIPE), one match to .168 (236164074, probe 3721 AS3216), downstream scope not settled; 48.102.48.0/24 20 replies to .1 from two probes in the same AS396503 (CA/US) with minimum 28.153ms (235770790 raw 04b22772e3d4). These surprisingly low RTTs are contradictory leads, not proof of foreign location; no hard exclusion. AS328543 45.150.236.0/23 exact MTSPJSC RU registration but [different announced holder](https://bgp.he.net/net/45.150.236.0/23) Sun Network and [proxy lead](https://ipinfo.io/45.150.236.45); no same-day snapshot yet for selected probes, no proof of /23-wide MTS service purpose.
- AS50113 185.174.139.0/24, 192.162.100.0/24, 192.162.102.0/24, 193.0.200.0/24, 194.63.141.0/24, 91.217.77.0/24 and AS209641 193.168.224.0/24: historical source 1005938/1017911 AS24940 FI (14.10), not independent Russian evidence, not proof of foreign target. 185.204.3.0/24 same-AS only, 193.168.226.0/24 and 45.9.75.0/24, 46.23.96.0/24 include Cloudflare source/mismatch, not locality proof. 194.124.236.0/24 AS60735 one CH source. No new exclusions or promotions.

**B21 compact binding:** each exact route below has bit flags 01 historical join observed, 02 independent regional source-bound, 04 independent nonregional source-bound, 08 at least two regional source ASNs, 10 at least two regional reached destinations, 20 rejected records present, 40 new WHOIS query (including parent-only); OR across overlapping routes in TSV; not an admission bit. Source for exact result trace is B20 archive by measurement/target/day/probe and raw response ID, not new live measurement. WHOIS and Atlas snapshots listed above. Flags:
```
178.253.55.0/24=63 185.174.139.0/24=05 185.204.3.0/24=21 191.217.242.0/24=6b 192.162.100.0/24=05 192.162.102.0/24=05 193.0.200.0/24=05 193.168.224.0/24=05 193.168.226.0/24=21 194.124.236.0/24=05 194.63.141.0/24=05 2.152.87.0/24=4b 212.192.5.0/24=7b 31.77.232.0/24=61 45.86.75.0/24=5b 45.88.161.0/24=4b 45.88.162.0/24=4b 45.88.176.0/24=4b 45.88.177.0/24=21 45.88.182.0/24=4b 45.9.75.0/24=21 45.95.202.0/24=4b 46.23.96.0/24=21 48.102.213.0/24=43 48.102.48.0/24=05 82.148.240.0/24=73 82.148.242.0/24=4b 87.119.34.0/24=5b 91.217.77.0/24=25 45.150.236.0/23=40 87.119.17.0/24=40 87.119.18.0/23=40
```

All 32 queried/observed route scopes intersect 29 existing Tier 2 rows, annotated BATCH21, no tier or interval change. Prior Tier 1/3 untouched, full exact A−B interval coverage preserved; totals 8438 rows (1784/6654), Tier 1 54 (+86528/0 potential), Tier 2 4706, Tier 3 36, UNKNOWN 3642. Potential recall 98.445855%/74.913622%; actual production delta 0/0. No new R2 or exclusion. Remaining exact tenant/service purpose for localized shared infrastructure, in particular Huawei-Cloud-RU and NetCrafters, and missing historical snapshots or independent endpoint evidence for other candidates. No repeated full collection, no active measurements. Draft, no merge authorization.

## 5.17. Массовая переоценка B17–B21 (R0, 17.12.2026 UTC)

Вместо новых последовательных CIDR-запросов проведён одноразовый локальный join всех трёх приложенных архивов по фактическому prefix/origin, интервальным route-gap overlaps, NRO/delegation, exact WHOIS/RDAP, связанным geofeed, ASN overview/PeeringDB, Atlas metadata и B20 trace results; B21 и принятый Tier 1 сохраняются по опубликованному отчёту и TSV. Не production-компонент.

**Идентичность входов.** B19 SHA-256 `1b2dbc09aa1e94986e8b136e69c0339c9d085dd8e11ed9a22b1477dfa003a0f9`, B20 `0a634e623127bdb17fa8059fd80acc2b674c0afa77e26fa95ab11d78ebc3157c`. Загруженный B18 ZIP имеет другой архивный SHA-256 `de694148af129eb69df679394cde6a07706c955f8bd23a046dfa9b0c00e6525d`, но все восемь output hashes совпадают с вложенным B19 input_manifest; manifest отличается только started_utc/finished_utc. Не выдаём другой ZIP за идентичный архив. Проверено 8 + 4921 + 755 output hashes; неизменные raw RIB/NRO/VRP bytes не приложены. Пин A/B/P/H не менялся.

**Охват:** 2040 actual routes, 2055 prefix/origin pairs, 431 ASN, включая 1175 пар с региональным пакетом / 207 ASN, 204 distinct ASN holder labels (не число доказанно различных юридических лиц). 125 ASN с непустым PeeringDB profile; 913 exact registry records, 774 exact RU-only. 254 из выбранных пар (18 IPv6) имеют одновременно exact RU-only и полное региональное покрытие связанными geofeed по собственной интервальной выборке без нерегиональных claims. Широкий join даёт 353 full regional claim routes против более консервативных 351 в B19: два дополнительных результата не используются как evidence допуска. WHOIS/RDAP и geofeed могут происходить от одного оператора; не считаются независимыми измерениями.

Сводка B18/B19/B20 по **первому ограничению** каждой пары (не сумма gap addresses, возможны перекрывающиеся маршруты; не новая классификация TSV):

| Ограничение | Пар |
|---|---:|
| Exact MOAS, ambiguous path или наблюдаемый differing nested origin | 322 |
| Routing authorization/visibility (в т.ч. NotFound) | 368 |
| Actual route не целиком входит в старый residual | 214 |
| Exact eligible service/downstream scope не установлен | 699 |
| Exact registry assignment отсутствует | 116 |
| Региональный assignment/scope не подтверждён | 100 |
| Independent exact use/scope не подтверждён | 236 |
| Всего | 2055 |

Это приоритизация архивных evidence, не новые mandatory exclusion, не перечень окончательных индивидуальных решений и не требование traceroute для всех маршрутов. Принятый после B18 Tier 1, включая B20 K12, не пересматривается. Программно обработаны все 71895 B20 trace records; независимый фильтр exact requested target/time window, ответ с RTT, nonself даёт 12856 reached records, 67 routes и 102 distinct targets. Отличие от прежнего счётчика B20 обусловлено используемым фильтром; не новая верификация исторической географии. B21 raw snapshots не входят в ZIP, используются опубликованные результаты §5.16, а не синтезированные ответы.

**ASN-level triage, все 431** (группировка по holder и опубликованному PeeringDB type; там, где нет точного подтверждения, класс только lead): 2 regional ISP; 1 mixed transit/regional customers; 1 corporate security; 2 gaming; 16 shared hosting; 1 shared hosting/broker; 10 international cloud/CDN; 4 international transit; 3 LIR/downstream unclear; 8 unverified ISP; 18 unverified transit; 25 unverified content; 15 unverified enterprise; 5 network services unclear; 3 education; 1 government; 1 nonprofit; 1 route collector; 314 purpose unknown. 224 ASN вне региональной очереди не получили полноценного назначения из B19. Из 207 приоритетных/дополнительных ASN 91 остаётся purpose unknown. AI DATACENTER (AS205090/204997) и Melbikomas (AS50098/56630) группируются по общим holders, но customer scope отдельно. Group labels не доказывают ownership каждой дочерней сети.

**Высокоценные группы:**
- AS42065: единственный exact residual IPv6 `2a02:1e1::/32`, 79228162514264337593543950336 адресов, B18 RIS rrc00/rrc01 + RV6, exact daily VRP AS42065 maxLength 32, no observed MOAS/nested conflict, B19 exact ASSIGNED ETELECOM-IPv6 RU/geoloc. [Оператор](https://etelecom.ru/), [PeeringDB](https://www.peeringdb.com/asn/42065) подтверждают региональный ISP и рабочие IPv6 interconnects, но IX addresses вне данного /32, [HE](https://bgp.he.net/net/2a02:1e1::/32) и [DB-IP](https://db-ip.com/as42065-global-network-management-inc) не добавляют независимого доказательства применения именно этого IPv6 aggregate; это прежние источники. Не требуется поадресный traceroute; требуется точная связь /32 с региональной услугой, например операторский IPv6 scope или независимый scoped usage. Tier 2.
- AS41983 corporate security: сохраняется §5.9 и B21; exact KL-NET4 /23, зарубежный инфраструктурный scope и отсутствие подтверждения precise service usage. AS31500: 25 IPv4 и один IPv6 route в B19; глобальный транзит и regional customer assignments нельзя смешивать. K12 уже Tier 1; GNM-US assignment не promote. AS49813/56528: gaming group, 5 Valid и 8 NotFound selected IPv4 routes соответственно; [4game support endpoints](https://ru.4gamesupport.com/kb/articles/ip-3) недоступны в cloud, [историческое сообщение форума](https://4gameforum.com/threads/909007/) не устанавливает актуальный полный scope. Не допускаем зарубежные игровые регионы автоматически.
- AS2118: 14 exact RU selected /24, NotFound; [официальное описание Relcom HOST](https://relcom-host.ru/o-nas) и [портал](https://relcom.host/) уточняют shared hosting/telecommunications, а не однородный доступный regional ISP. Даже названный NOC LAN не снимает отдельную проверку authorization и exact scope. AS209641/IHOR: сохраняются все ранее доказанные assignments; 24 IPv4/2 IPv6 selected routes требуют scope по клиентам. AS3327/CITIC — международный transit с отдельными regional customer routes, не ASN-wide.
- AS141180/Huawei Cloud, AS203273/NetCrafters, AS219443/Ascella: точные региональные объекты и B21 historical endpoint matches не идентифицируют eligible tenant/service. AS205090/204997, AS50113, AS207957, AS48018, AS202831, AS218462 — shared infrastructure/lease/broker scope; не переводить whole-route по одной RU метке. AS51601/IPTP — международный transit, AS30788/61164 — downstream LIR allocations, AS6939 — два covering routes, без blanket IPv6 admission. AS48573 уже проверен, новые residual Tier 1 не обнаружены. AS43357/AS214669: несмотря на PeeringDB ISP label и региональный geofeed, [Owl](https://ipinfo.io/AS43357) и [Starlight](https://ipinfo.io/AS214669) имеют международную инфраструктуру; проверка customer/region обязательна, не новое исключение.

**Результат массовой переоценки:** 0 новых Tier 1 из доступных архивов; прежние 54 exact pairs, +86528 IPv4/0 IPv6 потенциального DIRECT, 98.445855%/74.913622% recall, все категории неизменны. Не превращать 254 combined claims в automatic admission. Большая часть остатка не требует повторных RIB/VRP/registration запросов. Внешние поисковые групповые проверки выше не дали новых scoped authoritative evidence; прямой support endpoint недоступен. Остаточные UNKNOWN не являются блокером сами по себе, но целевые high-value scope gaps пока не закрыты.

Вне репозитория подготовлены временная route-matrix и ASN triage и единый Windows collector (151 initial deduplicated GET, 188 scope labels, отобраны из 309 route pairs/52 ASN; 14 exact assignment, 37 alternative exact assignment, 21 ROV, 43 operator website/geofeed, 7 deferred Atlas metadata, 26 bounded existing trace results для 21 routes, 3 исторических grouped requests; динамический bounded metadata→existing result→historical probe join-input). Успешные архивные B19/B20 URL и известные B20/B21 day/probe pairs исключены, старые/низкоприоритетные trace leads отфильтрованы; кеш с hashes, per-host throttling, Retry-After, resume, raw response manifest. Archive SHA-256 `7c2a2d25ba0800d5614431d09400218a14adee45cb68e5699ad47a0ffe30748b`, Python compile/dry-run PASS. Windows/live API не запускались; это сбор evidence, не автоматическая финальная классификация. Не утверждаем полную независимую verification всех 431 ASN, полное сопоставление B21 raw metadata, или что автоматизированный план гарантированно решит все оставшиеся scope gaps.

TSV сохранён byte-for-byte, blob `b0cb82eb7414fabbf8026272bd372d892dd08d92`: 8438 rows, BigInt canonical lengths и pairwise disjointness проверены обе AF, counts 54/4706/36/3642 и все tier totals совпали. Exact A−B union, prior Tier 1 evidence и B/P/H disjointness наследуются от принятого неизменного TSV, не повторный DAT decode. Фактическая production delta 0/0. На момент §5.17 целевой сборщик не запущен; CI HEAD `8b9f997b90824a0b5a181eb40721c30e3c244f48` впоследствии завершился 4/4 success. Согласно ускоренному режиму выше, запуск сборщика опционален; новый HEAD требует штатной приёмки. Не повторять широкие сборы и не запускать новые ручные волны.

## 5.18. Практическая переоценка и второй пакет R2 (18.12.2026, R0)

**Текущая база:** main [`34cdf232ddb3200578b4b4ee355b8f47f149b894`](https://github.com/SpeedeMiner/Geoip-ru-server/commit/34cdf232ddb3200578b4b4ee355b8f47f149b894) после merge [#218](https://github.com/SpeedeMiner/Geoip-ru-server/pull/218); последний опубликованный snapshot [`geoip-v41-snapshot-50248033030.1`](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-50248033030.1), tag → source commit [`c101e1a49aee9fb6af45d555989ded5e44863e02`](https://github.com/SpeedeMiner/Geoip-ru-server/commit/c101e1a49aee9fb6af45d555989ded5e44863e02), [release manifest](https://github.com/SpeedeMiner/Geoip-ru-server/blob/c101e1a49aee9fb6af45d555989ded5e44863e02/geoip_RU_v41_release_manifest.json), [build/publish run 50248033030](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50248033030) success. DAT SHA-256 `26a8aee0fbf39bd6758e2bf2f387b0bee76a12c71b36d9d9a58a0b1e00b980c8`; published PRIVATE SRS SHA-256 `b9ea6381ea61e286298aea76c10cb85a252ff0d20c49d6de3527be1353c107c4`. В #214 доказано интервальное равенство нового RU старому B плюс ровно 33 утверждённые пары (+70144/−0 IPv4, +0/−0 IPv6), PRIVATE неизменён; это позволяет использовать доказанную дельту без повторного декодирования DAT. Проверен актуальный реестр (213 записей): все 33 пары #214 присутствуют. H blob `3909e220cefc728c83f04d8febb6fb3964231194` и checksum прежние; проверены пересечения всех 30 оставшихся кандидатов с текущим H, 16 IPv4 regional admission exclusions и всеми 213 reviewed operator records: 0. P и интервальная принадлежность к старому A−B наследуются от доказанной неизменной PRIVATE и прежней разметки. Не строгий новый locked-input A/B: используется идентичность DAT digest из manifest и принятого candidate, не новое хеширование бинарника. Новые фиды не загружались. После этого main продвинулся через #218 до `34cdf232...`; #218 не добавлял CIDR и не менял production registry. Он удалил старые reviewed-operator IPv4 `/23` и IPv6 `/64` caps и 33 точечных wide-prefix exceptions; canonicality, service-route, country/origin, duplicate/overlap и остальные validator checks неизменны. Все десять production/policy input blobs byte-identical, существующие 213 registry rows прошли старый predicate. Поэтому старые семь wide-prefix exceptions из proposed package больше не нужны.

**Новые Tier 1 — AS197287 DonSatTV, +2304 IPv4 / 0 IPv6.** Ранее §5.4 оставлял два residual intervals Tier 2 из-за ROV NotFound, UA RIR и недостаточного подтверждения регионального маршрута. Переиспользованы RIS 17.12 08:00 UTC (323/323 для /24 и /21), RouteViews exact aggregate и каждый из восьми /24 (195 entries), B17 dual-project same-pair union без отмеченного differing origin, exact WHOIS DSTV-NET RU для обоих assignment scopes, RIR UA. [Официальный сайт](https://donsat.tv/) подтверждает именно ООО ЦСКТВ «ДОНСАТТВ ПЛЮС», услуги Интернет/ТВ и офис в Донецке (ул. Петровского, 109), телефон Phoenix. [HE ASN](https://bgp.he.net/AS197287) связывает тот же holder ORG-DSTV1-RIPE с точными двумя блоками и восемью more-specific, [IP2Location ASN](https://www.ip2location.com/as197287) показывает AS44539 Redi LLC как единственный upstream и отсутствие downstreams; [ipctl](https://ipctl.io/as/197287) также показывает один наблюдаемый upstream. [HE 78.31.176.0/24](https://bgp.he.net/net/78.31.176.0/24), [178.213.107.0/24](https://bgp.he.net/net/178.213.107.0/24), [178.213.109.119](https://bgp.he.net/ip/178.213.109.119) и ранее проверенный /24 .110 содержат операторские PTR; [IPinfo ASN](https://ipinfo.io/AS197287) показывает пример 17.15 ms из Москвы к .110.193 (дата измерения не установлена). Не экстраполируем один IP: основание для всех девяти /24 — два точных assignment scopes к одному локальному ISP, однозначные actual routes, профиль оператора, региональный upstream и отсутствие наблюдаемого конфликта. Это routing-policy review, не утверждение о суверенитете или RIR стране; применён существующий прецедент [regional Tier 1 #211/#212](https://github.com/SpeedeMiner/Geoip-ru-server/blob/59dc7820ee10f58c276d788799b86554505656d8/docs/audit/2026-12-10/implementation/regional-origin-donbas-zaporizhzhia-kherson-report.md), где AS44539 и ROV NotFound при достоверном assignment/operator evidence уже использованы (VNET AS34786). NotFound сохраняется, не приравнивается к Valid. Нет собственного нового измерения и нет гарантии reachability всех адресов. Использованы именно девять наблюдаемых /24, не синтетическое деление для обхода ROA/validator; широкое /21 не требуется. Класс: exact reviewed operator prefixes (Authoritative Core), отдельный R2 с проверкой guards и actual delta. Не добавлять весь ASN через company/selected origin.

### Готовая очередь второго R2 — только net-new относительно release выше

33 прежних Tier 1 уже FULL в production (#214: AS42065 30 / 66560; AS48573 3 / 3584); повторно не добавлять. Остальные 21 ранее доказанные пары из §4.3–4.5 (+16384) и девять exact /24 AS197287 (+2304) первоначально составили 30 NET_NEW строк. После практической проверки lease evidence **28 exact pairs (+16640 IPv4)** включены в отдельный R2 #219; две lease-зависимые AS209641 /22 исключены и переведены в Tier 2. В TSV B23=PRODUCTION_FULL/NET_NEW и последующие B23 review tags привязаны к конкретному release, не меняют историческое A−B и не означают вечное состояние покрытия. Все 28 строк — exact reviewed operator prefixes. #218 снял прежние `/23`/`/64` length caps, поэтому bespoke exceptions не требуются; никаких generic policy relaxations в #219 нет. R2 должен сохранить country/origin/точные scope, проверить actual interval delta, masks/PRIVATE, protected coverage, gates и parity. Это подготовленная review-очередь, не разрешение на merge.

| CIDR | Origin | IPv4 | Evidence |
|---|---|---:|---|
| 2.153.248.0/24 | AS31500 | 256 | §4.3–4.5 (previous Tier 1) |
| 5.63.128.0/21 | AS49813 | 2048 | §4.3–4.5 (previous Tier 1) |
| 45.8.211.0/24 | AS209641 | 256 | §4.3–4.5 (previous Tier 1) |
| 45.133.247.0/24 | AS209641 | 256 | §4.3–4.5 (previous Tier 1) |
| 46.243.7.0/24 | AS209641 | 256 | §4.3–4.5 (previous Tier 1) |
| 62.128.100.0/23 | AS3327 | 512 | §4.3–4.5 (previous Tier 1) |
| 78.31.176.0/24 | AS197287 | 256 | §5.18 DON_SAT_B23 |
| 91.217.80.0/24 | AS209641 | 256 | §4.3–4.5 (previous Tier 1) |
| 94.142.138.0/24 | AS209641 | 256 | §4.3–4.5 (previous Tier 1) |
| 94.143.40.0/21 | AS48573 | 2048 | §4.3–4.5 (previous Tier 1) |
| 94.232.248.0/24 | AS209641 | 256 | §4.3–4.5 (previous Tier 1) |
| 95.81.76.0/24 | AS209641 | 256 | §4.3–4.5 (previous Tier 1) |
| 95.81.115.0/24 | AS209641 | 256 | §4.3–4.5 (previous Tier 1) |
| 95.215.136.0/23 | AS48573 | 512 | §4.3–4.5 (previous Tier 1) |
| 109.239.128.0/24 | AS31500 | 256 | §4.3–4.5 (previous Tier 1) |
| 178.213.104.0/24 | AS197287 | 256 | §5.18 DON_SAT_B23 |
| 178.213.105.0/24 | AS197287 | 256 | §5.18 DON_SAT_B23 |
| 178.213.106.0/24 | AS197287 | 256 | §5.18 DON_SAT_B23 |
| 178.213.107.0/24 | AS197287 | 256 | §5.18 DON_SAT_B23 |
| 178.213.108.0/24 | AS197287 | 256 | §5.18 DON_SAT_B23 |
| 178.213.109.0/24 | AS197287 | 256 | §5.18 DON_SAT_B23 |
| 178.213.110.0/24 | AS197287 | 256 | §5.18 DON_SAT_B23 |
| 178.213.111.0/24 | AS197287 | 256 | §5.18 DON_SAT_B23 |
| 194.67.196.0/22 | AS209641 | 1024 | §4.3–4.5 (previous Tier 1) |
| 194.67.202.0/24 | AS209641 | 256 | §4.3–4.5 (previous Tier 1) |
| 194.67.203.0/24 | AS209641 | 256 | §4.3–4.5 (previous Tier 1) |
| 194.67.204.0/22 | AS209641 | 1024 | §4.3–4.5 (previous Tier 1) |
| 194.67.208.0/20 | AS209641 | 4096 | §4.3–4.5 (previous Tier 1) |
| **Total** | **28 exact pairs** | **16640** | IPv6 0 |

Potential new DIRECT against the current published release: +16640 IPv4 / 0 IPv6; actual R0 production delta remains 0/0. After deferring the two leased /22s, researched Tier 1 is 61 exact pairs / +86784 IPv4 / 0 IPv6 vs original B. Original-v2fly potential recall after these 61: 98.446406% / 74.913622%. The 33 already admitted pairs are production FULL, not a new R2 proposal.

**Фактическая проверка candidate R2 #219 (exact HEAD `08bee620…`, Full Build run [50249165587](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50249165587)):** [DIRECT delta artifact](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50249165587/artifacts/17204049785) compares candidate DAT `743fd0eba45c89d10ca087121c61b562e35a18709f437aea00d9ba2778cdbdb2` against latest published DAT `26a8aee0fbf39bd6758e2bf2f387b0bee76a12c71b36d9d9a58a0b1e00b980c8` (release commit `c101e1a49aee9fb6af45d555989ded5e44863e02`) and reports IPv4 `+16640 / −0`, IPv6 `+0 / −0`. The reported 20 normalized CIDRs are exactly the interval union of all 28 submitted prefix/origin pairs (no additional addresses); there is no adjacent unintended expansion. Registry validation: 28 new exact pairs, zero duplicates, zero internal CIDR overlaps, zero overlaps with any of the 213 pre-existing reviewed-operator rows; all 33 exact rows added by #214 are already present in that base registry and none is re-added. Candidate and release `geoip_PRIVATE.srs` are byte-identical (228 bytes; SHA-256 `b9ea6381ea61e286298aea76c10cb85a252ff0d20c49d6de3527be1353c107c4`).

The candidate's active 11-input Source Health gate reported `integrity_status=PASS`, `routing_critical_status=PASS`, no degraded required sources; source metrics show the only DIRECT contributor increase is `reviewed-operator-prefixes` (+16640). Mandatory HARD, `GLOBAL_INFRASTRUCTURE_GUARD_GATE`, protected CORE_CORPORATE/LOCAL_CLOUD coverage and full offline replay passed (`all_passed=true`, PRIVATE/HARD/mandatory disjointness true). The Full Build's `publish` and `dispatch-cas` jobs were intentionally skipped. Scope limitation: advisory source health was `UNAVAILABLE`; optional/legacy advisory feeds were not all part of this PR-event input profile, so this is not claimed as a universal locked-input BASE/HEAD comparison. Active required routing-critical inputs and retained source evidence were verified; advisory feed drift is not attributed to the 28-row registry effect.

### Deferred lease candidates — not in R2 #219

| CIDR | Origin | IPv4 | Disposition |
|---|---|---:|---|
| 72.56.144.0/22 | AS209641 | 1024 | Tier 2 / REVIEW_REQUIRED; Lease-2026 RU sub-allocation from US LIR WS Telecom; expiry/renewal not established |
| 72.56.152.0/22 | AS209641 | 1024 | Tier 2 / REVIEW_REQUIRED; same missing current lease evidence |
| **Total** | **2 exact pairs** | **2048** | **No admission until current lease/assignment is confirmed** |

The BGP route, ROV Valid and IPinfo samples do not prove that the leased RU customer assignment remains active today. One targeted confirmation of current lease term/renewal and exact assignment is sufficient; no global RIB or new measurement run is justified.

### Remaining targeted decisions, no further broad collection

- AS42065 `2a02:1e1::/32`: exact ETELECOM-IPv6 assignment + Valid BGP and already proven regional ISP, [official home](https://etelecom.ru/) and [business](https://b2b.etelecom.ru/) scope confirmed. Under accelerated methodology this is a strong next IPv6 lead; however [official subscriber setup](https://spb.etelecom.ru/equipment) specifies IPv4 DHCP and gives no scoped IPv6 service statement. PR #218 removed the former reviewed-operator IPv6 `/64` length floor, so `/32` is not excluded by prefix length. It remains Tier 2 because exact assignment is known but current whole-prefix RU/KZ service/local-use confirmation is not established; the official subscriber setup specifies IPv4 DHCP and gives no scoped IPv6 service statement. Do not synthesize `/64`s; consider the exact `/32` in a separate R2 only after scoped operational confirmation and current route/MOAS review. Potential original gap 79228162514264337593543950336 IPv6, not counted as confirmed. AS31500 `2a03:5f80::/46` remains Tier 2: mixed transit, archive evidence and [PeeringDB](https://www.peeringdb.com/asn/42065) regional IX addresses are outside that /46, whole-prefix transit/customer-use scope remains unproven.
- AS2118 Relcom shared hosting (NotFound is not automatic disqualification but exact tenant/service remains material), AS31500 transit, AS209641 IHOR customer/lease residual outside the 28 exact rows, AS41983 Kaspersky exact corporate service scope, AS141180 Huawei Cloud regional node, AS203273 NetCrafters all retain previous decisions. No class expansion from company label/one endpoint. AS31500 `2.153.249.0/24` known Invalid length unchanged.
- Group screening of strong B17/B19 claim leads: [AS50867 HOSTKEY](https://bgp.he.net/AS50867), [AS58065 Orion/PacketExchange](https://bgp.he.net/AS58065), [AS199524 Gcore](https://robtex.com/en/as-numbers/AS199524), [AS57578 Misaka](https://www.peeringdb.com/asn/57578), [AS198308 TipTopNet](https://asnbase.com/AS198308), [AS206134 Nekobyte](https://bgp.he.net/AS206134), [AS210550](https://bgp.tools/as/210550), [AS56440 adidas](https://bgp.he.net/AS56440), [AS203020 HostRoyale](https://bgp.he.net/AS203020), [AS57169 EDIS](https://bgp.he.net/AS57169), [AS43317 Veesp](https://bgp.he.net/AS43317) do not establish homogeneous regional-access ISP scope. Leave existing Tier 2 rather than promote on RU assignment flags; no foreign or hard-exclusion conclusions. B19 flags OR across actual routes, do not prove exact scope for carved rows. Targeted public sources read, no new RIB/RPKI/Atlas bulk collection. No further high-confidence scope from this pass; do not block R0 on unresolved UNKNOWN.

**Accounting after lease deferral:** 8445 rows (1791 IPv4 / 6654 IPv6), **61 Tier 1 / 4706 Tier 2 / 36 Tier 3 / 3642 UNKNOWN**. Tier 1 = +86784 IPv4 / 0 IPv6; Tier 2 IPv4 = 533968. The two lease rows alone move Tier 1 → Tier 2; B23's DonSatTV conversion and all other evidence are preserved. BigInt normalized interval union, address lengths and disjointness are unchanged; 28 R2 rows stay pairwise non-overlapping and had 0 overlap with H, 16 regional exclusions and the 213-row reviewed registry snapshot. Current production registry after #218 remains the same 213 rows; #219 adds the 28 reviewed entries only in a separate Ready-for-review R2 (not merged). Actual R0 production delta 0/0. For the previous exact R0 report HEAD `a848497d30f84ae49788bd1eec38e89675d75dc7`, all four observed required pull_request workflows completed SUCCESS: [Full Build 50249597397](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50249597397), [lint 50249597418](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50249597418), [CAS 50249597454](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50249597454), [CDN ASN 50249597482](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/50249597482). This report correction creates a new exact HEAD; it requires its own one-time CI snapshot and does not inherit these PASS results. No new bulk collection or production changes.

## 6. Evidence keys и воспроизводимость

В TSV `RIS:<prefix>` = https://stat.ripe.net/data/routing-status/data.json?resource=<prefix> ; `RV:<prefix>` = https://api.routeviews.org/prefix/<prefix> ; `RIR:<prefix>` = https://stat.ripe.net/data/rir-stats-country/data.json?resource=<prefix> ; `ROV:<prefix>` = https://stat.ripe.net/data/rpki-validation/data.json?resource=<origin_asn>&prefix=<prefix> ; `ASN:<n>` = https://stat.ripe.net/data/as-overview/data.json?resource=AS<n> ; `ANN:<n>` = https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS<n>&starttime=2026-12-17T08:00:00&endtime=2026-12-17T08:00:00 . Для exact primary route и parent evidence значения scope в TSV указаны явно. Для 95.161.95/96/100/102/104/125/127 exact origin подтверждён ANN:42065 и RIS parent (95.161.94.0/23 или 95.161.96.0/19), RV exact; запись RIS:<prefix> для этих строк — ссылка для повторной проверки exact, а не утверждение о выполненном отдельном exact RIS запросе. WHOIS: https://stat.ripe.net/data/whois/data.json?resource=<prefix>. RIR result_time 2026-12-15; query date 2026-12-17. GNM/GNM6/IHOR/MIX/AWS/ZEN — §4–5. BGP90 [global union](https://github.com/SpeedeMiner/Geoip-ru-server/blob/484c3fddbf5b18816e450baa2314fa2287934494/geoip_RU_global_bgp_prefixes.txt), S [selected origins](https://github.com/SpeedeMiner/Geoip-ru-server/blob/484c3fddbf5b18816e450baa2314fa2287934494/geoip_RU_BY_KZ_asn_bgp_prefixes.txt), Q [RIR](https://github.com/SpeedeMiner/Geoip-ru-server/blob/484c3fddbf5b18816e450baa2314fa2287934494/geoip_RU_BY_KZ_rir_registered_prefixes.tsv), P = DAT PRIVATE, H = effective mask, R [reviewed direct IP](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/.github/data/v41-reviewed-rkn-ip-records.tsv), T [Telegram](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/.github/data/v41-telegram-official-cidrs.txt), G [IPv4](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/.github/data/v41-regional-admission-exclusions.tsv)/[IPv6](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/.github/data/v41-reviewed-ipv6-admission-exclusions.tsv). ROV/ASN evidence follows actual route, not a claim that an arbitrary carved subprefix has its own ROA.

Расчёт выполнен в JS isolate GitHub MCP без загрузки таблиц в контекст и без локального git/Go. Использована protobuf wire schema из [internal/emit/dat.go](https://github.com/SpeedeMiner/Geoip-ru-server/blob/4ae43a383c19b4c4b34511c24977d87fbb47d157/internal/emit/dat.go): GeoIPList.entry=1, GeoIP.country_code=1, cidr=2, inverse_match=3, CIDR.ip=1, prefix=2. Для 253-category original DAT прочитаны entry fields и декодирована именно RU (не строгий two-category production validator). Проверены duplicate/inverse selected categories, длина IP 4/16, canonical prefixes. Source DAT SHA verified before parsing. Для воспроизведения достаточно закреплённых DAT/H и TSV. Ниже независимый минимальный алгоритм (не новый production tool; Python 3, standard library). Он проверяет checksum, точные метрики и полноту/непересечение TSV и Tier 1. В текущей сессии выполнен эквивалентный JS расчёт, а не этот Python snippet.

```python
import csv, hashlib, ipaddress as ip
from pathlib import Path
def varint(b, i):
    x = shift = 0
    while True:
        y = b[i]; i += 1
        x |= (y & 127) << shift
        if y < 128: return x, i
        shift += 7
def fields(b):
    i = 0
    while i < len(b):
        k, i = varint(b, i)
        if k & 7 == 2:
            n, i = varint(b, i)
            assert i+n <= len(b)
            yield k >> 3, b[i:i+n]
            i += n
        elif k & 7 == 0:
            x, i = varint(b, i)
            yield k >> 3, x
        else: raise ValueError(k)
def dat(path, want, digest):
    b = Path(path).read_bytes()
    assert hashlib.sha256(b).hexdigest() == digest
    out = {k: [] for k in want}
    seen = set()
    for k, e in fields(b):
        assert k == 1
        code = next(v.decode() for f,v in fields(e) if f == 1)
        if code not in want: continue
        assert code not in seen and not any(v for f,v in fields(e) if f == 3)
        seen.add(code)
        for f, c in fields(e):
            if f != 2: continue
            d = dict(fields(c))
            addr = ip.ip_address(d[1])
            out[code].append(ip.ip_network((addr, d.get(2,0)), strict=True))
    assert seen == set(want)
    return out
def union(x):
    o = []
    for a,b in sorted(x):
        if o and a <= o[-1][1]: o[-1][1] = max(o[-1][1],b)
        else: o.append([a,b])
    return o
def space(nets, f):
    return union((int(n.network_address), int(n.broadcast_address)+1)
                 for n in nets if n.version == f)
def minus(a,b):
    o=[]; j=0
    for x,y in a:
        while j<len(b) and b[j][1]<=x: j+=1
        k=j
        while k<len(b) and b[k][0]<y:
            s,t=b[k]
            if s>x: o.append([x,min(s,y)])
            x=max(x,t)
            if x>=y: break
            k+=1
        if x<y: o.append([x,y])
    return o
def both(a,b): return minus(a,minus(a,b))
def count(a): return sum(y-x for x,y in a)
A=dat("geoip.dat",["RU"],"abfb82e23d03573848fd58c2504813a95ad409abec6e2b234f287a69bae54579")["RU"]
bp=dat("geoip_RU.dat",["RU","PRIVATE"],"e812734a827ef0e5ffe9e758293b9aea665bfd91019e36461c5e7174ee50fe56")
h=Path("geoip_RU_v41_blocked_ip_exclusions.txt").read_bytes()
assert hashlib.sha256(h).hexdigest()=="3745eb9bce5c729fee472f45950f2e9b2f88fb82ded477228cf7310dc73ece08"
H=[ip.ip_network(x) for x in h.decode().splitlines() if x.strip() and not x.startswith("#")]
with open("v2fly-ru-coverage-gap.tsv",encoding="utf-8") as fh:
    rows=list(csv.DictReader(fh,delimiter="\t"))
for f in (4,6):
    a,b,p,h=(space(n,f) for n in (A,bp["RU"],bp["PRIVATE"],H))
    gap=minus(a,b); common=both(a,b); extra=minus(b,a)
    rr=[(r,ip.ip_network(r["prefix"])) for r in rows if int(r["family"])==f]
    assert all(n.version==f and int(r["addresses"])==n.num_addresses for r,n in rr)
    u=space([n for r,n in rr],f)
    assert not minus(gap,u) and not minus(u,gap)
    assert sum(n.num_addresses for r,n in rr)==count(u)
    t=space([n for r,n in rr if r["tier"]=="1"],f)
    assert not both(t,b) and not both(t,p) and not both(t,h)
    assert not both(b,p) and not both(b,h)
    print(f, {k:count(z) for k,z in dict(A=a,B=b,common=common,
          gap=gap,extra=extra,union=union(a+b),private=both(gap,p),
          hard=both(gap,h),tier1=t).items()})
```

## 7. Приёмка и ограничения

- PASS: snapshot binding/actual full DAT SHA, exact A/B/P/H interval accounting, complete disjoint TSV partition including UNKNOWN, Tier 1 exact origin/RPKI, local geofeed, operator/assignment and independent prefix measurements as detailed in §4.1–4.3, no P/H overlaps, R0 scope. H checksum sidecar and blob pinned; exact bytes independently verifiable with snippet. No production changes; no new workflow/gate/runner dependency, no repeat production build. Published #212 gates PASS, not substituted for this PR's CI.
- Live research is **partial**: 149347 IPv4 / 165314046284293274340777042903040 IPv6 remain UNKNOWN; additional Tier 2 requires live prefix-level review. No assertion that unknown addresses are foreign, stale or unusable. No complete global RIB or downstream RIR assignment join (sampled RIB/VRP/NRO join in §5.12–5.13; regional archive triage in §5.14; actual traceroute and targeted historical corroboration in §5.15–5.16, residual locality and tenant purpose still pending), no independent per-prefix field verification for every residual interval, no active RF reachability; RouteViews peer timestamps and RIS collector filters differ. Official power-servers geofeed inaccessible. Data sources and timestamps can drift; this is not locked-input A/B across different dates. Prior #211/#212 accepted evidence reused.
- R0 scope remains research-only. Residual Tier 2/UNKNOWN and the two deferred lease pairs are not blockers. Separate R2 #219 is Draft and pending exact-HEAD CI/artifact acceptance; no merge or publication authorization is implied. Never auto-admit v2fly.

