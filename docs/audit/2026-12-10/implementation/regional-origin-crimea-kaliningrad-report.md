# Итоговый отчёт R0: проверка regional origins Крыма и Калининграда

Статус: **Завершено (R0 advisory / read-only)**. Никаких изменений production, admission-реестров, HOLD, source health или клиентского контракта v41 в этом PR нет. План и исходные гипотезы: [regional-origin-crimea-kaliningrad.md](regional-origin-crimea-kaliningrad.md). Территориальная метка описывает сетевое присутствие, не государственную принадлежность.

## 1. Зафиксированный baseline и источники наблюдений

- **PR / ветка:** `#208` (`chore/v42-regional-origin-crimea-kaliningrad-review`), план HEAD `9657eb1311fdc01e23a61447658cc36c6e0b755c`.
- **Актуальный `main`:** `ca264d5c053e0f0eae85c352c7ec29b954ad8062`.
- **Закреплённый релизный снимок (`origin/release`):** коммит `904db23435ac12d5033bde463babdd5ca4a16427` (`source_commit`: `ca264d5c053e0f0eae85c352c7ec29b954ad8062`, workflow run [49875319340](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49875319340), snapshot tag `geoip-v41-snapshot-49875319340.1`, RIPE NCC delegated snapshot `2026-12-15`, generated `2026-12-16T18:45:49Z`).
- **Контрольные артефакты релиза (проверены битово против `geoip_RU_quality_report.txt`):**
  - `geoip_RU.dat`: SHA-256 `67c8ecc887407b287d81b2896a9b7944f49821c70c2f08f52081cc6218b11d31` (179 575 B); `RU` = 14 574 CIDR (12 012 IPv4 = 51 997 372 адресов; 2 562 IPv6 = 922 877 826 698 431 224 956 769 441 677 312 адресов); `PRIVATE` = 151 CIDR (21 IPv4 = 592 708 862 адресов; 130 IPv6 = 4 325 545 831 231 176 725 068 219 651 071 148 031 адресов).
  - `geoip_PRIVATE.srs`: SHA-256 `b9ea6381ea61e286298aea76c10cb85a252ff0d20c49d6de3527be1353c107c4`.
  - `geoip_RU_v41_blocked_ip_exclusions.txt`: 420 эффективных mandatory hard exclusions.
- **Окно живых реестровых и BGP-наблюдений:** `2026-12-16T19:13Z–19:21Z` UTC.
- **Использованные первичные и независимые семейства источников:**
  - RIPE Database REST API (`rest.db.ripe.net/ripe/aut-num`, `organisation`, `as-set`) — регистрационные объекты и IRR.
  - RIPEstat Data API (`as-overview`, `rir`, `rir-stats-country`, `announced-prefixes`, `bgp-state`, `whois`, `rpki-validation`, `routing-history`) — живые маршруты RIPE RIS, делегированные RIR-страны, RPKI ROV.
  - RouteViews API (`api.routeviews.org/guest/prefix/<cidr>`) — независимое семейство BGP-коллекторов (9 коллекторов, 176–196 пиров) и RPKI ROA с `maxLength`.
  - Исторический первоисточник: R. Fontugne, K. Ermoshina, E. Aben, *«The Internet in Crimea: a Case Study on Routing Interregnum»*, IFIP 2020 (`romain_gi2020.pdf`, 6 стр., период BGP янв. 2012 – дек. 2018, 111 активных ASN за 2012–2019). **Ограничение:** полный список 111 ASN в тексте PDF не опубликован (доступен только инструмент `country-as-hegemony` без перечня крымских ASN); список не угадывался.
  - Discovery-каталоги (не основание admission): `AS-CRIMEA-IX`, `AS-CRIMEA-IX-LOCAL`, `AS28761:AS-CUSTOMERS`, `AS-BALTNET`, `AS-ETYPE`, `AS-TISDIALOG`, `wbdt.ru/asn/kaliningradskaya-oblast`. PeeringDB API вернул HTTP 429 (ограничение зафиксировано; использованы RIPE DB AS-SET и открытые данные).
- **Сверка с текущими диагностиками и admission (`main`):** в `docs/audit/2026-12-10/` дублирующих проверок Крыма/Калининграда нет. Из целевых ASN в `.github/data/geoip_RU_company_asns.tsv` присутствуют только федеральные `AS12389` (Rostelecom) и `AS20485` (TransTeleCom); в `v41-reviewed-operator-prefixes.tsv`, `v41-static-overrides.tsv`, `v41-regional-admission-exclusions.tsv`, `v41-reviewed-ipv6-admission-exclusions.tsv` и `v42-verified-service-overlay.tsv` крымские/калининградские локальные записи отсутствуют. Связанные F-ID (F-008, F-009, F-025, F-026, F-028) учтены как контекст, без дублирования принятых работ.

## 2. Главный вывод (Executive Summary)

1. **Калининград — доказанных региональных пробелов DIRECT нет (0 непокрытых адресов IPv4/IPv6).**
   - Все 13 исходных локальных/региональных ASN (включая `AS31214`, `AS8774`, `AS48247`, `AS21480`, `AS39045` с 5 целевыми префиксами, `AS35239`, `AS196742`, `AS196786`, `AS41975`, `AS49315`, `AS212750`, `AS42151`) и все 7 локальных калининградских ASN из discovery (`AS9124`, `AS21166`, `AS39269`, `AS42247`, `AS43385`, `AS59494`, `AS62402`) зарегистрированы в `RU` и имеют **100% FULL** покрытие в `geoip_RU.dat` (IPv4 и IPv6).
   - `AS202659` — **подтверждённый false match** (`DomainTank Informatikai Kft`, `HU`, не анонсируется, не имеет отношения к КТИС).
   - `AS31214` / `AS28917` (Fiord) / `5.11.64.0/20` / community `28917:2500` **подтверждены в живом BGP** (и `AS9002` RETN), однако все префиксы `AS31214` уже `FULL` в `RU`; иностранный транзит не является основанием для исключения валидного RU origin. Польский транзит (`AS12741`, `AS29535`, `AS12912`) в живых RIS `AS_PATH` для локальных калининградских origin **не наблюдается (0 пиров)**.
2. **Крым — выявлен реальный, измеримый пробел DIRECT (false-PROXY) из-за несовпадения RIR delegated country и фактического регионального origin.**
   - Все 18 активных RU-мигрировавших крымских ASN (`AS42238`, `AS6789`, `AS35816`, `AS42239`, `AS28761`, `AS47939`, `AS57093`, `AS44341`, `AS201776`, `AS48084`, `AS44387`, `AS47349`, `AS45004`, `AS48086`, `AS51214`, `AS57899`, `AS58000`, `AS198669`) уже имеют **100% FULL** покрытие в `geoip_RU.dat` (IPv4 и IPv6).
   - Однако **9 активных крымских origin ASN** с RIR-делегированием `UA` (7 ASN) или `GE` (2 ASN) — **6 из исходного списка/IRR и 3 вновь обнаруженных через `AS28761:AS-CUSTOMERS` / вложенные крымские AS-SET** — имеют **0% (`NONE`) покрытия** в `geoip_RU.dat` для **15 уникальных агрегатов IPv4 (14 080 адресов IPv4; 0 IPv6)**, при **0 пересечений с `PRIVATE`** и **0 пересечений с mandatory hard exclusions**.
   - Причина пробела: `geoip_RU.dat` использует RIR delegated country (`UA`/`GE`), тогда как живой BGP этих 15 префиксов (подтверждён независимо в RIPE RIS и RouteViews, 329–379 пиров RIS / 176–196 пиров RouteViews, 0 MOAS) маршрутизируется исключительно через крымские/российские магистрали (`AS28761`, `AS201776`, `AS48084`, `AS6789` → `AS12389`, `AS3216`, `AS20485`, `AS31133`), а 14 из 15 `inetnum` в RIPE DB имеют `country: RU`.
   - Для отдельного минимального **R2 PR** обоснован **Tier 1** (7 UA-зарегистрированных крымских ISP с явным крымским адресом организации: **10 уникальных IPv4 CIDR / 10 496 адресов**); **Tier 2** (`AS41161` и `AS197335`, `ORG-AZ49-RIPE`, Тбилиси `GE`, `netname: GE-KCT`, **5 CIDR / 3 584 адресов**) выделен отдельно и требует дополнительной операторской/сервисной верификации перед допуском.

## 3. Верификация конкретных гипотез плана

| Гипотеза / утверждение | Статус | Подтверждённые факты (UTC `2026-12-16T19:13Z–19:21Z`) |
| --- | --- | --- |
| `AS198293` (Gigabyte, UA, Симферополь или Бахчисарай; `81.162.64.0/20`) | **CONFIRMED (Бахчисарай)** | `ORG-SFT2-RIPE` (`UA`), адрес `26 A, Frunze str., 298404` (индекс Бахчисарая). Единственный префикс `81.162.64.0/20`, `del=UA`, `inetnum=RU`, RPKI `valid` (`maxLength=20`), 367 пиров RIS / 196 RouteViews, транзит `AS201776/AS28761/AS6789 → AS12389`. В `geoip_RU.dat`: `NONE` (0/4096). |
| `AS48004` (KCT, UA; 4 префикса, противоречивые числа, MOAS, GE assignment) | **CONFIRMED (уточнено)** | `ORG-KT18-RIPE` (`UA`, Симферополь). В живом BGP **4 собственных префикса** (`91.205.216.0/22`, `193.107.112.0/22`, `195.18.16.0/22`, `91.205.157.0/24`), без MOAS; `91.205.157.0/24` действительно `del=GE` (`GE-KCT-20200228`, `inetnum=RU`). Причина противоречивых чисел и MOAS: 5-й префикс `91.210.120.0/22` в RIPE RIS наблюдается только от **`AS45004`** (`KCT OOO`, `RU`, 338 пиров, RPKI `valid`, `maxLength=22`), а в RouteViews зафиксирован **MOAS** (`AS45004` RPKI `valid` на 178 пирах / 9 коллекторах + `AS48004` RPKI `invalid` на 10 пирах / 1 коллекторе `route-views.sg`); префикс уже `FULL` в `geoip_RU.dat`. Остальные 4 префикса — `NONE` (0/3328). |
| `AS56587` (Citadel Crimea, UA; `192.162.160.0/22`, `46.151.150.0/23`) | **CONFIRMED (разное покрытие)** | `ORG-CITA5-RIPE` (`UA`, Ялта). Оба префикса активны (333 пира RIS / 183 RouteViews, транзит `AS28761 → AS12389/AS31133`). `46.151.150.0/23` (`RU-SERGIENKO`, RPKI `valid`) уже **`FULL`** в `geoip_RU.dat` (через RIR `RU`); `192.162.160.0/22` (`del=UA`, `inetnum=RU`, RPKI `NotFound`) — **`NONE`** (0/1024). |
| `AS12408` (Bi-Kent, UA; `194.15.147.0/24`) | **CONFIRMED** | `ORG-LB26-RIPE` (`UA`, Керчь). Точный префикс `194.15.147.0/24` активен (329 пиров RIS / 176 RouteViews, `del=UA`, `inetnum=RU`, транзит `AS28761 → AS12389`), в `geoip_RU.dat`: `NONE` (0/256). |
| `AS33978` (Yapic.Net, UA; спорная активность) | **CONFIRMED INACTIVE** | `ORG-YI3-RIPE` (`UA`, Симферополь). `announced=False`, 0 префиксов IPv4/IPv6 в RIPE RIS. (Отсутствие анонсов в RIS не означает физическое исчезновение локальной сети, но глобальных BGP-префиксов для DIRECT нет.) |
| `AS42238` (Bospor-Telecom, Керчь; конфликт UA/RU) | **REFUTED (конфликта нет)** | `ORG-BL276-RIPE` (`RU`, Керчь). Уже в `geoip_RU_registered_asns.txt`; все 13 IPv4-префиксов (включая `81.162.60.0/24`, RPKI `valid`, транзит `AS201776 → AS12389`) имеют **`100% FULL`** покрытие в `geoip_RU.dat`. |
| `AS42896` (ACS/ACE; возможная регистрация GE, живые origin) | **REFUTED (дерегистрирован)** | Объект `aut-num` отсутствует в RIPE DB (`404`), `holder` пуст, `announced=False`. По RIPEstat `routing-history` последний раз наблюдался в BGP `2019-10-22T23:59:59Z`. |
| Переход на RU: `AS6789`, `AS35816`, `AS42239`, `AS28761`, `AS47939`, `AS57093`, `AS44341`, `AS43222`; опорные `AS201776`, `AS48084` | **CONFIRMED** | Все 10 ASN зарегистрированы в `RU` и входят в `geoip_RU_registered_asns.txt`. `AS43222` (CRIMEA-IX-AS) не анонсирует префиксы; все остальные 9 активны и имеют **`100% FULL`** покрытие IPv4/IPv6 в `geoip_RU.dat`. |
| Исторический UA/межд. транзит и переход 2014–2017 (`romain_gi2020.pdf`) | **CONFIRMED (исторически)** | Подтверждено по первоисточнику (Fontugne, Ermoshina, Aben, IFIP 2020, Fig. 1–3): `AS21219`/`AS3326`/`AS21011`/`AS13249` (Datagroup, `UA`), `AS3255` (UARNET, `UA`), `AS35297` (Dataline, `UA`), `AS6849` (Ukrtelecom, `UA`), `AS1820` (WNET TELECOM USA Corp., US/ARIN), `AS9002` (RETN, `GB`). Прекращение WNET (23.05.2017), Dataline (05.06.2017) и переход на `AS201776`/`AS12389` и `AS48084`/`AS28917` (июль–авг. 2017) подтверждены. В живых маршрутах 15 крымских префиксов в декабре 2026 украинские транзитные ASN отсутствуют (0 пиров). |
| `AS39045` (Газпром телеком; 5 целевых префиксов) | **CONFIRMED (уже FULL)** | `ORG-GL3-RIPE` (`RU`, межрегиональный). Все 5 префиксов (`5.226.154.0/24`, `5.226.156.0/24`, `93.95.136.0/24` `GAZTELECOM-KALININGRAD`, `185.11.34.0/24`, `45.80.220.0/24` `RU-UBILINK-20201125`) анонсируются `AS39045` (329–364 пира RIS, 0 MOAS, `inetnum=RU`, RPKI `NotFound`) и **`100% FULL`** в `geoip_RU.dat`. |
| `AS202659` (конфликт КТИС / DomainTank) | **REFUTED (false match)** | `DOMAINTANK DomainTank Informatikai Kft`, `ORG-DIK1-RIPE` (`HU`, Венгрия), `announced=False`. Не относится к Калининграду/КТИС; допуск недопустим. |
| `AS31214` / `AS28917` (Fiord) / `5.11.64.0/20` / `28917:2500` | **CONFIRMED (BGP/IRR); физ. путь UNKNOWN** | В IRR `AS31214` (обновлён `2024-12-06`) указаны апстримы `AS28917`, `AS9002`, `AS9049`, `AS1299`. В живом BGP для `5.11.64.0/20` (а также `109.111.128.0/19`, `185.238.76.0/22`, `185.251.216.0/22`, `2a03:5800::/32`) подтверждены RPKI `valid`, транзит через `AS9002` (48–141 пиров) и `AS28917` (2–4 пира), и community `28917:2500` (не описана в `remarks` `AS28917`, где документирована `28917:2000`). Все префиксы `AS31214` **`100% FULL`** в `geoip_RU.dat`. |
| Польский транзит (`AS12741`, `AS29535`, `AS12912`) через `AS20485` | **NOT OBSERVED (BGP) / UNKNOWN (физ.)** | Уточнены роли: `AS12741` (Netia SA, `PL`), `AS29535` (`MIX2_OpenPeering` Orange Polska, `PL` — не основной абонентский AS5617), `AS12912` (T-Mobile Polska, `PL`). В живых RIS `AS_PATH` локальных калининградских origin (`AS31214`, `AS8774`, `AS48247`, `AS39045`) эти ASN не встречаются (0 пиров). Физическое прохождение пакетов без RF/Atlas traceroute остаётся `UNKNOWN`. |
| ВОЛС Кингисепп — Калининград (2021) | **CONFIRMED (инфраструктура)** | Официальная страница Ростелекома (`company.rt.ru/projects/digital_economy_rf/focl/Baltic_FOCL/`, HTTP 200) и отраслевые публикации подтверждают подводную ВОЛС 1 115 км (запуск фев. 2021, 100 Гбит/с с расширением до 8 Тбит/с). Сам факт наличия кабеля не доказывает физический маршрут конкретного ISP. |

## 4. Сводная таблица проверенных ASN (Крым и Калининград)

### 4.1. Крым: первичные гипотезы, RU-миграция, IRR `AS42896` и discovery

| ASN | Holder / Org handle | Org CC | В `RU_registered` | Регион / факт. присутствие | Роль | BGP (v4 / v6) | Статус покрытия в `geoip_RU.dat` |
| --- | --- | :---: | :---: | --- | --- | :---: | --- |
| `AS198293` | GIGABYTE-AS / `ORG-SFT2-RIPE` | UA | Нет | Бахчисарай, Крым | local origin | 1 / 0 | **NONE (R2 Tier 1)** |
| `AS48004` | KCT-AS (PE Tsibrankov) / `ORG-KT18-RIPE` | UA | Нет | Симферополь, Крым | local origin | 4 живых / 0 | **NONE на 4 CIDR (R2 Tier 1)**; 5-й `91.210.120.0/22` → `AS45004` (`FULL`) |
| `AS56587` | ASCITADEL (Citadel Crimea) / `ORG-CITA5-RIPE` | UA | Нет | Ялта, Крым | local origin | 2 / 0 | **PARTIAL по ASN:** `46.151.150.0/23` `FULL`, `192.162.160.0/22` **NONE (R2 Tier 1)** |
| `AS12408` | BIKENT-AS (LLC Bi-Kent) / `ORG-LB26-RIPE` | UA | Нет | Керчь, Крым | local origin | 1 / 0 | **NONE (R2 Tier 1)** |
| `AS25118` | POLUOSTROV-AS (Web-Com Plus) / `ORG-WP30-RIPE` | UA | Нет | Симферополь, Крым (*discovery: `AS28761:AS-CUSTOMERS`*) | local origin | 1 / 0 | **NONE (R2 Tier 1)** |
| `AS50288` | SFEROS-as / `ORG-PKDA1-RIPE` | UA | Нет | Севастополь, Крым (*discovery: крымский AS-SET*) | local origin | 1 / 0 | **NONE (R2 Tier 1)** |
| `AS51917` | ICENET5-AS / `ORG-INL1-RIPE` | UA | Нет | Симферополь, Крым (*discovery: крымский AS-SET*) | local origin | 1 `/22` (+4 `/24`) / 0 | **NONE (R2 Tier 1)** |
| `AS41161` | REALWEB-AS (Artem Zubkov) / `ORG-AZ49-RIPE` | GE | Нет | Тбилиси (`org`), `GE-KCT` + транзит UMLC/Crelcom | disputed regional | 3 / 0 | **NONE (R2 Tier 2 — требует доп. проверки)** |
| `AS197335` | Freebit (Artem Zubkov) / `ORG-AZ49-RIPE` | GE | Нет | Тбилиси (`org`), `GE-KCT` + транзит UMLC/Crelcom | disputed regional | 2 / 0 | **NONE (R2 Tier 2 — требует доп. проверки)** |
| `AS33978` | YAPIC-AS / `ORG-YI3-RIPE` | UA | Нет | Симферополь, Крым | inactive | 0 / 0 | Неактивен в BGP |
| `AS42896` | *(отсутствует в RIPE DB)* | — | Нет | Исторически ACS, Крым (до 2019-10) | historical / deregistered | 0 / 0 | Неактивен / дерегистрирован |
| `AS42238` | BOSPOR-AS (Bospor-Telecom) / `ORG-BL276-RIPE` | RU | Да | Керчь, Крым | local origin | 13 / 0 | **100% FULL** |
| `AS6789`, `AS35816`, `AS42239`, `AS28761`, `AS47939`, `AS57093`, `AS44341`, `AS201776`, `AS48084` | Crelcom, SevStar, Farline, CrimeaCom, YaltaNet, Yalta-TV, Maximus, Miranda-Media, UMLC | RU | Да | Крым (локальные ISP и региональные опорные) | local / regional backbone | 282 / 7 | **100% FULL** |
| `AS43222` | CRIMEA-IX-AS / `ORG-NS573-RIPE` | RU | Да | Крым (IX) | IX / inactive | 0 / 0 | Неактивен в BGP |
| `AS44387`, `AS47349`, `AS45004`, `AS48086`, `AS51214`, `AS57899`, `AS58000`, `AS198669` | Из IRR `AS42896` (ReedLan, TRC-BRT, KCT OOO, TRK555, Vikscom, Masandra, MTN, KNET) | RU | Да | Крым / Краснодар | local origin | 21 / 0 | **100% FULL** |
| `AS47801`, `AS48195`, `AS52218`, `AS31387`, `AS197110` | Из IRR `AS42896` | RU / — | 3 Да / 2 Нет | Крым / дерегистрированы | inactive / deregistered | 0 / 0 | Неактивны в BGP |
| `AS57996` | ROSGEOLOGIA-AS / `ORG-JSCR6-RIPE` | RU | Да | Москва (федеральная компания) | non-local RU | 1 / 0 | **100% FULL** (не крымский ISP) |
| `AS48198`, `AS51121`, `AS203024` | Из IRR `AS42896`: Avtotrans-Euro (Прилуки UA), Foboss-Net (Первомайск UA), Shakiba Teb (IR) | UA / IR | Нет | Материковая Украина / Иран | **false match (IRR)** | 7 / 0 | **Исключены из кандидатов** (не Крым) |
| `AS35680`, `AS47898`, `AS203755`, `AS59808`, `AS5593` | Из `AS-CRIMEA-IX` / `AS28761`: Volia (Киев UA), HomeNet (Винницкая обл. UA), ITGLOBAL (NL), Bolliger (CH), Load.me (PL) | UA / NL / CH / PL | Нет | Материковая Украина / Европа | **false match (IX/peer)** | 30 / 1 | **Исключены из кандидатов** (транзит через `AS3326`/`AS1820`/`AS35297` или иностранный CDN/ISP) |
| `AS21219`, `AS3326`, `AS21011`, `AS3255`, `AS13249`, `AS35297`, `AS6849`, `AS9002`, `AS1820` | Datagroup, UARNET, Dataline, Ukrtelecom, RETN, WNET | UA / GB / US | Нет | Исторический UA / международный транзит | historical transit | 973 / 32 | **Не региональный origin** (контрольная группа) |

### 4.2. Калининград: первичные гипотезы, IRR и discovery

| ASN | Holder / Org handle | Org CC | В `RU_registered` | Регион / факт. присутствие | Роль | BGP (v4 / v6) | Статус покрытия в `geoip_RU.dat` |
| --- | --- | :---: | :---: | --- | --- | :---: | --- |
| `AS31214` | TIS-DIALOG-AS / `ORG-TDL1-RIPE` | RU | Да | Калининград | local origin | 16 / 1 | **100% FULL** |
| `AS8774` | Etype / `ORG-ZKEJ1-RIPE` | RU | Да | Калининград | local origin | 11 / 1 | **100% FULL** |
| `AS48247` | KD-GOV-AS (Правительство обл.) / `ORG-KD4-RIPE` | RU | Да | Калининград | local origin | 1 / 0 | **100% FULL** |
| `AS20519` | BALTNET (PJSC Rostelecom) / `ORG-JR8-RIPE` | RU | Да | Калининград (legacy) | inactive federal | 0 / 0 | Неактивен (консолидирован в `AS12389`) |
| `AS21480` | WBT-AS (PJSC VimpelCom) / `ORG-ES15-RIPE` | RU | Да | Калининград | regional federal | 7 / 0 | **100% FULL** |
| `AS39045` | Gaztelecom-AS (Газпром телеком) / `ORG-GL3-RIPE` | RU | Да | Межрегиональный (вкл. Калининград) | multi-region origin | 43 / 1 | **100% FULL** (вкл. все 5 целевых `/24`) |
| `AS35239`, `AS196742`, `AS196786`, `AS41975`, `AS49315`, `AS212750` | Balttelecom, Ekran, MiTEL, Simplex, Centrsvyaz, Energotransbank | RU | Да | Калининградская область | local origin | 10 / 0 | **100% FULL** |
| `AS9124`, `AS21166`, `AS39269`, `AS42247`, `AS43385`, `AS59494`, `AS62402` | Discovery (`AS-BALTNET` / `wbdt.ru`): БФУ им. Канта, SatGate, Балтинформ, WesCom, Globalcom, Enigma, МКУ ЦИКТ | RU | Да | Калининградская область | local origin | 10 / 2 | **100% FULL** |
| `AS12389`, `AS20485`, `AS20632`, `AS42151` | Rostelecom, TTK, MegaFon (PeterStar), P24-CLOUD | RU | Да | Федеральные / межрегиональные | federal / backbone | 3291 / 121 | В `RU_registered` (`AS12389`/`AS20485` в `company_asns`) |
| `AS202659` | DOMAINTANK / `ORG-DIK1-RIPE` | HU | Нет | Венгрия (не КТИС) | **false match** | 0 / 0 | **Исключён** |
| `AS47837`, `AS49922` | Discovery (`AS-BALTNET`) — отсутствуют в RIPE DB | — | Нет | Дерегистрированы | inactive / deregistered | 0 / 0 | Неактивны |
| `AS48503`, `AS48988` | Discovery (`wbdt.ru` / `AS-BALTNET`): TELE2-KZ, KZ-MSS | KZ | Нет (в BY/KZ) | Казахстан | non-local KZ | 496 / 230 | Не Калининград; у `AS48503` все 27–39 непокрытых адресов на 7 префиксах = mandatory hard blocks (`adm=0`) |
| `AS218568` | Discovery (`wbdt.ru`): SGP22-AS (Кинель, Самарская обл.) | RU | Да | Самарская обл. (ошибка каталога `wbdt.ru`) | non-local RU | 20 / 0 | 13/20 FULL; 7 `/24` не-RU арендованных блоков (не Калининград) |
| `AS28917`, `AS9002`, `AS12741`, `AS29535`, `AS12912` | Fiord (`LT`), RETN (`GB`), Netia (`PL`), Orange Polska `MIX2_OpenPeering` (`PL`), T-Mobile Polska (`PL`) | LT / GB / PL | Нет | Международный / польский транзит | foreign transit | 252 / 9 | **Не региональный origin** (контрольная группа) |

## 5. Точное интервальное сравнение непокрытых префиксов с `geoip_RU.dat` (IPv4 / IPv6)

Все непокрытые региональные префиксы относятся исключительно к **IPv4** (**IPv6 непокрытых региональных префиксов: 0**). Для каждого префикса ниже пересечение с `RU` = `0`, с `PRIVATE` = `0`, с mandatory hard exclusions (420 CIDR) = `0`.

### 5.1. Tier 1 — Подтверждённые крымские локальные ISP (`org_cc=UA`, явный крымский адрес + крымский/RU транзит)

| Префикс (IPv4) | Origin ASN (RIS / RouteViews, MOAS=0) | RIR del / `inetnum` CC | RPKI ROV (`maxLength`) | Наблюдаемый транзит (RIS) | Размер / Covered / Admissible | Источник обнаружения |
| --- | --- | :---: | --- | --- | ---: | --- |
| `81.162.64.0/20` | `AS198293` (367 RIS / 196 RV) | `UA` / `RU` (`GIGABYTE`) | **valid** (`/20`) | `AS201776`, `AS6789`, `AS28761` → `AS12389` | 4 096 / 0 / **4 096** | Исходная гипотеза |
| `91.205.216.0/22` | `AS48004` (339 RIS / 188 RV) | `UA` / `RU` (`KCT-NET`) | NotFound | `AS48084`, `AS6789` → `AS3216`, `AS20485`, `AS28917` | 1 024 / 0 / **1 024** | Исходная гипотеза |
| `193.107.112.0/22` | `AS48004` (339 RIS / 188 RV) | `UA` / `RU` (`KCT2-NET`) | NotFound | `AS48084`, `AS6789` → `AS3216`, `AS20485`, `AS28917` | 1 024 / 0 / **1 024** | Исходная гипотеза |
| `195.18.16.0/22` | `AS48004` (338 RIS / 188 RV) | `UA` / `RU` (`KCT-NET`) | NotFound | `AS48084`, `AS6789` → `AS3216`, `AS20485`, `AS28917` | 1 024 / 0 / **1 024** | Исходная гипотеза |
| `91.205.157.0/24` | `AS48004` (339 RIS / 188 RV) | `GE` / `RU` (`GE-KCT-20200228`) | NotFound | `AS48084`, `AS6789` → `AS3216`, `AS20485`, `AS28917` | 256 / 0 / **256** | Исходная гипотеза |
| `192.162.160.0/22` | `AS56587` (333 RIS / 183 RV) | `UA` / `RU` (`TAVRIDATELECOM-NET`) | NotFound | `AS28761` → `AS31133`, `AS12389` | 1 024 / 0 / **1 024** | Исходная гипотеза |
| `194.15.147.0/24` | `AS12408` (329 RIS / 176 RV) | `UA` / `RU` (`BIKENT-NET`) | NotFound | `AS28761` → `AS12389` | 256 / 0 / **256** | Исходная гипотеза |
| `193.111.126.0/23` | `AS25118` (379 RIS / 204 RV) | `UA` / `UA` (`WEBCOM`) | NotFound | `AS28761` → `AS20485`, `AS31133`, `AS12389` | 512 / 0 / **512** | **Discovery** (`AS28761:AS-CUSTOMERS`) |
| `193.104.203.0/24` | `AS50288` (361 RIS / 194 RV) | `UA` / `RU` (`SFEROS`) | NotFound | `AS48084`, `AS201776` → `AS12389`, `AS3216` | 256 / 0 / **256** | **Discovery** (крымский AS-SET) |
| `91.222.48.0/22` | `AS51917` (333 RIS / 183 RV) | `UA` / `RU` (`ICENET5`) | NotFound | `AS6789` → `AS20485`, `AS3216` | 1 024 / 0 / **1 024** | **Discovery** (крымский AS-SET; также 4 `/24` внутри `/22`) |
| **Итого Tier 1** | **7 ASN** | **9 UA / 1 GE** | **1 valid / 9 NotFound** | **100% крымский/RU транзит, 0 UA-транзит** | **10 уникальных CIDR / 10 496 IPv4** | **0 IPv6, 0 PRIVATE, 0 hard** |

### 5.2. Tier 2 — Спорные GE-зарегистрированные ASN с транзитом через крымскую инфраструктуру (`ORG-AZ49-RIPE`, требуется доп. проверка)

| Префикс (IPv4) | Origin ASN (RIS / RouteViews, MOAS=0) | RIR del / `inetnum` CC | RPKI ROV | Наблюдаемый транзит (RIS) | Размер / Covered / Admissible | Причина выделения в Tier 2 |
| --- | --- | :---: | :---: | --- | ---: | --- |
| `91.221.52.0/23` | `AS41161` (338 RIS / 188 RV) | `GE` / `RU` (`GE-KCT`) | NotFound | `AS48084`, `AS6789` → `AS3216`, `AS20485`, `AS28917` | 512 / 0 / **512** | `ORG-AZ49-RIPE` зарегистрирован в Тбилиси (`GE`); без независимого подтверждения крымского сервиса не допускать автоматически |
| `91.219.232.0/22` | `AS41161` (338 RIS / 188 RV) | `GE` / `RU` (`GE-KCT`) | NotFound | `AS48084`, `AS6789` → `AS3216`, `AS20485`, `AS28917` | 1 024 / 0 / **1 024** | То же (`AS41161`) |
| `195.114.6.0/23` | `AS41161` (338 RIS / 188 RV) | `GE` / `RU` (`GE-KCT`) | NotFound | `AS48084`, `AS6789` → `AS3216`, `AS20485`, `AS28917` | 512 / 0 / **512** | То же (`AS41161`) |
| `91.225.152.0/22` | `AS197335` (338 RIS / 188 RV) | `GE` / `RU` (`GE-KCT`) | NotFound | `AS48084`, `AS6789` → `AS3216`, `AS20485`, `AS28917` | 1 024 / 0 / **1 024** | То же (`AS197335`, `ORG-AZ49-RIPE`) |
| `194.247.16.0/23` | `AS197335` (338 RIS / 188 RV) | `GE` / `RU` (`GE-KCT`) | NotFound | `AS48084`, `AS6789` → `AS3216`, `AS20485`, `AS28917` | 512 / 0 / **512** | То же (`AS197335`, `ORG-AZ49-RIPE`) |
| **Итого Tier 2** | **2 ASN** | **5 GE / 5 `inet=RU`** | **5 NotFound** | **Идентичный `AS48004` крымский транзит** | **5 уникальных CIDR / 3 584 IPv4** | **0 IPv6, 0 PRIVATE, 0 hard** |

**Совокупный уникальный агрегат Tier 1 + Tier 2:** 15 уникальных IPv4 CIDR = **14 080 IPv4-адресов** (0 IPv6).

## 6. Ограничения, неизвестные данные и риски false-PROXY / false-DIRECT

- **Неизвестные данные (`UNKNOWN`):**
  - Физическая трасса пакетов для калининградских ISP (`AS31214` через `AS28917`/`AS9002`, возможный транзит через LT/PL) и фактическая доступность конкретных сервисов из РФ не измерялись (активные RF-пробы не проводились).
  - Полный список 111 ASN из статьи Fontugne et al. (2020) не опубликован в PDF; ограниченное discovery опиралось на актуальные RIPE DB AS-SET (`AS-CRIMEA-IX`, `AS-CRIMEA-IX-LOCAL`, `AS28761:AS-CUSTOMERS` и 1 уровень вложенных крымских AS-SET), что всё равно выявило 3 новых активных непокрытых крымских ASN (`AS25118`, `AS50288`, `AS51917`).
  - PeeringDB API вернул HTTP 429; при необходимости повторной сверки использовать авторизованный ключ PeeringDB.
- **Ошибки исходного списка гипотез (предотвращённые false-DIRECT):**
  - `AS202659` — венгерский DomainTank (`HU`), а не калининградский КТИС.
  - `AS42896`, `AS31387`, `AS197110` — дерегистрированы/неактивны.
  - `AS48198` (Прилуки), `AS51121` (Первомайск), `AS203024` (Иран) из исторического IRR `AS42896` и `AS35680` (Volia), `AS47898` (HomeNet), `AS203755` (ITGLOBAL NL), `AS59808` (CH) из `AS-CRIMEA-IX` **не являются** крымскими региональными origin; их автоматический допуск по членству в IX/IRR привёл бы к массовому false-DIRECT.
  - `AS42238` (Bospor-Telecom), `46.151.150.0/23` (`AS56587`), `91.210.120.0/22` (`AS45004`) и все локальные калининградские ASN уже `FULL` в `geoip_RU.dat` — дублирующий допуск не нужен.

## 7. Предложение отдельного минимального R2 PR (после согласования)

Поскольку доказан реальный, измеримый пробел DIRECT (**Tier 1: 10 уникальных IPv4 CIDR / 10 496 адресов IPv4; 0 IPv6**), предлагается — **только отдельным PR после согласования R0** — минимальный R2 PR через действующий механизм `.github/data/v41-reviewed-operator-prefixes.tsv`:

1. **Scope (минимальный Tier 1):** добавить ровно 10 подтверждённых IPv4-префиксов (`RU`) для 7 крымских UA-зарегистрированных ISP:
   - `81.162.64.0/20` (`AS198293`)
   - `91.205.216.0/22`, `193.107.112.0/22`, `195.18.16.0/22`, `91.205.157.0/24` (`AS48004`)
   - `192.162.160.0/22` (`AS56587`)
   - `194.15.147.0/24` (`AS12408`)
   - `193.111.126.0/23` (`AS25118`)
   - `193.104.203.0/24` (`AS50288`)
   - `91.222.48.0/22` (`AS51917`)
2. **Tier 2 (`AS41161` / `AS197335`, 5 CIDR / 3 584 IPv4):** не включать в первый R2 до независимого подтверждения назначения/обслуживания крымских абонентов (из-за регистрации `ORG-AZ49-RIPE` в `GE` и RPKI `NotFound`).
3. **Калининград:** 0 изменений (все локальные и целевые префиксы уже `100% FULL`).
4. **Ожидаемая дельта R2 (Tier 1) на закреплённых входах:**
   - IPv4: `+10 496` added, `0` removed, net `+10 496` (0,020% от 51 997 372).
   - IPv6: `+0` / `-0` / net `0`.
   - Инварианты: `RU ∩ PRIVATE = 0`, `RU ∩ mandatory hard = 0`, `DAT RU = SRS RU = MRS RU`, `DAT PRIVATE = SRS PRIVATE`, `HOLD ≤ 48h`.
5. **Обязательные проверки R2:** positive tests (все 10 префиксов в `RU`), negative/boundary tests (`AS202659`, `AS35680`, `AS47898`, `AS48198`, `AS51121`, `AS203755`, `AS59808` отсутствуют в `RU`; `46.151.150.0/23` и `91.210.120.0/22` не дублируются), A/B replay на закреплённых входах, Full Build и все hard policy / global guard gates.
