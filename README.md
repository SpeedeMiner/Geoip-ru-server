<p align="center">
  <a href="https://github.com/SpeedeMiner/Geosite-ru-light">🌐 GeoSite</a> ·
  <strong>🌐 GeoIP</strong> ·
  <a href="https://github.com/SpeedeMiner/RU-Speede-VPN">Готовая маршрутизация</a>
</p>

<p align="center">
  <a href="https://github.com/SpeedeMiner/Geoip-ru-server/actions/workflows/geoip-v41.yml"><img alt="Build GeoIP" src="https://github.com/SpeedeMiner/Geoip-ru-server/actions/workflows/geoip-v41.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/SpeedeMiner/Geoip-ru-server/releases"><img alt="GitHub Release Downloads" src="https://img.shields.io/github/downloads/SpeedeMiner/Geoip-ru-server/total?label=release%20downloads"></a>
  <a href="https://www.jsdelivr.com/package/gh/SpeedeMiner/Geoip-ru-server"><img alt="jsDelivr hits" src="https://img.shields.io/jsdelivr/gh/hm/SpeedeMiner/Geoip-ru-server"></a>
  <a href="https://github.com/SpeedeMiner/Geoip-ru-server"><img alt="GitHub stars" src="https://img.shields.io/github/stars/SpeedeMiner/Geoip-ru-server"></a>
  <img alt="Pure Go" src="https://img.shields.io/badge/Pure-Go-00ADD8?logo=go&logoColor=white">
  <img alt="Xray / V2Ray" src="https://img.shields.io/badge/client-Xray%20%2F%20V2Ray-blue">
  <img alt="sing--box" src="https://img.shields.io/badge/client-sing--box-blue">
  <img alt="Mihomo" src="https://img.shields.io/badge/client-Mihomo-blue">
</p>

# GeoIP RU + BY + KZ

Pure-Go база `geoip_RU.dat` для Xray/V2Ray и готовые SRS для sing-box и MRS для mihomo. Включает отдельные списки CIDR для IPv4 и IPv6.

[📚 Индекс документации](docs/README.md) · [Назначение и загрузка](#1-назначение-и-direct-by-reachability) · [Порядок правил](#4-порядок-правил-в-xray-sing-box-и-mihomo)

## 1. Назначение и Direct by Reachability

Проект автоматически собирает IPv4/IPv6-базу для раздельного туннелирования. `geoip_RU.dat` содержит две категории для Xray/V2Ray — `RU` и `PRIVATE`. Из того же DAT собираются два SRS для sing-box и один MRS (`RU`) для mihomo.

**`RU` — категория маршрутизации, а не геолокация.** В неё входят сети RU/BY/KZ, выбранные анонсы региональных, корпоративных и облачных ASN, а также явно разрешённые сервисные маршруты. Для отдельного CDN-узла политика допускает только проверенный IP с подтверждением провайдера и положительным замером прямой доступности из российской сети. Чужие страновые категории целиком не импортируются. RIR, BGP, GeoIP и upstream-списки отражают разные виды свидетельств, поэтому попадание в `RU` не означает, что каждый адрес измерен из РФ или что на общем IP доступны все домены.

| Файл | GitHub Release | jsDelivr | SHA-256 |
| --- | --- | --- | --- |
| `geoip_RU.dat` · Xray/V2Ray | [DAT](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.dat) | [DAT](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.dat) | [Контрольная сумма](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.dat.sha256sum) |
| `geoip_RU.srs` · sing-box RU | [SRS](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.srs) | [SRS](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.srs) | [Контрольная сумма](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.srs.sha256sum) |
| `geoip_PRIVATE.srs` · sing-box PRIVATE | [SRS](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_PRIVATE.srs) | [SRS](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_PRIVATE.srs) | [Контрольная сумма](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_PRIVATE.srs.sha256sum) |
| `geoip_RU.mrs` · mihomo RU | [MRS](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.mrs) | [MRS](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.mrs) | [SHA-256 GitHub](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.mrs.sha256sum) · [SHA-256 CDN](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.mrs.sha256sum) |
| `geoip_RU.txt` · все CIDR | [TXT](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.txt) | [TXT](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.txt) | [Контрольная сумма](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.txt.sha256sum) |
| `geoip_RU_v4.txt` · только IPv4 CIDR | [TXT](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU_v4.txt) | [TXT](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU_v4.txt) | [Контрольная сумма](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU_v4.txt.sha256sum) |
| `geoip_RU_v6.txt` · только IPv6 CIDR | [TXT](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU_v6.txt) | [TXT](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU_v6.txt) | [Контрольная сумма](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU_v6.txt.sha256sum) |

Текстовые списки содержат канонические CIDR `RU`, по одному префиксу на строку. `geoip_RU.txt` объединяет обе семьи; `geoip_RU_v4.txt` и `geoip_RU_v6.txt` предназначены для клиентов, которым нужны отдельные IPv4- и IPv6-списки. SHA-256 sidecar-файлы опубликованы в GitHub Release.

**Указатели публикации различаются.** `latest-geoip-client-v41` — постоянный GitHub Release для rolling-загрузок: его assets обновляются, но одноимённый Git tag не обязан указывать на актуальный релизный коммит. Не используйте Git tree этого тега как источник текущей базы или манифеста. Ветка `release` содержит продвинутый релизный коммит с манифестом; закрепляйте его SHA. Версионированный snapshot (`geoip-v41-snapshot-<run_id>.<attempt>`, либо явно заданный `v41.N`) связывает точный релизный коммит с assets и SHA-256; для воспроизведения сверяйте тег, SHA коммита и манифеста независимо. Ветка `cdn` — отдельный канал выдачи клиентских файлов, не идентификатор снимка. При проверке rolling/CDN сверяйте фактические SHA-256 с тем же продвинутым манифестом, учитывая возможную задержку кеша. Имена и URL клиентов v41 неизменны.

В `@cdn` размещаются клиентские бинарники и все три CIDR-текстовых списка, а также контрольная сумма RU MRS и объединённого `geoip_RU.txt`. SHA-256 sidecar-файлы раздельных списков доступны в GitHub Releases, но не в jsDelivr. Для воспроизводимой проверки берите файлы и `.sha256sum` из одного версионированного [снимка GitHub Releases](https://github.com/SpeedeMiner/Geoip-ru-server/releases), затем выполните в каталоге загрузки:

```bash
sha256sum -c geoip_RU.dat.sha256sum geoip_RU.srs.sha256sum geoip_PRIVATE.srs.sha256sum geoip_RU.mrs.sha256sum geoip_RU.txt.sha256sum geoip_RU_v4.txt.sha256sum geoip_RU_v6.txt.sha256sum
```

**`geoip_PRIVATE.mrs` не создаётся и не публикуется.** Проверенная версия mihomo заменяет IPv6-префикс `::ffff:0:0/96` из `PRIVATE` на `0.0.0.0/0`. Для `PRIVATE` в mihomo используйте категорию из штатной GeoIP-базы MetaCubeX. [Проверка совместимости и воспроизведение](docs/V41_MIHOMO_MRS_COMPATIBILITY.md)

## 2. Архитектура production v42

Подробная схема двух изолированных контуров (`Production v42` и `Quality Audit — Read Only`) закреплена в [паспорте сборки](docs/Geoip-ru-server_v41_passport.md#архитектура-production-v42-и-quality-audit), а полные правила и приоритеты — в [действующей политике v42](docs/GEOIP_RU_V41_POLICY.md).

**Authoritative Core** формируется из RIR RU/BY/KZ, выбранных региональных ASN и наблюдений ipverse, статических overrides и проверенных операторских префиксов. Защищённые классы — `CORE_CORPORATE`, `LOCAL_CLOUD` и проверенный `BYOIP`.

**Verified Service Overlay** содержит шесть проверенных сервисных ASN: Qrator Labs — `AS200449`, `AS209671`, `AS211112`; Kinescope — `AS202614`; StormWall — `AS59796`; DDoS-Guard — `AS59692` (с точечным исключением шести сторонних зарубежных `/24`). Реестр: [.github/data/v42-verified-service-overlay.tsv](.github/data/v42-verified-service-overlay.tsv).

`SHARED_INFRA` работает в режиме `classification-only-v1`: классификация сама по себе не допускает адреса в DIRECT. Исторические данные используются только как вспомогательные свидетельства и не допускают адреса самостоятельно. Источники могут пересекаться; регистрация, origin и доступность сервиса — разные свидетельства.

**Корпоративный реестр ASN.** По актуальному [реестру классов политики](.github/data/geoip_RU_company_asn_policy.tsv) — **294 корпоративных ASN**: 169 `CORE_CORPORATE` и 125 `SHARED_INFRA`, включая 14 `LOCAL_CLOUD` и 111 остальных `SHARED_INFRA`. Ещё 6 ASN входят в Verified Service Overlay. Реестры: [организации и ASN](.github/data/geoip_RU_company_asns.tsv) и [классы политики](.github/data/geoip_RU_company_asn_policy.tsv) (синхронизировано с [geoip_RU_company_asns.txt](geoip_RU_company_asns.txt)). Hard Policy Gate подтверждает 100% покрытия допустимых IPv4 и IPv6 для `CORE_CORPORATE` и `LOCAL_CLOUD` (потери 0/0); проверенный `BYOIP` пуст. [Паспорт сборки и статистика](docs/Geoip-ru-server_v41_passport.md#корпоративный-реестр-asn-и-гарантия-покрытия).

## 3. Исключения и контроль

`PRIVATE` имеет приоритет над `RU`. Telegram и другие жёсткие исключения проверяются отдельно. Правила и пороги задаются кодом и реестрами сборки.

- **Hard Policy Gate:** 0/0 потерь защищённых адресов.
- **Global Infrastructure Guard:** контроль `v41-global-infrastructure-asns.tsv` и запрет `AS714` через единый Go-пакет [`internal/policy`](internal/policy/) (для корпоративного реестра и Verified Service Overlay).
- **Golden Routing Fixtures:** 42 адреса.
- **Telegram protection**, инвариант `PRIVATE` (228 байт) и publication bounds без override.

Ориентир по последнему снимку `release` (собран 28 декабря 2026 года): **52 008 125 IPv4-адресов** и **14 970 RU CIDR**; DAT — **184 327 Б**, RU SRS — **65 325 Б**, PRIVATE SRS — **228 Б**, RU MRS — **76 752 Б**. Это параметры конкретного снимка, а не гарантия размера будущих выпусков; состав ASN смотрите в актуальном реестре выше. [Паспорт сборки](docs/Geoip-ru-server_v41_passport.md)

## 4. Порядок правил в Xray, sing-box и mihomo

Сверху вниз: **домены, которым нужен PROXY → проверенные домены DIRECT → `PRIVATE` и `RU` через DIRECT → остальное через PROXY**. На одном CDN-адресе могут находиться и заблокированный домен, и разрешённый сервис. Поэтому при наличии имени доменное правило (`geosite:` или `domain`) должно сработать до `geoip:ru` или IP rule-set. Если приложение отдаёт только IP, остаётся IP-правило. Этот репозиторий не поставляет списки GeoSite.

В примерах замените домены `.example` своими и используйте соответствующие теги существующих outbound `proxy` и `direct`.

**Xray.** Поместите `geoip_RU.dat` в каталог assets. Фрагмент `routing` использует внешний DAT. Если файлом assets `geoip.dat` уже является эта сборка, можно вместо `ext:...` использовать `geoip:private` и `geoip:ru`. Для совпадения по IP при запросе с доменным именем нужен рабочий DNS. При `IPOnDemand` и отсутствии совпадений `proxy` должен быть первым outbound.

```json
{
  "routing": {
    "domainStrategy": "IPOnDemand",
    "rules": [
      {"type": "field", "domain": ["domain:blocked.example"], "outboundTag": "proxy"},
      {"type": "field", "domain": ["domain:local.example"], "outboundTag": "direct"},
      {"type": "field", "ip": ["ext:geoip_RU.dat:private"], "outboundTag": "direct"},
      {"type": "field", "ip": ["ext:geoip_RU.dat:ru"], "outboundTag": "direct"}
    ]
  }
}
```

**sing-box.** Скачайте оба SRS, укажите их пути и существующий тег DNS-сервера `dns-for-routing`. Действие `resolve` после доменных правил позволяет применить IP rule-set к разрешённому адресу.

```json
{
  "route": {
    "final": "proxy",
    "rules": [
      {"domain_suffix": ["blocked.example"], "action": "route", "outbound": "proxy"},
      {"domain_suffix": ["local.example"], "action": "route", "outbound": "direct"},
      {"action": "resolve", "server": "dns-for-routing"},
      {"rule_set": ["private"], "action": "route", "outbound": "direct"},
      {"rule_set": ["ru"], "action": "route", "outbound": "direct"}
    ],
    "rule_set": [
      {"type": "local", "tag": "private", "format": "binary", "path": "geoip_PRIVATE.srs"},
      {"type": "local", "tag": "ru", "format": "binary", "path": "geoip_RU.srs"}
    ]
  }
}
```

**mihomo.** Подключите RU MRS как `rule-provider`, а `PRIVATE` возьмите из штатного `geoip.dat` MetaCubeX в режиме `geodata-mode`. Не заменяйте этот DAT файлом `geoip_RU.dat`: он не содержит `CN`, который mihomo проверяет при загрузке базы. Покрытие штатного `PRIVATE` может отличаться от этой сборки. Существующие доменные правила ставьте выше этих правил, а `PROXY` замените именем своей группы. При `no-resolve` правило `PRIVATE` проверяет только уже известный IP, не вызывая DNS.

```yaml
geodata-mode: true
geox-url:
  geoip: https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat

rule-providers:
  geoip-ru:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.mrs
    path: ./rule-providers/geoip_RU.mrs
    interval: 86400

rules:
  - GEOIP,PRIVATE,DIRECT,no-resolve
  - RULE-SET,geoip-ru,DIRECT
  - MATCH,PROXY
```

### Быстрое подключение в популярных клиентах и роутерах

- **Happ / v2rayN / v2rayNG / Hiddify:** загрузите [geoip_RU.dat](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.dat) для Xray/V2Ray. Для клиента на sing-box используйте [geoip_RU.srs](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU.srs). Доменные правила ставьте выше IP-правил.
- **Mihomo / Clash Verge / Stash:** подключите существующий [geoip_RU.mrs](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.mrs) как `rule-provider` с `behavior: ipcidr`, `format: mrs`. Для текстового провайдера с `behavior: ipcidr`, `format: text` используйте [geoip_RU.txt](https://cdn.jsdelivr.net/gh/SpeedeMiner/Geoip-ru-server@cdn/geoip_RU.txt).
- **AmneziaVPN / Keenetic / MikroTik (RouterOS) / OpenWrt (ipset/nftables):** [geoip_RU_v4.txt](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU_v4.txt) (только IPv4) и [geoip_RU_v6.txt](https://github.com/SpeedeMiner/Geoip-ru-server/releases/download/latest-geoip-client-v41/geoip_RU_v6.txt) (только IPv6) готовы к прямому импорту в списки маршрутизации без парсинга бинарных файлов.

## 5. Сборка, контроль качества и CLI

[Production workflow](.github/workflows/geoip-v41.yml) (`45 3 * * *` UTC) полностью работает на Go (`geoip-ctl`): нормализует входы, применяет политику `v42-core-v2`, собирает DAT/SRS/MRS и выполняет все проверки. Имена v41 сохранены для совместимости публикации и offline replay. Сборка выполняет проверки политики, клиентских маршрутов и предпубликационную проверку; публикация выполняется отдельной стадией. Ежедневный [Production Health workflow](.github/workflows/v42-production-health.yml) (`30 4 * * *` UTC) контролирует актуальность релиза и SHA-256 всех **7 клиентских файлов** (`geoip_RU.dat`, `geoip_RU.srs`, `geoip_PRIVATE.srs`, `geoip_RU.mrs`, `geoip_RU.txt`, `geoip_RU_v4.txt`, `geoip_RU_v6.txt`) на GitHub Release, ветках `release`/`cdn` и `cdn.jsdelivr.net/@cdn` с ограниченным 1x автовосстановлением. Ежедневный [Daily Due Maintenance workflow](.github/workflows/v42-daily-maintenance.yml) (`15 5 * * *` UTC) выполняет due-перепроверку предупреждений, due-review 10 реестров и планирование корректирующих PR. Ежедневный (`5 6 * * *` UTC, 06:05) аудит качества (мониторинг **300 ASN (294 корпоративных + 6 overlay)**, lifecycle предупреждений, поиск кандидатов по ORG/MNT, выборочный DNS/BGP Recall & Precision по **155 доменам**, полный review schedule) вынесен в [Quality Audit workflow](.github/workflows/v42-quality-audit.yml), а ежедневный (`45 6 * * *` UTC) автоматический допуск ASN — в [Auto-Admission workflow](.github/workflows/v42-asn-auto-admission.yml) ([документация](docs/V42_QUALITY_AUTOMATION.md)). Еженедельное [ipset fuzzing](.github/workflows/v42-fuzz-ipset.yml) запускается по `37 3 * * 0` UTC (каждое воскресенье).

[Сборщик MRS](internal/emit/mrs.go) (`geoip-ctl rulesets mrs`) использует официальный mihomo с закреплённым SHA-256. В сборке и перед публикацией он сверяет восстановленные IPv4- и IPv6-интервалы RU с DAT и декомпилированным RU SRS. Отчёт размеров включает MRS и его контрольную сумму.

<details>
<summary>CLI-утилиты и offline-сверка снимков</summary>

| Утилита | Запуск и результат |
| --- | --- |
| [Предпубликационная проверка](.github/scripts/verify_v41_publication_candidate.sh) | В CI запускается как `bash ../.github/scripts/verify_v41_publication_candidate.sh` из `candidate/` с переменными workflow. CLI-флагов у обёртки нет. Проверяет манифест, SHA-256, архивы, Telegram, пороги и входы против закреплённого `release`. Ничего не публикует. |
| [Пороги публикации](internal/gate/pub_bounds.go) | `geoip-ctl validate pub-bounds --candidate "$CANDIDATE_DAT" --reference "$RELEASE_DAT"`. Убедитесь, что эталонный DAT совпадает со своим SHA-256. |
| [Точная дельта DIRECT](internal/audit/ci_reports.go) | `geoip-ctl report pr-delta --candidate ... --reference ... --reference-checksum ... --candidate-manifest ... --reviewed-ipv6 ... --current-metrics ... --previous-metrics ... --revision ... --summary ... --exact-output ...`. `--revision` — полный SHA эталонного release. Отчёт разделяет добавления и удаления по семействам и фиксирует изменения `PRIVATE`. |
| [Обзор покрытия по ASN](internal/audit/ci_reports.go) | `geoip-ctl audit asn-regressions --watchlist ... --candidate ... --output ...`. Для сравнения с прошлым снимком используются `--previous` и `--previous-release`. Отчёт различает наблюдаемые анонсы, выбранный origin и фактическую потерю DIRECT. |
| [Проверка jsDelivr](internal/audit/cdn_public.go) | `geoip-ctl audit cdn-public --diagnose-planes --edges --verify-snapshot`. Сверяет каталоги по закреплённому SHA и по rolling-ветке, фактические байты CDN и файлы GitHub Release, включая версионированный снимок. При расхождении возвращает ненулевой код. Не публикует и не сбрасывает кеш. |
| [Ground Truth sentinels (F-048)](internal/audit/ground_truth.go) | `geoip-ctl audit ground-truth --panel .github/eval/v42-ground-truth-panel.tsv --candidate "$CANDIDATE_DAT"`. Офлайн-оценка IP-only policy sentinels и парный regression gate (`--baseline`, `--fail-on-regression`). |
| [Geosite compatibility (F-020)](internal/audit/geosite_compat.go) | `geoip-ctl audit geosite-compat --as-of ... --rolling-tag ... --geosite-tag ... --contract ... --artifacts ... --manifest ... --panel ... --hard-cidrs ... --json-out ... --md-out ...`. Контрактный аудит совместимости GeoIP/Geosite. |
| [IPv4 compaction audit](internal/audit/compaction.go) | `geoip-ctl audit compaction --snapshot ... --restored ...`. Read-only аудит фрагментации IPv4 и кандидатов уплотнения по закреплённому снимку. |

**Offline-сверка.** Возьмите манифест `geoip_RU_v41_release_manifest.json` из закреплённого релизного коммита и независимо проверьте его SHA-256. `INPUTS` должен содержать `as-ip-blocks.tar.gz`, `v41-registry-inputs.tar.gz`, `v41-upstream-inputs.tar.gz`, `v41-block-inputs.tar.gz` и `geoip_RU_input_provenance.tsv` из того же снимка. `SOURCE_REPO` — локальный репозиторий с исходным коммитом из манифеста. `WORK` — новый каталог вне обоих входных каталогов.

```bash
geoip-ctl restore-snapshot \
  --manifest "$MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" \
  restore-inputs --inputs "$INPUTS" --source-repo "$SOURCE_REPO" --output "$WORK"

# После отдельной локальной сборки из восстановленных входов:
geoip-ctl restore-snapshot \
  --manifest "$MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" \
  compare-client --replay "$WORK"
```

Утилита проверяет архивы и provenance, восстанавливает исходные файлы и сверяет клиентские бинарники и суммы по схеме снимка. Схема 2 требует RU MRS и его контрольную сумму, схема 1 поддерживает прежние снимки без MRS. Утилита не скачивает данные, не запускает сборку и не публикует результат. [Подробная инструкция](docs/V41_OFFLINE_SNAPSHOT_REPLAY.md)

</details>
