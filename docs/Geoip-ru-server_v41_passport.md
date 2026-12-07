# Паспорт GeoIP DIRECT RU + BY + KZ: production v42

Состояние политики для `main` на базе `985f2ea`. Метрики ниже относятся к контрольному снимку v42; последующие выпуски могут отличаться. Исторический паспорт v41 и его исходные свидетельства сохранены [в истории Git](https://github.com/SpeedeMiner/Geoip-ru-server/blob/985f2ea22281e0dc636c03264d21f4a841b79ba1/docs/Geoip-ru-server_v41_passport.md).

## Назначение

`RU` — категория для маршрутизации DIRECT, а не геолокационная база. `PRIVATE` содержит локальные и специальные адреса и имеет приоритет над RU. DAT содержит категории RU и PRIVATE; для sing-box публикуются два SRS, для mihomo — RU MRS. Инструкции для клиентов и ссылки на файлы находятся в [README](../README.md).

## Допуск и классификация

- **Authoritative Core:** RIR RU/BY/KZ, региональные ASN и ipverse, статические overrides и проверенные операторские префиксы.
- Защищённые классы: `CORE_CORPORATE`, `LOCAL_CLOUD` и проверенный `BYOIP`.
- **Verified Service Overlay:** Qrator Labs `AS200449`, `AS209671`, `AS211112`; Kinescope `AS202614`; StormWall `AS59796`. Реестр: [v42-verified-service-overlay.tsv](../.github/data/v42-verified-service-overlay.tsv).
- `SHARED_INFRA`: `classification-only-v1`, самостоятельного допуска нет.
- Hydra, W1ZARDZ и исторические фиды — advisory/evidence, а не самостоятельные основания допуска.

## Контрольные показатели

| Показатель | Значение базового снимка |
| --- | ---: |
| IPv4-адреса в RU | 51 966 396 |
| RU CIDR всего | 14 562 |
| RU IPv4 / IPv6 CIDR | 11 997 / 2 565 |
| DAT | 179 491 Б |
| RU SRS | 64 694 Б |
| RU MRS | 75 122 Б |
| Корпоративные ASN | 179 |
| PRIVATE | 228 Б |

## Контроль качества

- Hard Policy Gate: 0/0 потерь.
- Global Infrastructure Guard: контроль AS36183 и запрет AS714.
- 36 Golden Routing Fixtures / 88 клиентских маршрутов.
- Telegram protection и инвариант PRIVATE.
- Publication bounds без override.

Публикация использует существующие пути release и ветку CDN, включая rolling-тег `latest-geoip-client-v41`. Имена v41 в workflow и служебных файлах сохранены для совместимости; production-режим по умолчанию — v42. Доступны [offline replay](V41_OFFLINE_SNAPSHOT_REPLAY.md) и исторические диагностические инструменты.
