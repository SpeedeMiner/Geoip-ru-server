# Волна 15C.1 — добавить независимые Discovery-адаптеры и предфильтрацию

> Для исполнения по шагам используйте `superpowers:executing-plans`, если навык доступен. Отмечайте выполненные проверки на текущем SHA.

**Цель.** Добавить кандидатов с проверяемым происхождением и приоритетами review без прав изменения DIRECT или HOLD.

**Контекст.** [F-017](../FINDINGS.tsv#L18), [Wave 7C](wave7c_loo_raw_isolation.md) и [контрольный снимок](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-49033687449.1).

Wave 0 — 584 108 уникальных IPv4 вне RU и остальных четырёх групп. v2fly даёт 115 204 таких адресов за 23 429 101 Б, BY — 242 за 11 347 Б. Это исторические объёмы и кандидаты, а не текущие измерения download performance или точности.

**Зависимости.** Волна 15B.1. Ссылки находятся в теле PR.

## Границы изменений

Новые `.github/scripts/v42_discovery_inputs.py`, `v42_discovery_candidates.py` и новые `test_v42_discovery_inputs.py`, `test_v42_discovery_candidates.py` в том же каталоге; существующие `v42_source_independence.py`, `v42_rpki_rov.py`, `v42_asn_admission.py`, `audit_v42_ground_truth.py`.

## Задачи

- [ ] Определить `DiscoveryObservation` и `DiscoveryCandidate` v1. Поля: source/revision/digest/lineage/AF, retrieval/observation time, scope, evidence/availability status, confidence/needs_review. Результат — агрегат и candidates для reviewer. Добавить тест, что Discovery rows не валидируются как `AUTO_APPROVED`, HOLD или production policy input.
- [ ] Изолировать адаптеры IPinfo Lite и IPLocate с отдельными fixtures и metadata. Country/ASN/AF, CSV/MMDB schema, digest/size bounds, token только для Lite, без логов с query secret. IPLocate фиксировать по commit/version. Сохранить источник, версию и лицензию CC BY-SA 4.0 в provenance, передавать lineage при join/merge. Считать независимость отдельной проверкой, а не следствием разных брендов.
- [ ] Ввести fail-closed export policy для CC BY-SA входов и любого артефакта, который сохраняет их построчное сопоставление или позволяет реконструировать IP/CIDR/ASN списки. Такой вывод остаётся внутри изолированного job или в отдельно одобренном закрытом хранилище. Запретить его upload в Actions artifacts публичного репозитория, cache, Release, публичный `locked-inputs-cas`, CDN, публичные Issues/comments/summaries и Core/Admission/HOLD. Для публичной сводки разрешить только заранее определённую нереконструируемую aggregate schema без rows, ключей адресов и provenance payload; если сводка ссылается на результат базы, указать IPinfo Lite/IPLocate, ссылку на источник, версию и CC BY-SA 4.0. Атрибуция не разрешает экспорт строк. Для публичного `locked-inputs-cas` проверить отказ для исходных строк, реконструируемых производных данных и данных со смешанным или неизвестным происхождением, включая вложения в архивы и манифесты. Проверить отказ для неизвестного типа экспорта; CI wiring фиксируется в #165.

- [ ] Geofeed RFC 8805/9632: HTTPS разрешённых origins, scope/authority/containment, timestamps, redirects/size, подписанный/неподписанный evidence. ROV переиспользует validator по (prefix, origin, maxLength), MOAS по каждому origin, VRP freshness/AF completeness. `ALL_INVALID` и подтверждённые foreign/CDN — review quarantine/deprioritization; `NOT_FOUND`, unknown и смешанные verdicts сохраняются.
- [ ] Предфильтрация exact union кандидатов вне текущих RU, PRIVATE, hard masks. Не ранжировать широкие supernet из внимания к одному more-specific. Измерять v4/v6 отдельно, precision@K, recall на frozen holdout, unique verified leads, UNKNOWN и cost. Сравнить v2fly, BY и ipsum с альтернативами до любых retire.
- [ ] Пилоты официальных Cloudflare, AWS, Google, Fastly, Azure, Oracle и облегчённых BGP таблиц включать отдельно. Указать authority/region/service, лицензию, freshness, MOAS/peer limits; без blanket exclusion и без использования как Core fallback. Отсутствующие лицензии, quota или SLA оставлять как open pilot items.

## Проверки и критерии готовности

`python3 -m pytest -q .github/scripts/test_v42_discovery_inputs.py .github/scripts/test_v42_discovery_candidates.py .github/scripts/test_v42_source_independence.py .github/scripts/test_v42_rpki_rov.py .github/scripts/test_v42_asn_admission.py`. Офлайн тесты на scoped geofeed, stale VRP, MOAS, shared lineage, missing producer, secret redaction и отрицательные проверки public export/Core consumption. Пилоты с крупными или лицензируемыми входами считать отдельной готовностью, отчёт без сырого коммерческого набора.

## Общие ограничения

- Core не принимает сторонние country/ASN labels как основание для DIRECT, hard policy или HOLD. Сохраняются PRIVATE, mandatory, effective P08, P09–P11, protected eligible coverage и клиентские имена v41.
- При сравнении использовать одинаковые pinned Core inputs, source/manifest SHA, UTC as-of и tool digests. Нужен двусторонний exact interval diff по обеим AF, а также отдельная byte parity клиентских файлов. Нулевой net count, SKIPPED, UNKNOWN и timeout не дают PASS.
- Использовать hash-verified Python CI requirements, Ruff 0.17.6, закреплённые Go и компиляторы из CI. Не отправлять raw feeds, большие архивы или credentials в PR. Не менять release, cdn и snapshot tags из рабочего PR.

## Продолжение из чата с GitHub API

1. Перед реализацией каждого PR прочитать актуальный SHA `main`, текущий `head.sha` и статус зависимостей. Запросить `GET /compare/{main_sha}...{head_sha}` и записать оба SHA и `behind_by`. При `behind_by=0` ветка уже синхронизирована. При `behind_by>0` сначала перенести работу на свежий `main`: rebase для локальной ветки, которая ещё не опубликована, или согласованное обновление опубликованной ветки. В API-режиме при разрешённой политике использовать `PUT /pulls/{number}/update-branch` с `expected_head_sha`. Для rebase опубликованной ветки получить разрешение мейнтейнера на переписывание истории, сохранить чужие коммиты и сверить ожидаемый head. После синхронизации заново подтвердить `behind_by=0` и проверить diff, включая этот план в `docs/audit/`. При конфликте или требовании линейной истории, которое невозможно выполнить через API, зафиксировать блокер. Номер PR сохраняется.
2. Добавлять реализацию и тесты в **эту head-ветку**, небольшими проверяемыми коммитами. Поддерживаемый API-путь включает Git trees/commits/refs или Contents API с текущим blob SHA. Перед обновлением ref повторно прочитать head и использовать fast-forward, без force. При изменившемся head сверить правки перед новой попыткой.
3. Для каждого пункта проверить отказ до исправления и успех после него, когда это применимо. В API-режиме подтвердить CI через `GET /commits/{sha}/check-runs`, `GET /actions/runs/{id}/jobs` и metadata с digest итоговых artifacts. Запуск без требуемого теста или шага отметить как skipped/unrun. При необходимости запускать соответствующий диагностический workflow только при доступном workflow и разрешении на запуск.
4. Обновить тело этого PR с результатами и SHA/run IDs, отметить выполненные пункты в плане. Учитывать актуальный main и зависимости, заново проверять изменившийся head. Перед переводом из draft проверить все условия приёмки, разрешить review comments и записать блокеры. Слияние и включение production default остаются отдельными решениями мейнтейнера.
