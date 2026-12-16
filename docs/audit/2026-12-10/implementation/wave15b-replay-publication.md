# Волна 15B.4 — привязать replay и staging к поколению Core

> Для исполнения по шагам используйте `superpowers:executing-plans`, если навык доступен. Отмечайте выполненные проверки на текущем SHA.

**Цель.** Новый Core-кандидат готовится, восстанавливается и проходит локальный staging без advisory, а старые поколения продолжают воспроизводиться.

**Контекст.** [F-017](../FINDINGS.tsv#L18), [Wave 7C](wave7c_loo_raw_isolation.md) и [контрольный снимок](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-49033687449.1).

Publication candidate восстанавливает bundles и сравнивает health по закреплённому предыдущему поколению, поэтому изменение только downloader/overlay недостаточно. Контрольный latest replay подтвердил все восемь клиентов/checksums.

**Зависимости.** Волна 15B.3. Ссылки находятся в теле PR.

## Границы изменений

`.github/scripts/bundle_v41_registry_inputs.py`, `v41_release_manifest.py`, `verify_v41_snapshot_replay.py`, `replay_v41_offline.sh`, `verify_v41_publication_candidate.sh`, `v41_publication_generation.py`, `.github/workflows/geoip-v41.yml` (фактический pre-stage вызов reviewed IPv6 admission), `.github/scripts/test_v41_publication_workflow.py`, `.github/scripts/test_v41_publication_candidate.py`.


Обязательный publisher step до staging сейчас передаёт `--hydra`: CLI требует аргумент, сверяет SHA-256 и разбирает файл; у прежнего `v42-authoritative-core` результат разбора уже не участвует в исключениях. [Publish workflow:1614–1622](https://github.com/SpeedeMiner/Geoip-ru-server/blob/922b0c7a2a47dd5dc67e7f3dc1fd2162ebda7907/.github/workflows/geoip-v41.yml#L1614-L1622) · [Validator:81–119](https://github.com/SpeedeMiner/Geoip-ru-server/blob/922b0c7a2a47dd5dc67e7f3dc1fd2162ebda7907/.github/scripts/v41_reviewed_ipv6_admission.py#L81-L119)

## Задачи

- [ ] Версионировать replay inventory и release profile. Выбирать обязательные архивы и members по generation manifest плюс verified source catalog. Повторить проверки path/symlink/size/hash/source binding. Строго проверять отсутствие mixed schemas.
- [ ] Для Core bundle сохранить pinned RIR/IANA/PRIVATE/RIS/ipverse/hard sources, compiler digests, review_as_of, predecessor/HOLD context и policy checks. Для старых снимков переключаться по их manifest и exact source commit; архивы, schema и client names сохраняются.
- [ ] Использовать общий валидатор replay и инвентарь `SCHEMAS` из `verify_v41_snapshot_replay.py`. Для схем 1–3 покрыть legacy и historical v42: восстановить один закреплённый снимок каждой схемы из versioned Release и через локальный CAS fixture. Для обоих транспортов привязать снимок к versioned tag, точному коммиту релиза и независимо закреплённому SHA-256 исходного манифеста. Сверить SHA-256 исходных assets, выполнить `restore-inputs` на точном source commit и подтвердить побайтовое совпадение клиентских файлов. Проверить отказ при неизвестной схеме, смешанном инвентаре, неверном pin или digest и отсутствующем объекте. [Контракт #167](https://github.com/SpeedeMiner/Geoip-ru-server/blob/db2cc83cd5efb4725cbea2e28a6c1addb4bb7afd/docs/audit/2026-12-10/implementation/v42_locked_inputs_cas.md#L42-L52)
- [ ] Для нового release profile Core проверить replay из versioned Release, staging и rollback при недоступном `locked-inputs-cas`. Явно зафиксировать поддержку профиля в CAS. При её добавлении проверить тот же Core-снимок через оба транспорта и сохранить байты прежних снимков, их schemas, pins и объекты. Для неподдерживаемого профиля CAS отклоняет инвентарь. Публичный seed выполняется отдельно после проверки допустимости экспорта.
- [ ] Проверить HOLD round-trip при восстановлении проверенного поколения и при staging. Из manifest восстанавливаются точное UTC effective-as-of, исходный `first_failed_at`, exact scope, предшествующий DAT и digest начального/предыдущего манифеста. Contract regression на pinned input должен доказать включительную границу 172800 с и отказ на 172801 с после restore, а также отказ при отсутствующем, неверном или просроченном контексте и отсутствие продления после повторного события/pending resume. Исторические legacy retention records и пустой v42 ledger не являются положительным доказательством нового HOLD.
 
- [ ] Обновить обязательный шаг `Verify reviewed IPv6 admission in the downloaded candidate` в publish перед `Stage the versioned snapshot tag`. Пусть проверенный generation manifest определяет согласованный с #161 профиль. Для нового Core не передавать `--hydra`, не включать файл в required candidate inventory и не восстанавливать его через cache/alias. Для старых контрактов сохранить `--hydra` и привязку к точному кандидату. Сохранить обработку pending поколения по его исходным проверенным данным и условия текущего fresh-candidate шага.
- [ ] Проверить тот же production caller локально или в read-only staging preflight, без записи refs и публикации. На восстановленном новом Core-артефакте с физически отсутствующим Hydra обязательный шаг проходит, а подмена DAT/таблиц/CORE/BYOIP останавливает выполнение до staging. Для старых профилей проверить успех с проверенным Hydra и отказ при отсутствии или несовпадении SHA. Записать заключение конкретного шага в результатах C/E/G из #159. Статический тест YAML должен ловить безусловный `--hydra` и пропуск reviewed gate.

- [ ] Провести локальный staging для нового профиля и frozen old snapshots. Тестировать источник предыдущего health на переходе профилей, pending resume по исходному run/attempt, corruption before promote, устаревший predecessor при compare-and-swap релиза и rolling/CDN mismatch repair. Не менять default publisher в этом PR.
- [ ] Зафиксировать поддерживаемые profile transition/rollback в `docs/V41_OFFLINE_SNAPSHOT_REPLAY.md`. При partial publication использовать bound repair поколения; дефект policy откатывать PR и проверенной новой публикацией. Snapshot tags и старые manifests сохранять.

## Проверки и критерии готовности

`python3 -m pytest -q .github/scripts/test_verify_v41_snapshot_replay.py .github/scripts/test_v41_release_manifest.py .github/scripts/test_v41_publication_candidate.py .github/scripts/test_v41_publication_workflow.py .github/scripts/test_v41_reviewed_ipv6_admission.py .github/scripts/test_build_v41_srs.py .github/scripts/test_build_v41_mrs.py`. Offline replay минимум legacy + historical v42 + Core на подходящих поддерживаемых снимках. Принятую приёмку Core A–E (#160/#161, решение владельца 16.12.2026) использовать как evidence, не повторять. Собственные generation/restore/staging проверки (включая C/E/G для фактического caller) и F–J в объёме #163 выполняются на закреплённых входах с нулевой двусторонней дельтой, 4 binaries + 4 sidecars byte parity, hard/guards и restore/staging проходят.

## Общие ограничения

- Core не принимает сторонние country/ASN labels как основание для DIRECT, hard policy или HOLD. Сохраняются PRIVATE, mandatory, effective P08, P09–P11, protected eligible coverage и клиентские имена v41.
- При сравнении использовать одинаковые pinned Core inputs, source/manifest SHA, UTC as-of и tool digests. Нужен двусторонний exact interval diff по обеим AF, а также отдельная byte parity клиентских файлов. Нулевой net count, SKIPPED, UNKNOWN и timeout не дают PASS.
- Использовать hash-verified Python CI requirements, Ruff 0.17.6, закреплённые Go и компиляторы из CI. Не отправлять raw feeds, большие архивы или credentials в PR. Не менять release, cdn и snapshot tags из рабочего PR.

## Продолжение из чата с GitHub API

1. Перед реализацией каждого PR прочитать актуальный SHA `main`, текущий `head.sha` и статус зависимостей. Запросить `GET /compare/{main_sha}...{head_sha}` и записать оба SHA и `behind_by`. При `behind_by=0` ветка уже синхронизирована. При `behind_by>0` сначала перенести работу на свежий `main`: rebase для локальной ветки, которая ещё не опубликована, или согласованное обновление опубликованной ветки. В API-режиме при разрешённой политике использовать `PUT /pulls/{number}/update-branch` с `expected_head_sha`. Для rebase опубликованной ветки получить разрешение мейнтейнера на переписывание истории, сохранить чужие коммиты и сверить ожидаемый head. После синхронизации заново подтвердить `behind_by=0` и проверить diff, включая этот план в `docs/audit/`. При конфликте или требовании линейной истории, которое невозможно выполнить через API, зафиксировать блокер. Номер PR сохраняется.
2. Добавлять реализацию и тесты в **эту head-ветку**, небольшими проверяемыми коммитами. Поддерживаемый API-путь включает Git trees/commits/refs или Contents API с текущим blob SHA. Перед обновлением ref повторно прочитать head и использовать fast-forward, без force. При изменившемся head сверить правки перед новой попыткой.
3. Для каждого пункта проверить отказ до исправления и успех после него, когда это применимо. В API-режиме подтвердить CI через `GET /commits/{sha}/check-runs`, `GET /actions/runs/{id}/jobs` и metadata с digest итоговых artifacts. Запуск без требуемого теста или шага отметить как skipped/unrun. При необходимости запускать соответствующий диагностический workflow только при доступном workflow и разрешении на запуск.
4. Обновить тело этого PR с результатами и SHA/run IDs, отметить выполненные пункты в плане. Учитывать актуальный main и зависимости, заново проверять изменившийся head. Перед переводом из draft проверить все условия приёмки, разрешить review comments и записать блокеры. Слияние и включение production default остаются отдельными решениями мейнтейнера.
