# Волна 15B.1 — разделить каталоги источников и нормализацию Core

> Для исполнения по шагам используйте `superpowers:executing-plans`, если навык доступен. Отмечайте выполненные проверки на текущем SHA.

**Цель.** Иметь явный Core inventory и shadow extraction, где geo-advisory отсутствует физически.

**Контекст.** [F-017](../FINDINGS.tsv#L18), [Wave 7C](wave7c_loo_raw_isolation.md) и [контрольный снимок](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-49033687449.1).

На штатном replay физическое выключение v2fly и Loyalsoldier RU/BY упирается в Go extract, далее фиксированный inventory повторно проверяет `v42_reports.reports`. Одиночные materialized LOO подтвердили нулевую дельту.

**Зависимости.** Волна 15A. Ссылки находятся в теле PR.

## Границы изменений

`.github/scripts/v42_sources.py`, `.github/data/v41-upstream-sources.json`, `.github/scripts/download_v41_upstream_sources.py`, `.github/scripts/geoip-v37-builder/extract.go`, `v42_normalized_inputs.py`, `v42_reports.py`, `validate_v41_base_artifacts.py` под `.github/scripts/`.

## Задачи

После Go cutover (#193) прежние три пункта реализованы и проверены на историческом HEAD `27cadb9dbd928d9381d9edaca3f85de99123cff0`, но удалённые Python-компоненты не восстанавливаются. Отметки ниже относятся к нативной Go-реализации. Исторические коммиты сохранены в ancestry; доказательства в описании PR не переносятся автоматически на новый HEAD.

- [x] Добавить тесты проекции `core-v42`, `discovery-v42`, `legacy/reference`, с точными allowlist и required source checks. Зафиксировать раздельные routing, availability, integrity и history roles. Отделить Loyalsoldier PRIVATE от RU/BY по файлам, сохранив pinned source identity PRIVATE. В Discovery v2fly DAT/checksum остаются атомарной парой.
- [x] Реализовать shadow-выбор профиля в fetch/extract. Ввести нормализованный `v42-core-v1` с явным `source_profile`, точным списком Core ID, raw/input/set digests и полной PRIVATE. Добавить dispatch reader по версии, строгие keys/status/path/size/hash проверки. Для существующего `v42-normalized-v1` сохранить schema и поведение исторического reader.
- [x] Развести валидаторы core manifest и discovery diagnostics. В Core report обязательны метрики Core и reconciled totals. Discovery report хранит категории, исходные digests/bytes и typed availability. Запрещены фиктивные пустые DAT или `downloaded` placeholders.
- [x] Подключить Core normalization только в диагностический shadow, проверить A/B на реальных raw-файлах. Оставить текущий publisher default до Wave 15D.

## Native Go: первый шаг

`geoip-ctl fetch upstream --profile core-v42|discovery-v42` проецирует rolling catalog через `internal/upstream`. Legacy/reference/v42 сохранены. Новые профили требуют свежего output/provenance. Discovery transport failure записывается как `discovery-unavailable` для всей группы без placeholder, v2fly DAT/checksum сохраняются парой, integrity errors не подавляются. Локальные тесты проекции и fetch, включая RED/GREEN, пройдены; exact-HEAD CI ещё обязателен.

Native reader: `geoip-ctl audit normalized --normalized <dir> [--core-raw <isolated-raw-dir>]` проверяет schema и digest bindings; Core требует raw-каталог и строгий verifier, production binding по-прежнему принимает только историческую схему. Раздельные диагностические отчёты: `geoip-ctl audit core-report` (реконсилирует `v42-core-v1`, audit TSV и финальную `PRIVATE` через `internal/ipset`) и `geoip-ctl audit discovery-report` (проверяет 6 файлов Discovery, typed availability `available`/`unavailable`, запрет placeholders/пустых DAT и атомарную пару `v2fly`). Нативный shadow A/B (`geoip-ctl audit core-shadow`) подключён только в read-only `v42-audit-source-loo.yml` для закреплённого снимка `49033687449.1` после подтверждения 8/8 historical client parity.

## Shadow extraction (историческая реализация, нативный перенос pending)

В свежем диагностическом каталоге: fetch с `--profile core-v42`, сохранить идентичность
закреплённых IANA-файлов и Loyalsoldier PRIVATE; затем `V42_EXTRACT_PROFILE=core-v42 <builder> extract <raw-dir> <fresh-output-dir>`.
Для чтения `v42-core-v1` передавать `NormalizedInputs(output, raw_dir=raw)`; manifest
проверяет raw и нормализованные файлы, но не заменяет внешнюю верификацию pinned snapshot.
Не устанавливать этот профиль в production workflow. Обычный `extract` без переменной
и исторический `v42-normalized-v1` остаются прежними.

Отдельные диагностические отчёты: `v42_reports.core_report(output, raw_dir)`
проверяет исходные sets, PRIVATE после carve-outs и согласованность audit tables.
`v42_reports.discovery_report(raw_dir, provenance)` принимает только отдельную
Discovery provenance и проверяет digests/bytes, категории и v2fly pair.
Fetch `--profile discovery-v42` требует свежие outputs; при transport outage
возвращает `discovery-unavailable` для группы без файлов. Ошибка integrity
остаётся ошибкой. Эти отчёты не являются входом admission или HOLD.

Shadow A/B подключён к существующему read-only Wave15A correctness workflow,
только `49033687449.1 / baseline`. Historical replay должен сначала подтвердить
все восемь client/checksum assets, затем текущий Core extractor получает отдельный
каталог из трёх raw-файлов (без шести advisory). Report содержит raw/normalized/tool
digests, pinned pre-overlay hash, двусторонний exact interval diff RU/PRIVATE и P01–P06.
Нулевой net count без нулевых added/removed не принимается. Исторические P10/P11
guard evidence сохраняются отдельно; этот эксперимент не запускает Core overlay
или publication, не доказывает shadow P08–P11/final protected/client parity (15B.4).
Результат сохраняется в `wave15a-49033687449.1-baseline/report.json` как `core_shadow`.
 
## Проверки и критерии готовности

Для нативной версии: `gofmt`, `go vet ./...`, `go test -mod=readonly ./...`, `go test -mod=readonly -race ./...` и пассивный PR CI точного HEAD. Портировать проверки исторического контракта в текущие Go-пакеты; закреплённый replay и ZERO DIFF остаются обязательными. Исторические команды ниже — для предыдущего HEAD, не для восстановления Python.

`python3 -m pytest -q .github/scripts/test_v42_normalized_inputs.py .github/scripts/test_download_v41_upstream_sources.py .github/scripts/test_v42_legacy_compat.py` и `(cd .github/scripts/geoip-v37-builder && go test -mod=readonly ./...)`. Проверить missing critical/raw hash/normalized hash, отсутствие обоих v2fly файлов, PRIVATE category и byte-identical исторический replay. Сохранить hash shadow pre-overlay и differential report. Полный release parity принимает 15B.4.

## Общие ограничения

- Core не принимает сторонние country/ASN labels как основание для DIRECT, hard policy или HOLD. Сохраняются PRIVATE, mandatory, effective P08, P09–P11, protected eligible coverage и клиентские имена v41.
- При сравнении использовать одинаковые pinned Core inputs, source/manifest SHA, UTC as-of и tool digests. Нужен двусторонний exact interval diff по обеим AF, а также отдельная byte parity клиентских файлов. Нулевой net count, SKIPPED, UNKNOWN и timeout не дают PASS.
- Использовать hash-verified Python CI requirements, Ruff 0.17.6, закреплённые Go и компиляторы из CI. Не отправлять raw feeds, большие архивы или credentials в PR. Не менять release, cdn и snapshot tags из рабочего PR.

## Продолжение из чата с GitHub API

1. Перед реализацией каждого PR прочитать актуальный SHA `main`, текущий `head.sha` и статус зависимостей. Запросить `GET /compare/{main_sha}...{head_sha}` и записать оба SHA и `behind_by`. При `behind_by=0` ветка уже синхронизирована. При `behind_by>0` сначала перенести работу на свежий `main`: rebase для локальной ветки, которая ещё не опубликована, или согласованное обновление опубликованной ветки. В API-режиме при разрешённой политике использовать `PUT /pulls/{number}/update-branch` с `expected_head_sha`. Для rebase опубликованной ветки получить разрешение мейнтейнера на переписывание истории, сохранить чужие коммиты и сверить ожидаемый head. После синхронизации заново подтвердить `behind_by=0` и проверить diff, включая этот план в `docs/audit/`. При конфликте или требовании линейной истории, которое невозможно выполнить через API, зафиксировать блокер. Номер PR сохраняется.
2. Добавлять реализацию и тесты в **эту head-ветку**, небольшими проверяемыми коммитами. Поддерживаемый API-путь включает Git trees/commits/refs или Contents API с текущим blob SHA. Перед обновлением ref повторно прочитать head и использовать fast-forward, без force. При изменившемся head сверить правки перед новой попыткой.
3. Для каждого пункта проверить отказ до исправления и успех после него, когда это применимо. В API-режиме подтвердить CI через `GET /commits/{sha}/check-runs`, `GET /actions/runs/{id}/jobs` и metadata с digest итоговых artifacts. Запуск без требуемого теста или шага отметить как skipped/unrun. При необходимости запускать соответствующий диагностический workflow только при доступном workflow и разрешении на запуск.
4. Обновить тело этого PR с результатами и SHA/run IDs, отметить выполненные пункты в плане. Учитывать актуальный main и зависимости, заново проверять изменившийся head. Перед переводом из draft проверить все условия приёмки, разрешить review comments и записать блокеры. Слияние и включение production default остаются отдельными решениями мейнтейнера.
