# Волна 15A — добавить воспроизводимый runner матрицы A–L

> Для исполнения по шагам используйте `superpowers:executing-plans`, если навык доступен. Отмечайте выполненные проверки на текущем SHA.

**Цель.** Превратить результаты аудита в повторяемую проверку Core на реальных снимках и выпускать компактное доказательство по каждому сценарию.

**Контекст.** [F-017](../FINDINGS.tsv#L18), [Wave 7C](wave7c_loo_raw_isolation.md) и [контрольный снимок](https://github.com/SpeedeMiner/Geoip-ru-server/releases/tag/geoip-v41-snapshot-49033687449.1).

На `49033687449.1` (release `064e4d639af2c016d00afaa554be1d097fa1a2b9`, source `620f8f10ef1dd1dc55d2ec912d4fb3e0f61e9b81`, manifest SHA-256 `a33b1706d6b936f326678680d41c1067b97e0ba7a21a0d2f17d2b54ea215e69d`, DAT `0e1c7de3567dac8f1b485888656b81f8ca12938ff8dd2649b7c3b1c19dec75e5`) проверены 16 assets, restore 28 файлов, replay 8 client/checksum files, hard/Global/Telegram gates. 10 измерений и 4 `requires_builder_hook`. Восемь advisory-исключений не изменили RU/PRIVATE/маски. Raw deletion A–E блокировало extract, same-size v2fly corruption блокировало reports, ipresolve raw повтор дал ноль за 385,95 с. Без subnet ушло 372 896 IPv4 из P08. Без RIS ушло 256 IPv4 из RU, P11 SKIPPED. Без Loyalsoldier PRIVATE потеря 255 IPv4 при built-in+IANA. Без ipverse индекс падает, при сравнении RU-origin ipverse и RIS соответственно 1 536/35 721 уникальных IPv4. Это локальный прогон, отдельного GitHub Actions run нет. Исторические [Wave 0](wave0_loo_results.md) и [Wave 7C](wave7c_loo_raw_isolation.md) — отдельные данные.

**Зависимости.** Начальный PR серии. Может фиксировать NO-GO для неизменённого Core.

## Границы изменений

`.github/scripts/audit_v42_source_loo.py`, новые `audit_v42_wave15a.py` и `test_audit_v42_wave15a.py`, `.github/workflows/v42-audit-source-loo.yml`.

## Задачи

- [ ] Зафиксировать fixture manifest v1. Поля: snapshot tag/release SHA, source SHA, независимый release-manifest SHA-256, DAT/остальные client digests, predecessor SHA, `review_as_of`, HOLD context, tool digests, размеры и SHA архивов. Базовые снимки `48506923416.1` и `49033687449.1`, плюс снимок с непустым protected/guard control. Недостающий реальный контроль обозначить `not_run` с причиной.
- [ ] Добавить CLI `audit_v42_wave15a.py --fixture FILE --case ID --out DIR`. Повторно использовать `verify_v41_snapshot_replay.py restore-inputs/compare-client`, `replay_v41_offline.sh`, штатный Go-индекс и существующий LOO oracle. Проверить source/profile, отдельный non-root network namespace, read-only inputs и разные output dirs. Сохранить оригинальный provenance baseline, создать собственный provenance variation.
- [ ] A — снять v2fly DAT и sidecar, B — Loyalsoldier RU и BY при сохранении PRIVATE, C — Hydra raw и attribution, D — W1ZARDZ raw, E — A+B+C+D вместе. F — materialized resolver-only и отдельно raw ipresolve с historical alias и без него. G — E+F плюс IP/ipsum/Community/Re-filter и v38 diagnostic baggage, при сохранении current subnet/RKN/Telegram. H — deny advisory egress независимо от Core, включая path-level RU/BY при разрешённом PRIVATE на общем origin. I — same-length corruption/truncation/checksum mismatch реального объекта и negative control critical corruption. J — старый настоящий digest с исходным observation time и истекшим TTL. Для ещё отсутствующего Core hook вернуть `requires_builder_hook` и фактический этап блокировки.
- [ ] K — сравнить published PRIVATE с built-in+IANA и IANA-only после carve-outs; собрать и декодировать PRIVATE SRS. L — отсутствие/устаревание ipverse при здоровых RIR+RIS, отдельно loss of RIS и read-only сравнение с candidate BGP fallback. Учитывать origin sets/MOAS, peers, freshness, обе AF и independently attributed lineage. Ненулевой diff либо guard SKIPPED блокирует замену. K/L диагностические, никакого automatic fallback.
- [ ] Ввести JSON-результат `v42-wave15a-v1`: case/status/reason, входные identity, двусторонние exact interval deltas по RU, PRIVATE, mandatory, raw/effective P08 и P09–P11, protected eligible sets; 4 клиента + sidecars, guard and HOLD results, wall/CPU/peak RSS/disk/transfer bytes по стадиям и retry. Неизмеренное поле = null со статусом. 300 с первоначальный, 600 с отдельный retry, сохранять обе попытки; не выдавать timeout за нулевую дельту.
- [ ] Подключить запуск в существующий диагностический workflow или отдельный read-only job. Выходной агрегат доступен как Actions artifact, сырой материал остаётся в изолированном workspace. В PR привести run/attempt и fixture SHAs.

## Проверки и критерии готовности

`python3 -m pytest -q .github/scripts/test_audit_v42_source_loo.py .github/scripts/test_audit_v42_wave15a.py .github/scripts/test_verify_v41_snapshot_replay.py .github/scripts/test_v42_hold.py`. Оригинальный replay совпадает по 8 файлам до сравнений. Измерить baseline + доступные варианты на реальном снимке. Для слияния диагностического runner допустимы явно зарегистрированные NO-GO на текущем Core; для смены default нужны A–J с полным ZERO DIFF.

## Общие ограничения

- Core не принимает сторонние country/ASN labels как основание для DIRECT, hard policy или HOLD. Сохраняются PRIVATE, mandatory, effective P08, P09–P11, protected eligible coverage и клиентские имена v41.
- При сравнении использовать одинаковые pinned Core inputs, source/manifest SHA, UTC as-of и tool digests. Нужен двусторонний exact interval diff по обеим AF, а также отдельная byte parity клиентских файлов. Нулевой net count, SKIPPED, UNKNOWN и timeout не дают PASS.
- Использовать hash-verified Python CI requirements, Ruff 0.17.6, закреплённые Go и компиляторы из CI. Не отправлять raw feeds, большие архивы или credentials в PR. Не менять release, cdn и snapshot tags из рабочего PR.

## Продолжение из чата с GitHub API

1. Открыть этот PR и получить его номер, `head.ref`, `head.sha`, `base.ref` и статус зависимостей. Читать исходники и тесты по SHA, который будет проверяться.
2. Добавлять реализацию и тесты в **эту head-ветку**, небольшими проверяемыми коммитами. Поддерживаемый API-путь включает Git trees/commits/refs или Contents API с текущим blob SHA. Перед обновлением ref повторно прочитать head и использовать fast-forward, без force. При изменившемся head сверить правки перед новой попыткой.
3. Для каждого пункта проверить отказ до исправления и успех после него, когда это применимо. В API-режиме подтвердить CI через `GET /commits/{sha}/check-runs`, `GET /actions/runs/{id}/jobs` и metadata с digest итоговых artifacts. Запуск без требуемого теста или шага отметить как skipped/unrun. При необходимости запускать соответствующий диагностический workflow только при доступном workflow и разрешении на запуск.
4. Обновить тело этого PR с результатами и SHA/run IDs, отметить выполненные пункты в плане. Учитывать актуальный main и зависимости, заново проверять изменившийся head. Перед переводом из draft проверить все условия приёмки, разрешить review comments и записать блокеры. Слияние и включение production default остаются отдельными решениями мейнтейнера.
