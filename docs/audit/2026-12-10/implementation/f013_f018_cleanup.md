# F-013 / F-018 — итоговый отчёт внедрения GeoIP v42

## База, область и критерии приёмки

- PR #156, ветка `fix/v42-f013-f018-overrides-checks-cleanup`, base main `648f95f77e91ebb9ca7f4ac0e977e5726e64195a`, tree `71b78d5ff17c4e3a7b3890bccfd810c81322ffed`. FINDINGS.tsv и отложенные контракты #135 перепроверены по коду этого main.
- Архитектура v42 Authoritative Core, имена/категории/форматы публикации v41 неизменны. Production-реестры, Go-builder, HOLD, обязательные hard exclusions, механизмы публикации и их разрешения не изменены.
- Прежняя редакция отчёта и подробные промежуточные контрольные точки сохранены в истории PR. Ниже одна актуальная матрица; результаты всегда привязаны к фактически проверенному SHA, не к произвольной последующей редакции документа.
- Пользователь явно разрешил Ready for Review и Squash and Merge только после полного выполнения критериев. Никакой ручной production dispatch, записи напрямую в main/release/cdn или force push.

## Точные изменения

### Fixes F-013 — корректный пустой static override registry

| Файл (относительно .github/scripts) | Изменение |
| --- | --- |
| v41_static_overrides.py | Общий структурный parser `parse_overrides` и файловый reader `read_overrides`. Точный header-only TSV допустим; missing, zero-byte, comment-only без заголовка, неверная схема, malformed rows, дубли CIDR, default route, неканонические сети/даты, некорректные ASN и пустой reason отклоняются. |
| v42_maintenance_actions.py | Единый parser для исходного и предложенного TSV; валидация до изменения файла. Удаление последнего pin допустимо только при `fixed_input_comparison=PASS` и `bgp_loss_resilient=PASS` и остальных обязательных evidence gates. |
| v42_review_schedule.py | Единый reader; корректный пустой инвентарь review, без фиктивного обязательного pin. |
| test_v41_static_overrides.py; test_v42_pr_c_maintenance_and_review.py; test_v42_shared_infra.py | Позитивные, негативные и граничные тесты схемы, последнего pin, отказа без evidence, review, independent coverage и PRIVATE/hard masks IPv4/IPv6. |

Контракт существующего TSV не расширен: reason, ASN, added_date, review_after. `review_after` — срок ревью, а не автоматический срок удаления pin; отдельная политика HOLD ≤48h сохранена. Два действующих pin и blob реестра `56b9b4763031e45898a7e3c6f40e19f4be19265b` неизменны. Нулевой список pin не отменяет независимые критерии допуска. Частичное пересечение с PRIVATE/hard исключается существующими масками. Изначальный коммит F-013: `3046db7be2cea1440a0285dc79783daf0192dc09`.

### Fixes F-018 — исторические проверки отдельно от production

| Файл | Изменение |
| --- | --- |
| .github/workflows/geoip-v41.yml | Убраны выбор исторических экспериментов по имени PR-ветки и одноразовые исторические шаги. Сохранены текущий обязательный replay, pinned Hydra post-PR68, все активные гейты, legacy fallback, publish и publish-preflight. |
| .github/scripts/v41_snapshot_replay_gate.sh | Общий current replay только для pull_request; исторические режимы только для workflow_dispatch. Изоляция non-root/netns, явный as_of, аутентификация manifest/inputs, сравнение клиентских артефактов. Исторические эксперименты используют оригинальный policy SHA и соответствующий Go builder; shared A/B имеет отдельные восстановленные RIS-каталоги. |
| .github/workflows/v42-historical-audit.yml | Read-only manual-only audit (contents/actions read); явные case, candidate_run_id, candidate_manifest_sha256. Проверяет происхождение candidate, SHA/tree и все assets. Исторические manifest/inputs закреплены; ошибки/отсутствие доказательств блокируют audit, без continue-on-error. 11 retired feeds закреплены по исходным URL, размерам и SHA-256; rolling подмена запрещена. |
| .github/scripts/test_v42_historical_audit.py | Регрессии сохранения активных гейтов, ручного-only запуска, pinned source/artifact, fail-closed загрузок, запрещённых событий и Bash syntax. |

Изначальный коммит F-018: `d0b9e5e073ad42a978599e22b75b26b599f417ad`. Исторические исправления `57698ea0d98eac429bd1fe2c91c3e5d4dbe10f2b` с двумя корректирующими коммитами до `1f858f2fa1a0bbb750dfe2dbf87ea1c2c54f7e37`. Временный caller, PR-guard, manifest output и acceptance workflow удалены; очищенный tree `487d4f334fb0bcaa2ec05084324c36139eb7698e` (HEAD `2dcaa4a1d200d98660fe3760750535330643e6fe`). Исторические исполняемые тела сохранены побайтово относительно проверенной матрицы 9/9. Данный отчёт — дополнительная документационная правка; она не отменяет необходимость проверки точного нового HEAD.

## Единая актуальная матрица активных проверок

Обозначения: **P** — фактический успешный Full Build/CI на `1f858f2fa1a0bbb750dfe2dbf87ea1c2c54f7e37` (49020856253, 49020856338, 49020856264, 49020856326); **C** — независимый replay точного очищенного SHA `2dcaa4a1d200d98660fe3760750535330643e6fe` (49026204861, job 150799184051), включая named regressions. **BLOCKED** — приёмка нового HEAD ещё не доказана; **N/A** — режим вне данного PR или не обязательный гейт. Указание P/C не означает PASS для следующего SHA. Все строки относятся к сохранённым действующим проверкам и их границам в рамках F-013/F-018; диагностические проверки не становятся admission gates.

| Проверка | Скрипт/Workflow | Что защищает | Режим fail-closed | Статус |
| --- | --- | --- | --- | --- |
| Lint / syntax / Go | geoip-v41-lint.yml | YAML, Python compile, Ruff, ShellCheck, Go fmt/vet/tests, publication boundaries | Да, обязательный lint | P PASS; C lint PASS (49026236364); новый HEAD BLOCKED |
| Full Build / unit suite | geoip-v41.yml / build; requirements-ci-tests.txt | Полнота pytest/xdist, Go tests, рабочий candidate | Да, обязательный build, контроль числа выполненных тестов | P PASS; новый HEAD BLOCKED |
| F-013 static schema | v41_static_overrides.py; test_v41_static_overrides.py | Только точный header-only либо валидные строки | Да, ошибка чтения/схемы/значений | P PASS 7 CLI; C named tests PASS; новый HEAD BLOCKED |
| F-013 maintenance/review | v42_maintenance_actions.py; v42_review_schedule.py; v42-daily-maintenance.yml | Последний pin, обязательное evidence, корректный review | Да для изменения pin; без доказательств отказ, без auto expiry | P PASS; C named tests PASS; плановый workflow N/A |
| Critical-service inventory | validate_v41_service_inventory.py / geoip-v41.yml | Обязательный инвентарь сервисов и доказательств | Да, ошибка инвентаря блокирует build | P PASS; новый HEAD BLOCKED |
| Input integrity / ASN / RIS / block layers | download_v41_build_inputs.sh; extract_ru_asn_prefixes_v41.py; v41_riswhois.py; prepare_blocked_sources_v41.py | Целостность исходников, региональные ASN, RIR/IANA, политика источников | Да для обязательных данных; разрешённый degraded/advisory режим только по действующему контракту | P PASS; новый HEAD BLOCKED |
| F-043 role-aware source health | verify_v41_publication_candidate.sh --bind-health / geoip-v41.yml | Состояние обязательных/вспомогательных источников и binding | Да для blocking roles; advisory отдельно | P PASS; новый HEAD BLOCKED |
| F-036/F-049 HOLD | v42_hold.py; v42_state_sync.py; test_v42_hold.py; test_v42_wave7a_hold_state_contract.py | ≤48h, повторный отказ не продлевает окно, recovery/new failure | Да: недостоверный anchor не даёт разрешение, hard masks приоритетны | P PASS; C 48h/repeat PASS; новый HEAD BLOCKED |
| v42 policy и base validation | build_v42_policy.py; validate_v41_base_artifacts.py / geoip-v41.yml | Контракт normalized inputs и DIRECT protobuf, режим v42/legacy | Да, неверный режим/артефакт блокирует | P PASS; новый HEAD BLOCKED |
| Overlay и hard/DIRECT gate | validate_v41_overlay.py; validate_v41_release_gate.py | RU ∩ PRIVATE = 0, RU ∩ hard = 0, защищённое покрытие | Да, любая недопустимая дельта/пересечение блокирует | P PASS; C 0/0 в обоих replay; новый HEAD BLOCKED |
| Global Infrastructure Guard | v41_global_infrastructure_guard.py / release gate | Необоснованный DIRECT глобальной инфраструктуры | Да в действующей политике | P PASS; новый HEAD BLOCKED |
| F-021 unobserved IPv6 | v41_unobserved_ipv6_guard.py / policy и release gate | Unobserved IPv6 и защищённые исключения | Да по контракту; штатный degraded mode не равен бесконтрольному допуску | P PASS; новый HEAD BLOCKED |
| Official Telegram | validate_v41_telegram.py | Исключение полного официального Telegram feed | Да, нарушение блокирует | P PASS; новый HEAD BLOCKED |
| Absolute bounds | validate_v41_publication_bounds.py / geoip-v41.yml | Абсолютные границы публикации | Да, выход за границы блокирует | P PASS; новый HEAD BLOCKED |
| Corporate evidence | v41-cdn-asn-evidence.yml | Авторитетная проверка корпоративных ASN | Да, обязательный evidence check | P PASS; C evidence PASS (49026236304); новый HEAD BLOCKED |
| F-023 независимое ASN evidence | v42_asn_research.py; v42_asn_admission.py; v42-asn-auto-admission.yml | Независимость evidence, запрет неподтверждённого допуска | Да для допуска; discovery advisory сам по себе не admission | P regression PASS; плановый workflow N/A |
| PR delta и priority loss | report_v41_pr_delta.py; validate_v41_priority_loss.py --report-only | Аудит добавлений/потерь и их происхождения | Отчёт не заменяет hard gates и метод C; ошибка обязательного шага блокирует | P PASS; новый HEAD BLOCKED |
| Pinned Hydra post-PR68 | verify_v41_snapshot_replay.py / geoip-v41.yml | Неизменённая историческая обязательная PR-проверка | Да, PR build блокируется | P PASS; новый HEAD BLOCKED |
| Global origin shadow | v41_global_infrastructure_shadow.py | Диагностика overlap глобальных origin | Shadow не даёт допуск; обязательный PR шаг без снятия hard gate | P PASS; новый HEAD BLOCKED |
| Input snapshot archive / binding | verify_v41_ipverse_archive.py; bundle_v41_registry_inputs.py; v41_release_manifest.py | SHA-256 исходников, архива, manifest и candidate | Да для обязательного inventory и binding | P PASS; C pinned archives PASS; новый HEAD BLOCKED |
| DAT/SRS/MRS interval parity + golden routes | build_v41_srs.py; build_v41_mrs.py; validate_v41_routing_matrix.py | DAT RU=SRS RU=MRS RU; DAT PRIVATE=SRS PRIVATE; клиентские имена v41 | Да, компиляция/интервальные сравнения/fixtures обязательны | P PASS; C 4/4 byte equality; новый HEAD BLOCKED |
| Isolated clients | check_v41_client_dns_local.py / geoip-v41.yml; v41-client-dns-validation.yml (отдельные path-filtered fixtures) | Реальные routing decisions Xray/sing-box | Да для candidate PR step; отдельный workflow только по его paths | P PASS; новый HEAD BLOCKED; standalone N/A без matching paths |
| OFFLINE_REPLAY_ISOLATION | v41_snapshot_replay_gate.sh current; replay_v41_offline.sh; verify_v41_snapshot_replay.py | Четыре клиентских файла, точные inputs, isolated UID/netns, HOLD binding | Да, обязательный current PR replay | P PASS; C PASS два replay; новый HEAD BLOCKED |
| PUBLICATION_STAGING_PREFLIGHT | geoip-v41.yml publish-preflight; publish_v41_git_refs.sh --check-only | Реальный candidate и staging без записи refs | Да, обязательный publish-preflight | P PASS; новый HEAD BLOCKED |
| Production read-back / prior bounds / reviewed IPv6 | verify_v41_publication_candidate.sh; v41_reviewed_ipv6_admission.py; v41_release_manifest.py / publish | Контракт prior release, целостность и ограничения DIRECT | Да, при нарушении не продвигать publication | N/A в PR, проверяется автоматическим push после merge |
| Snapshot/release/CDN generation | publish_v41_git_refs.sh; publish_v41_snapshot_release.sh; promote_v41_release.sh; verify_v41_rolling_release.sh; deliver_v41_cdn.sh | Версионирование, сверка публичных файлов, неизменные v41 ссылки, CDN read-back | Да, generation VERIFIED только после read-back; pending не обходить | N/A в PR; автоматический push после merge |
| Historical manual audit F-018 | v42-historical-audit.yml; v41_snapshot_replay_gate.sh | 9 historical cases на закреплённых эпохах | Да внутри аудита; не production gate, только workflow_dispatch | P PASS 9/9 в временном passive harness; C trigger regressions PASS; тела неизменны |
| Advisory diagnostics | audit_v41_direct_provenance.py; audit_v41_prefix_candidates.py; check_v41_bgp_observations.py; v41_corporate_review_report.py; v41_ipv6_evidence.py; audit_v41_block_feed_delta.py; audit_v41_asn_regressions.py | Provider/ASN/IPv6/Antifilter/review/fragmentation observations | Нет: существующие advisory/diagnostic continue-on-error или warning не дают DIRECT; не засчитывать пропуск как PASS | N/A как blocking gate; наблюдения отдельно |
| Method C (приёмка этого PR) | Изолированный read-only verifier, не остаётся в итоговом дереве | Независимые BASE/HEAD на одном snapshot, 8 interval deltas | Да, любое несовпадение/неполное доказательство блокирует приёмку | P PASS; C PASS; точный новый HEAD BLOCKED |

## Доказательства и тесты

### Историческая матрица — фактические результаты

Run [49020856253](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49020856253), SHA P, 9/9 SUCCESS. Первоначальные 7 отказов (неверная историческая policy epoch, pytest dependency, RIS-policy binding) исправлены без ослабления assertion. Исходные исторические policy/Go builder закреплены, ручной audit не публикует. Это воспроизведение оригинальных экспериментов, а не утверждение, что современный policy выдаёт старые результаты.

| Case | Job | Фактическая проверка |
| --- | --- | --- |
| pr78 | 150788106667 | Оригинальный отчёт PR78, artifact 16040614407 |
| post70 | 150788106766 | PR71 legacy policy, pinned artifact 15947246757, exact client comparison |
| post72 | 150788106781 | PR73 legacy; #458 artifact 15981622868, 4/4 binaries, 8/8 hashes |
| publication607 | 150788106745 | #607 artifact 16413206909, 4/4 binaries, 8/8 files |
| go-extractor | 150788106835 | PR74 TestFrozenNormalized PASS, #458 equality |
| shadow-parity | 150788106752 | PR75 reference parity; evidence 16637659799 |
| retired-feeds | 150788106794 | PR77 original candidate 16007899315, pinned 11/11 inputs, evidence 16638450767 |
| core-loo | 150788106817 | PR76 frozen core/LOO; evidence 16637708754 |
| shared-infra | 150788106704 | PR80 original candidate 16058906667, old/new same-input A/B; evidence 16637817461 |

Legacy rollback reference реально выполнен на исторических fixtures. Переменные production не переключались. После удаления временной инфраструктуры исторические execution bodies идентичны проверенным, а manual-only trigger regressions повторно прошли на C; ручные production workflow не запускались.

### F-013 и обычный CI

P: isolated acceptance [49020856338](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49020856338), 8/8 jobs, семь CLI cases: header-only, maintenance, missing, zero-byte, comment-only, bad-header, bad-schema. Пополненный production реестр проверен method C. Header-only 150781892391 и maintenance 150781892222: full quality, scheduler, evidence denial, удаление последнего pin в изолированной копии; 0 added/removed IPv4/IPv6 на конкретном fixture. Synthetic evidence — только тест, не реальные evidence оператора. P Full Build: 1042 passed, 6 optional mihomo skips (не считаются исполненными в этой стадии), 1355 subtests, 0 failures/errors; candidate 16637685478, replay 16637301674. C: 46 именованных тестов, включая `test_inclusive_48h_and_expiry`, `test_repeat_failure_does_not_renew`, `test_first_failure_and_repeat_boundary`, завершились OK. C lint и evidence прошли на точном SHA. Новый HEAD после этой документационной правки требует Full Build, named HOLD tests и method C; сведения о точном SHA/run/job и заключительном статусе фиксируются в PR без бесконечного создания новых коммитов отчёта.

### Методика C — измеренная дельта

Метод A исключён из-за drift Hydra и обоих распакованных RIS feeds, B неприменим (изменения сборочных/maintenance скриптов). Независимые replay на snapshot 16630193059, ZIP SHA-256 `147db63ef9d17bd13af6be2729b7234908475d3899ba2d7a41a7867747d9701b`, manifest `d514efa75b07001bd9a86055ef4593ae311c4047e90054f15e2f9174133a45ad`, as_of 2026-12-12; pinned tools 16632524247, ZIP SHA-256 `064abb3ca192736c2b9330e2119ce7b0f20de63da71ecf783a0937d40250e650` (истекает 2026-12-15 18:45:21 UTC). Проверены все blob SHA, режимы, размеры, одинаковые raw feeds и распакованные RIS. Базовый и HEAD replay независимы, network namespace и UID проверены. C [49026204861 / 150799184051](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49026204861/job/150799184051) явно аутентифицировал точный SHA/tree C, а не SHA временного workflow. Artifact [16638649540](https://github.com/SpeedeMiner/Geoip-ru-server/actions/runs/49026204861/artifacts/16638649540), SHA-256 `11c28bc2bbf8a1e3a742b2906378e22e7816e721ca33d4b294d19429671da75d`.

| Категория | Добавлено адресов | Удалено адресов |
| --- | ---: | ---: |
| RU IPv4 | 0 | 0 |
| RU IPv6 | 0 | 0 |
| PRIVATE IPv4 | 0 | 0 |
| PRIVATE IPv6 | 0 | 0 |

C: RU ∩ PRIVATE = 0, RU ∩ hard = 0; все 4 client binaries идентичны; format parity проверена. HOLD active records = 0 на обеих сторонах; отдельно именованные граничные тесты подтверждают ≤48h и отсутствие продления. Это измерение на SHA C, не экстраполяция на новый SHA. Контрольные hashes raw: upstream a3946e146cefddfbcc01dc6eb0774789148e748f1cbb259404ee747d9c85a4d9; registry 2e540cb5acaa7e8f1ad015c45d8363ccf9b0fe500739c71fdb6e6183b322be6e; block 1a95201be1d2123ceea8cd9154fb207c0e9712c4a2bef2de3e1ad1d655d8902f; RIS bundle ae4458334626af1b0b31fc4b1903b300a227ba5d96a784841accca32042ccee3; unpacked IPv4 623b8eac70302caad7f0c65f2a2c6bda473c8c4caa8a00b9c9952ab767b3cb05; unpacked IPv6 7919106ad0a92bac8d34a396d93f04c2ef1eec8bb57ad2359c0ba45dea86cfac.

## Откат и условия слияния

До merge: при дефекте оставить Draft/BLOCKED, исправлять только в существующей PR-ветке; без изменения protected refs. После squash: создать отдельную ветку от актуального main и выполнить `git revert <squash_commit_sha>` (обычный одно-родительский squash), открыть отдельный PR, повторить обязательный CI и контроль дельты; только после разрешённого слияния штатный автоматический push публикует проверенную версию. Никогда не откатывать release/cdn вручную и не запускать production workflow вручную. Команда revert — процедура для оператора; здесь изменения выполняются GitHub API.

Перед Ready и squash: проверить актуальный main, отсутствие конфликтов, точный финальный HEAD и все обязательные check-runs PASS, полный live Full Build, HOLD, OFFLINE_REPLAY_ISOLATION, PUBLICATION_STAGING_PREFLIGHT, измеренную нулевую дельту C, историческую parity и отсутствие временной инфраструктуры. Squash только с match_head_commit/sha. После merge проверить автоматический push, итоговые main/release/cdn SHA, read-back и generation; итог фиксируется в PR. Если доказательство отсутствует, не выполнять merge. Отчёт содержит последнее доказанное состояние на момент коммита, а не будущие результаты.
