# Документация GeoIP DIRECT RU+BY+KZ

Имена некоторых действующих файлов содержат `v41` ради совместимости с существующими ссылками и workflow. Это не означает, что production использует политику v41.

## 1. Действующая production v42

- [Паспорт проекта и архитектура v42](Geoip-ru-server_v41_passport.md) — итоговая архитектура ([Mermaid-схема](Geoip-ru-server_v41_passport.md#архитектура-production-v42-и-quality-audit)), источники, реестры, гейты и контрольные показатели.
- [Rolling release notes](V41_ROLLING_RELEASE_NOTES.md) — сводка политики и клиентские ссылки; файл используется workflow публикации.
- [Project Checkpoints](../.github/PROJECT_CHECKPOINTS.md) — актуальное состояние проекта, журнал завершённых этапов и точка продолжения работы.

## 2. Архитектура и политика

- [Действующая политика v42](GEOIP_RU_V41_POLICY.md) — правила допуска, приоритеты, Global Guard, legacy retention и историческая совместимость v41.
- [SHARED_INFRA classification-only](V42_SHARED_INFRA_CLASSIFICATION.md) — классификация `SHARED_INFRA` и её границы.

## 3. Эксплуатация

- [Production workflow](../.github/workflows/geoip-v41.yml) — ежедневная сборка и публикация (`V42_PIPELINE_MODE=v42`).
- [Усиление целостности релиза](V41_RELEASE_HARDENING.md) — проверка источников, пороги публикации и инварианты релиза.
- [Наблюдаемость и диагностика PR](V41_OBSERVABILITY_REVIEW.md) — диагностические отчёты на pull request.
- [Точечная проверка доступности через RU VPN](../.github/reachability/EXACT_PROBE.md) — ручной изолированный probe-workflow для 1–6 IPv4.

## 4. Quality Audit и автономное сопровождение

- [Автоматизация сопровождения и контроля качества](V42_QUALITY_AUTOMATION.md) — расписание workflows, постоянное состояние (`v42-maintenance-state`), бюджеты и retry, исследование и допуск ASN (`v42-asn-auto-admission.yml`, `geoip-ctl maint admission-pr`), lifecycle предупреждений, ежедневное сопровождение и corrective actions (`v42-daily-maintenance.yml`, `geoip-ctl maint actions`), автоматический пересмотр 10 реестров (`geoip-ctl maint review-schedule`), DNS/BGP Recall & Precision, Production Health (`v42-production-health.yml`) и ipset fuzzing. Реализация находится в [`internal/maint/`](../internal/maint/), аудит описан в [`v42-quality-audit.yml`](../.github/workflows/v42-quality-audit.yml).

## 5. Клиентская настройка

- [Главный README](../README.md) — назначение, клиентские ссылки и примеры правил для Xray, sing-box и mihomo.
- [Совместимость MRS для mihomo](V41_MIHOMO_MRS_COMPATIBILITY.md) — `geoip_RU.mrs` и ограничение `PRIVATE`.

## 6. Публикация и CDN

- [Обновление и проверка CDN](V41_CDN_CACHE_REFRESH.md) — клиентские адреса `@cdn`, сброс кеша и проверка доставки jsDelivr.

## 7. Offline replay и fallback

- [Offline snapshot replay](V41_OFFLINE_SNAPSHOT_REPLAY.md) — восстановление входов и проверка воспроизведения клиентских бинарников.
- [Реестр источников v39](GEOIP_RU_V39_SOURCE_REGISTRY.tsv) и [fallback-кроссчек v39](V39_PUBLIC_RKN_SOURCE_CROSSCHECK.md) — оставлены на исходных путях для совместимости с `geoip-v41.yml`.

## 8. Исторический архив

Все завершённые исследования, журналы и машиночитаемые доказательства (v38, v39, v41) каталогизированы в [историческом архиве](archive/README.md).
Небольшой набор исторических/совместимых файлов ([журнал v41](V41_EXECUTION_JOURNAL.md), реестр и кроссчек v39) сохранён в корне `docs/` из-за зависимостей CI workflow и отражён в [индексе архива](archive/README.md).

## Правила ведения документации

- **Действующая документация** обновляется при изменении production-политики, архитектуры, рабочих процессов, клиентских форматов, защитных механизмов, источников или эксплуатации.
- **Исторические исследования** после завершения помещаются в соответствующий тематический раздел `docs/archive/` вместе с исходными JSON/TSV-доказательствами; датированные отчёты не переписываются под новые результаты.
- **Автоматический Quality Audit**: регулярные JSON/Markdown-отчёты хранятся как GitHub Actions artifacts согласно политике хранения и не коммитятся автоматически в `docs/archive/`.
- **Постоянное ведение работ**: обязательный порядок фиксации этапов описан в [AGENTS.md](../AGENTS.md); актуальный статус, ссылки на PR/CI и следующие шаги ведутся в Project Checkpoints. Исходный FINDINGS.tsv сохраняется как исторический срез.
- **Документация для агентов**: основным контекстом служат [Project Checkpoints](../.github/PROJECT_CHECKPOINTS.md), [паспорт v42](Geoip-ru-server_v41_passport.md), [действующая политика](GEOIP_RU_V41_POLICY.md) и [Quality Automation](V42_QUALITY_AUTOMATION.md); исторические материалы используются только как доказательная база конкретных решений.

Пакет `internal/maint` сохраняет корневые фасады для совместимости. Реализация разделена на `asn` (исследования и findings), `planning` (планы), `pr` (жизненный цикл PR), `health` (состояние), `state` (синхронизация) и `ghclient` (доступ к GitHub).
