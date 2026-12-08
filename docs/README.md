# Документация GeoIP DIRECT RU+BY+KZ

Имена некоторых действующих файлов содержат `v41` ради совместимости с существующими ссылками и workflow. Это не означает, что production использует политику v41.

## 1. Действующая production v42

- [Паспорт проекта и архитектура v42](Geoip-ru-server_v41_passport.md) — итоговая архитектура ([Mermaid-схема](Geoip-ru-server_v41_passport.md#архитектура-production-v42-и-quality-audit)), источники, реестры, гейты и контрольные показатели.
- [Действующая политика v42](GEOIP_RU_V41_POLICY.md) — правила допуска, приоритеты, Global Guard, legacy retention и историческая совместимость v41.
- [SHARED_INFRA classification-only](V42_SHARED_INFRA_CLASSIFICATION.md) — классификация `SHARED_INFRA` и её границы.
- [Rolling release notes](V41_ROLLING_RELEASE_NOTES.md) — сводка политики и клиентские ссылки; файл используется workflow публикации.

## 2. Эксплуатация и Quality Audit

- [Автоматизация контроля качества (Quality Audit)](V42_QUALITY_AUTOMATION.md) — расписание, бюджеты, параллелизация, ASN Discovery, DNS/BGP Recall & Precision, статусы и эксплуатация [`.github/workflows/v42-quality-audit.yml`](../.github/workflows/v42-quality-audit.yml).
- [Project Checkpoints](../.github/PROJECT_CHECKPOINTS.md) — актуальное состояние проекта, журнал завершённых этапов и точка продолжения работы.
- [Production workflow](../.github/workflows/geoip-v41.yml) — ежедневная сборка и публикация (`V42_PIPELINE_MODE=v42`).
- [Обновление и проверка CDN](V41_CDN_CACHE_REFRESH.md) — клиентские адреса `@cdn`, сброс кеша и проверка доставки jsDelivr.
- [Усиление целостности релиза](V41_RELEASE_HARDENING.md) — проверка источников, пороги публикации и инварианты релиза.
- [Наблюдаемость и диагностика PR](V41_OBSERVABILITY_REVIEW.md) — диагностические отчёты на pull request.

## 3. Клиентская настройка

- [Главный README](../README.md) — назначение, клиентские ссылки и примеры правил для Xray, sing-box и mihomo.
- [Совместимость MRS для mihomo](V41_MIHOMO_MRS_COMPATIBILITY.md) — `geoip_RU.mrs` и ограничение `PRIVATE`.

## 4. Воспроизводимость и fallback

- [Offline snapshot replay](V41_OFFLINE_SNAPSHOT_REPLAY.md) — восстановление входов и проверка воспроизведения клиентских бинарников.
- [Точечная проверка доступности через RU VPN](../.github/reachability/EXACT_PROBE.md) — ручной изолированный probe-workflow для 1–6 IPv4.

## 5. Исторические материалы и архив аудитов

Файлы сохранены на исходных путях для истории, fallback, проверки решений и воспроизведения. Датированные результаты отражают соответствующий снимок и не заменяют действующую политику v42.

- [Журнал v41](V41_EXECUTION_JOURNAL.md) и исторические разделы в [GEOIP_RU_V41_POLICY.md](GEOIP_RU_V41_POLICY.md#исторические-материалы-v41-и-legacy-fallback).
- [Политика v38](GEOIP_RU_V38_POLICY.md), [реестр источников v38](GEOIP_RU_V38_SOURCE_REGISTRY.tsv), [политика v39](GEOIP_RU_V39_POLICY.md) и [реестр источников v39](GEOIP_RU_V39_SOURCE_REGISTRY.tsv).
- Датированные отчёты `V41_*_202611*.md` и сопутствующие JSON/TSV — свидетельства аудитов префиксов, ASN, CDN и публикаций (например, [RIS и реестры](V41_RIS_AND_REGISTRY_REVIEW_20261117.md), [ASN evidence](V41_ASN_COVERAGE_EVIDENCE_20261115.tsv), [пример проверки CIDR](v41-live-cidr24-156-224-80-20261117.json)).
- [Исторический replay RIR](V41_RIR_HISTORICAL_REPLAY.md) и [исторический runbook перехода CDN](V41_CDN_CUTOVER_RUNBOOK.md) описывают прежние операции и не являются инструкцией по текущему выпуску.

Полный перечень исторических отчётов и evidence-файлов доступен в [каталоге docs](https://github.com/SpeedeMiner/Geoip-ru-server/tree/main/docs).
