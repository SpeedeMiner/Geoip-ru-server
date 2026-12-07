# Документация GeoIP DIRECT RU+BY+KZ

Имена некоторых действующих файлов содержат `v41` ради совместимости с существующими ссылками и workflow. Это не означает, что production использует политику v41.

## Актуально для production v42

- [Паспорт проекта](Geoip-ru-server_v41_passport.md) — архитектура, контрольные показатели и гейты v42.
- [SHARED_INFRA classification-only](V42_SHARED_INFRA_CLASSIFICATION.md) — классификация и её границы.
- [Rolling release notes](V41_ROLLING_RELEASE_NOTES.md) — политика и клиентские ссылки; файл используется workflow публикации.
- [Offline snapshot replay](V41_OFFLINE_SNAPSHOT_REPLAY.md) — восстановление входов и проверка воспроизведения.
- [Совместимость MRS для mihomo](V41_MIHOMO_MRS_COMPATIBILITY.md) — RU MRS и ограничение PRIVATE.
- [Обновление и проверка CDN](V41_CDN_CACHE_REFRESH.md) — клиентские адреса и проверка доставки.
- [Главный README](../README.md) — назначение, архитектура и примеры для клиентов.

## Исторические материалы, fallback и архив аудитов

Файлы сохранены на исходных путях для истории, fallback, проверки решений и воспроизведения. Датированные результаты отражают соответствующий снимок; описания прежнего допуска не заменяют текущую политику v42.

- [Историческая политика v41](GEOIP_RU_V41_POLICY.md) и [журнал v41](V41_EXECUTION_JOURNAL.md).
- [Политика v38](GEOIP_RU_V38_POLICY.md), [реестр источников v38](GEOIP_RU_V38_SOURCE_REGISTRY.tsv), [политика v39](GEOIP_RU_V39_POLICY.md) и [реестр источников v39](GEOIP_RU_V39_SOURCE_REGISTRY.tsv).
- Датированные отчёты `V41_*_202611*.md` и сопутствующие JSON/TSV — свидетельства аудитов префиксов, ASN, CDN и публикаций. Например: [RIS и реестры](V41_RIS_AND_REGISTRY_REVIEW_20261117.md), [ASN evidence](V41_ASN_COVERAGE_EVIDENCE_20261115.tsv), [пример проверки CIDR](v41-live-cidr24-156-224-80-20261117.json).
- [Исторический replay RIR](V41_RIR_HISTORICAL_REPLAY.md) и [исторический runbook перехода CDN](V41_CDN_CUTOVER_RUNBOOK.md) описывают прежние операции и не являются инструкцией по текущему выпуску.

Полный перечень исторических отчётов и evidence-файлов доступен в [каталоге docs](https://github.com/SpeedeMiner/Geoip-ru-server/tree/main/docs).
