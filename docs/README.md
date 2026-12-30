# Документация GeoIP DIRECT RU+BY+KZ

Имена некоторых действующих файлов содержат `v41` ради совместимости с существующими ссылками и workflow. Это не означает, что production использует политику v41.

## 1. Действующая production v42

- [Паспорт проекта и архитектура v42](Geoip-ru-server_v41_passport.md) — итоговая архитектура ([Mermaid-схема](Geoip-ru-server_v41_passport.md#архитектура-production-v42-и-quality-audit)), источники, реестры, гейты и контрольные показатели.
- [Rolling release notes](V41_ROLLING_RELEASE_NOTES.md) — сводка политики и клиентские ссылки; файл используется workflow публикации.
- Источники истины по состоянию проекта — `git log`, PR и Issues.

## 2. Архитектура и политика

- [Действующая политика v42](GEOIP_RU_V41_POLICY.md) — правила допуска, приоритеты, Global Guard, legacy retention и историческая совместимость v41.
- [SHARED_INFRA classification-only](V42_SHARED_INFRA_CLASSIFICATION.md) — классификация `SHARED_INFRA` и её границы.

## 3. Эксплуатация

- [Production workflow](../.github/workflows/geoip-v41.yml) — ежедневная сборка и публикация (`V42_PIPELINE_MODE=v42`).
- [Усиление целостности релиза](V41_RELEASE_HARDENING.md) — проверка источников, пороги публикации и инварианты релиза.
- [Наблюдаемость и диагностика PR](V41_OBSERVABILITY_REVIEW.md) — диагностические отчёты на pull request.
- [Точечная проверка доступности через RU VPN](../.github/reachability/EXACT_PROBE.md) — ручной изолированный probe-workflow для 1–6 IPv4.

## 4. Quality Audit и автономное сопровождение

- [Автоматизация сопровождения и контроля качества](V42_QUALITY_AUTOMATION.md) — расписание workflows, постоянное состояние (`v42-maintenance-state`), бюджеты и retry, исследование и допуск ASN (`v42-daily-maintenance.yml`, `geoip-ctl maint admission-pr`), lifecycle предупреждений, ежедневное сопровождение и corrective actions (`v42-daily-maintenance.yml`, `geoip-ctl maint actions`), автоматический пересмотр 10 реестров (`geoip-ctl maint review-schedule`), DNS/BGP Recall & Precision, Production Health (`v42-production-health.yml`) и ipset fuzzing. Реализация находится в [`internal/maint/`](../internal/maint/), аудит описан в [`v42-quality-audit.yml`](../.github/workflows/v42-quality-audit.yml).

## 5. Клиентская настройка

- [Главный README](../README.md) — назначение, клиентские ссылки и примеры правил для Xray, sing-box и mihomo.
- [Совместимость MRS для mihomo](V41_MIHOMO_MRS_COMPATIBILITY.md) — `geoip_RU.mrs` и ограничение `PRIVATE`.

## 6. Публикация и CDN

- [Обновление и проверка CDN](V41_CDN_CACHE_REFRESH.md) — клиентские адреса `@cdn`, сброс кеша и проверка доставки jsDelivr.

## 7. Offline replay и fallback

- [Offline snapshot replay](V41_OFFLINE_SNAPSHOT_REPLAY.md) — восстановление входов и проверка воспроизведения клиентских бинарников.

Исторические материалы доступны в `git log`.

## Правила ведения документации

- **Действующая документация** обновляется при изменении production-политики, архитектуры, рабочих процессов, клиентских форматов, защитных механизмов, источников или эксплуатации.
- **Исторические исследования** доступны в `git log`; датированные результаты не переписываются под новые данные.
- **Автоматический Quality Audit**: регулярные JSON/Markdown-отчёты хранятся как GitHub Actions artifacts согласно политике хранения.
- **Постоянное ведение работ**: обязательный порядок фиксации этапов описан в [AGENTS.md](../AGENTS.md); актуальный статус, ссылки на PR/CI и следующие шаги ведутся в PR и Issues.
- **Документация для агентов**: основным контекстом служат `git log`, PR и Issues, [паспорт v42](Geoip-ru-server_v41_passport.md), [действующая политика](GEOIP_RU_V41_POLICY.md) и [Quality Automation](V42_QUALITY_AUTOMATION.md).

Пакет `internal/maint` сохраняет корневые фасады для совместимости. Реализация разделена на `asn` (исследования и findings), `planning` (планы), `pr` (жизненный цикл PR), `health` (состояние), `state` (синхронизация) и `ghclient` (доступ к GitHub).
