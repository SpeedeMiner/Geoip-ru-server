# GeoIP v42 — Автоматизация сопровождения, контроля качества, исследования и допуска ASN

Документ описывает контур автономного сопровождения GeoIP v42:
- **Quality Audit** ([`v42-quality-audit.yml`](../.github/workflows/v42-quality-audit.yml));
- **Automated ASN Research & Admission** ([`v42-asn-auto-admission.yml`](../.github/workflows/v42-asn-auto-admission.yml));
- **Production Health Monitor** ([`v42-production-health.yml`](../.github/workflows/v42-production-health.yml));
- **Единое постоянное состояние** на служебной ветке `v42-maintenance-state` ([`v42_state_sync.py`](../.github/scripts/v42_state_sync.py)).

Контуры сопровождения изолированы от ежедневной production-сборки (`geoip-v41.yml`), но защищены обязательным PR CI и правилами ветки `main`.

## 1. Архитектура GeoIP v42 Autonomous Maintenance (12 компонентов)

```mermaid
flowchart TD
    C1["1. Production Build & Publication (geoip-v41.yml)"] --> C2["2. Production Health (v42-production-health.yml)"]
    C2 -->|CDN_STALE bounded repair| C1
    C1 -->|Published release & DAT SHA-256| C3["3. Quality Audit (v42-quality-audit.yml)"]
    C3 --> C4["4. ASN Discovery (v42_asn_audit.py)"]
    C4 --> C5["5. Automated Research (v42_asn_research.py)"]
    C5 --> C6["6. Persistent State (v42-maintenance-state)"]
    C3 --> C7["7. ASN Monitoring & Findings (v42_findings.py)"]
    C7 --> C6
    C3 --> C8["8. Review Schedule (v42_review_schedule.py)"]
    C8 --> C6
    C6 --> C9["9. Admission & Corrective PR (v42_asn_admission.py)"]
    C9 --> C10["10. Mandatory CI (build, lint, evidence, publish-preflight)"]
    C10 -->|PASS| C11["11. Auto Merge (when AUTO_ADMISSION_TOKEN set)"]
    C10 -->|FAIL| C6
    C11 --> C1
    C1 --> C12["12. Continuous Monitoring (DNS/BGP + CDN parity)"]
    C12 --> C7
```

### Изоляция контуров и права

- **Production Build & Publication (`geoip-v41.yml`):** ежедневно `45 3 * * *` UTC (08:45 UTC+5). Не зависит от исследовательских API (`RIPEstat`, `RIPE DB`, `RDAP`, `PeeringDB`, `dns.google`).
- **Production Health (`v42-production-health.yml` + `v42_production_health.py`):** ежедневно `30 4 * * *` UTC. Проверяет своевременность сборки, статусы `build`/`publish`, возраст rolling-релиза, snapshot tag, SHA-256 всех 5 клиентских файлов (`geoip_RU.dat`, `geoip_RU.srs`, `geoip_PRIVATE.srs`, `geoip_RU.mrs`, `geoip_RU.mrs.sha256sum`) на GitHub Release, ветках `release`/`cdn` и jsDelivr. Статусы: `HEALTHY`, `BUILD_FAILED`, `PUBLISH_FAILED`, `RELEASE_STALE`, `DELIVERY_MISMATCH`, `CDN_STALE`, `SOURCE_UNAVAILABLE`, `RETRY_PENDING`, `POLICY_VIOLATION`. Допускает только ограниченное автовосстановление (например, запуск `geoip-v41-cdn-repair.yml` при `CDN_STALE` или 1 повтор при временном сбое сборки); при `POLICY_VIOLATION` не обходит gates и уведомляет владельца.
- **Quality Audit (`v42-quality-audit.yml`):** еженедельно `17 3 * * 0` UTC. Права `contents: write` используются **только** для синхронизации служебного состояния в ветку `v42-maintenance-state` (обновление состояния не запускает `geoip-v41.yml` на `main`).
- **ASN Discovery & Auto-Admission (`v42-asn-auto-admission.yml`):** еженедельно `45 4 * * 0` UTC. Права: `contents: write`, `pull-requests: write`.
  - Использует `persist-credentials: false` при checkout и явную авторизацию для `git push` и `gh` через `AUTO_ADMISSION_TOKEN` (если секрет задан).
  - Обновляет управляемую ветку `auto/v42-asn-admission` безопасно через `--force-with-lease`, проверяет совпадение `baseRefOid` с `origin/main` и вызывает `gh pr merge --auto --squash --match-head-commit`.
  - Жёсткое ограничение пакета: `max_batch_asns = 25` (без `--allow-extended-batch` не превышается).
  - **Внешний блокер для автономного auto-merge:** на репозитории включены `allow_auto_merge: true` и branch protection на `main` (обязательные проверки `build`, `lint`, `evidence`, `publish-preflight` с `strict: true`, `enforce_admins: true`). Однако PR, созданный встроенным `GITHUB_TOKEN`, не запускает `pull_request`-проверки GitHub Actions. До настройки секрета `AUTO_ADMISSION_TOKEN` (Fine-Grained PAT с правами `Contents: Read and write` и `Pull requests: Read and write` только на `SpeedeMiner/Geoip-ru-server`) автоматический merge заблокирован (`BLOCKED_NO_AUTO_ADMISSION_TOKEN`).

## 2. Постоянное состояние и ограничения по времени

| Параметр | Значение | Область действия |
| --- | ---: | --- |
| Хранение состояния | Ветка `v42-maintenance-state` | `v42-asn-research-state.json`, `v42-findings-state.json`, `v42-review-state.json`, baselines |
| Checkpoints | После discovery + каждые 5 ASN + `finally` | `v42_asn_audit.py` + `v42_state_sync.py` (даже при `has_changes=false` или timeout) |
| Очередь повторов | `retry_handles` в research state | Курсор не продвигается мимо необработанных запросов |
| Общий timeout workflow | 40 минут | `v42-quality-audit.yml` и `v42-asn-auto-admission.yml` |
| Бюджет ASN-аудита | 25 минут | `v42_asn_audit.py` (`timeout 25m` + `--budget-seconds 1500`) |
| HTTP timeout / retry / rate | 8 с / 1 retry / 0,25 с | `BoundedHttpClient` |

## 3. Усиленная классификация ASN (`v42-auto-research-v2`)

В [`v42_asn_research.py`](../.github/scripts/v42_asn_research.py) раздельно проверяются:
1. **Владелец ASN (`ownership_confidence`):** для `HIGH` требуется согласованное подтверждение из независимых источников (`org_name` + `holder`); одиночный `org_name` или RPKI/BGP сами по себе недостаточны.
2. **Региональная принадлежность (`regional_confidence`):** дедупликация по независимым семействам (`RIR_DELEGATED_STATS`, `RIPE_DB_REGISTRATION`, `PREFIX_WHOIS`, `PEERINGDB`). `registration_country = UNKNOWN` не является отказом при подтверждении `>= 2` другими независимыми семействами.
3. **Назначение инфраструктуры:**
   - Общие юридические формы (`LLC`, `JSC`, `OOO`, `AO` и т.п.) и отсутствие негативных keywords **не** доказывают `CORE_CORPORATE`.
   - Слово `cloud` само по себе **не** доказывает `LOCAL_CLOUD` — без независимого подтверждения назначается `SHARED_INFRA` / `EVIDENCE_INSUFFICIENT`.
   - Подтверждённая региональная принадлежность при неопределённом назначении переводится в безопасное наблюдение (`EVIDENCE_INSUFFICIENT`), а не в защищённый класс.
   - Независимая группа (`INDEPENDENT`) и нулевая дельта IP (`zero_gain_protected_shift`) не являются причинами отказа.

## 4. Жизненный цикл предупреждений ([`v42_findings.py`](../.github/scripts/v42_findings.py))

- Статусы: `NEW`, `RESEARCH_PENDING`, `INVESTIGATING`, `CONFIRMED`, `EXPECTED`, `RESOLVED`, `RECHECK_PENDING`, `SOURCE_UNAVAILABLE`, `POLICY_VIOLATION`.
- Дедупликация по `(subject, type, fingerprint)`; при изменении доказательств/префиксов/владельца автоматически переоткрывается в `RECHECK_PENDING`.
- Автоматическое расследование:
  - `BGP_ANNOUNCEMENTS_DISAPPEARED`: `ACTIVE_CONFIRMED`, `TEMPORARILY_UNOBSERVED`, `INACTIVE_MONITORING`, `MIGRATION_DETECTED`, `OWNERSHIP_CHANGED`, `SOURCE_UNAVAILABLE`, `RECHECK_PENDING` (1d -> 7d -> 30d -> 90d).
  - `HARD_EXCLUSION_OVERLAP`: проверка по финальному `geoip_RU.dat` различает `EXPECTED_POLICY_OVERLAP`, `EXPECTED_PROTECTED_OVERLAP` и `POLICY_VIOLATION` (`HIGH`).
  - `POSSIBLE_MIXED_HOSTING`: наличие слов `Telecom`/`Cloud` не считается доказательством смешанного хостинга; подтверждённая корпоративная сеть закрывается как `EXPECTED`.

## 5. Автоматический Review Schedule ([`v42_review_schedule.py`](../.github/scripts/v42_review_schedule.py))

- Определены индивидуальные политики (`REGISTRY_POLICIES`) для всех 10 датированных реестров.
- **Legacy retention (`v41-legacy-retention.tsv`, `2026-12-17`):** 6 префиксов (1536 IPv4) расследуются автоматически и фиксируются со статусом `HISTORICAL_REVIEW_COMPLETED` в `v42-review-state.json` без изменения исторического TSV и без бесконечных повторных предупреждений.
- **Yandex Turkey (`AS212066`, `v41-static-overrides.tsv`, `2027-02-16`):** автоматический пересмотр за 14 дней (`DUE_SOON` с `2027-02-02`) со статусами `RETAIN_AND_RENEW`, `REDUNDANT_OVERRIDE`, `EVIDENCE_INSUFFICIENT`, `OWNERSHIP_CHANGED`; без автоматического удаления при наступлении даты или сбое источника.
