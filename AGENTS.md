## Стек и источники истины
- Проект — **100% Pure Go** (без Python). Версию Go всегда бери из `go.mod` и используй с `GOTOOLCHAIN=local`.
- Во всех `.sh` и `.yml` файлах строго сохраняй окончания строк **LF (`\n`)**.
- Единственные источники истины по состоянию проекта — `git log`, открытые/закрытые PR и Issues, GitHub Actions, ветка `v42-maintenance-state` и актуальная документация в `docs/`. Ручные журналы и чекпоинты вести не нужно.

## Архитектурные инварианты (не нарушать без явного запроса)
- Не меняй `.github/workflows/geoip-v41.yml` (особенно path/push-фильтры и release-пайплайн) без прямого указания в задаче.
- Строго изолируй исследовательские API, `GlobalpingSource` и нативные RU VPN-пробы (`vpn_netns_exec.sh`, `openvpn`, `--ru-vpn-tunnel`) от `.github/workflows/geoip-v41.yml`: они допустимы только в advisory-контурах.
- Не удаляй теги `geoip-v41-snapshot-*` и не ослабляй их GitHub Ruleset.
- Не обрезай историю доказательств в `v42-asn-research-state.json`.
- Не добавляй `.sha256sum` в jsDelivr / ветку `cdn` и не добавляй `geoip_PRIVATE.mrs`.
- Не используй `Geosite-ru-light` (`ru`) и `runetfreedom/russia-blocked-geosite` для discovery/admission (только read-only advisory) и не добавляй DNS/IP-вычитания `antifilter` поверх текущего RKN-контура (`v41-reviewed-rkn-ip-records.tsv` + `antifilter-subnet.lst`).

## Порядок работы с Git, тестами и PR
1. Перед началом работы всегда выполняй `git fetch origin main` и начинай ветку от свежего `origin/main` (если ветка отстала — сделай rebase).
2. После правок обязательно прогоняй `GOTOOLCHAIN=local go test -race ./...`. Не переноси результаты проверок со старого коммита на новый HEAD.
3. Изменения держи строго в рамках scope задачи; не создавай дополнительные коммиты ради фиксации SHA и не трогай production-политику или покрытие ради сопутствующих правок.
4. Read-only задачи не должны изменять файлы, ветки, PR или запускать `workflow_dispatch`.
5. В описании PR кратко фиксируй: точный HEAD SHA, фактические результаты локальных и CI-проверок (`PASS` / `SKIPPED` / `FAIL`) и ожидаемое влияние на покрытие IPv4/IPv6.
6. Не приравнивай `SKIPPED` к `PASS` в отчётах, но учитывай, что `SKIPPED` от path-фильтра `geoip-v41.yml` **не блокирует merge**, если GitHub branch protection считает обязательные проверки выполненными и локальный `go test -race ./...` прошёл.
7. Выполняй merge, публикацию или запуск workflow только при наличии явного разрешения в задаче.
