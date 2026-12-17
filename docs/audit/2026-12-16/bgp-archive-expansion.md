# Bounded BGP archive expansion

Baseline: main `556c213a12f5e32bd3f8d20664182e57ac82e5e8`. Static-analysis triage 16.12.2026: GEOIP-02 (RIS), смежный риск IPverse. F-ID из аудита 10.12: N/A (отдельные находки). Риск R2: валидация входов production.

Дефект: `internal/replay/ris_capture.go:ParseRISDump` и `internal/bgpindex/bgp_index.go:parseRISStream` ограничивают строку, но не общий распакованный поток. `buildBGPIndex` ограничивает отдельный IPverse member, однако прямой путь не ограничивает общий expanded size. Штатная загрузка IPverse уже использует `ValidateIPverseArchive` (1 GiB expanded по умолчанию); не дублировать весь validator.

Исправить только эти границы: достаточный для штатных входов бюджет, явная ошибка при превышении, без тихого усечения и без принятия частичного результата. Учитывать пропуск tar members, padding, gzip drain и контрольную сумму. Сохранить успешный разбор, hashes, admission, fallback/HOLD и контракт v42/v41. Не добавлять зависимости, CI-gates, CLI flags без необходимости и не чистить scanner findings вне scope.

Порядок и прогресс — checklist в описании PR. Отметки после приёмки, комментарий после этапа с HEAD, тестами/CI и ограничениями.
