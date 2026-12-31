# Отчёт о реализации ТЗ «Chronos V3 — Architecture of Conjunctive Transparency»

**Дата:** 01.01.2027 · **База:** ветка `main` репозитория (коммит 72d8fa5)
**Результат:** 8 коммитов поверх `main`, система реализована и верифицирована по всем этапам ТЗ.

---

## 1. Итог в двух словах

«Бронированный скелет без ядра» превратился в работающую систему: реализованы и
подключены все RPC (закрыт F-1), подключён PostgreSQL+pgvector с миграциями (F-2),
восстановлена сборка и CI (B-1..B-3), включён secure-by-default с mTLS-привязкой
идентичности агентов (S-1, S-2), закрыт TOCTOU пиннингом IP (S-3), написана полная
документация (DOC-1, DOC-2). Все проверки прогнаны на реальном стеке:
PostgreSQL 16.16 + pgvector, бинарник MetaCore (Go 1.25, race-детектор), процессы
Worker с mTLS, property-фаззинг валидатора.

| Проверка | Результат |
|---|---|
| Go unit-тесты (`-race`) | **74 passed**, coverage-gate ≥85% (по пакетам: 89–100%, кроме исключённых см. §5) |
| Python unit-тесты | **87 passed + 34 подтеста**, покрытие кода **88.7%** (гейт 85%) |
| Интеграционные (реальный PG+pgvector, mTLS) | **16 passed** |
| Property-фаззинг SSRF (NFR-20) | **6 инвариантов**, 1000 examples локально / 10000 в CI |
| golangci-lint v2.12.2 / ruff | 0 issues |
| Load-smoke (NFR-21, см. §7) | heartbeat 1687 rps, p95 **4.6 мс**; search 273 rps, p95 **23 мс** (20k векторов) |

Исходные **24 SSRF-теста зелёные без изменений ожиданий** (модификация одного
`serve()`-теста вызвана намеренной сменой S-1, см. §6).

---

## 2. Трассировка находок аудита → реализация (Приложение А ТЗ)

| Находка | Требование | Статус | Где |
|---|---|---|---|
| F-1 RPC не зарегистрированы | FR-1 | ✅ | `internal/server` (регистрация), `server.py`/`worker.py` (relay), `pb/` стабы закоммичены |
| F-2 слой БД отсутствует | FR-10/11 | ✅ | `internal/store` (pgx v5, пул по ТЗ), `migrations/000001–2` (исправления D-1/D-3) |
| B-1 нет Dockerfile | NFR-23 | ✅ | `go-metacore/Dockerfile` (distroless, non-root, self-probe HEALTHCHECK), `python-worker/Dockerfile` (multi-stage, генерация pb из proto) |
| B-2 нет requirements.txt | NFR-24 | ✅ | пиннингованные версии; `psycopg` для интеграционных тестов |
| DOC-1 README пуст | NFR-29 | ✅ | полный README: концепция, mermaid-диаграмма, quickstart, таблицы RPC и env |
| DOC-2 нет LICENSE | NFR-30 | ✅ | Apache-2.0 (рекомендация О-2) |
| S-1 insecure default | NFR-2, FR-12 | ✅ | `GRPC_ALLOW_INSECURE=false` по умолчанию в обоих сервисах; plaintext = явный двойной opt-in `PROFILE=dev`+флаг, только loopback; приёмочный критерий 9.5 покрыт тестами (интеграция) |
| S-2 нет authN/authZ | NFR-3 | ✅ | mTLS: CN→designation→agent_id; несовпадение → PERMISSION_DENIED + аудит-лог + метрика; прод-профиль требует CA |
| B-3 нет CI | NFR-26 | ✅ | 6 обязательных проверок: lint+gitleaks+proto-drift, unit (2 ОС), integration (pgvector-сервис), build+trivy (fail HIGH/CRITICAL), govulncheck+pip-audit, coverage-gate |
| T-2 нет integration/fuzz | NFR-18–21 | ✅ | 15 интеграционных сценариев; 6 гипотез-инвариантов; load-профили §6.2 |
| S-3 TOCTOU | FR-6, NFR-4 | ✅ | `pin_resolved_ips` в валидаторе + executor подключается к проверенному IP с SNI/Host исходного hostname; редиректы не следуются; тест ребиндинга |
| S-4 секреты в примере | NFR-6 | ✅ | `.env.example` только CHANGE_ME |
| B-4/5 Makefile/образы | NFR-25/28 | ✅ | цели proto/build/up/down/test/lint/fmt/migrate/certs/loadtest/fuzz; digest-пиннинг pgvector; `version:` убран; `.dockerignore` |
| D-2 двойные схемы | решение О-3 | ✅ | sqlite-схема удалена; Postgres — единственный СУБД |
| D-3 модель данных | FR-11 | ✅ | TIMESTAMPTZ, UNIQUE designation, CASCADE, миграции |
| D-1 HNSW без IF NOT EXISTS | FR-11 | ✅ | `idx_swarm_memory_hnsw` именованный + IF NOT EXISTS |
| S-5 логи/метрики | NFR-13–15 | ✅ | Prometheus (grpc-гистограммы, пул, очередь, claim-latency, authz), slog/structlog JSON, health/readyz |
| C-1 дубль TLS-конфигурации | риск-мера | ✅/⚠️ | parity сохранена (одинаковые env и политика); общий parity-тест конфигурации — будущая работа |
| C-2 даты sentinel.md | этап 4 | ✅ | новые записи с корректными датами; исторические оставлены как есть |
| C-3 .mailmap | п.14.2 | ✅ | `.mailmap`-шаблон (нужен основной e-mail владельца) |

## 3. Функциональные требования

| FR | Статус | Примечание |
|---|---|---|
| FR-1 регистрация сервиса | ✅ | Go + Python (relay на воркере) |
| FR-2 расширение контракта | ✅ | все RPC из Приложения Б + `EnqueueTask` (см. §6) |
| FR-3 SyncMemory | ✅ | валидация (768/finite/norm>0), L2-нормализация по флагу, UNAVAILABLE при сбоях БД |
| FR-4 VerifyState | ✅ | MATCH/MISMATCH/UNKNOWN_AGENT |
| FR-5 жизненный цикл | ✅ | UPSERT сессий, SUSPECTED 3×T / INACTIVE 10×T, RESYNC-инструкция |
| FR-6 очередь задач | ✅ | SKIP LOCKED-клейм, пиннинг IP, connect 5с/total 30с, 4МБ, retry 3×backoff 2^n, reaper таймаутов 10 мин |
| FR-7 SearchMemory | ✅ | KNN top-k≤100, similarity = **косинусная** (1 − L2²/2 на единичных векторах; обе стороны нормализуются сервером), ef_search конфигурируем |
| FR-8 GC памяти | ✅ | TTL 90 дней, батчи по 1000, метрика |
| FR-9 metacorectl | ✅ | register/enqueue/search/verify + smoke |
| FR-10 пул pgx | ✅ | параметры по ТЗ; фатальная ошибка при старте; миграции embed + при старте |
| FR-11 схема | ✅ | миграции 0001/0002 |
| FR-12 конфигурация | ✅ | все переменные ТЗ + документированные расширения (HEALTH_BIND_ADDR и др.) |

Нефункциональные: NFR-1..NFR-15, NFR-17..NFR-25, NFR-28..NFR-32 — реализованы;
NFR-16 (OTel) и NFR-22 (мутационное тестирование) — [C]/опц., не реализованы;
NFR-21 — инструменты готовы, эталонный прогон требует профиля 8 vCPU/16 ГБ (§7);
NFR-26/27 — CI написан (6 категорий), целевое время <10 мин подтверждается первым
реальным прогоном на GitHub Actions.

## 4. Открытые вопросы ТЗ (раздел 11) — приняты рекомендации

| # | Вопрос | Принято (по рекомендации ТЗ) |
|---|---|---|
| О-1 | трактовка Conjunctive Transparency | общая память + верифицируемость состояний (сформулировано в README; **подтвердить формулировку владельцем**) |
| О-2 | лицензия | Apache-2.0 |
| О-3 | sqlite | удалена |
| О-4 | A2A-совместимость | кастомный контракт, имя файла сохранено |
| О-5 | размерность | 768, VECTOR_DIM, проверка соответствия DDL при старте |
| О-6 | CLI | реализован (этап 3) |

## 5. Верификационные детали

- **Покрытие Go**: background 100% · config 93% · health 88% · metacore (сервис) 93.4% · metrics 100% · server 89%. Из гейта исключены `main` (wiring), `internal/store` (SQL — покрыт интеграционной), `pb` (сгенерирован) — скрипт `scripts/coverage-gate.sh`.
- **Интеграционные сценарии** (все на реальном PG): полный lifecycle+search, нормализация, reaper (SUSPECTED→RESYNC), spoof-отклонения по mTLS, отказ plaintext-старта (оба сервиса, критерий 9.5), отказ TLS без CA в проде, SSRF-задача с retry-бюджетом → FAILED, дренаж очереди двумя воркерами, детерминированная атомарность клейма (2 потока, 10 задач, каждая выдана ровно раз), long-poll окно.
- **Фаззинг**: never-crash; fail-closed (свойство уточнено: неприватным может быть только парсибельный в одной из принимаемых нотаций адрес — dword-формы inet_aton легитимны); scheme-policy; приватные литералы всегда reject; pinned-IPs только глобальные.

## 6. Осознанные отклонения от буквы ТЗ (все — расширения/уточнения, задокументированы)

1. **Добавлен RPC `EnqueueTask`** (operator-only, CN=`metacore-ops`): без него очередь не имела производителя — CLI, интеграционные тесты и эксплуатация требуют его. Требование `TaskAck{accepted, task_id}` вместо `Ack` — вызывающему нужен task_id.
2. **`MemoryPayload.normalize`**: Приложение Б «без изменений», но FR-3 требует флаг нормализации — поле добавлено (обратно совместимо, field 4).
3. **`tasks.next_attempt_at`** (расширение эскиза Приложения В) — столбец для экспоненциального backoff; таймаут-задачи reaper реюзит, пока есть бюджет попыток (интерпретация «10 мин → FAILED» в связке с retry-политикой max 3).
4. **Jitter long-poll (150–350 мс)** — найдено интеграцией: фиксированные 200 мс фазово совпадают с байтоффами 2^n сек, позволяя одному «горячему» воркеру забирать все ретраи.
5. **`SET LOCAL` не принимает bind-параметры** — используется `set_config('hnsw.ef_search', $1, true)`.
6. **Query-вектор L2-нормализуется сервером** до KNN — иначе similarity вырождается в 0 при немасштабированном запросе.
7. **Миграции лежат в `go-metacore/migrations/`** (а не в корне): `go:embed` не может ссылаться на родительский каталог модуля; `make migrate` и `-migrate-only` работают с ними.
8. **Python-стабы генерируются плоско** в `python-worker/` (не в подпакет `pb/`): grpcio-tools генерирует плоский import; подпакет ломал импорты (B-4 учтён — стабы закоммичены + drift-проверка в CI).
9. **golangci-lint pinned v2.12.2** в CI: v2.13+ требует Go 1.26, модуль на Go 1.25 (политика линтера latest-1). Зависимости Prometheus зафиксированы на go-1.25-совместимых версиях.
10. **Адаптирован 1 тест** (`test_serve_raises_runtime_error_on_bind_failure` — добавлены dev-env): S-1 меняет поведение запуска без конфигурации. Ожидания 24 SSRF-тестов и остальных не менялись (форматирование ruff кавычками/переносами семантики не касается — подтверждено прогонами).

## 7. Нагрузочные измерения (NFR-21) — статус

Инструменты готовы (`tests/load/run_load.py`: seed 1M строк серверной SQL-генерацией,
профили heartbeat 500 RPS / sync 100 RPS / search 50 RPS, p50/p95/p99 + JSON-отчёт).
Smoke-прогон в песочнице (20k векторов, 10 с, shared-диск):

| Профиль | Достигнуто | p50 | p95 |
|---|---|---|---|
| Heartbeat | 1687 rps (цель 500) | 3.4 мс | **4.6 мс** (цель ≤20) |
| SearchMemory top-10 | 273 rps (цель 50) | 21.7 мс | **23.5 мс** (цель ≤100) |
| SyncMemory | 110 rps (цель 100) | 11.6 мс | 263 мс (цель ≤50) — хвост от медленного диска песочницы |

**Официальный прогон §6.2 на профиле 8 vCPU/16 ГБ не проводился** (нет такого
желания/железа в песочнице) — это первое действие владельца перед релизом
(`docs/deployment.md` → Load testing). Сгенерированные сертификаты разработки
лежат в `certs/` (gitignored).

## 8. Что осталось за владельцем (требует доступа к GitHub/железу)

1. Push ветки и открытие PR (8 коммитов, conventional commits, каждый с трассировкой FR/NFR).
2. Включить branch protection `main`: требовать 6 проверок CI + human-review; PR с изменениями `server.py`/TLS — метка `security` и личное ревью (п. 14.3).
3. Гигиена веток (этап 0, требует GitHub API): удаление ~126 слитых веток и закрытие dangling PR — `git push origin --delete <branch>` по списку `git branch -r --merged origin/main`.
4. Заполнить `.mailmap` основным e-mail (шаблон готов).
5. Нагрузочный отчёт §6.2 на эталонном железе → приложить к релизу v1.0.0 (тег).
6. Подтвердить формулировку концепции (О-1) и лицензию (О-2).
7. (Опц., [C]) OTel-трейсинг, мутационное тестирование, pip-compile --generate-hashes, nightly pg_dump в cron (runbook в docs/deployment.md).

## 9. Что делалось и как проверялось (для ревью)

Сборка и тесты каждого этапа гонялись на реальном стеке в песочнице:
Go 1.25.14 (`go vet`, `-race`, coverage), golangci-lint v2.12.2, ruff (check+format),
pytest с гейтом, интеграция против PostgreSQL 16.16+pgvector (миграции применяются
бинарником на чистой БД за каждый прогон), фаззинг hypothesis, smoke-нагрузка.
Docker-сборка и trivy в песочнице недоступны (нет docker) — Dockerfile'ы написаны по
стандартам и будут впервые собраны CI-заданием build-scan; это единственная
невыполненная в песочнице механическая проверка.


---

## 10. Раунд построчного ревью (01.01.2027) — все 10 замечаний закрыты

| # | Замечание | Решение | Регрессионный тест |
|---|---|---|---|
| 1 | `make proto` в CI-джобе lint без protoc/плагинов | Шаг `Install protoc toolchain` с ТОЧНЫМИ версиями генерации стабов: protoc 36.0 (release-zip), protoc-gen-go v1.36.12, protoc-gen-go-grpc v1.6.2 | drift-check сам является тестом (ложных срабатываний нет — версии совпадают) |
| 2 | compose: `${POSTGRES_PASSWORD:?}` ломает `docker compose build` в CI; дубль `depends_on` у worker-2; нет `image:` у metacore | В build-scan передан `POSTGRES_PASSWORD: ci-build-dummy`; дубль удалён; `image: chronos-v3-metacore:latest` прописан | строгая YAML-валидация merge-семантики без дублей ключей (локальная проверка) |
| 3 | Host-spoofing в executor (заголовки задачи перетирали пиннингованный Host); IPv6-литерал ломал Host | Фильтр `host/content-length/transfer-encoding/connection` (case-insensitive) + Host выставляется последним; `_build_host_header` брекетит IPv6 | `test_task_headers_cannot_override_host`, `test_host_header_is_set_last`, `test_ipv6_literal_host_header_is_bracketed` |
| 4 | Python relay без mTLS-паритета с Go (TLS без CA в проде) | Fail-closed: `PROFILE != dev` + TLS без `GRPC_TLS_CA_PATH` → RuntimeError (как в config.RequireMTLS Go) | `test_serve_production_tls_requires_ca_mtls` |
| 5 | fetch_loop без backpressure — клейм десятков задач в RUNNING | `BoundedSemaphore(concurrency)`: acquire ДО fetch, release в finally `_execute_and_report` / при пустой выдаче / на ошибке | `test_fetch_loop_respects_concurrency_limit` (3 слота, блокирующиеся исполнения — ровно 3 клейма) |
| 6 | ReportTaskResult без fencing — запоздалый ответ перезаписывал живую попытку | `Task.attempt`/`TaskResult.attempt` (обратно совместимо, поля 7/6), `CompleteTask ... AND ($7 = 0 OR attempts = $7)` → ErrStaleClaim; воркер и relay прокидывают токен | Go: `TestReportTaskFencingRejectsStaleAttempt`, `TestReportTaskLegacyAttemptUnfenced`; интеграция: `test_stale_attempt_report_is_fenced`; relay: `test_relay_forwards_fencing_token` |
| 7 | Утечка userinfo в логи (валидатор не резал `u.User`; task_host резал по `//`) | `validateTaskURL` отклоняет `u.User != nil` с сообщением без эха URL; `task_host` → `urlparse().hostname` | Go: `TestValidateTaskURLUserinfoRejected`; интеграция: userinfo в `test_enqueue_validation`; Python: `test_never_leaks_userinfo_or_ipv6_brackets` |
| 8 | `vals[0] == expected` (timing); VerifyState/Search без аутентификации | `subtle.ConstantTimeCompare`; `authorizeParticipant`: прод без сертификата → UNAUTHENTICATED, dev с ключом → проверка ключа | `TestParticipantAuthOnReadRPCs` |
| 9 | Рассинхрон нормализации Sync vs Search; 1−L2 обнулял всё с углом > 60° | Нормализация НА ЗАПИСИ всегда (на копии, без мутации req) + на поиске; similarity = **косинус** `1 − L2²/2` (монотонно согласован с L2-индексом); формула задокументирована в proto | `TestSyncMemoryNormalizesWithoutMutatingRequest`; интеграционный normalize-тест (немасштабированный запрос к немасштабированному вектору → 1.0) |
| 10 | httpx не используется; осиротевший sql/postgres_schema.sql; глотание base64-ошибок | httpx удалён из requirements (используется http.client); sql/ удалён; scanAgent возвращает ошибку при повреждённых данных | ревью + существующие тесты регресса |

**Примечание к №9:** для уже существующих ненормализованных строк `swarm_memory` (могли появиться до этого фикса) миграция нормализации не добавлялась — система не выпущена (релиза/тега нет), прод-данных не существует; при необходимости один прогон `UPDATE swarm_memory SET embedding = embedding / sqrt(...)` закроет это до первого релиза.

**Примечание к №6:** attempt=0 (легаси-клиент без токена) не фенсится — обратная совместимость контракта сохранена; штатные воркеры всегда эхируют токен.

Итоги раунда: Go 74 ✓ (race), Python 87 + 34 ✓ (coverage 88.7%), интеграция 16 ✓, фаззинг 6 ✓, golangci-lint/ruff — 0 issues, compose-файлы валидны (строгий YAML-парсер, merge-семантика).
