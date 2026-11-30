# Changelog

Все значимые изменения проекта фиксируются в этом файле.

Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/),
проект придерживается [семантического версионирования](https://semver.org/lang/ru/).

## [Unreleased]

### Исправлено — безопасность QUIC, 2026-11-30

- В lockfile: `quinn-proto` 0.11.18 → 0.11.19 (RUSTSEC-2026-0523,
  RUSTSEC-2026-0524) и `quinn-udp` 0.5.15 → 0.5.16 (RUSTSEC-2026-0538).
  `quinn-udp` 0.5.16 тянет `socket2` 0.5 и `windows-sys` 0.52; рёбра
  `errno`, `hyper-util`, `quinn`, `rustix` и `tempfile` переключены на них.
  Версии этих пакетов не менялись. Исключения в аудит не добавлялись.

### Исправлено — безопасность URL, 2026-11-30

- Обновлён только `url` в lockfile: 2.5.8 → 2.5.9, исправляющий
  RUSTSEC-2026-0592. Исключения в аудит не добавлялись.

### Добавлено — доверенная validation evidence и приёмка кампании (S03/S04), 2026-11-11

- `ValidationObservation` schema 1.0: корреляция Blue Team feedback, ревизии
  `supersedes`, экспорт с cursor/limit и редактированием секретов. Legacy
  `RunEvidence` и `POST /runs/:id/feedback` не становятся `PASSED`.
- Приёмка шести слотов первой волны без завышения покрытия. Это не protection
  gate и не закрывает X01 (Ferrum/BSDM). См. `docs/mitre-validation-evidence.ru.md`.

### Исправлено — validation evidence и приёмка кампании, 2026-11-11

- `POST /runs/:id/validation` берёт procedure из `scenario_id` прогона и не
  записывает слот, выбранный телом запроса.
- Экспорт и манифест приёмки отклоняют prevention/containment `PASSED` при
  fidelity `marker` и `telemetry_replay`.
- Хеш идемпотентности и подпись producer покрывают evidence refs и digest
  producer. Слот не сравнивает revision разных прогонов.
- `decide()` больше не выставляет validation `PASSED` при fidelity `marker` или
  `telemetry_replay`: detection `PASSED` при низкой fidelity даёт validation
  `INCONCLUSIVE` и limitation `low_fidelity_detection_not_validation`.
  Подтверждённый detection остаётся отдельным от вердикта validation.

### Добавлено — привязка локальных MITRE-попыток, 2026-11-10

- `procedure-local --sign-key` подписывает attempt ID, revision, environment,
  корпус, start/stop и receipts (`SIGNED_LOCAL`). Подпись не поднимает
  `protection_result` и не подтверждает очистку после SIGKILL.
- Резервирование до старта хранит revision, digest корпуса и environment.
  Поздний запуск не забирает и не удаляет остатки аварийно завершённой попытки.
- Локальный receiver остаётся ephemeral `127.0.0.1` этого attempt. Внешний DNS,
  HTTP redirect и host sockets Docker/containerd отклоняются.

### Добавлено — допил функционала хаос-инженера, 2026-11-04

- DSL (`asmodeus-dsl`): новые действия `AgentCrashProbe` и `DnsSinkholeDrop`;
  единый источник параметров по умолчанию `chaos_defaults()` (FTT §4.2);
  параметры манифеста (`latency_ms`, `jitter_ms`, `loss_percent`, `iface`,
  `dns_port`, `recovery_window_ms`) читаются динамически вместо хардкода;
  поле `ExecutionPlan.recovery_window_ms` с границами 100..=5000 мс;
  `execution_plan_for_preset()` для канонической маршрутизации.
- Runner (`asmodeus-runner`): `AgentCrashProbeInjector` шлёт SIGKILL
  собственному decoy-процессу и пишет pulse после reap. В логе `reap_ms` —
  измеренное время смерти decoy, `planned_window_ms` — бюджет плана, не
  замер рестарта агента. gRPC-воркер диспатчит `AgentCrashProbe` через
  `create_injector_from_plan` и не паникует. `DnsSinkholeDrop` — полный drop
  test-CIDR; `dns_port` сохраняется в плане и не является матчем классификатора.
- Control plane: профиль `AGENT_CRASH_ENDPOINT` остаётся `MarkerOnly`
  (procedure_revision 2 фиксирует смену исполнителя, не покрытие T1562).
  `effective_fidelity()` не даёт `agent_crash_probe` поднять себя до behavioral.
- Docs: строка `AGENT_CRASH_ENDPOINT` в `docs/mitre-fidelity.ru.md` — marker_only.
- `recovery_window_ms` не может превысить `max_duration_sec`. Пресет
  `AGENT_CRASH_ENDPOINT` оставляет `duration_ms = 0`: бюджет reap — это
  `recovery_window_ms`, а удержание 5 с рвёт 3-секундный lease воркера.
  Воркер опрашивает cancel и lease во время reap и после него ждёт
  подписанный `duration_ms`. `dns_sinkhole_drop` принимает только
  `loss_percent = 100`; значение 0 больше не переписывается в полный drop
  после подписи плана.

### Добавлено — полный локальный набор процедур, 2026-10-21

- `procedure-local-suite` выполняет все шесть MITRE slots с парными контролями
  и экспортирует единый JSON: версии и digest корпуса, receipts, cleanup, gaps.
- Знаменатели 6 slots / 12 вариантов не сокращаются: неподдерживаемые варианты
  дают `INCONCLUSIVE`, timeout/cancellation/ошибки запуска и очистки — `FAILED`.
  Текущий результат — 3 полные локальные пары из 6; protection всегда
  `INCONCLUSIVE`. S03/S04 и runtime acceptance этим не закрываются.
- Ctrl-C останавливает активный опыт с очисткой; оставшиеся варианты видны как
  `NOT_RUN`. Отдельные subprocess-тесты проверяют экспорт, retry, timeout, отмену.

### Добавлено — локальные fixtures S02, 2026-10-21

- Offline CLI `procedure-local` исполняет HTTP beacon, DNS pattern и передачу
  синтетических данных только к собственным loopback receivers, с парными
  benign controls, deadline и отменой Ctrl-C.
- Attempt evidence фиксирует реальные receipts и cleanup; постоянная запись
  владения запрещает повторное использование ID, экспорт не затирает файл.
- Evidence локальный и неподписанный; не подтверждает protection и не меняет
  `UNSUPPORTED` в корпусе v1. SIGKILL cleanup остаётся `NOT_VERIFIED`.

### Добавлено — контракт корпуса процедур S02, 2026-10-21

- Версионированный корпус из шести обязательных procedure slots с парными
  positive/benign controls, preconditions, ожидаемыми observable, scope,
  бюджетами и требованиями cleanup; знаменатель не сокращается из-за gaps.
- Read-only `GET /api/v1/asmodeus/procedures` с RBAC `ViewReports`, OpenAPI
  и команда CLI `asmodeus procedures`.
- Все slots явно `UNSUPPORTED`: определения не запускают действий и не
  подтверждают behavioral/prevention coverage. Исполнительные адаптеры,
  attempt evidence и runtime/crash acceptance остаются частью #27.

### Исправлено — независимое ревью S01, 2026-10-21

- Fidelity внешнего манифеста ограничена фактическим action и конкретной
  техникой: marker-инъектор не получает behavioral coverage декларацией.
- Primary MITRE-проекция для API/CLI/аудита берётся из первого элемента
  `mitre_techniques`; противоречащая одиночная техника отклоняется.
- Исправлен workspace fmt; добавлены регрессионные проверки.
- Supply-chain gate: `rustls-webpki` обновлён до 0.103.16 (RUSTSEC-2026-0382),
  `webpki-roots` до 1.0.10 (RUSTSEC-2026-0381); исключения в аудит не добавлялись.

### Добавлено — модель fidelity MITRE и честное покрытие (S01), 2026-10-21

- Закреплённая (pinned) таксономия ATT&CK (`ATTACK_VERSION`): техники несут
  полный набор тактик (`tactics`) и ссылку на родителя (`parent`); добавлены
  суб-техники (`T1059.004`, `T1071.001`, `T1071.004`, `T1562.001`) и `T1609`.
  Любой неизвестный ID не проходит валидацию и ловится CI.
- Модель достоверности сценариев `Fidelity` (`marker_only` / `behavioral` /
  `unspecified`): marker-only и legacy **никогда** не дают behavioral/prevention
  покрытия. Семь из восьми атакующих сценариев классифицированы как marker-only
  по фактическому инъектору.
- Таблица перехода «старый → новый mapping» с ограничениями и profile каждого
  built-in сценария (procedure id/revision, платформы, preconditions, scope,
  observable, limitations) — `scenario_profile.rs`, `docs/mitre-fidelity.ru.md`.
- Версионирование манифестов: `asmodeus.io/v1alpha2` несёт `fidelity` и
  мульти-технику `mitre_techniques`; `v1alpha1` читается, но не повышается в
  доверии (эффективная fidelity — `unspecified`). Изменение подписанного
  аудит-преимиджа не затрагивается.
- `/scenarios/mitre` больше не выдаёт упоминание техники за покрытие: добавлены
  `behavioral_coverage_count`, `marker_only_techniques_count`, per-scenario
  `fidelity`/`limitations`, `attack_version`. `/scenarios` и `/scenarios/:id`
  отдают fidelity, профиль и `technique_refs`; CLI `validate` печатает fidelity;
  отчёт соответствия помечает marker-only контроли (`prevention_eligible`).
- Границы: реальный protection-gate исполнительного отчёта и приёмка кампаний
  (S04), корреляция feedback (S03), procedure-slots (S02) — отдельными задачами.

### Исправлено — безопасность TLS, 2026-10-14

- Обновлён только `rustls` в lockfile: 0.23.45 → 0.23.46, исправляющий
  RUSTSEC-2026-0346/0347/0348/0349. Исключения в аудит не добавлялись.

### Добавлено — сохраняемые прогоны кампаний, 2026-10-14

- Фоновое выполнение кампаний, история и прогресс, отмена текущего этапа,
  явное возобновление после рестарта; API и CLI `campaigns run --background`,
  `runs`, `status`, `cancel`, `resume`.
- Транзакционный `campaign_runs.json`, сохранённый план, сверка с подписанным
  аудитом без повтора завершённых этапов и без повторного допуска при
  неподтверждённой очистке runner. Общая отмена останавливает и кампании.
- Отчёт кампании и результаты этапов в details синхронизируются с последующими
  ревизиями feedback в подписанном аудите, также после рестарта.
- Jenkins выполняет сквозные проверки реального локального runner и рестарта
  control-plane на симуляторе. Подробности: `docs/durable-campaign-runs.ru.md`.

### Добавлено — eBPF/TC net-chaos бэкенд, 2026-10-14

- Крейт `asmodeus-netchaos-ebpf`: ядерная программа egress-`SchedClassifier`
  (bpfel-unknown-none) и общий map-ABI `ChaosRule`. Собирается только под
  `target_arch = "bpf"`; хост-сборка — пустой stub, стабильный workspace зелёный.
- `AyaTcBackend` (`asmodeus-runner`, фича `ebpf`): реальный aya/TC attach вместо
  заглушки. Поднимает `RLIMIT_MEMLOCK`, грузит объект из
  `ASMODEUS_NETCHAOS_BPF_OBJECT`, навешивает `clsact` + классификатор на egress,
  пишет один вооружённый `ChaosRule`; `revert` разоружает map и отцепляет
  программу. Пакет роняется (`TC_ACT_SHOT`) только для цели в тест-блоке по
  жребию `bpf_get_prandom_u32`, иначе `TC_ACT_OK` (fail-open).
- Jenkins (`Jenkinsfile.linux`): стадия `netchaos BPF ELF` собирает и
  фингерпринтит `dist/asmodeus-netchaos.bpf.o` (nightly, bpf-linker, LLVM 23);
  `clippy --features ebpf` и юнит-тесты разбора CIDR идут на Linux-ноде.
- На macOS бэкенд не компилируется по построению; живой attach проверяется на
  стенде с `CAP_BPF`/`CAP_NET_ADMIN`.
- Датапут разбирает Ethernet II (untagged IPv4): aya-бэкенд требует тест-интерфейс
  с L2 (veth/dummy) и отклоняет loopback с внятной ошибкой до attach (у `lo` нет
  L2-заголовка, а дроп на нём задел бы посторонний localhost-трафик). Loopback
  остаётся только для off-stand демо на `SimBackend`.


### Добавлено — постоянный реестр раннеров, 2026-10-06

- `ASMODEUS_STATE_DIR/runners.json`: сохранение конфигурации, drain/resume и
  удалений; после рестарта здоровье узлов подтверждается новым heartbeat.
- Snapshot имеет приоритет над начальным `ASMODEUS_RUNNER_ENDPOINT`; удалённый
  default-runner не появляется повторно. Удаление последнего узла не включает
  fallback к симуляции или статическому endpoint.
- Persist-before-publish, ошибки записи в HTTP, commit после отмены ожидания,
  сохранение параллельных heartbeat; fail-fast при повреждённом snapshot.
- Регрессии concurrency/I/O/restart и двухпроцессная приёмка реального API/CLI.


### Добавлено — обслуживание раннеров, 2026-10-06

- `PATCH /api/v1/asmodeus/runners/:id` с `{"draining":true|false}` и CLI
  `asmodeus runners drain/resume --id <ID>` для Admin, Red Team и DevSecOps.
- Drain исключает раннер из последующих выборов по ID, тегу и по умолчанию;
  уже выбранные прогоны продолжаются. Resume ждёт нового healthy heartbeat.
- Повторная регистрация не снимает drain и не обходит проверку после resume;
  новый endpoint требует healthy heartbeat. Устаревшие heartbeat-ответы после
  смены регистрации, обслуживания или более нового запроса не меняют реестр.
- Интеграционные проверки RBAC/маршрутизации, регрессии гонок heartbeat и
  двухпроцессная приёмка CLI. [Контракт](docs/runner-maintenance.ru.md).

### Добавлено — завершение функций, 2026-09-22

- Durable admission, фоновые прогоны, cancel RPC/REST/CLI, lease 3 с, signed
  deadline, кооперативная остановка и отдельное подтверждение cleanup.
- Один активный worker на runner, изолированный каталог run, ошибка вместо
  тихого подавления cleanup failure; закреплённый ключ сценариев.
- Единый DSL execution plan, custom scenario ID, реальные file/count/IO/duration/
  network-параметры, pacing CPU рабочего потока, отклонение неизвестных параметров.
- Подписанный `RunEvidence`; метрики только по явному live feedback, `NO DATA`
  вместо выдуманной детекции/мгновенного восстановления, provenance в ClickHouse.
- Постоянные campaigns/schedules, сохранение пауз/удалений/времени попытки,
  восстановление `INTERRUPTED`, feedback по run ID без повторного drift alert.
- Проверки RBAC категорий в кампаниях и расписаниях; CLI принимает APEX JWT
  через `ASMODEUS_TOKEN`; OpenAPI описывает background/cancel/evidence.
- Двухпроцессная приёмка `scripts/feature_smoke.py` и
  [эксплуатационный контракт](docs/features-2026-09-22.ru.md).

### Исправлено — архитектурная надёжность, 2026-09-22

- Восстановлены сборка HTTP-модулей, YAML-фикстура, форматирование и строгий Clippy.
- Аудит и feedback сериализованы: append-only ревизии, durable write перед
  публикацией памяти/метрик, ошибки I/O возвращаются API; отмена запроса не
  прерывает начатый commit.
- Постоянный аудит требует `ASMODEUS_AUDIT_SIGNING_KEY`; ключ отделён от
  временного ключа каталога. Повреждённый/неподтверждённый журнал блокирует startup.
- Run ID используют случайный namespace процесса; метрики восстанавливаются
  из актуальных ревизий, отчёт читает один snapshot, суммы не переполняют `u64`.
- Safety-валидация внешних манифестов выполняется до их регистрации/подписи.
- Недоступные/draining раннеры исключены из маршрутизации; gRPC имеет deadlines,
  terminal event завершает ожидание без EOF; lifecycle-события получают общий ID.
- Верификация подписи отклоняет Unicode hex без panic.
- Добавлен обзор `docs/architecture-review-2026-09-22.ru.md` с незакрытыми
  ограничениями safety, trust boundary, отчётности и production-эксплуатации.

### Добавлено
- **Наблюдаемость дрейфа детекции планировщика Continuous BAS (`asmodeus-control-plane::scheduler`)**:
  - **История прогонов (`run_history`)**: каждый scheduled-прогон добавляет ограниченный по объёму (`MAX_HISTORY_PER_JOB = 50`) семпл `ScheduledRunSample` (метка времени, статус, MTTD, факт и коэффициент дрейфа) — таймлайн деградации способности детектирования во времени.
  - **Нефальсифицируемый журнал алертов дрейфа (`DriftAlert`)**: превышение базового MTTD в ≥ `DRIFT_THRESHOLD` (1.5×) фиксируется в ограниченном (`MAX_ALERTS = 200`) кольце алертов с монотонным `seq`, доступном операторам.
  - **Эндпоинты REST API**:
    - `GET /api/v1/asmodeus/schedules/:id` — детализация задания и таймлайн дрейфа (`ViewReports`);
    - `GET /api/v1/asmodeus/schedules/alerts` — список алертов регрессии детекции, новейшие первыми (`ViewReports`);
    - `PATCH /api/v1/asmodeus/schedules/:id` — пауза/возобновление задания без удаления (`RunRedTeam`/`InjectChaos`/`ManageScenarios`/`Admin`).
  - **Расширение операторского CLI (`asmodeus-cli`)**:
    - `asmodeus schedules get --id <ID>` — детализация задания с историей дрейфа;
    - `asmodeus schedules alerts` — просмотр журнала алертов дрейфа MTTD;
    - `asmodeus schedules toggle --id <ID> [--enable]` — включение/отключение задания.
- **Восстановление метрик Prometheus после рестарта (`asmodeus-telemetry::Aggregate::from_records`)**:
  - Скользящий агрегат `/metrics`, `/telemetry/mttd` и половина отчёта устойчивости теперь **восстанавливаются из персистентного журнала аудита** (`ASMODEUS_AUDIT_LOG`) при старте control-plane вместо обнуления. Устранено расхождение: исторические прогоны сохранялись в `/runs`, но их метрики молча терялись.
  - Дедупликация конструкторов `AppState` (`with_runner`/`with_registry` → общий `AppState::build`).
- **Спецификация OpenAPI 3.1.0 (`asmodeus-control-plane::openapi`)**:
  - Канонический генератор схемы OpenAPI 3.1.0 (`openapi.json`) для бесшовной интеграции с APEX Unified Gateway (FastAPI) и веб-консолью управления хаос-инженерией (`/chaos`).
  - Полное описание схем (`AuditRecord`, `Measurements`, `Campaign`, `Scenario`, `ResilienceReport`), эндпоинтов, схем аутентификации (`X-Apex-Role`) и кодов возврата (401, 403, 404, 422).
  - **Эндпоинт REST API**:
    - `GET /api/v1/asmodeus/openapi.json` — машиночитаемая спецификация OpenAPI 3.1.0.
- **Персистентное хранилище и потоковый экспорт журнала аудита (`AuditTrail`)**:
  - Потокобезопасная персистенция в файл в формате JSON Lines (JSONL) через переменную окружения `ASMODEUS_AUDIT_LOG`.
  - Автоматическое добавление записей при прогонах и сохранение обновлений при замкнутом цикле реагирования Blue Team (`run_feedback`).
  - Потоковый экспорт журнала аудита с валидацией RBAC (`Capability::ViewReports`):
    - `GET /api/v1/asmodeus/audit/export?format=jsonl|json` — экспорт нефальсифицируемого журнала в форматах JSON Lines или JSON array.
- **Динамическое управление кампаниями и плейбуками атак (Dynamic Attack Campaigns DSL)**:
  - Методы динамической регистрации и дерегистрации в `CampaignCatalog` (`register`, `deregister`).
  - Потокобезопасный доступ через `Arc<RwLock<CampaignCatalog>>` в `AppState`.
  - **Эндпоинты REST API**:
    - `POST /api/v1/asmodeus/campaigns` — регистрация кастомной цепочки атак (`Admin`, `RedTeam`);
    - `DELETE /api/v1/asmodeus/campaigns/:id` — удаление кампании по идентификатору (`Admin`, `RedTeam`).
- **Автоматическая загрузка внешних подписанных манифестов сценариев из директории**:
  - Метод `Catalog::load_from_dir(&mut self, dir: &Path)`: рекурсивное сканирование YAML/JSON манифестов, проверка инварианта INV-0 через `asmodeus_dsl::manifest::parse_manifest`, криптографическая подпись и постановка в каталог сценариев.
  - Поддержка переменной окружения `ASMODEUS_SCENARIOS_DIR` при инициализации `Catalog::seeded()`.
- **Расширение операторского CLI (`asmodeus-cli`)**:
  - `asmodeus campaigns register --manifest <PATH> [--role <ROLE>]` — регистрация кампании из файла YAML/JSON;
  - `asmodeus campaigns delete --id <CAMPAIGN_ID> [--role <ROLE>]` — удаление зарегистрированной кампании;
  - `asmodeus runs export [--format jsonl|json] [--out <PATH>]` — выгрузка криптографического журнала аудита в файл или stdout.
- **Декларативный парсер и валидатор манифестов сценариев (`asmodeus-dsl::manifest`)**:
  - **Типизированные структуры манифестов** по FTT §5 и TT §1.1: `ScenarioManifest`, `ManifestKind`,
    `ManifestMetadata`, `TargetScope`, `SafetySpec`, `ActionSpec`, `ExpectedOutcome`.
  - **Двойной парсер для YAML и JSON** (`parse_and_validate_manifest`) со строгой валидацией инварианта
    INV-0 (`ActionNature::Synthetic`), белых списков canary-каталогов (`path_in_scope`), тестовых
    подсетей RFC 5737 (`net_target_in_scope`), ресурсных бюджетов (CPU ≤ 85%, время ≤ 300с, лимиты
    файлов/размеров) и верификацией идентификаторов техник MITRE ATT&CK.
  - **Эндпоинт REST API**:
    - `POST /api/v1/asmodeus/scenarios/validate` — пре-валидация манифестов перед подписью и постановкой в каталог.
- **Движок валидации замкнутого цикла реагирования (NIST Closed-Loop & SOAR Feedback)**:
  - **Приём событий реагирования Blue Team / SOAR** (`POST /api/v1/asmodeus/runs/:id/feedback`):
    фиксация факта обнаружения (Ferrum eBPF, Lariska agent, BSDM proxy) и сдерживания (SOAR SIGKILL,
    quarantine), расчет фактических задержек MTTD и MTTR.
  - **Криптографическая переподпись записей аудита Ed25519**: обновление `AuditRecord` с сохранением
    нефальсифицируемости и актуализацией статуса (`CONTAINED`, `UNCONTAINED`).
  - **Динамический пересчёт метрик**: обновление скользящих агрегатов `Aggregate` и индекса
    `ResilienceScore` с учётом реального времени реагирования защитного контура.
- **Движок исполнительной отчётности NIST CSF 2.0 (`asmodeus-telemetry::reporting`)**:
  - **Маппинг на 6 функций фреймворка NIST CSF 2.0**: Govern (GV), Identify (ID), Protect (PR),
    Detect (DE), Respond (RS), Recover (RC).
  - **Оценка устойчивости**: аудит соблюдения SLA (`TARGET_MTTR_MS = 300 мс`), процент детекции
    по тактикам MITRE ATT&CK, формирование адресных рекомендаций для Blue Team.
  - **Генерация отчётов** в форматах Markdown (структурированный документ с бейджами и таблицами)
    и JSON (для интеграции с APEX FastAPI Gateway).
  - **Эндпоинты REST API**:
    - `GET /api/v1/asmodeus/reports/resilience` — сводный исполнительный отчёт устойчивости экосистемы;
    - `GET /api/v1/asmodeus/runs/:id/report` — детальный отчёт по конкретному прогону учений.
- **Расширение инструментов оператора в CLI (`asmodeus-cli`)**:
  - `asmodeus validate [--target-dir <DIR> | --manifest <PATH>]` — валидация каталогов или полных декларативных манифестов;
  - `asmodeus report [--format text|json]` — отображение исполнительного отчёта устойчивости NIST CSF 2.0;
  - `asmodeus runs feedback --id <RUN_ID> --detected <bool> [--detector <SRC>] [--mttd-ms <MS>] --contained <bool> [--containment-action <ACT>] [--mttr-ms <MS>]` — передача отклика Blue Team;
  - `asmodeus runs report --id <RUN_ID> [--format text|json]` — вывод детального отчёта по прогону.
- **Политика защиты цепочки поставок (`deny.toml`)**:
  - Конфигурация для `cargo-deny` в корне проекта (проверка открытых лицензий, запрет небезопасных
    источников, контроль уязвимостей через RustSec Advisory Database).
- **Криптографический Журнал Аудита (Signed Audit Trail Engine)**:
  - **Структура и подпись записей аудита** (`asmodeus-telemetry::audit`): структура `AuditRecord`
    со всеми параметрами прогона (run_id, scenario_id, category, mitre_technique, severity, tag,
    initiator, runner_id, status, measurements MTTD/MTTR, detection_source, containment_action,
    cleanup_status, timestamp_utc) и детерминированным каноническим представлением байтов.
  - **Цифровая подпись Ed25519**: подпись закрытым ключом Red Team Lead и верификация по публичному ключу
    (`AuditRecord::sign`, `AuditRecord::verify`), предотвращающие подделку факта проведения учений.
  - **Журнал `AuditTrail`**: потокобезопасная коллекция для хранения и фильтрации записей аудита.
  - **Эндпоинты REST API**:
    - `GET /api/v1/asmodeus/runs` — история прогонов с фильтрацией по лимиту, сценарию и статусу;
    - `GET /api/v1/asmodeus/runs/:id` — детальный отчёт о прогоне;
    - `GET /api/v1/asmodeus/runs/:id/verify` — независимая криптографическая проверка подписи записи аудита.
- **Оркестрация Кампаний и Плейбуков (Multi-Stage Attack Campaigns & Kill-Chains)**:
  - **Доменные модели кампаний** (`asmodeus-control-plane::campaign`): `Campaign`, `CampaignStep`,
    `CampaignStepResult`, `CampaignRunResult`.
  - **Предустановленный каталог кампаний** (`CampaignCatalog::seeded`):
    - `CAMP-RANSOMWARE-CHAIN`: цепочка вымогателя (Credential Dumping ➔ Persistence ➔ C2 ➔ Ransomware Spike);
    - `CAMP-K8S-ESCAPE-CHAOS`: побег из контейнера K8s в сочетании с сетевым хаосом и отказом DNS RPZ;
    - `CAMP-PERSISTENCE-EXFIL`: закрепление, зачистка логов и эксфильтрация данных по C2.
  - **Движок исполнения цепочек**: последовательное выполнение шагов, агрегация промежуточных замеров
    MTTD/MTTR, вычисление интегрального индекса устойчивости `ResilienceScore` по всей цепочке.
  - **Эндпоинты REST API**:
    - `GET /api/v1/asmodeus/campaigns` — список зарегистрированных кампаний;
    - `POST /api/v1/asmodeus/campaigns/:id/run` — запуск комплексной цепочки атак с поддержкой `target_override`.
- **Фоновый Heartbeat Watchdog** (`asmodeus-control-plane::watchdog`):
  - Асинхронный воркер в control-plane, периодически опрашивающий зонды по gRPC Heartbeat и
    актуализирующий их статус доступности (`Active` vs `Unresponsive`).
- **Инструменты оператора в CLI (`asmodeus-cli`)**:
  - `asmodeus runs list [--limit <N>] [--scenario <ID>] [--status <ST>]` — просмотр истории прогонов;
  - `asmodeus runs get --id <RUN_ID>` — детали записи аудита;
  - `asmodeus runs verify --id <RUN_ID>` — криптографическая проверка подписи записи аудита;
  - `asmodeus campaigns list` — просмотр каталога цепочек атак;
  - `asmodeus campaigns run --id <CAMPAIGN_ID> [--target <TARGET>]` — запуск многоэтапного учения.
- **Реестр раннеров, динамическая диспетчеризация и gRPC Heartbeat**:
  - **Реестр зондов** (`asmodeus-control-plane::registry`): потокобезопасный `RunnerRegistry`
    для динамического управления распределёнными раннерами с поддержкой тегов
    (`k8s_workload`, `endpoint_agent`, `network_gateway`), статусов (`Active`, `Unresponsive`, `Draining`)
    и сопоставления по `target_override` вместо одного статического эндпоинта.
  - **Эндпоинты REST API управления зондами**:
    - `GET /api/v1/asmodeus/runners` — список зарегистрированных зондов с их статусами и метриками;
    - `POST /api/v1/asmodeus/runners` — динамическая регистрация зонда с проверкой роли RBAC;
    - `DELETE /api/v1/asmodeus/runners/:id` — снятие зонда с регистрации;
    - `GET /api/v1/asmodeus/runners/:id/ping` — активный опрос доступности (liveness probe) через gRPC Heartbeat.
  - **Маршрутизация сценариев по `target_override`**: запуск через `POST /scenarios/:id/run`
    принимает JSON с целевым узлом или тегом и диспетчеризирует сценарий на соответствующий зонд.
  - **Расширение gRPC контракта `Heartbeat`** (`asmodeus-proto`): передача состояния раннера
    (`Idle`, `Injecting`), флага здоровья, нагрузки CPU, идентификатора активного упражнения и версии.
  - **Интеграция Dead-Man Switch & Circuit Breaker в раннер** (`asmodeus-runner::service`):
    контроль времени и ресурсов во время инъекции с безусловным срабатыванием `TripBreaker`
    и автоматической очисткой, фиксация сердцебиений для защиты от отказа управляющего контура.
  - **Команды CLI** (`asmodeus runners list/register/deregister/ping` и `--target` в `asmodeus run`):
    полный операторский цикл взаимодействия с распределёнными зондами.
- **Расширение покрытия MITRE ATT&CK**:
  - **Доменная модель техник** (`asmodeus-dsl::mitre`): типизированные структуры
    `MitreTechnique` с идентификаторами, тактиками, именами и описаниями,
    функции поиска `lookup_technique`.
  - **Каталог расширен до 11 сценариев** (`asmodeus-control-plane::catalog`):
    - 8 сценариев атак по 7 тактикам MITRE ATT&CK: `RANSOMWARE_CANARY_SPIKE` (T1486),
      `K8S_ESCAPE_SIMULATION` (T1611), `C2_BEACONING_SIMULATION` (T1071),
      `CREDENTIAL_ACCESS_CANARY` (T1003), `LOG_TAMPER_CANARY` (T1070),
      `PERSISTENCE_CRON_CANARY` (T1053), `DATA_EXFILTRATION_CANARY` (T1041),
      `DEFENSE_IMPAIRMENT_CANARY` (T1562).
    - 3 сценария инфраструктурного хаоса: `LATENCY_SPIKE_VM`, `AGENT_CRASH_ENDPOINT`,
      `DNS_RPZ_SINKHOLE_DROP`.
    - Все сценарии самоподписаны Ed25519 и генерируют спецификации манифестов с полями MITRE.
  - **Синтетические инъекторы в раннере** (`asmodeus-runner::injectors`):
    модульные исполнители сценариев под строгим инвариантом INV-0 с
    гарантированным `cleanup` в canary-песочнице (безопасные сокет-пробы,
    фиктивные honeytoken-учетки, canary cron-задачи, симуляция усечения логов,
    генерация beaconing).
  - **Новые эндпоинты REST API**:
    - `GET /api/v1/asmodeus/scenarios` — каталог сценариев с детекторами и MITRE-метаданными;
    - `GET /api/v1/asmodeus/scenarios/:id` — детальная спецификация сценария;
    - `GET /api/v1/asmodeus/scenarios/mitre` — матрица покрытия MITRE ATT&CK;
    - `POST /api/v1/asmodeus/scenarios/:id/run` обогащён полями `scenario_name`,
      `mitre_technique`, `mitre_tactic`, `severity`.
  - **Команды CLI** (`asmodeus scenarios`, `asmodeus mitre`): операторский вывод каталога
    и матрицы покрытия через REST API control-plane.
- **Сетевой хаос в раннере** (`asmodeus-runner::netchaos`): синтетическая
  имитация `LATENCY_SPIKE_VM` (FTT §4.2.1) — задержка/джиттер/потери на
  *зарезервированном тест-сегменте* (loopback + RFC 5737 TEST-NET). Движок
  кросс-платформенный и полностью покрыт тестами:
  - INV-0 blast radius для сети: `net_target_in_scope` в `asmodeus-dsl`
    пропускает только тест-блоки; продовые/RFC1918 адреса и широкие суперсети
    (`0.0.0.0/0`) отклоняются. Разбор CIDR без паник на битом вводе.
  - Бюджетные лимиты (`latency ≤ 5000 мс`, `loss ≤ 50%`, `duration ≤ 120 с`) —
    спека сверх бюджета отвергается до установки правила.
  - `NetChaosSession` с гарантированным откатом через `Drop` (обязательный
    `CLEANUP`, D7): даже при панике/раннем возврате правило снимается, остатка
    нет. Дефолтный `SimBackend` фиксирует правила в памяти для проверок.
- **Linux-стенд**: aya/TC-бэкенд (`aya_backend`) за фича-флагом `ebpf`
  (`cfg(all(target_os = "linux", feature = "ebpf"))`) — seam для eBPF-инъекции
  через `clsact` + `SchedClassifier`, без shelling-out в `tc`/`iptables` (D7).
  По умолчанию выключен, поэтому весь workspace собирается и тестируется на
  любой платформе (macOS в т.ч.); реальный BPF-объект собирается на стенде.

- **Сквозной mTLS и безопасная конфигурация**:
  - **Fail-closed семантика** в `asmodeus-proto::tls`: при неполной конфигурации
    переменных окружения (указан сертификат/ключ, но отсутствует CA) система
    завершается с явной ошибкой `TlsError::IncompleteConfig` вместо тихого
    отката на plaintext dev-режим.
  - **Раздельные переменные окружения**: независимая настройка для раннера
    (`ASMODEUS_RUNNER_TLS_*`) и control-plane (`ASMODEUS_CLIENT_TLS_*`) с fallback
    на общие `ASMODEUS_TLS_*`, а также переопределение целевого домена `ASMODEUS_TLS_DOMAIN`.
  - **In-memory programmatic API**: структуры `MtlsConfig`, `server_tls_config` и
    `client_tls_config` для конфигурирования TLS напрямую из PEM-байтов без диска.
  - **Фикстуры генерации сертификатов в `asmodeus-testkit`**: `TestMtls`
    генерирует на лету валидные пары CA/Server/Client и rogue-сертификаты на базе `rcgen`
    для надежного тестирования без статических ключей в git.
  - **Сквозные и негативные тесты mTLS**: в `asmodeus-runner` и `asmodeus-control-plane`
    протестированы успешный прогон сценария по mTLS, отклонение клиентов без сертификата
    или с недоверенным сертификатом.

### Исправлено (ревью)
- **Path traversal в canary-scope**: `path_in_scope` теперь отклоняет любые
  `..`-компоненты до prefix-проверки — путь с `..` больше не выходит за
  blast-radius (INV-0).
- **Паника CLI `from_hex`** на не-ASCII вводе: разбор по байтам вместо среза
  строки — некорректный hex даёт `BadHex`, а не панику.
- **Ложный COMPLETED при диспатче**: control-plane требует терминальное
  событие `Completed` от раннера; иначе прогон не считается успешным.
- **Ресурсные лимиты раннера**: `Execute` отклоняет запросы сверх бюджета
  (`file_count`/`chunk_size_kb`/суммарный объём) до аллокаций и записи.
- **Resilience Score отражает MTTR**: recovery-компонент считается из mean MTTR
  против цели `TARGET_MTTR_MS` (300 мс), а не хардкод-константы 100.
- **Дедупликация тестов**: тесты раннера используют `asmodeus-testkit`
  (`Polygon`, `signed_scenario`) вместо ручной генерации ключей и путей.

### Планируется
- eBPF-инъекция сетевого хаоса в раннере через `aya` (только на Linux-стенде).


## [0.1.0] — 2026-09-07

Первый MVP: наступательный компонент **Asmodeus** (Red Team / BAS / Chaos)
платформы APEX DEFENSE на едином Rust-workspace. Замкнутый контур
`CLI → REST → gRPC → синтетическая инъекция → откат`, целиком под инвариантом
**INV-0 (synthetic-only)**.

### Добавлено
- **Ядро** (`asmodeus-common`): RBAC-матрица `Role × Capability` (инвариант
  CISO/SecOps/Auditor → read-only) и стейт-машина `RunState::on(RunEvent)` —
  тотальная функция без паник, инвариант «нет `Injecting` без `Armed`».
- **Крипта** (`asmodeus-crypto`): верификация Ed25519 на `ed25519-compact`.
- **DSL** (`asmodeus-dsl`): гейт INV-0 и whitelisting canary-scope.
- **Safety** (`asmodeus-safety`): circuit breaker (CPU/таймаут/heartbeat) и
  dead-man switch.
- **Telemetry** (`asmodeus-telemetry`): средние MTTD/MTTR, detection rate,
  экспозиция Prometheus.
- **Proto** (`asmodeus-proto`): gRPC-контракт `RunnerControl` (tonic) и
  mTLS-обвязка (сертификаты из env — операторские).
- **Control-plane** (`asmodeus-control-plane`): axum REST (OpenAPI-shape),
  каталог самоподписанных сценариев, движок прогона и gRPC-диспатч в живой
  раннер; эндпоинты `POST /scenarios/:id/run`, `POST /scenarios/abort`,
  `GET /telemetry/mttd`, `GET /metrics`, `GET /healthz`.
- **Runner** (`asmodeus-runner`): gRPC-сервер `RunnerControl` и синтетический
  canary-инъектор (обратимый XOR, scope-guard, обязательная авто-очистка).
- **CLI** (`asmodeus-cli`, бинарь `asmodeus`): `keygen`/`sign`/`verify`/
  `validate` (офлайн) и `run`/`status` (REST к control-plane).
- **Testkit** (`asmodeus-testkit`): `Polygon` (self-cleaning canary-песочница)
  и `signed_scenario` (фикстура подписанного манифеста).
- Документация: `ARCHITECTURE.md` (канонический), `FTT.md`, `TT.md`.

### Безопасность
- **INV-0 (synthetic-only)** как корневой инвариант, закреплённый в коде
  (`ActionNature`-гейт), а не только в документации.
- Blast radius: файловые операции только в `/tmp|/var/tmp/asmodeus-canary`.
- Подпись сценариев Ed25519; отказ исполнения при битой/отсутствующей подписи.
- Продовый ключ подписи и mTLS-сертификаты не хранятся в репозитории.

### Проверка
- 46 тестов зелёные, `clippy --workspace --all-targets` чист.
- gRPC-канал проверен по реальному TCP; сквозной прогон двух бинарников
  (REST → gRPC → 20 canary-файлов → откат без остатка).

[Unreleased]: https://github.com/onixus/Asmodeus/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/onixus/Asmodeus/releases/tag/v0.1.0
