# Корпус процедур первой MITRE-волны (S02)

Связано с [задачей #27](https://github.com/onixus/Asmodeus/issues/27).
Это контракт подготовки процедур. Он фиксирует знаменатель до исполнения и
показывает, чего ещё не хватает для допуска к запуску.

`GET /api/v1/asmodeus/procedures` и `asmodeus procedures` возвращают один
версионированный корпус из `asmodeus-dsl::procedure`. Доступ требует
`ViewReports`, как чтение каталога сценариев. Корпус не принимает команды,
адреса или пути от клиента и не запускает действия.

## Шесть обязательных slots

| Slot | Кандидат ATT&CK | Граница |
| --- | --- | --- |
| Container exec | T1609 | Только изолированный тестовый контейнер; адаптера исполнения пока нет |
| Shell execution | T1059.004 | Только заранее фиксированная синтетическая команда; произвольный shell запрещён |
| Test runtime socket | T1611 | Только тестовая предпосылка/сигнал; доступ к сокету не доказывает escape |
| HTTP beacon | T1071.001 | Только собственный тестовый получатель на loopback |
| DNS C2 pattern | T1071.004 | Только собственный тестовый DNS receiver и синтетические имена |
| Synthetic transfer | T1041 | Только синтетические байты в собственный тестовый receiver |

Для каждого slot заданы revision, positive/benign control, preconditions,
ожидаемые observable, ожидаемая реакция продукта и способ проверки эффекта,
ограничения ресурсов, scope и требования cleanup. Ссылка на ATT&CK описывает
планируемую процедуру, а не измеренное покрытие техники.

В этой версии **все шесть slots имеют `UNSUPPORTED`** с явной причиной.
Они остаются в знаменателе `6`; ни наличие определения, ни `planned_mode` не подтверждают исполнение, detection, prevention или containment.
Повторное чтение корпуса не создаёт attempt и не меняет существующие runs.
Marker/replay/behavioral различаются в модели, но API корпуса не выдаёт
исполнительный evidence manifest.

## Локальный исполнитель fixtures

`asmodeus procedure-local` выполняет три локальных опыта: `http-beacon`,
`dns-pattern`, `synthetic-transfer`. Он создаёт собственные TCP/UDP receivers
на `127.0.0.1:0`; внешние адреса, команды, payload и пути через CLI не задаются.
DNS-пакеты идут непосредственно в собственный UDP receiver, без обращения
к системному DNS. У каждой процедуры есть `positive` и `benign-control`.

```sh
asmodeus procedure-local --procedure http-beacon --variant positive \
  --attempt-id local-http-001 --output local-http-001.json
```

Attempt ID обязателен и не переиспользуется. До открытия сокетов исполнитель
создаёт постоянную запись владения
`/tmp/asmodeus-canary/local-procedures/<attempt-id>.ownership.json`.
Эта запись сохраняется после cleanup; повторный запуск с тем же ID отклоняется.
Эфемерная директория `<attempt-id>/` принадлежит только этому запуску.

JSON содержит локальные наблюдения, ревизии, окружение, временные отметки,
фактически принятые данные и результат cleanup. `--output` отказывается
перезаписывать существующий файл. Без `--sign-key` evidence остаётся
`UNSIGNED`. `--sign-key` указывает на hex-файл секрета `asmodeus keygen` и
ставит `SIGNED_LOCAL`: подпись покрывает attempt ID, revision процедуры,
окружение, корпус, start/stop, receipts и ограничения. Она не меняет
`protection_result` (`INCONCLUSIVE`) и не подтверждает crash cleanup
(`NOT_VERIFIED`). Это не producer feedback и не реакция защитного продукта.
`asmodeus sign` по-прежнему подписывает отдельный файл и сама по себе тоже
не доказывает реакцию продукта.

Общий deadline ограничен 10 секундами; `--timeout-ms` может его сократить.
Ctrl-C запрашивает отмену и штатную очистку. SIGKILL не позволяет подтвердить
filesystem cleanup: запись владения остаётся с `crash_cleanup=NOT_VERIFIED`,
чужие/предыдущие attempts автоматически не удаляются.

Локальные fixtures не выполняют контейнерные и продуктовые preconditions
корпуса v1. Поэтому каталог сохраняет все шесть `UNSUPPORTED`, а protection
остаётся неподтверждённым даже при успешном локальном исполнении. Container exec,
shell и runtime socket этой командой не исполняются.

`python3 scripts/procedure_smoke.py` проверяет парные TCP/UDP receipts,
идемпотентный отказ от повторного ID, экспорт, timeout, Ctrl-C и SIGKILL.
Переменная `ASMODEUS_PROCEDURE_EVIDENCE_OUT` сохраняет JSON-архив результатов;
script удаляет только созданные им attempts после проверок. Этот smoke включён
в основной `Jenkinsfile`, а его локальный запуск не заменяет Jenkins на точном SHA.

## Полный локальный набор с парными контролями

```sh
asmodeus procedure-local-suite --suite-id local-suite-001 --output local-suite-001.json
```

Команда последовательно запускает все шесть slots с `positive` и
`benign_control`: знаменатели всегда `slot_denominator=6` и
`variant_denominator=12`. Параметров исключения процедур или произвольных
адресов нет. `--timeout-ms` задаёт deadline каждого варианта (1–10000 мс);
максимальный суммарный бюджет исполнения — 12 таких deadlines плюс локальный
filesystem/export overhead. Suite ID содержит до 48 ASCII-букв, цифр, `-`, `_`.
Attempt ID имеет вид `<suite-id>-<slot-index>-positive|benign`; резервирование
каждого attempt использует существующие проверки эксклюзивного владения.
Повторное использование suite ID не переисполняет уже зарезервированные
attempts: их записи остаются неизменными, а ошибки попадают в отчёт.

Отчёт содержит версии и SHA-256 корпуса, ATT&CK release, scope, все пары,
вложенные receipts/cleanup/ownership references и причины gaps. Показатели
`executed_variants` и `complete_local_pairs` учитывают только `EXECUTED`
с непустыми receipts и `cleanup=VERIFIED`.

| `fixture_gate` | Условие |
| --- | --- |
| `PASS` | Выполнены все шесть пар с receipts и проверенной штатной очисткой |
| `INCONCLUSIVE` | Ошибок нет, но остались неподдерживаемые варианты |
| `FAILED` | Ошибка запуска, timeout, cancellation, отсутствуют receipts у выполненного варианта либо не подтверждена штатная очистка |

Текущие адаптеры дают **3 полные локальные пары из 6**, то есть
`INCONCLUSIVE`. CLI печатает JSON и возвращает ненулевой exit code для
`INCONCLUSIVE` и `FAILED`. Это позволяет использовать команду как строгий
локальный gate без исключения обязательных slots. `protection_result`
всегда `INCONCLUSIVE`: даже будущий локальный `PASS` не подтверждает detection,
prevention или containment. Неподписанный suite не является APEX validation
manifest или trusted audit campaign report из S03/S04.

При Ctrl-C активный вариант завершает штатную очистку, остальные остаются
в отчёте с `NOT_RUN: suite cancelled`. При ошибке одного варианта остальные
выполняются в пределах своих бюджетов; общий gate сохраняет `FAILED`.
Отчёт экспортируется целиком после завершения и не перезаписывает файлы;
конфликт `--output` отклоняется до резервирования attempts. SIGKILL может
оставить пустой зарезервированный output и не даёт готового отчёта или
подтверждения cleanup. Автоматического resume/retry suite нет; сохранённый
JSON читается без повторного исполнения, но не имеет гарантий доверенного
хранилища подписанных campaign runs.

`procedure_smoke.py` проверяет полный denominator, текущие gaps, экспорт,
отказ повторного ID, timeout и отмену suite отдельным процессом. Jenkins
архивирует `procedure-evidence.json` с попытками и suite-отчётами smoke.
Зелёный CI подтверждает эти проверки, а не protection gate.

## Следующий этап S02

Локальный допуск этого среза:

- Резервирование до старта записывает attempt ID, revision, digest корпуса и
  environment. `--sign-key` подписывает те же поля вместе со start/stop и
  receipts. Повторный запуск не переписывает чужой ledger и не забирает
  оставшийся каталог аварийно завершённой попытки.
- Receiver — только ephemeral `127.0.0.1`, который открыл этот attempt.
  Внешний DNS, HTTP redirect и пути `docker.sock` / `containerd.sock`
  отклоняются. Отрицательные scope-тесты и очистка после success, failure и
  cancel сохраняются.
- `Drop` и подпись не доказывают очистку после SIGKILL: `crash_cleanup`
  остаётся `NOT_VERIFIED`. Smoke по-прежнему убивает процесс и проверяет,
  что ID нельзя занять заново.

#27 закрыт на локальном срезе. Три адаптера (`container-exec`,
`shell-execution`, `runtime-socket-prerequisite`) по-прежнему `UNSUPPORTED`
и не открывают сокеты runtime. Отдельные прогоны на стенде с Ferrum/BSDM не заменяются
локальным fixture. Доверенная корреляция feedback (S03), отчёт приёмки
кампании (S04) и интеграционная приёмка X01 остаются отдельными gates.
