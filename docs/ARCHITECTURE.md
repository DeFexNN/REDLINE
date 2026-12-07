# Архітектура

Один координатор FastAPI з SQLite WAL; React клієнт працює через same-origin cookie session та WebSocket. Не запускайте кілька uvicorn workers: scheduler, deduplication dispatch lock і cancellation registry мають одного власника. Ексклюзивний lock data directory запобігає другому координатору з тією самою БД.

```mermaid
flowchart LR
  UI[React / Monaco / React Flow / xterm] --> API[FastAPI + RBAC]
  API --> DB[(SQLite WAL)]
  API --> Vault[Fernet vault]
  API --> Scheduler[Scheduler + monitor]
  API --> Runner[Bounded Docker runner]
  Runner --> Workers[Offline non-root workers]
  Scheduler --> Gate[Scope + shared rate budget]
  API --> Gate
  Gate --> Game[Explicit game API / own services]
  Workers --> Bridge[Scoped Unix-socket SDK]
  Bridge --> Gate
  API --> Preparation[Discovery / import / local handbook]
```

## Модулі

- `config.py`: Pydantic configuration, round clock, centralized scope.
- `db.py`: SQLAlchemy schema, WAL, serialization.
- `security.py`: passwords, sessions, RBAC, encrypted vault.
- `network.py`: single HTTP gate, IP/port checks, no redirects or proxies, response budgets, configurable adapter mapping.
- `flags.py`: validation, encrypted canonical flag, mode-scoped digest uniqueness, single submission dispatcher, expiry.
- `grep_helper.py`: локальний regex із виділеного span, порівняння контекстних варіантів, bounded preview та GNU grep export без збереження виводу; per-script extractor окремий від глобального fullmatch формату флага.
- `recipes.py`, `patch_recipes.py`, `operator.py`: HTTP authoring, cookie/capture flows, source passports, підтримувані AST-патчі, HTTP/WSGI тести, зашифровані parser corpora, receipts/diagnostics та Run → PAUSED campaign.
- `runner.py`: project path validation, staging volume, isolated execution, resource/output limits, cancellation and cleanup.
- `operations.py`: workflow DAG, conditional branches, manual approvals, scheduler, audit events, local health.
- `monitor.py`: coalesced periodic checker and own-service monitoring.
- `adapter.py`: normalized official scoreboard and SLA ingestion.
- `competition.py`: game-day wizard, readiness, exact token storage, authoritative clock.
- `bridge.py`: short-lived network capabilities without exposing network namespaces or host shell.
- `fleet.py`: reviewed per-round campaigns and per-target leases.
- `preparation.py`, `handbook.py`: bounded probes, offline Nmap/sqlmap import, exact version matching, prepared local references.
- `discovery.py`, `NetworkDiscovery.tsx`: IP/CIDR bootstrap, bounded TCP inventory та HTTP/HTTPS/SSH identification; automatic network rules/targets, progress/cancel, protected infrastructure exclusions, без залежності від активного round/API.
- `housekeeping.py`, `policy.py`: round summaries, backups, competition LLM lock.
- `services.py`: allowlisted SSH, pinned host keys, fixed diagnostic commands, SFTP source operations and integrity hashes.
- `extensions.py`: patch test/backup/apply/rollback, comments, AI suggestion-only integration, webhooks, report export.
- `traffic.py`: bounded PCAP parsing in a separate offline Docker worker.
- `attachments.py`: encrypted note attachments, magic/type/size checks, forced download.
- `maintenance.py`, `cli.py`: Git, consistent backup, offline restore and password reset.

Frontend: shell/navigation/dashboard and module forms in `main.tsx`; shared primitives/query cache in `ui.tsx`; API client in `api.ts`; multi-file studio in `ScriptStudio.tsx`; service/patch/AI panels in `OperatorPanels.tsx`; controlled model disposal in `SafeDiff.tsx`. Styles are local CSS, with no icon/font CDNs. Workspace module and editor draft persist in the local browser; explorer is resizable.

## Дані

| Таблиця | Призначення / ключові інваріанти |
|---|---|
| users | Унікальне ім'я, salted PBKDF2 hash, role |
| sessions | SHA-256 session token, user id, expiry; raw token тільки в HttpOnly cookie |
| documents | Типізовані на API-boundary scripts/workflows/services/notes/tasks/config/roles/schedules/patches тощо; revision та updated |
| versions | Незмінний snapshot body документа, revision, author, timestamp |
| flags | Encrypted value; unique(digest, mode); round/source/time/state/attempt count/result |
| runs | Script project id, status, redacted stdout/stderr, exit code, timestamps |
| metrics | Service id, mode, source, state, nullable checker SLA, nullable latency, round, timestamp |
| events | Actor/action/level/redacted message/timestamp |

Documents дають змогу додавати модулі без десятків однотипних таблиць. Доступ до колекцій обмежений registry permissions; довільні типи не приймаються. Оновлення використовують revision check; конфлікт повертає 409. Окремі workflow execution records тримають статус і trace. Файлові вкладення зашифровані поза БД; Git також знаходиться в data directory.

## Потоки

Flag ingest → regex з execution timeout → mode-scoped digest dedup → encrypted New → Pending → Submitted → Accepted/Rejected/Error. Expired визначається раундами. Невизначену відповідь не можна автоматично повторити. Повторний ingest canonical flag повертає Duplicate у результаті batch, а не створює другий запис для здачі.

Script save → revision → immutable run input → stopped staging container copies safe text files to a dedicated volume → execution container mounts it read-only → stream redaction + flag extraction → cleanup containers and volume. Namespace залежить від інсталяції: два локальні екземпляри не прибирають контейнери один одного.

Interactive PoC stdin → stdout → Grep helper selection → format + contextual extraction pattern → versioned `flag_extractor` у script body. Runner застосовує extractor до рядків stdout, потім глобальну валідацію та дедуплікацію; сирий sample helper не потрапляє в documents/events. Studio зберігає додаткові поля проєкту (template, prepared target, extractor) під час save, Run і відновлення версії.

Operator workspace → HTTP flow → versioned Python/SDK project → existing runner/bridge/scope gate. `sdk/adcc_flow.py` переносить cookie, captures та typed JSON values між кроками; конфігурація залишається даними. Macro бачить literal prompts навіть у незавершених рядках stdout/stderr і передає дані лише stdin конкретного контейнера.

`run-receipts` зберігають digest реально запущеної версії та counters extraction/SDK/macro. Run profile зашифрований; shortcut звіряє code/scope і створює PAUSED campaign. Звичайний approval та round/target leases залишаються точкою dispatch. Корпуси `parser-corpora` зашифровані й не є джерелом ingest; regression projects мають `collect_flags:false`.

Patch proposal → sandbox regression run → match tested source/test signature → explicit approval → backup committed → compare current source → atomic SFTP replacement → health check → operator-controlled rollback. Автоматичного restart або зміни портів немає.

Workflow — ациклічний граф максимум 50 nodes / 100 edges, execution budget 300s; condition handles true/false, filter, controlled transform без eval, shared data, continue_on_error, approval, cancel and rerun through a new execution. Scheduler підтримує interval, round start/end, event, SLA change, service down, patch applied, task complete, manual and authenticated webhook. Диспетчеризація coalesced; backlog storms не накопичуються. Режим симуляції вилучено; schedules працюють у live mode.

## Межі поточного релізу

- Офіційні endpoints, авторизація, SLA mapping і результат змагань не перевірені без документації/доступу організаторів.
- Немає довільного host shell, прямого мережевого доступу worker, backend-native plugin execution або автоматичного застосування AI-порад. Опціональний SDK обмежує запити однією ціллю через централізований gate.
- Terminal — потік процесу в sandbox; це не shell хоста і не повноцінний PTY/session multiplexer.
- Спільне редагування має presence і optimistic conflict detection; одночасне CRDT/OT редагування одного буфера не реалізовано.
- Traffic analysis читає до 500 пакетів / 10 MiB capture; зашифрований TLS не дешифрується, packet capture на хості самовільно не запускається.
- SSH-діагностика розрахована на Linux/systemd та SFTP; команди вибираються з фіксованого переліку. Авторизація не обходиться, sudo на remote host не підставляється.
- Git локальний: автоматичного fetch/push у зовнішні репозиторії немає.
- Docker containers — ізоляція спільного kernel, а не VM для ворожого multi-tenant коду. Автори скриптів — довірені члени команди.
