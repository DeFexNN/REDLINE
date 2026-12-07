# Local API та конфігурація game adapter

Усі `/api` запити, крім health/login і окремо автентифікованого webhook, потребують session cookie. Вхід: `POST /api/login` з `{name,password}`. Cookie HttpOnly / SameSite Strict; logout відкликає сесію. Для кожної mutation потрібен `X-Center-Request: 1`; cross-origin mutations відхиляються. Відсутня permission повертає 403, конфлікт revision — 409, validation — 400/422, rate limit — 429.

Готова машинна специфікація: [`openapi.json`](openapi.json); `/docs` і `/openapi.json` генеруються FastAPI. Нижче описані логічні контракти, **а не специфікація організаторів**.

## Configuration

`GET/PUT /api/settings`: повна Pydantic-конфігурація. Є лише live mode. Активні executions та discovery потрібно зупинити перед редагуванням scope. API tokens задаються через `/api/secrets`, тільки їхні імена зберігаються в configuration.

```json
{
  "allowed_cidrs": ["127.0.0.1/32"],
  "allowed_origins": ["http://127.0.0.1:9000"],
  "base_url": "http://127.0.0.1:9000",
  "auth": "bearer",
  "token_secret": "local-fixture-token",
  "api_verified": true,
  "docs_url": "LOCAL TEST FIXTURE ONLY: backend/tests/test_network.py",
  "requests_per_minute": 30,
  "endpoints": {
    "connection": {"path":"/connection","method":"GET"},
    "scoreboard": {"path":"/score","method":"GET","result_path":"data"},
    "submit": {
      "path":"/submit",
      "method":"POST",
      "flag_field":"flag",
      "request_template":{"flag":"$flag"},
      "result_path":"data.verdict",
      "accepted":["yes"],
      "rejected":["no"]
    }
  }
}
```

Це конфігурація **локального HTTP test fixture** з integration tests. Вона не встановлюється автоматично, не описує official API і не має бути перенесена у competition config без звірки з організаторами.

Authentication: `none`, `bearer` або `header`. Для header задається `auth_header` (наприклад, ім'я заголовка, документоване організатором); значення береться з token vault. Небезпечні Host/Connection/Cookie/Content-Length headers не дозволяються. SSH key secrets не можуть бути HTTP credentials.

Endpoint:

- `path`: простий абсолютний шлях без іншого origin, query, fragment або traversal.
- `origin`: optional exact separately allowed API origin.
- `query`: окремий query string, збережений з оголошеного URL.
- `method`: GET або POST.
- `result_path`: dot path, наприклад `data.verdict`; список може використовувати числові сегменти.
- `field_map`: перейменування/вибір canonical fields після result_path; для масиву застосовується до кожного елемента.
- `request_template`: JSON із `$flag` для поточного значення і `$data` для всього входу. Без шаблону використовується `{<flag_field>: <value>}`.
- `accepted`, `rejected`: точні рядкові значення після mapping. Невідомий verdict — Error.

Canonical scoreboard: `{score:number,rank:positive_integer}`. Зайві поля зовнішньої відповіді не публікуються в dashboard. Canonical SLA: масив `{service_id, sla, state}`; `sla` — 0–100 або null, `state` — UP/DOWN/DEGRADED/UNKNOWN. Для зовнішніх service IDs використайте `service_id_map`, а для частки 0–1 — `official_sla_multiplier:100`. Локальний service id видно в API списку сервісів. Mapping не виводиться з припущень про платформу.

`POST /api/api/test` використовує logical endpoint `connection`; повертає тільки connection result/type, не raw response або secrets. `POST /api/api/sync` завантажує налаштовані logical `round`, `scoreboard` і `sla`. Автосинхронізація: `auto_sync_seconds >= 10`, 0 вимикає. Усі запити проходять scope/rate/timeout gate, TLS verification і response-size cap.

## Flags

`POST /api/flags`: `{values:[...],source:"manual",round:optional_integer}`; максимум 1000. Потрібний власний `flag_pattern`; fullmatch має time budget. Результат `{new,duplicate,invalid}`. Raw flag ніколи не повертається у списку.

`GET /api/flags`: останні 500 canonical records поточного mode: digest, round, source, received, status, attempts, response. Unique(digest,mode) захищає від повторного надсилання одного значення. Duplicate є результатом ingest, а не другою відправлюваною копією.

`POST /api/flags/submit`: обробляє до 20 New, послідовно, під єдиним submission lock. Кандидати поза TTL стають Expired. Перед мережею стан Pending → Submitted; після відповіді Accepted/Rejected/Error. У разі timeout/невідомої відповіді немає автоматичного повтору. `auto_submit` — опціональний dispatcher, default false.

STDOUT runner-а перевіряється на флаги до redaction. В inbox source — `script:<run-id>`; у терміналі raw value замінюється маркером. STDERR не є flag source.

## Grep helper

Офлайн-аналіз виводу, permission `read`, session cookie та `X-Center-Request: 1`. Без збереження зразків, ingest або мережевих запитів; відповіді `Cache-Control: no-store`.

- `POST /api/grep-helper/generate`: `{text,start,end,fixed_length:true}`. Межі виділення — індекси Unicode-символів, end exclusive (не UTF-16 offsets). Виділення має містити лише повний прапор без whitespace. Повертає `format_pattern`, рекомендований `pattern`, до шести `candidates`, `analysis`, сумісність із поточним глобальним форматом і shell-quoted `grep_command`.
- `POST /api/grep-helper/test`: `{text,pattern,start?,end?}`. Обидві межі необов'язкові, але задаються разом. Результат: `matches:[{value,start,end}]`, `count`, `truncated`, `selected_matched`, `unique`, `other_matches`, `grep_command`. `unique` означає рівно один збіг із точними межами виділення; без виділення цей показник false. Повертається максимум 1000 збігів; `count=1001` із `truncated=true` означає понад 1000.

Ліміти: text 256 KiB UTF-8, pattern 500 символів, regex matching 50 ms. Невалідний regex, порожні збіги й timeout відхиляються. Згенеровані патерни використовують literal lookbehind/lookahead та повертають прапор як group 0, без label/prompt. Генерація перевіряє поточний зразок; майбутня структура з одного зразка не гарантується. Довільні власні regex можуть мати специфічний для Python `regex` синтаксис, несумісний із GNU grep.

`scripts.body.flag_extractor` — необов'язковий regex (порожній рядок вимикає) із валідацією під час save/import/run. Він застосовується до кожного рядка stdout до redaction. Кожен кандидат окремо проходить fullmatch глобального `flag_pattern`; helper не обходить перевірку Flag Manager. Збереження через звичайний versioned documents API із permission `scripts`. Застосування запропонованого глобального формату — звичайний `PUT /api/settings` із permission `settings` і блокуванням активних виконань.

Кнопка helper-а **Прапор → автосабміт** використовує наявний `POST /api/flags` із `{values:[<selected flag>],source:"grep-helper"}` (permission `flags`). Перевірений regex має знаходити рівно виділений span без додаткових збігів. UI рахує SHA-256 і зіставляє receipt із `GET /api/flags`; raw значення зі списку не повертаються. Готовність береться з `/api/competition/readiness`; увімкнення автоматики — `/api/competition/activate`. Черга не позначається як Accepted до відповіді адаптера.

## Documents / versions / Git

`GET/POST /api/documents/{kind}`; `PUT/DELETE /api/documents/{kind}/{id}`. Write: `{name,body,revision}`. Підтримані колекції: scripts, workflows, services, schedules, notes, tasks, roles, patches. API виконує перевірки типу і permissions, а не зберігає довільний executable backend plugin.

`GET /api/versions/{id}` — snapshots із author/revision. Оновлення з попередньою revision дає 409; сервер не перетирає конкурентну зміну мовчки. `POST /api/git/{id}` — локальний commit. `GET /api/export/{kind}` і `POST /api/import/{kind}` використовують `{format:"adcc/v1",kind,documents:[...]}`; імпорт schedules вимикає їх до ручного enable. Binary files/archive extraction у script import не підтримуються.

## Script runner

Script body: `{language,entrypoint,files:{"main.py":"...","helper.py":"..."}}`. Також приймається простий `{language,code}`. Максимум 50 текстових файлів, 256 KiB; absolute paths, hidden parts, traversal, shell metacharacters і source symlinks не приймаються.

`POST /api/scripts/{id}/run`: `{timeout:1..120,dry_run,args,env,secrets,memory_mb:64..512,cpus:0.1..1,network_enabled:false}`. `secrets` — map ENV_NAME → token secret reference. Небезпечні loader/interpreter env keys відхиляються. Черга до 10, одночасно до 3 containers.

`GET /api/runs` — bounded summaries; `GET /api/runs/{id}` — full redacted output. `POST /api/runs/{id}/stop` скасовує run і чекає cleanup. `POST /api/runs/{id}/input` передає `{data,secret:false}` до stdin тільки цього контейнера, до 1 KiB за запит. `secret:true` додає текст до redaction run-а. Це не shell хоста і не SSH session.

## Operator authoring API

Усі authoring endpoints детерміновані, без LLM/host shell та запитів до цілей. Session/CSRF/RBAC чинні; мережеве виконання підготовленого проєкту залишається окремою дією.

| Endpoint | Permission | Призначення |
|---|---|---|
| POST `/api/operator/http/import` | scripts | `{text}` до 64 KiB, cURL/raw HTTP → `{step,host,secrets,network_requests:0}`. Розпізнані credentials → тимчасові vault candidates; `@file`, redirects і непідтримувані options відхиляються. |
| POST `/api/operator/http/preview` | scripts | Flow → `{body,network_requests:0}` з Python/SDK project для оголошеної HTTP(S) цілі. |
| POST `/api/operator/http/projects` | scripts | Flow → versioned script document; виконання окреме через runner/Scoped network. |
| POST `/api/operator/passport` | read | `{files:{path:text}}`, до 100 файлів / 1 MiB → languages/dependencies/startup/ports/routes/findings із file:line. |
| POST `/api/operator/passport/upload` | read | Multipart `file`: текст/ZIP/tar/tar.gz/tgz <=2 MiB, plaintext files <=1 MiB, member <=256 KiB. `source_files` повертаються для recipe handoff; no-store, без збереження source. |
| GET `/api/operator/patch-recipes` | read | Статичний каталог підтримуваних Python AST-перетворень. |
| POST `/api/operator/patch-recipes/preview` | patches | `{recipe_id,path,source,line:0,owner,actor}` → candidates або `{original,modified,diff,needs_regression:true}`. Backend source не виконує. |
| POST `/api/operator/regression/preview` | scripts | Regression → `{project,test_code,requirements}`: scoped HTTP project та offline Python WSGI test. |
| POST `/api/operator/regression/projects` | scripts | Попередній результат плюс `document`; `collect_flags:false`. |
| POST `/api/operator/parser/corpus` | read | `{pattern,cases:[{name,text,expected:[]}]}` → aggregate passed, matches/missing/extra; multiset comparison, без ingest. |
| GET/POST `/api/operator/parser/corpora` | flags | Metadata list або save `{name,pattern,cases}` у Fernet ciphertext; до 50 корпусів. |
| GET/DELETE `/api/operator/parser/corpora/{id}` | flags | Завантаження (no-store) або видалення, без submission. |
| GET `/api/operator/help?topic=…` | read | Підготовлені контекстні статті; `ai:false`. |
| GET `/api/operator/runs/{id}/diagnostics` | read | Counters, canonical flag states та rule-based issues з UI page/article. |
| GET `/api/operator/runs/{id}/campaign-preview` | read | Eligibility, точна script revision/digest, scope digest, services, timeout/metrics. |
| POST `/api/operator/runs/{id}/campaign` | network | `{name,service,script_digest,scope_digest,confirmed:true}` → PAUSED campaign із зашифрованим run profile. Enable — наявний approval endpoint. |

Flow: `{target_id,name,steps:[{name,method:"GET|POST",path,headers,body_kind:"none|json|text",body,captures:[{name,source:"json|header|cookie",path}],statuses:[200],emit:false,emit_field:""}],variables:{NAME:value},secret_bindings:{ENV:vault_name},flag_extractor:""}`. До 12 кроків. `{{NAME}}` / `{{NAME|url}}` підставляють дані без eval; capture доступний наступним крокам. Cookie із Set-Cookie живуть у пам'яті одного run. Credentials у header/JSON/form/query мають використовувати placeholders/vault. Кожен SDK-запит обмежений тією самою target lease.

Regression: `{flow,normal_steps:[1],attack_steps:[2],normal:[{step:1,contains:"working"}],attack:[{step:1,absent_pattern:"…"}],normal_statuses:[200],attack_statuses:[200,400,401,403,404],service_file:"service.py",app_name:"app"}`. Групи мають окремі cookie/capture state. WSGI потребує самодостатнього source та його залежностей у worker image. Тест не застосовує patch і не доводить повного SLA.

Corpus: до 12 cases, до 100 expected/case, значення 1–4096 символів, загальний serialized input <=256 KiB, pattern <=500 символів, matching <=50 ms/case. Corpus не є flag source; збереження/завантаження потребує `flags` permission.

Script fields: `secret_bindings` (до 20 ENV → token vault names), `collect_flags` (boolean, default true), `stdin_macro:{enabled:false,close_after:true,steps:[{data,wait_for:"",timeout:10,delay_ms:200}]}`. До 16 кроків; рядок <=1023 bytes, literal prompt <=200 символів, timeout 1–30s, delay 0–1000ms. Macro виконується тільки в звичайному Run; `{{ENV}}` розкривається в пам'яті. Metadata входять до script digest/approval.

Кожен новий Run має internal receipt із source digest/revision, counters та зашифрованими args/env/secret references/CPU/RAM. Target/round/RPC credentials при повторенні задаються заново. Shortcut потребує успішного non-dry Run та незмінного source/scope; стара history без receipt потребує нового запуску.

`patches.body.test_secrets` — optional ENV → vault references для offline regression, входить до tested patch digest. Зміна потребує нового тесту. Regression та patch-test scripts мають `collect_flags:false`.

## Workflows / scheduler

Workflow body: `{nodes:[{id,type:"operator",position:{x,y},data:{kind,...}}],edges:[{source,target,sourceHandle?}]}`. Cycles відхиляються.

Node kinds: manual, round, timer, webhook, script, json, regex, filter, condition, transform, deduplicate, database, api, health, notification, log, backup, approval, flags.

- script: `script_id`, optional timeout.
- regex: `pattern` із time budget; output `{matches:[...]}`.
- condition/filter: `field`, `equals`; condition routes through true/false handles.
- transform: `mapping:{new_field:input_field}` без eval.
- health: `service_id`; повертає лише local health, а не SLA чекера.
- api: logical `endpoint`; потребує permission settings.
- notification/log: `message`, з'являється в shared events.
- approval: зупиняє граф до approve/reject; timeout execution залишається активним.
- flags: передає `matches` у validated/deduplicated inbox.

`POST /api/workflows/{id}/run`; `GET /api/executions`; `POST /api/executions/{id}/decision` з approve/reject/cancel. Rerun створює новий execution; side effects старого execution автоматично не відкочуються.

Schedule body: `{target_id,trigger,interval,enabled,timeout}`. Triggers: manual, interval, round, round_end, event, sla_change, service_down, patch_applied, task_complete, webhook. Для event — `event_action`; для webhook — `webhook_secret` (token vault). Owner та mode присвоює сервер. `POST /api/schedules/{id}/run` — manual dispatch.

Webhook: `POST /api/hooks/{schedule-id}`, `Authorization: Bearer <dedicated webhook token>`, `X-Center-Request:1`, JSON до 32 KiB. Тільки enabled workflow schedule того самого mode; до одного dispatch на 10s. Input передається trigger node. Права беруться від owner schedule, capabilities privileged nodes перевіряються повторно.

## Own services / patches

Service body може містити HTTP `url`, expected_status, `tcp:{host,port}`, owner, health_interval_seconds, `ssh:{host,port,username,key_secret,host_key}`, source_root, unit та integrity_paths. HTTP/TCP endpoints і SSH purpose дозволяються окремо.

`POST /api/services/{id}/check` — local HTTP/TCP check; не official SLA. `POST /api/services/{id}/admin` з operation telemetry/containers/logs/service-logs/restart. Restart потребує confirmed:true та explicit configured systemd unit. Не існує довільного command string. `POST /api/services/{id}/source` з relative path читає файл; `POST /api/services/{id}/integrity` порівнює хеші вибраних файлів. SFTP realpath не може вийти за source_root.

`POST /api/ssh-keys` з `{name,private_key}` — encrypted own-machine credential; raw value більше не повертається.

Patch body: `{service_id,path,language,original,modified,test_code}`. `POST /api/patches/{id}/test` — regression script alongside proposed file у worker. `POST /api/patches/{id}/apply` та `/rollback` потребують `{confirmed:true}`. Apply перевіряє успішний run і signature tested source/tests; backup commit перед write; current source має збігатися з reviewed original. Після write виконується health check, DOWN/DEGRADED створює rollback recommendation. Автоматичного rollback/restart немає.

## Traffic / notes / team / AI

`POST /api/traffic/import`: multipart `file`, PCAP/PCAPNG до 10 MiB, offline parser worker. `GET /api/traffic` — parsed records з timestamp, source/destination, protocol, method/URI/status, request/response fields і body hex, якщо доступні у capture. Тільки plaintext traffic; TLS не дешифрується. Records export відбувається локально в UI.

`POST /api/notes/{id}/attachments`: multipart file до 5 MiB, text/image/PDF allowlist; encrypted storage. `GET /api/notes/{id}/attachments`; `GET /api/attachments/{id}` — forced download. Немає inline HTML execution.

`GET/POST /api/users`; accounts мають built-in/custom roles. `GET/POST /api/comments/{kind}/{id}` для tasks/notes/patches. `GET /api/search?q=` шукає shared documents, не vault/canonical flag plaintext. `GET /api/events` — audit log. `GET /api/report` — sanitized JSON export без secrets/raw flags.

`POST /api/assistant` повертає 403 за `CENTER_COMPETITION_MODE=1` (default). Settings не може зняти цю політику. Локальні шаблони, довідник і звичайне autocomplete Monaco не використовують LLM.

## Emergency / WebSocket

Режим симуляції та всі його endpoints вилучені. Невідомі `/api/*` повертають 404.

`POST /api/emergency` зупиняє поточні операції та dispatcher; `POST /api/resume` доступний settings permission. `POST /api/backup` створює DB snapshot; `GET /api/backup/{generated-name}` завантажує його без довільних paths.

WebSocket `/ws` потребує session cookie та same-origin. Dashboard snapshots надходять щосекунди. Client може надсилати `{editing:document_id}` для presence; TTL 15s. Runs у snapshot мають bounded output tail; повний журнал доступний окремим API. Немає raw flag values або credentials у snapshots.

## Game-day setup

| Метод / шлях | Дія |
|---|---|
| GET `/api/competition/policy` | Незмінна через Settings політика LLM/TTL |
| GET `/api/competition/readiness` | Перевірки scope/token/API/verdict/свіжого clock/Emergency Stop |
| POST `/api/competition/token` | `{name,value}`; рівно 64 printable ASCII без пробілів/переносів, encrypted vault; без підтверджень |
| POST `/api/competition/resolve-api` | `{urls}`; визначення IP введених URL через DNS, без HTTP і додаткових підтверджень |
| POST `/api/competition/configure` | DaySetup: точні round_url/submit_url, CIDR/порти, regex, мапінг; automation лишається вимкненою, попередній clock архівується |
| POST `/api/competition/probe-round` | Один документований GET; redacted JSON preview та перевірка mapping |
| POST `/api/competition/activate` | Успішна readiness вмикає auto dispatch, sync 10s, backups, own health |
| GET `/api/competition/sdk/{language}` | Локальні файли SDK python/bash/javascript/go |

Canonical round: `{round,server_time,starts_at,ends_at}` або `{round,server_time,remaining_seconds}`. Час: seconds/milliseconds/aware ISO8601 згідно з конфігурацією. `competition_start/end` необов'язкові; інакше явний розклад Settings. Після restart, max age або межі раунду clock стає stale. Локальний таймер не підміняє офіційну синхронізацію.

Поля `format_confirmed`, `documentation_confirmed`, `scope_confirmed` вилучено з
контракту стартового налаштування. Старі клієнти можуть їх надсилати — вони ігноруються.
Save означає збереження введених значень; валідація токена/URL/scope та readiness перед
активацією працюють автоматично.

`official_origins/official_cidrs` відокремлені від `allowed_cidrs/allowed_origins/game_services/allowed_tcp`. `protected_cidrs` недоступні game automations. API DNS перевіряється, з'єднання прив'язується до дозволеного IP; TLS SNI/Host лишаються офіційними. Game запити використовують IP literals. Окремі budgets: `requests_per_minute` для гри та `official_requests_per_minute` + min interval для API.

При локальному BudgetExhausted флаг лишається New з next_attempt; attempts не витрачається, бо запит не відбувся. Після невідомого dispatch флаг Error й автоматично не повторюється; потік інших флагів отримує cooldown. 401/403 або невідомий verdict вимикають auto_submit до виправлення.

## Цілі, discovery, шаблони й кампанії

`GET /api/preparation/library/stats` повертає доступність каталогу, кількість файлів
і окремо посилань та пояснень (`guides`), джерела, revisions та час підготовки. `GET /api/preparation/library`
приймає `q`, `source`, `offset`; до 30 результатів на сторінку, пошук локальний FTS5.
Файли показуються перед посиланнями, назви з текстом запиту мають перевагу.
`GET /api/preparation/library/text?entry_id=...` читає текст із перевіркою SHA-256,
шляху та розміру (preview до 64 KiB, `truncated` явно вказаний). Усі ці маршрути
потребують permission `read`. Типи: `script`, `module`, `template`, `link`, `guide`.
`restricted` — консервативна текстова ознака DoS/bruteforce/fuzzing; відсутність цієї
ознаки не підтверджує допустимість. Жоден запис бібліотеки не є автоматичним
approval. Відомі продукт/версія дають до п'яти підказок у `assessment.library`;
продукт має зустрічатися в назві запису, проте застосовність версії залишається
непідтвердженою. Невідомий продукт не породжує випадкових рекомендацій.

При `check_services:true` підтримувані прості HTTP-описи Nuclei автоматично
перевіряються: `assessment.library_auto` містить `tested` та список `skipped` з
причинами. Результат кожної спроби має `library_id`, `run_id` і стан `Matched`
(збіг ознаки, не підтвердження експлуатації) / `NotConfirmed` / `Inconclusive`.
URL береться лише з поточного scoped target; із файлу допускаються до двох
звичайних relative paths. До трьох планів і трьох нових GET на сервіс, у межах
загальних 16 вбудованих запитів, shared rate budget та deadline assessment.
Попередні GET-відповіді використовуються повторно, зі значенням `reused` у
збереженому виводі. Подвійний true-запит попередньої SQL-перевірки не кешується.
Читання відповіді — existing flags-protected stdout endpoint; загальний Run output
продовжує маскувати флаги. Самого HTTP 200 для Matched недостатньо.

`POST /api/preparation/network/scan`: `{scope:"10.10.10.0/24",ports:"",exclude_cidrs:[],official_urls:[],check_services:false}`.
`check_services:true` додає після реєстрації сервісів обмежені перевірки та запуск
власних скриптів з точною відповідністю product/version/protocol і незміненим digest.
Додатково потрібні permissions `network`, `scripts`, `flags`. Фаза `checks`, результати
кожного сервісу — `results[].assessment` (`status`, `checks`, `flags_new`, `requests`).
До 16 вбудованих запитів на сервіс, до 3 відповідних скриптів, 40 секунд на сервіс,
60 секунд на всю фазу перевірок. Вбудовані HTTP-перевірки читають кілька відомих
шляхів і порівнюють відповіді пошукових GET-форм; збережені скрипти працюють через
обмежений SDK. Знайдені флаги проходять звичайний ingest і дедуплікацію. Без
налаштованого формату флагів їхня здача не виконується. Автоматична здача не вмикається
цією операцією. Скасування під час `checks` залишає вже зареєстровані порти й зібрані
флаги, але припиняє подальші перевірки та запущений цією операцією скрипт.
Потрібне право `settings`; scope — IP/CIDR або кілька через пробіл, до 256 адрес.
До запуску API/раунду доступне окреме тимчасове право лише на зазначені IP. Відомі
protected/API/self IP виключаються до з'єднань; введені URL API використовуються
лише для DNS-виключень. Один job, 96 одночасних з'єднань, до 3000 початків з'єднань/с,
90 секунд та 128 відкритих портів. Ліміт 128 не валить запуск: знайдені порти
зберігаються, job стає `Partial` з поясненням, а решту перевіряють вужчим діапазоном. Порожнє/відсутнє `ports` означає **топ-1000 TCP**
за частотами локального snapshot Nmap nmap-services. Автоматичного переходу до повного
діапазону немає. Для іншого набору передайте `ports:"22,80,443,8000-9000"`;
дозволені порти 1–65535, дублікати усуваються. `1-65535` виконується тільки за явним
введенням. Решта вибраного набору перевіряється на всіх введених хостах,
незалежно від відповіді на початкові проби, у межах загального строку запуску.
Відсутність відповіді не означає, що хост вимкнений.

Відповідь містить `job_id`, `hosts`, `ports_per_host`. Збережений job містить
`port_profile:top1000|custom`, `port_spec`, `ports_per_host`, `completed`, `total`.
Три хости, які відповіли, у типовому режимі дають 3000 TCP-перевірок портів.

`GET /api/preparation/network/scans`, `POST /api/preparation/network/scans/{id}/cancel`
дають прогрес/скасування. Succeeded/Partial автоматично додають знайдені правила та
targets без дублікатів, зберігають наявні назви сервісів; Partial явно означає неповне
покриття. Скасування до реєстрації портів не застосовує конфігурацію; під час `checks`
вже зареєстровані порти зберігаються. SSH отримує purpose
`ssh` і не стає атакувальною ціллю. Відомі власні машини також не стають targets.
API adapter, auto-submit та approval кампаній сканер не вмикає. Emergency Stop скасовує
job. Job у стані Running після рестарту позначається Interrupted.

`POST /api/automation/targets`: `{targets:[{team,host,service,rank?}]}`, до 256; лише оголошені IP/сервіси. Імпорт не робить probes. GET того самого шляху повертає список.

`POST /api/preparation/scan`: `{target_ids:[...],path:"/"}`, максимум 32, один GET/пасивне читання банера на ціль, refresh не частіше разу на хвилину. Свіжий active round обов'язковий. Спільний budget і target leases виключають конфлікти з worker. `GET /api/preparation/scans`, `POST /api/preparation/scans/{id}/cancel` — прогрес/скасування. Emergency Stop скасовує scan.

`POST /api/preparation/import?format=nmap` — multipart Nmap XML; `format=sqlmap&target_id=ID` — text log. До 1 MiB, без мережевих запитів, XML entities/external resources заборонено. Усі host:port мають збігатися з внесеними game targets. Немає часткового імпорту при помилці scope.

`GET /api/preparation/recommendations/{target_id}` — observation, protocol templates і точні product/version/protocol matches. `POST /api/preparation/bindings`: `{script_id,product,version,protocol}` створює локальне правило, не схвалення запуску.

`POST /api/preparation/verify`: `{target_id,paths?}` — один обмежений прохід: до 6 GET (заголовки, `robots.txt`, `security.txt`, типові та передані шляхи) і локальний збіг product+version з Exploit-DB. Без payload і брутфорсу. Свіжий active round, не Emergency Stop, ціль не під активним worker lease. `GET /api/preparation/verification/{target_id}` — збережений звіт. `GET /api/preparation/pocs?product=&version=` — кандидати локального індексу (не більше 12), `GET /api/preparation/pocs/{id}` — текст файла до 64 KiB. Індекс: `CENTER_EXPLOITDB` або `/usr/share/exploitdb`, read-only, мережі не потребує.

`POST /api/preparation/instantiate`: `{target_id,template_id,path,json_field?,name?}`. template_id: http-response/json-field/tcp-banner. Створює багатофайловий Python проєкт із локальним SDK, без виконання; введені значення серіалізуються як дані. `GET /api/preparation/knowledge?q=` — підготовлені статті, звичайний пошук без LLM.

`POST /api/automation/campaigns`: `{name,script_id,service,timeout,prioritize_rank}` створює вимкнену кампанію. `POST /api/automation/campaigns/{id}/approve` з `{confirmed:true}` фіксує code+scope digests і вмикає її; потрібна settings permission. Зміни анулюють дозвіл. `/pause` зупиняє її tasks. GET `/campaigns` і `/jobs` — поточний стан. До трьох runner задач; один target lease; одна задача на target/round/approved generation; старі queued jobs expire, невизначені не повторюються.

SDK використовує authenticated Unix socket з per-run token, HTTP GET/POST або bounded TCP. Worker лишається --network=none. Видається до 30 requests/run за замовчуванням, тільки один host:port, capability відкликається наприкінці run/раунду/при stale clock. Імена токенів не є Docker або host-shell capabilities.

TCP exchange збирає всі частини відповіді до EOF, ліміту `max_bytes`, 500 ms без нових даних або загального network timeout. Якщо дані вже надійшли, повертається отримана частина; timeout без жодного байта залишається помилкою. Це одноразовий обмін, без збереження TCP-сесії між викликами SDK.

`POST /api/competition/connect` accepts
`round_url`, `submit_url`, optional `token` (reuse the encrypted saved token when
empty) and optional `flag_pattern`. It preserves discovered game scope and protected
addresses, resolves only the supplied API hosts and sends one exact official GET.
It recognizes a single canonical round object at the root or inside `data`, `result`
or `round_info`; other schemas remain paused for advanced configuration. No test flag
is submitted. Automatic submission requires all readiness checks, including a known
flag format. In simple mode only one explicit `accepted`/`rejected` status is recognized;
ambiguous or unknown responses stop submission without an automatic retry.

There is no training profile endpoint or `use_practice` option. Service assessments attach `run_id` for a
bounded response receipt (32 KiB per response, 128 KiB total), including when no
library check matches. Shared run output masks credentials and known flags; authorized
flag operators can explicitly read the encrypted receipt through Grep Helper.

Each newly executed built-in assessment method has `method_run_id`: an individual,
credential-redacted encrypted request/response receipt. SQL comparison receipts
include every actual comparison request. TCP receipts include the sent payload.
`POST /api/preparation/methods/{run_id}/script` prepares an editable Python+SDK
project for the recorded method, revalidates the target against current scope and
protected hosts, and sends no traffic. Existing aggregate-only results require a
new scan. Preparing a script does not run it or enable a campaign.

Manual Run of a project with `prepared_target_id` now automatically uses a short-lived,
target-pinned preparation capability. The endpoint revalidates current scope and the
network permission before queueing; no official round is required for this bounded
manual check. Dry runs retain no network capability. Scratch projects retain the
explicit scoped-network option. Prepared projects display their enabled target access
in Script Studio; the checkbox cannot silently disable required SDK access.

HTTP discovery records now include `technologies`: product, version, source header or
meta-generator, and literal evidence. Server and runtime versions are separated;
missing versions remain unknown. These are observed claims, not verified vulnerability
versions. Library selection considers up to five observed products, prioritizes the
observed version and evaluates supported declarative checks beyond the former cap
of three. Source paging is capped at 200 initial entries/product and YAML selection
has a two-second budget/product; unsupported code remains manual. Actual network
requests remain capped at 16/service and the configured global rate budget.

`assessment.library_auto` includes eligible/tested/deferred/completed/products/message.
Repeated checks prioritize previously deferred template IDs; completed template IDs
are retained until all currently eligible templates have been covered. Service queues
also prioritize incomplete services. Negative findings are collapsed in the UI and
labeled as missing evidence rather than exploit failure.

`requests_per_minute=0` disables only the rolling minute budget for game-service
requests; nonzero values retain the existing behavior. The official API budget is
separate and cannot be disabled through this setting. Zero-budget mode does not
accumulate timestamps. The external training center has this setting enabled;
other centers retain their saved settings.


Minute quotas default to zero for game and official API requests. Both existing
installed centers have these saved values set to zero. Official request spacing,
scopes, response sizes and per-run bounds are independent. The application has only
normal live operation: no practice-profile endpoint, button, mount or automatic
training credentials. Standalone lab services and user data are preserved.

`assessment.web_map` contains per-page receipts, link edges (`from`, `to`, source,
method, skip note), form actions/methods/field names and deduplicated candidate flag
counts. The crawler follows same-origin links, static GET fetch/axios/XHR references,
script/style sources, robots entries, sitemap locations and source-map references;
embedded source-map source text is also inspected for references. Unknown methods,
POST/write operations, obvious state-changing paths, sensitive/proxy queries, binary
assets and other origins are recorded or skipped without being requested. JS is not
executed. There is no wordlist/path brute force or access to unpublished backend code.

Crawling is bounded to 24 pages/pass, 256 link records, three discovery hops per pass,
256 KiB of analyzed response text and 32 KiB/page preview (candidate values are appended
to the protected receipt). Partial maps resume from known unvisited links on another
scan. Assessments share a 64-request/service and 40-second ceiling; crawling reserves
room for library checks. All existing scope/target/API separation and Stop controls apply.
Generic flag-shaped strings are hints, never automatically accepted as a new global
format. Public receipts mask them; flags-authorized Grep Helper reads the encrypted
original. Known-format flags use normal validated, deduplicated ingest. Map JSON exports
contain counts/digests rather than candidate values.


### Нативні сканери

- `GET /api/scanners/status` — наявність worker-образу та підтримувані протоколи.
- `GET /api/scanners/jobs` — останні 200 запусків з engine, host, port, run_id, status.
- `POST /api/scanners/run` — `{ "engine": "httpx" | "katana" | "nuclei" | "sqlmap", "host": "…", "port": 8080 }`;
  потрібні права scripts і network, сервіс має бути зареєстрований і дозволений.
- `POST /api/preparation/network/scan` із `check_services: true, native_tools: true`
  — discovery і автоматичний запуск ланцюжка httpx → Katana → sqlmap → Nuclei для HTTP/HTTPS-сервісів із передаванням знайдених URL.
- Вивід: `GET /api/runs/{id}` та авторизований original stdout через Grep Helper.
- Зупинка одного інструмента: `POST /api/runs/{id}/stop`; зупинка загального
  скану також скасовує його дочірні запуски.

Native worker selection is internal and cannot be selected through public RunOptions.
Workers run network=none; outbound HTTP passes the existing pinned-target bridge.
HTTPS CONNECT terminates locally in the worker; SDK performs the pinned upstream HTTPS request. Runtime expiry is 120 seconds;
600 requests per scanner capability, with no new minute-based cooldown.

Scanner jobs include a human-readable `detail` and the actual proxied request count.
`Partial` means incomplete coverage (runtime expiry or sqlmap skipping protected 401/403 URLs), not a clean negative finding.


### Вхід для нативних сканерів

- `GET /api/scanners/auth?host=IP&port=PORT` — наявність збережених кукі,
  їх кількість, активний окремий браузер і доступність desktop worker. Значення не повертаються.
- `POST /api/scanners/auth` — `{host,port,cookie:"session=…; token=…"}`;
  приймає також префікс `Cookie:`. Один рядок, без CR/LF.
- `DELETE /api/scanners/auth?host=IP&port=PORT` — видалити збережені кукі.
- `POST /api/scanners/auth/browser` — `{host,port}`; повертає `run_id` чистого
  видимого браузера. Потрібен налаштований Wayland і образ adcc-worker-browser:local.
- `POST /api/scanners/auth/browser/{run_id}/save` — зберегти кукі з власного
  вікна, закрити його, дочекатися звільнення target lease та запустити sqlmap.
  Повертає `saved,count,run_id,engine` (run_id тут належить sqlmap).
- `POST /api/runs/{browser_run_id}/stop` — закрити власне окреме вікно.

Потрібні права network та scripts; збереження з браузера перевіряє також
власника вікна. Облікові дані шифруються через vault та вводяться в запити
лише серверним шлюзом для точного origin. Вони не додаються до args/env
сканера. Generic script capabilities не отримують цей вхід автоматично.
Multi-value Set-Cookie передається без втрати HttpOnly та інших атрибутів.


### Структурований звіт

`GET /api/scanners/jobs/{run_id}/report` (read) повертає engine, run_id, status,
verdict, title, detail, requests, input_url_count, input_urls, findings,
finding_count, urls, blocked_urls, tests, technologies, csv_columns, csv_rows,
coverage_complete, started та ended. Значення verdict: running, findings,
needs_login, no_inputs, partial, error, cancelled, discovered, no_findings.

Знахідки походять із підтверджувальних блоків виводу sqlmap, його збереженого
log або нативних JSONL-записів Nuclei. Самої евристичної підозри sqlmap недостатньо
для створення знахідки. Історичні звіти не запускають мережевих перевірок.
Значення у звіті проходять серверне приховування секретів/флагів; повний журнал
має окремий чинний контроль доступу Grep Helper.
