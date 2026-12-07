# Межі безпеки

## Scope

Порожній scope за замовчуванням. Для гри потрібні IP literal + CIDR + точний origin або оголошений protocol/port. SSH/TCP health мають окремий purpose. Protected CIDR та IP/origins офіційного API недоступні ігровим скриптам. Multicast/unspecified/link-local заборонені. Redirects/environment proxies вимкнені, TLS verification увімкнено.

Офіційний API: точні URL і методи з документації, явний api_verified/docs_url, окремі official origins/CIDR. DNS дозволено лише тут: усі відповіді перевіряються, з'єднання відбувається до зафіксованого IP зі справжнім Host/SNI. Окремий API budget від ігрових health/SDK-запитів. Body <=64 KiB, response <=1 MiB, timeout <=20s. Emergency Stop блокує нові запити і скасовує поточні tracked operations.

IP/CIDR discovery видає тимчасове право лише на адреси, введені оператором із permission `settings`.
До з'єднань відкидаються protected/API/self IP; DNS офіційних URL використовується тільки для
побудови виключень. Порожній загальний scope не блокує цю окрему початкову операцію.
Є межі 256 адрес, 96 одночасних з'єднань, 3000 початків з'єднань/с, 90 секунд та 128
відкритих портів. HTTP identification надсилає лише GET / без vault credentials, redirect,
cookies або payload. Для визначення HTTPS допускається self-signed TLS лише в цьому
metadata probe; звичайні HTTP/SDK/API запити зберігають TLS verification.
Немає NSE, підбору паролів або запуску PoC. Emergency Stop скасовує дерево scan tasks;
скасований job не реєструє цілі. Автосабміт і кампанії не вмикаються. Назви вже наявних
сервісів та призупинені targets зберігаються; зміна scope скидає approval чинним механізмом.
Відомі власні машини й SSH-порти не потрапляють в атакувальний inventory. Інсталяція
полігону задає свої службові виключення та own IP через environment, не через форму користувача.

Типовий port profile обмежений топ-1000 TCP. Розширення на 1–65535 не відбувається
автоматично. Введені окремі порти/діапазони проходять перевірку до DNS/з'єднань;
тимчасова capability обмежує і IP, і вибрані порти. Список топ-1000 зберігається
разом із backend, Nmap та мережеве завантаження профілю під час виконання не потрібні.

Перевірка вже зареєстрованих цілей залишається окремою: один GET/банер, максимум
32/пакет, refresh >=60s, active round. Nmap/sqlmap імпортуються як дані, XML
entities/external resources відхиляються. Один імпорт <=1 MiB, усі цілі звіряються до
запису в БД. Версія банера не є підтвердженням CVE.

## Control plane та workers

Control plane довірений і має Docker socket; його компрометація може надати контроль над daemon. Тому застосунок прив'язаний до localhost, використовує session auth, CSRF header/origin validation, trusted Host allowlist, RBAC, strict path validation та no-shell subprocess arguments. Не використовуйте цю інсталяцію як публічний sandbox для недовірених користувачів.

Workers: UID/GID 65534, `--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, обмеження CPU 0.1–1, RAM 64–512 MiB, swap=RAM, PIDs 64, file descriptors 128, bounded tmpfs і stdout/stderr. Немає Docker socket, host directories або runtime downloads. Source volume read-only. Go має executable tmpfs для скомпільованого binary, залишається в тому самому sandbox. Відсутній image означає Failed; host fallback не існує.

PCAP parser також ізольований: офлайн-контейнер, non-root, 256 MiB, 32 PIDs, 20s budget, no capabilities, no network, обмеження вхідних і вихідних даних. Parser не запускається на хості. Завантажені archives або виконувані attachments не розпаковуються/не запускаються.

## Credentials

Стартове налаштування зберігає токен/URL/scope без декларативних підтверджень.
Перевірки довжини/алфавіту токена, URL, RBAC, scope та свіжого раунду працюють у backend.
Локальне збереження не означає відсутність мережі: після запуску API-запити отримують
налаштований Bearer-токен, а game-запити надсилаються до цілей у scope.

Salted PBKDF2-HMAC-SHA256, 600000 iterations. Session cookies HttpOnly, SameSite Strict, expiry 8h; у SQLite зберігається hash session token. У HTTPS потрібно ввімкнути Secure cookie. Login throttled до 5 attempts/min per IP+username та 30/min per IP, щоб підтримувати кількох учасників за однією адресою.

Fernet key — `data/vault.key`, mode 0600; data directory mode 0700. API token, SSH key, canonical flags, note attachments і patch backups зашифровані. Token API не приймає приватні SSH-ключі. Окремий SSH key vault використовується лише для public-key authentication до власного allowlisted host; private key не є HTTP API token, не передається LLM або script worker.

Audit містить метадані, а не raw submission bodies. Відомі secrets і configured flag regex редагуються. За default CENTER_COMPETITION_MODE=1 будь-який AI request повертає 403 до мережевого виклику; Settings не може зняти цю політику. Інтерфейс не показує інтерактивного AI. Довідник та templates є локальними статичними матеріалами.

Опціональний read-only Unix socket mount у worker дає короткочасний токен на обмежені SDK-запити; мережевий namespace залишається offline. Capabilities обмежені одним host:port, квотою, свіжим раундом і target lease. Токен відкликається при cleanup. Ні Docker socket, ні host shell через цей socket не доступні.

## Failure handling

Невизначений результат здачі стає Error, не повертається в New. На restart Pending/Submitted також стають Error. Accepted/Rejected не надсилаються повторно. Default automatic submission вимкнена.

Emergency Stop зупиняє workflows/scripts і tracked network calls та паузить scheduler. Він не відкочує вже завершений віддалений запис або HTTP request, який сервер уже прийняв. Restore ніколи не відновлює sessions або enabled automation без ручного resume.

Patch regression tests не доводять повну поведінкову сумісність. Потрібні реальні легітимні сценарії сервісу й спостереження за офіційним checker. Зміни firewall, організаторських ключів, public ports, IP blocking, DoS або brute force не є функціями інструмента.

Operator authoring парсить cURL через shlex як дані; command substitution, shell, читання `@file` або redirect options не виконуються. Credentials із підтримуваних headers/JSON/form/query переводяться в placeholders; секретні literal fields при створенні Flow відхиляються. Vault bindings проходять ту саму заборону на organizer token/SSH key у worker. Cookie/capture state живе тільки в одному run, усі HTTP-кроки проходять existing scoped SDK.

Source passport читає ZIP/tar/gzip у пам'яті, без extraction на filesystem. Є compressed/uncompressed/member/count budgets; traversal, symlink та special tar entries відхиляються. Source не імпортується як Python module на backend. Findings є статичними кандидатами; AST-рецепти повертають лише preview/diff. Apply зберігає наявні approval/test-signature/backup/health/rollback gates.

Corpus із raw responses/expected flags зберігається зашифрованим і потребує flags permission для читання. Corpus preview/load не створює flags. Параметри Run для shortcut також зашифровані; внутрішні RPC credentials та старі target/round не переносяться. Regression runs мають collect_flags=false, щоб перевірка власного сервісу не створювала submissions.

Міграція після вилучення симуляції створює попередній backup, зберігає users/vault/реальні проєкти та вилучає лише явно позначені synthetic records. Test-only fixtures не включені в production image.
