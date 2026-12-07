import { test, expect } from "@playwright/test";
const headers = { "X-Center-Request": "1" };
let sessionCookies: any[] = [];

async function login(page: any) {
  if (sessionCookies.length) {
    await page.context().addCookies(sessionCookies);
    await page.goto("/");
    await expect(
      page.getByRole("heading", { name: "Оператор." }),
    ).toBeVisible();
    return;
  }
  await page.goto("/");
  await page.getByLabel("Operator", { exact: true }).fill("captain");
  await page
    .getByLabel("Password", { exact: true })
    .fill("e2e-password-only-2026");
  await page.getByRole("button", { name: "Connect to command center" }).click();
  await expect(page.getByRole("heading", { name: "Оператор." })).toBeVisible();
  sessionCookies = await page.context().cookies();
}

async function game(page: any) {
  await page.request.post("/api/secrets", {
    headers,
    data: { name: "browser-organizer-token", value: "X".repeat(64) },
  });
  const cfg = await (await page.request.get("/api/settings")).json();
  const result = await page.request.put("/api/settings", {
    headers,
    data: {
      ...cfg,
      emergency: false,
      auto_submit: false,
      allowed_cidrs: ["127.0.0.2/32"],
      allowed_origins: [],
      official_cidrs: ["127.0.0.1/32"],
      official_origins: ["http://127.0.0.1:8878"],
      base_url: "http://127.0.0.1:8878",
      auth: "bearer",
      token_secret: "browser-organizer-token",
      api_verified: true,
      docs_url: "loopback-browser-fixture",
      flag_pattern: "LIVE-[0-9]{3}",
      clock_source: "official",
      auto_sync_seconds: 10,
      game_services: [{ name: "web", protocol: "http", port: 8879 }],
      endpoints: {
        round: {
          path: "/published-round",
          method: "GET",
          field_map: {
            round: "tick",
            server_time: "now",
            starts_at: "begin",
            ends_at: "finish",
          },
        },
        submit: {
          path: "/published-submit",
          method: "POST",
          result_path: "result.verdict",
          accepted: ["yes"],
          rejected: ["no"],
        },
      },
    },
  });
  expect(result.ok()).toBeTruthy();
  const clock = await (
    await page.request.post("/api/competition/probe-round", { headers })
  ).json();
  expect(clock.clock_valid).toBeTruthy();
  expect(
    (await page.request.post("/api/competition/activate", { headers })).ok(),
  ).toBeTruthy();
  const targets = await page.request.post("/api/automation/targets", {
    headers,
    data: {
      targets: [{ team: "operator-team", host: "127.0.0.2", service: "web" }],
    },
  });
  expect(targets.ok()).toBeTruthy();
  return (await (await page.request.get("/api/automation/targets")).json())[0];
}

test("operator HTTP recorder: vault, cookie, capture, flag and campaign shortcut", async ({
  page,
}) => {
  test.setTimeout(60000);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await login(page);
  const target = await game(page);
  await page
    .getByRole("button", { name: "Режим оператора", exact: true })
    .click();
  await page.getByText("Інші інструменти", { exact: true }).click();
  await page.getByRole("button", { name: "Свій запит", exact: true }).click();
  await page.getByLabel("HTTP flow target").selectOption(String(target.id));
  await page.getByLabel("HTTP flow name").fill("Browser recorded login flow");
  await page
    .getByLabel("HTTP request import")
    .fill(
      `curl 'http://127.0.0.2:8879/login' -H 'Content-Type: application/json' --data-raw '{"password":"service-password"}'`,
    );
  await page
    .getByRole("button", { name: "Розібрати запит без виконання" })
    .click();
  await expect(
    page.getByText("Імпортовані секрети: зберегти у vault перед створенням"),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "Зберегти імпортовані секрети у vault" })
    .click();
  await expect(
    page.getByRole("button", { name: "Зберегти імпортовані секрети у vault" }),
  ).toHaveCount(0);
  await page
    .getByRole("button", { name: "Захопити змінну з відповіді" })
    .click();
  await page.getByLabel("Capture name 1-1").fill("ITEM");
  await page.getByLabel("Capture path 1-1").fill("data.id");
  await page
    .getByRole("button", { name: "Захопити змінну з відповіді" })
    .click();
  await page.getByLabel("Capture name 1-2").fill("SESSION");
  await page.getByLabel("Capture path 1-2").fill("data.token");
  await page.getByRole("button", { name: "Додати HTTP крок" }).click();
  await page.getByLabel("HTTP step path 2").fill("/items/{{ITEM|url}}");
  const second = page
    .locator(".flow-step")
    .filter({ has: page.getByLabel("HTTP step path 2") });
  await second
    .getByRole("button", { name: "Додати поле", exact: true })
    .click();
  await page.getByLabel("Headers кроку 2 name 1").fill("Authorization");
  await page.getByLabel("Headers кроку 2 value 1").fill("Bearer {{SESSION}}");
  await page.getByLabel("HTTP emit field 2").fill("data.flag");
  await page
    .getByRole("button", { name: "Переглянути сценарій", exact: true })
    .click();
  await expect(page.getByTestId("http-flow-preview")).toBeVisible();
  await expect(page.getByTestId("http-flow-preview")).not.toContainText(
    "service-password",
  );
  await page.screenshot({
    path: "test-results/http-builder.png",
    fullPage: true,
  });
  await page
    .getByRole("button", { name: "Створити й відкрити проєкт" })
    .click();
  await expect(page.getByRole("button", { name: "Run Ctrl" })).toBeVisible();
  await page.getByLabel("Scoped network", { exact: true }).check();
  await page.getByRole("button", { name: "Run Ctrl" }).click();
  await expect(page.locator(".terminal-head")).toContainText("Succeeded", {
    timeout: 15000,
  });
  const documents = await (
    await page.request.get("/api/documents/scripts")
  ).json();
  const script = documents.find(
    (d: any) => d.name === "Browser recorded login flow",
  );
  await expect
    .poll(
      async () =>
        (await (await page.request.get("/api/flags")).json()).filter(
          (f: any) => f.source.startsWith("script:") && f.status === "Accepted",
        ).length,
    )
    .toBeGreaterThan(0);
  await expect(page.locator(".run-diagnostics")).toContainText(
    "Збіги regex: 1",
  );
  await page
    .getByText("Повторювати успішний запуск щораунду", { exact: true })
    .click();
  await page.getByLabel("Quick campaign service").selectOption("web");
  await page.getByLabel("Код і сервіс переглянуто").check();
  await page
    .getByRole("button", { name: "Створити кампанію з цього запуску" })
    .click();
  await expect(page.getByText(/Кампанію #\d+ створено/)).toBeVisible();
  const campaigns = await (
    await page.request.get("/api/automation/campaigns")
  ).json();
  const campaign = campaigns.find((c: any) => c.body.script_id === script.id);
  expect(campaign.body.enabled).toBe(false);
  await page.screenshot({
    path: "test-results/operator-run.png",
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({
    path: "test-results/operator-mobile.png",
    fullPage: true,
  });
  expect(errors).toEqual([]);
});

test("source passport hands a supported recipe to patch review without applying", async ({
  page,
}) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await login(page);
  await page
    .getByRole("button", { name: "Режим оператора", exact: true })
    .click();
  await page.getByText("Інші інструменти", { exact: true }).click();
  await page.getByRole("button", { name: "Наші сервіси", exact: true }).click();
  const source = `def lookup(db, name):\n    return db.execute(f"SELECT value FROM items WHERE name='{name}'").fetchall()\n`;
  await page.getByLabel("Service source upload").setInputFiles({
    name: "service.py",
    mimeType: "text/x-python",
    buffer: Buffer.from(source),
  });
  await expect(page.getByTestId("service-passport")).toContainText("Python");
  await page
    .getByRole("button", { name: "Відкрити рецепт патча", exact: true })
    .first()
    .click();
  await expect(page.locator("h1")).toContainText("Patch Manager");
  await expect(page.getByLabel("Recipe original source")).toHaveValue(source);
  await page
    .getByRole("button", { name: "Підготувати diff без застосування" })
    .click();
  await expect(page.getByTestId("recipe-diff")).toContainText("?");
  await page
    .getByRole("button", { name: "Передати diff у форму патча" })
    .click();
  await expect(page.getByLabel("Original source", { exact: true })).toHaveValue(
    source,
  );
  await expect(page.getByLabel("Proposed source")).toHaveValue(
    /\?, \(name|name=\?/,
  );
  await expect(page.getByLabel("Patch regression tests")).toHaveValue("");
  await expect(
    page.getByRole("button", { name: "Approve & apply" }),
  ).toBeDisabled();
  await page.screenshot({
    path: "test-results/patch-recipe.png",
    fullPage: true,
  });
  expect(errors).toEqual([]);
});

test("macro recording, diagnostics and encrypted parser corpus", async ({
  page,
}) => {
  test.setTimeout(60000);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await login(page);
  const response = await page.request.post("/api/documents/scripts", {
    headers,
    data: {
      name: "Recorded macro UI",
      body: {
        language: "python",
        code: 'print("ready>",end="",flush=True)\nassert input()=="cat flag.txt"\nprint("macro-complete",flush=True)',
      },
    },
  });
  expect(response.ok()).toBeTruthy();
  const project = await response.json();
  await page
    .locator(".sidebar nav")
    .getByRole("button", { name: /Script Studio/ })
    .click();
  await page.getByLabel("Project selector").selectOption(String(project.id));
  await page.getByLabel("Sandbox process input").fill("cat flag.txt");
  await page
    .getByRole("button", { name: "Запам'ятати команду", exact: true })
    .click();
  await page.getByText(/STDIN MACRO · Увімкнено/).click();
  await page.getByLabel("Macro prompt 1").fill("ready>");
  await page.getByRole("button", { name: "Зберегти macro у проєкті" }).click();
  await page.getByRole("button", { name: "Run Ctrl" }).click();
  await expect(page.locator(".terminal-head")).toContainText("Succeeded", {
    timeout: 15000,
  });
  await expect(page.locator(".run-diagnostics")).toContainText(
    "Команд передано: 1",
  );
  const source = page.getByLabel("Grep helper output");
  await source.fill("flag=LIVE-111\nrequest_id=LIVE-999\n");
  await source.focus();
  await source.evaluate((node) => {
    const t = node as HTMLTextAreaElement;
    t.setSelectionRange(5, 13);
  });
  await page.keyboard.press("Shift");
  await page.getByRole("button", { name: "Побудувати патерн" }).click();
  await expect(
    page.getByText("1 точний збіг · зайвих немає", { exact: true }),
  ).toBeVisible();
  await page
    .getByText("Перевірити parser на корпусі зразків", { exact: true })
    .click();
  await page
    .getByRole("button", { name: "Додати поточний вивід у корпус" })
    .click();
  await page.getByRole("button", { name: "Додати порожній зразок" }).click();
  await page
    .getByLabel("Corpus output 2")
    .fill("flag=LIVE-222\nrequest_id=LIVE-888\n");
  await page.getByLabel("Corpus expected 2").fill("LIVE-222");
  await page.getByRole("button", { name: "Перевірити весь корпус" }).click();
  await expect(page.getByTestId("corpus-result")).toContainText(
    "Усі зразки PASS",
  );
  await page
    .getByText("Зберегти або завантажити зашифрований корпус", { exact: true })
    .click();
  await page.getByLabel("Saved corpus name").fill("browser-corpus");
  await page
    .getByRole("button", { name: "Зберегти корпус", exact: true })
    .click();
  await expect(
    page
      .getByLabel("Saved parser corpus")
      .getByRole("option", { name: "browser-corpus" }),
  ).toHaveCount(1);
  await page.screenshot({
    path: "test-results/parser-corpus.png",
    fullPage: true,
  });
  expect(errors).toEqual([]);
});

test("request regression builder transfers an offline WSGI test to patch manager", async ({
  page,
}) => {
  await login(page);
  const target = await game(page);
  await page
    .getByRole("button", { name: "Режим оператора", exact: true })
    .click();
  await page.getByText("Інші інструменти", { exact: true }).click();
  await page.getByRole("button", { name: "Свій запит", exact: true }).click();
  await page.getByLabel("HTTP flow target").selectOption(String(target.id));
  await page.getByLabel("HTTP step path 1").fill("/normal");
  await page.getByRole("button", { name: "Додати HTTP крок" }).click();
  await page.getByLabel("HTTP step path 2").fill("/attack");
  await page
    .getByText("Зробити regression test із цих запитів", { exact: true })
    .click();
  await page.getByLabel("Regression normal marker").fill("working");
  await page.getByLabel("Regression absent pattern").fill("LIVE-[0-9]{3}");
  await page
    .getByRole("button", { name: "Згенерувати тест normal/attack" })
    .click();
  await expect(
    page.getByRole("button", { name: "Передати WSGI test у Patch Manager" }),
  ).toBeEnabled();
  await page
    .getByRole("button", { name: "Передати WSGI test у Patch Manager" })
    .click();
  await expect(page.locator("h1")).toContainText("Patch Manager");
  await expect(page.getByLabel("Patch regression tests")).toHaveValue(
    /wsgi_request/,
  );
  await expect(
    page.getByRole("button", { name: "Approve & apply" }),
  ).toBeDisabled();
});
