import { test, expect } from "@playwright/test";
const headers = { "X-Center-Request": "1" };
let sessionCookies: any[] = [];

test("Grep Helper opens original stdout when the terminal masks configured flags", async ({
  page,
}) => {
  await login(page);
  const cfg = await (await page.request.get("/api/settings")).json();
  cfg.flag_pattern = "LIVE-[0-9]{3}";
  expect(
    (await page.request.put("/api/settings", { headers, data: cfg })).ok(),
  ).toBeTruthy();
  const created = await page.request.post("/api/documents/scripts", {
    headers,
    data: {
      name: "original-stdout-check",
      body: {
        language: "python",
        collect_flags: false,
        code: 'print("flag=LIVE-456")',
      },
    },
  });
  expect(created.ok()).toBeTruthy();
  const script = await created.json();
  await goto(page, "Script Studio");
  await page.getByLabel("Project selector").selectOption(String(script.id));
  await page.getByRole("button", { name: "Run Ctrl" }).click();
  await expect(page.locator(".terminal-head")).toContainText("Succeeded", {
    timeout: 15000,
  });
  const runs = await (await page.request.get("/api/runs")).json();
  const run = runs.find((value: any) => value.document_id === script.id);
  expect(run.output).toContain("[FLAG → INBOX]");
  expect(run.output).not.toContain("LIVE-456");
  await page.getByRole("button", { name: "Stdout → Grep helper" }).click();
  await expect(page.getByLabel("Grep helper output")).toHaveValue(
    /flag=LIVE-456/,
  );
});
async function login(page: any) {
  if (sessionCookies.length) {
    await page.context().addCookies(sessionCookies);
    await page.goto("/");
  } else {
    await page.goto("/");
    await page.getByLabel("Operator", { exact: true }).fill("captain");
    await page
      .getByLabel("Password", { exact: true })
      .fill("e2e-password-only-2026");
    await page
      .getByRole("button", { name: "Connect to command center" })
      .click();
  }
  await expect(page.getByRole("heading", { name: "Скан." })).toBeVisible();
  sessionCookies = await page.context().cookies();
  const cfg = await (await page.request.get("/api/settings")).json();
  if (cfg.emergency) await page.request.post("/api/resume", { headers });
}
async function goto(page: any, name: string) {
  const nav = page.locator(".sidebar nav");
  if (name === "Overview" || name === "Settings") {
    await nav
      .getByRole("button", {
        name: name === "Overview" ? /Оверв’ю/ : /Налаштування/,
      })
      .click();
  } else if (name === "Script Studio" || name === "Flag Manager") {
    await nav.getByRole("button", { name: /Скан/ }).click();
    await page
      .getByRole("button", {
        name: name === "Script Studio" ? "Мої скрипти" : "Знайдені флаги",
        exact: true,
      })
      .click();
  } else {
    // Smoke-test retained internal handoffs; these are not sidebar destinations.
    const panels: Record<string, number> = {
      Workflows: 2,
      "Defense Center": 4,
      "Traffic Analysis": 5,
      "Patch Manager": 6,
      "SLA Monitor": 7,
      "Task Scheduler": 8,
      Team: 9,
      "Knowledge Base": 10,
    };
    await page.evaluate(
      (page: number) =>
        window.dispatchEvent(
          new CustomEvent("adcc:navigate", { detail: { page } }),
        ),
      panels[name],
    );
  }
}

test("game-day setup, actual scoped request, parser and automatic submission", async ({
  page,
}) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await login(page);
  await expect(page.getByText("SIMULATION MODE", { exact: true })).toHaveCount(
    0,
  );
  await goto(page, "Settings");
  await page.getByText("Додаткові налаштування API", { exact: true }).click();
  await expect(
    page.locator(".game-note").locator("..").getByRole("checkbox"),
  ).toHaveCount(0);
  await page
    .getByLabel("Токен: рівно 64 символи", { exact: true })
    .fill("X".repeat(63));
  await expect(
    page.getByRole("button", { name: "Зберегти тільки токен у vault" }),
  ).toBeDisabled();
  await page
    .getByLabel("Токен: рівно 64 символи", { exact: true })
    .fill("X".repeat(64));
  await expect(
    page.getByRole("button", { name: "Зберегти тільки токен у vault" }),
  ).toBeEnabled();
  await page
    .getByRole("button", { name: "Зберегти тільки токен у vault" })
    .click();
  await page
    .getByLabel("Повний GET URL інформації про раунд")
    .fill("http://127.0.0.1:8878/published-round");
  await page
    .getByLabel("Повний POST URL здачі флагів")
    .fill("http://127.0.0.1:8878/published-submit");
  await page.getByText("Ручне налаштування мережі", { exact: true }).click();
  await page
    .getByLabel("Ігрові CIDR — по одному на рядок")
    .fill("127.0.0.2/32");
  await page.getByRole("button", { name: "+ Додати сервіс" }).click();
  await page.getByLabel("Game service name 1", { exact: true }).fill("web");
  await page.getByLabel("Game service port 1", { exact: true }).fill("8879");
  await page.getByLabel("Справжній regex флага").fill("LIVE-[0-9]{3}");
  for (const [field, path] of [
    ["round", "tick"],
    ["server_time", "now"],
    ["starts_at", "begin"],
    ["ends_at", "finish"],
  ])
    await page.getByLabel("Round mapping " + field, { exact: true }).fill(path);
  await page.getByLabel("Шлях до результату здачі").fill("result.verdict");
  await page.getByLabel("Значення Accepted — по одному на рядок").fill("yes");
  await page.getByLabel("Значення Rejected — по одному на рядок").fill("no");
  await page
    .getByRole("button", { name: "Визначити IP API", exact: true })
    .click();
  await expect(page.getByLabel("IP/CIDR лише офіційного API")).toHaveValue(
    "127.0.0.1/32",
  );
  await expect(
    page.getByRole("button", { name: "Зберегти live-конфігурацію" }),
  ).toBeEnabled();
  await page
    .getByRole("button", { name: "Зберегти live-конфігурацію" })
    .click();
  await page
    .getByRole("button", { name: "GET раунд / перевірити mapping" })
    .click();
  await expect(
    page.getByRole("button", { name: "Увімкнути автоматичний режим" }),
  ).toBeEnabled();
  await page
    .getByRole("button", { name: "Увімкнути автоматичний режим" })
    .click();
  await page
    .locator(".sidebar nav")
    .getByRole("button", { name: /Скан/ })
    .click();
  await page
    .getByText("Бібліотека й ручні інструменти", { exact: true })
    .click();
  await page.getByText("CSV-імпорт цілей вручну", { exact: true }).click();
  await page
    .getByLabel("Declared targets CSV")
    .fill("local-team,127.0.0.2,web,1");
  await page.getByRole("button", { name: "Імпортувати цілі" }).click();
  await expect(
    page.getByLabel("Discovery target").locator("option"),
  ).toHaveCount(2);
  await page
    .getByLabel("Discovery target")
    .selectOption({ label: "local-team / web / 127.0.0.2:8879" });
  await page
    .getByRole("button", { name: "Перевірити сервіси (до 32)" })
    .click();
  await expect(page.getByText("nginx 1.24.0", { exact: true })).toBeVisible();
  await page.getByLabel("Template request path").fill("/item?id=7");
  await page.getByLabel("Template JSON field").fill("data.flag");
  await page
    .locator(".template-grid>div")
    .filter({ hasText: "JSON field" })
    .getByRole("button", { name: "Створити проєкт" })
    .click();
  await expect(page.getByLabel("Project name")).toHaveValue(/JSON field/);
  await page.getByLabel("Scoped network", { exact: true }).check();
  await page.getByRole("button", { name: "Run Ctrl" }).click();
  await expect(page.locator(".terminal-head")).toContainText("Succeeded", {
    timeout: 20000,
  });
  await goto(page, "Flag Manager");
  await expect(
    page.getByRole("cell", { name: "Accepted", exact: true }),
  ).toHaveCount(1, { timeout: 15000 });
  await page.screenshot({ path: "test-results/flags.png", fullPage: true });
  await goto(page, "Overview");
  await page.screenshot({ path: "test-results/overview.png", fullPage: true });
  expect(errors).toEqual([]);
});

test("workspace, offline knowledge, workflow, team and emergency persistence", async ({
  page,
}) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await login(page);
  await page.keyboard.press("Control+k");
  await page
    .getByPlaceholder("Знайти вкладку або збережену нотатку…")
    .fill("Скан");
  await page
    .locator(".palette")
    .getByRole("button", { name: "Скан", exact: true })
    .click();
  await goto(page, "Knowledge Base");
  await page.getByLabel("Search prepared knowledge").fill("sqlmap");
  await expect(
    page.getByText("sqlmap: імпорт результату та наступний крок", {
      exact: true,
    }),
  ).toBeVisible();
  await page.getByLabel("Title", { exact: true }).fill("Browser checklist");
  await page.getByRole("button", { name: "Save note" }).click();
  await expect(
    page.getByRole("button", { name: "Browser checklist" }),
  ).toBeVisible();
  await goto(page, "Workflows");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.getByRole("button", { name: "Run", exact: true }).click();
  await expect(page.locator(".execution").first()).toContainText("Succeeded");
  await goto(page, "Team");
  await page.getByLabel("Task title").fill("Verify checker behavior");
  await page.locator(".panel-head form").getByRole("button").click();
  await expect(page.locator(".task-board")).toContainText(
    "Verify checker behavior",
  );
  for (const name of [
    "Defense Center",
    "Traffic Analysis",
    "Patch Manager",
    "SLA Monitor",
    "Task Scheduler",
  ]) {
    await goto(page, name);
    await expect(page.locator("h1")).toContainText("Скан");
  }
  await page.getByRole("button", { name: "STOP ALL", exact: true }).click();
  await expect(page.locator(".emergency-banner")).toBeVisible();
  await page.reload();
  await expect(page.locator(".emergency-banner")).toBeVisible();
  await page.getByRole("button", { name: "Resume", exact: true }).click();
  await expect(page.locator(".emergency-banner")).toHaveCount(0);
  await goto(page, "Overview");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: "test-results/mobile.png", fullPage: true });
  expect(errors).toEqual([]);
});

test("interactive PoC stdout, selected flag, contextual grep and saved parser", async ({
  page,
}) => {
  test.setTimeout(60000);
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await login(page);
  const cfg = await (await page.request.get("/api/settings")).json();
  const configured = await page.request.put("/api/settings", {
    headers,
    data: { ...cfg, auto_submit: false, flag_pattern: "" },
  });
  expect(configured.ok()).toBeTruthy();
  const created = await page.request.post("/api/documents/scripts", {
    headers,
    data: {
      name: "Interactive parser check",
      body: {
        language: "python",
        entrypoint: "main.py",
        template: "reviewed-local-script",
        files: {
          "main.py":
            'from pathlib import Path\nprint("🖥️ ready", flush=True)\ncommand = input()\nif command == "cat flag.txt":\n    print("request_id=LIVE-999", flush=True)\n    print("flag=" + Path("/work/flag.txt").read_text().strip(), flush=True)\n',
          "flag.txt": "LIVE-789\n",
        },
      },
    },
  });
  expect(created.ok()).toBeTruthy();
  const script = await created.json();
  await goto(page, "Script Studio");
  await page.getByLabel("Project selector").selectOption(String(script.id));
  await page.getByRole("button", { name: "Run Ctrl" }).click();
  await expect(page.getByLabel("Sandbox process input")).toBeEnabled({
    timeout: 15000,
  });
  await page.getByLabel("Sandbox process input").fill("cat flag.txt");
  await page.getByRole("button", { name: "Send line", exact: true }).click();
  await expect(page.locator(".terminal-head")).toContainText("Succeeded", {
    timeout: 15000,
  });
  await page.getByRole("button", { name: "Stdout → Grep helper" }).click();
  const source = page.getByLabel("Grep helper output");
  await expect(source).toHaveValue(/flag=LIVE-789/);

  async function selectFlag(value: string) {
    await source.focus();
    await source.evaluate((node, flag) => {
      const textarea = node as HTMLTextAreaElement;
      const offset = textarea.value.indexOf(flag);
      textarea.setSelectionRange(offset, offset + flag.length);
    }, value);
    await page.keyboard.press("Shift");
    await expect(page.getByTestId("grep-selected")).toHaveText(value);
  }
  await selectFlag("LIVE-789");
  await page.getByRole("button", { name: "Побудувати патерн" }).click();
  await expect(
    page.getByText("1 точний збіг · зайвих немає", { exact: true }),
  ).toBeVisible();
  const pattern = await page.getByLabel("Flag extraction pattern").inputValue();
  expect(pattern).not.toContain("LIVE-789");
  await expect(page.getByTestId("grep-preview").locator("mark")).toHaveText([
    "LIVE-789",
  ]);
  await page
    .getByLabel("Grep verification output")
    .fill("🖥️ request_id=LIVE-123\nflag=LIVE-456\n");
  await page
    .getByRole("button", { name: "Перевірити патерн", exact: true })
    .click();
  await expect(
    page.getByTestId("grep-preview").nth(1).locator("mark"),
  ).toHaveText(["LIVE-456"]);
  await page.getByText("Формат для Flag Manager", { exact: true }).click();
  await page
    .getByRole("button", { name: "Застосувати формат у Settings" })
    .click();
  await expect(
    page.getByText("Виділений прапор відповідає поточному формату.", {
      exact: false,
    }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Зберегти для скрипта" }).click();
  await expect(
    page.getByText("Патерн скрипта збережено", { exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Save Ctrl" }).click();
  const documents = await (
    await page.request.get("/api/documents/scripts")
  ).json();
  const stored = documents.find((d: any) => d.id === script.id);
  expect(stored.body.flag_extractor).toBe(pattern);
  expect(stored.body.template).toBe("reviewed-local-script");
  await page
    .getByRole("button", { name: "Увімкнути автосабміт", exact: true })
    .click();
  await expect(
    page.getByText("Автосабміт увімкнений · черга готова", { exact: true }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: "Прапор → автосабміт", exact: true })
    .click();
  await expect(page.getByTestId("grep-submit-receipt")).toContainText(
    "Accepted",
    { timeout: 15000 },
  );
  await page
    .getByRole("button", { name: "Прапор → автосабміт", exact: true })
    .click();
  await expect(page.getByTestId("grep-submit-receipt")).toContainText(
    "повторний POST не створено",
  );
  const flags = await (await page.request.get("/api/flags")).json();
  const helperFlags = flags.filter(
    (flag: any) => flag.source === "grep-helper",
  );
  expect(helperFlags).toHaveLength(1);
  expect(helperFlags[0].attempts).toBe(1);
  expect(helperFlags[0].status).toBe("Accepted");
  await page
    .locator("#grep-helper")
    .screenshot({ path: "test-results/grep-helper.png" });
  await page.setViewportSize({ width: 390, height: 844 });
  await page
    .locator("#grep-helper")
    .screenshot({ path: "test-results/grep-helper-mobile.png" });
  await page.setViewportSize({ width: 1440, height: 1050 });
  await page.getByLabel("Flag extraction pattern").fill("[");
  await page
    .getByRole("button", { name: "Перевірити патерн", exact: true })
    .click();
  await expect(page.locator("#grep-helper").getByRole("alert")).toContainText(
    "Некоректний regex",
  );
  await expect(
    page.getByRole("button", { name: "Зберегти для скрипта" }),
  ).toBeDisabled();
  await source.fill("flag=LIVE-123\nflag=LIVE-123\n");
  await selectFlag("LIVE-123");
  await page.getByRole("button", { name: "Побудувати патерн" }).click();
  await expect(
    page.getByText("2 збіг(ів) · уточни патерн", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Зберегти для скрипта" }),
  ).toBeDisabled();
  expect(errors).toEqual([]);
});
test("IP-only setup discovers ports and fills services without API or TCP JSON", async ({
  page,
}) => {
  test.setTimeout(90000);
  // This test retains the old receipt/library API contract; native orchestration
  // has real worker tests and the primary UI test below.
  await page.route("**/api/preparation/network/scan", async (route) => {
    await route.continue({
      postData: JSON.stringify({
        ...route.request().postDataJSON(),
        native_tools: false,
      }),
    });
  });

  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await login(page);
  const cfg = await (await page.request.get("/api/settings")).json();
  expect(
    (
      await page.request.put("/api/settings", {
        headers,
        data: {
          ...cfg,
          auto_submit: false,
          auto_sync_seconds: 0,
          api_verified: false,
          base_url: "",
          official_origins: [],
          official_cidrs: [],
          protected_cidrs: [],
          endpoints: {},
          allowed_cidrs: [],
          allowed_origins: [],
          allowed_tcp: [],
          game_services: [],
        },
      })
    ).ok(),
  ).toBeTruthy();
  await goto(page, "Settings");
  await page.getByText("Додаткові налаштування API", { exact: true }).click();
  await expect(
    page.getByRole("button", { name: "+ Додати сервіс" }),
  ).toBeHidden();
  await expect(page.getByLabel("Дозволені TCP endpoints, JSON")).toBeHidden();
  await expect(page.getByLabel("Порти для сканування")).toHaveValue("");
  await page.getByLabel("IP або підмережа").fill("127.0.0.2");
  await page.getByRole("button", { name: "Сканувати й заповнити" }).click();
  await expect(page.locator(".network-scan-result")).toContainText(
    "Перевірку завершено",
    { timeout: 70000 },
  );
  await expect(page.locator(".network-scan-result tbody")).toContainText(
    "8879",
  );
  await expect(page.locator(".network-scan-result tbody")).toContainText(
    "HTTP",
  );
  const saved = await (await page.request.get("/api/settings")).json();
  expect(saved.game_services).toContainEqual({
    name: "http-8879",
    protocol: "http",
    port: 8879,
  });
  expect(saved.allowed_cidrs).toContain("127.0.0.2/32");
  expect(saved.allowed_origins).toContain("http://127.0.0.2:8879");
  expect(saved.auto_submit).toBe(false);
  expect(saved.api_verified).toBe(false);
  expect(
    (await (await page.request.get("/api/automation/targets")).json()).some(
      (target: any) =>
        target.body.host === "127.0.0.2" && target.body.port === 8879,
    ),
  ).toBe(true);
  await expect(
    page.getByRole("button", {
      name: "Запустити перевірку сервісів",
      exact: true,
    }),
  ).toBeVisible();
  const firstJob = (
    await (await page.request.get("/api/preparation/network/scans")).json()
  )[0];
  expect(firstJob.body.port_profile).toBe("top1000");
  // Browser fixture substitutes two local ports; production uses 1000.
  expect(firstJob.body.completed).toBe(firstJob.body.total);
  expect(firstJob.body.ports_per_host).toBe(2);
  await page.getByLabel("Порти для сканування").fill("8879-8879");
  await page.getByRole("button", { name: "Сканувати й заповнити" }).click();
  await expect
    .poll(async () => {
      const jobs = await (
        await page.request.get("/api/preparation/network/scans")
      ).json();
      return jobs[0]?.id !== firstJob.id && jobs[0]?.body.status === "Succeeded"
        ? jobs[0].body
        : null;
    })
    .toMatchObject({
      port_profile: "custom",
      port_spec: "8879-8879",
      ports_per_host: 1,
      completed: 1,
      total: 1,
    });
  await expect(page.locator(".network-scan-result")).toContainText(
    "1 портів на хост",
  );
  await expect(page.locator(".network-scan-result")).toContainText(
    "Перевірку завершено",
  );
  await expect(page.locator(".network-scan-result")).toContainText(
    "Перевірено 1 / 1",
  );
  const config = await (await page.request.get("/api/settings")).json();
  expect(
    (
      await page.request.put("/api/settings", {
        headers,
        data: { ...config, flag_pattern: "LIVE-[0-9]+" },
      })
    ).ok(),
  ).toBeTruthy();
  const flagsBefore = (await (await page.request.get("/api/flags")).json())
    .length;
  await page
    .getByRole("button", { name: "Запустити перевірку сервісів", exact: true })
    .click();
  await expect(page.locator(".network-scan-result")).toContainText(
    "Готового скрипта немає",
  );
  const flagsAfter = (await (await page.request.get("/api/flags")).json())
    .length;
  expect(flagsAfter).toBeGreaterThanOrEqual(flagsBefore);
  expect(flagsAfter).toBeLessThanOrEqual(flagsBefore + 1);
  await expect(page.locator(".network-scan-result")).toContainText(
    `Нових флагів: ${flagsAfter - flagsBefore}`,
  );
  await expect(page.locator(".network-scan-result")).toContainText(
    "Знайдено флаг",
  );
  if (process.env.CENTER_LIBRARY) {
    await expect(page.locator(".network-scan-result")).toContainText(
      "Автоматично перевірено з бібліотеки:",
    );
    const jobs = await (
      await page.request.get("/api/preparation/network/scans")
    ).json();
    const report = jobs[0].body.results.find(
      (r: any) => r.port === 8879,
    ).assessment;
    expect(report.library_auto.tested).toBeGreaterThan(0);
    const check = report.checks.find((c: any) => c.library_id && c.run_id);
    const output = await (
      await page.request.get(`/api/grep-helper/runs/${check.run_id}/stdout`)
    ).json();
    expect(output.output).toContain("http://127.0.0.2:8879/");
    expect(output.output).toContain("LIVE-123");
  }
  expect(
    (await (await page.request.get("/api/settings")).json()).auto_submit,
  ).toBe(false);
  await page.screenshot({
    path: "test-results/network-discovery-desktop.png",
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({
    path: "test-results/network-discovery-mobile.png",
    fullPage: true,
  });
  expect(errors).toEqual([]);
});

test("successful script without a flag: view, copy and open its code", async ({
  page,
}) => {
  await login(page);
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  const created = await page.request.post("/api/documents/scripts", {
    headers,
    data: {
      name: "answer-without-flag",
      body: {
        language: "python",
        collect_flags: false,
        code: 'import sys\nprint("access-ok: files are visible")\nprint("Could not read the next file", file=sys.stderr)',
      },
    },
  });
  expect(created.ok()).toBeTruthy();
  const script = await created.json();
  const launched = await page.request.post(`/api/scripts/${script.id}/run`, {
    headers,
    data: { timeout: 10 },
  });
  expect(launched.ok()).toBeTruthy();
  const { id: rid } = await launched.json();
  await expect
    .poll(
      async () =>
        (await (await page.request.get(`/api/runs/${rid}`)).json()).status,
    )
    .toBe("Succeeded");
  await page.route("**/api/preparation/network/scans", (route) =>
    route.fulfill({
      json: [
        {
          id: 900000,
          body: {
            status: "Succeeded",
            phase: "done",
            check_services: true,
            results: [
              {
                host: "127.0.0.2",
                port: 8879,
                protocol: "http",
                purpose: "automation",
                title: "Test service",
                assessment: {
                  status: "Complete",
                  flags_new: 0,
                  checks: [
                    {
                      id: `script:${script.id}`,
                      name: script.name,
                      state: "Confirmed",
                      detail: "Скрипт спрацював",
                      run_id: rid,
                      script_id: script.id,
                    },
                  ],
                },
              },
            ],
            completed: 1,
            total: 1,
          },
        },
      ],
    }),
  );
  await goto(page, "Settings");
  await page.getByText("Додаткові налаштування API", { exact: true }).click();
  await expect(page.locator(".network-scan-result tbody")).toContainText(
    "Test service",
  );
  await page
    .locator(".method-result summary")
    .filter({ hasText: script.name })
    .click();
  await expect(
    page.getByRole("button", { name: "Подивитися відповідь" }),
  ).toBeVisible();
  await expect(page.getByLabel(`Відповідь скрипта ${rid}`)).toBeHidden();
  await page.getByRole("button", { name: "Подивитися відповідь" }).click();
  const reply = page.getByLabel(`Відповідь скрипта ${rid}`);
  await expect(reply).toHaveValue(/access-ok: files are visible/);
  await expect(reply).toHaveValue(/Could not read the next file/);
  await page
    .getByRole("button", { name: "Скопіювати відповідь", exact: true })
    .click();
  await expect(
    page.getByRole("button", { name: "Скопійовано", exact: true }),
  ).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
    await reply.inputValue(),
  );
  await page
    .locator(".network-discovery")
    .screenshot({ path: "test-results/script-answer.png" });
  await page.getByRole("button", { name: "Сховати", exact: true }).click();
  await expect(reply).toBeHidden();
  await page.getByRole("button", { name: "Подивитися відповідь" }).click();
  await expect(reply).toBeVisible();
  page.once("dialog", (dialog) => dialog.accept());
  await page
    .getByRole("button", { name: "Відкрити скрипт", exact: true })
    .click();
  await expect(page.getByLabel("Project selector")).toHaveValue(
    String(script.id),
  );
});

test("large offline library: search, source filter, read and copy", async ({
  page,
}) => {
  await login(page);
  const panel = page.locator(".script-library");
  const stats = await (
    await page.request.get("/api/preparation/library/stats")
  ).json();
  test.skip(
    !stats.available,
    "Run with CENTER_LIBRARY pointing at the prepared reference library",
  );
  expect(stats.files).toBeGreaterThan(50000);
  expect(stats.links).toBeGreaterThan(10000);
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.getByRole("button", { name: "Скан", exact: true }).click();
  await page
    .getByText("Бібліотека й ручні інструменти", { exact: true })
    .click();
  await page
    .getByText("Велика бібліотека скриптів і перевірок", { exact: true })
    .click();
  await page
    .getByLabel("Пошук у бібліотеці", { exact: true })
    .fill("CVE-2021-41773");
  await page
    .getByLabel("Джерело бібліотеки", { exact: true })
    .selectOption("nuclei");
  await page
    .getByRole("button", { name: "Знайти скрипти", exact: true })
    .click();
  await expect(panel.locator(".library-entry").first()).toContainText("Nuclei");
  await expect(panel.locator(".library-entry").first()).toContainText(
    "Не перевірено нашою командою",
  );
  await panel
    .getByRole("button", { name: "Подивитися код", exact: true })
    .first()
    .click();
  const text = panel
    .locator('textarea[aria-label^="Код з бібліотеки"]')
    .first();
  await expect(text).toHaveValue(/CVE-2021-41773/);
  await panel
    .getByRole("button", { name: "Скопіювати код", exact: true })
    .first()
    .click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
    await text.inputValue(),
  );
  await panel
    .locator(".library-entry")
    .first()
    .screenshot({ path: "test-results/library-entry.png" });
  if (stats.sources.some((s: any) => s.name === "vulhub")) {
    await page
      .getByLabel("Джерело бібліотеки", { exact: true })
      .selectOption("vulhub");
    await page
      .getByRole("button", { name: "Знайти скрипти", exact: true })
      .click();
    await panel
      .getByRole("button", { name: "Прочитати", exact: true })
      .first()
      .click();
    await expect(
      panel.locator('textarea[aria-label^="Код з бібліотеки"]').first(),
    ).toHaveValue(/CVE-2021-41773/);
    await expect(
      panel
        .getByRole("button", { name: "Скопіювати текст", exact: true })
        .first(),
    ).toBeVisible();
  }
});

test("legacy service receipts and web map remain available without API setup", async ({
  page,
}) => {
  await login(page);
  const cfg = await (await page.request.get("/api/settings")).json();
  expect(
    (
      await page.request.put("/api/settings", {
        headers,
        data: {
          ...cfg,
          auto_submit: false,
          auto_sync_seconds: 0,
          api_verified: false,
          base_url: "",
          official_origins: [],
          official_cidrs: [],
          protected_cidrs: [],
          endpoints: {},
          allowed_cidrs: [],
          allowed_origins: [],
          allowed_tcp: [],
          game_services: [],
          flag_pattern: "",
        },
      })
    ).ok(),
  ).toBeTruthy();
  await page.getByRole("button", { name: "Скан", exact: true }).click();
  const scanner = page.locator(".network-discovery");
  await expect(scanner.getByLabel("IP або підмережа")).toBeVisible();
  await expect(scanner.getByLabel("Порти для сканування")).toBeHidden();
  await expect(
    scanner.getByRole("button", { name: "Сканувати й заповнити" }),
  ).toBeHidden();
  await expect(page.getByLabel("Адреса раунду (GET)")).toHaveCount(0);
  // Retained receipt compatibility; the primary native UI has a separate test.
  await page.route("**/api/preparation/network/scan", async (route) => {
    const data = route.request().postDataJSON();
    await route.continue({
      postData: JSON.stringify({ ...data, native_tools: false }),
    });
  });
  await scanner.getByLabel("IP або підмережа").fill("127.0.0.2");
  await scanner
    .getByRole("button", { name: "Перевірити IP", exact: true })
    .click();
  await expect(scanner.locator(".network-scan-result")).toContainText(
    "Перевірку завершено",
    { timeout: 15000 },
  );
  await expect(scanner.locator(".network-scan-result")).toContainText(
    "Далі: біля сервісу",
  );
  await expect(scanner.locator(".network-scan-result")).toContainText(
    "HTTP-сервер: nginx 1.24.0",
  );

  await scanner
    .getByRole("button", { name: "Подивитися відповідь", exact: true })
    .first()
    .click();
  await expect(scanner.locator(".run-answer textarea").first()).toHaveValue(
    /GET \/.*HTTP 200/s,
  );
  await expect(scanner.locator(".run-answer textarea").first()).toHaveValue(
    /LIVE-123/,
  );
  expect(
    (await (await page.request.get("/api/settings")).json()).auto_submit,
  ).toBe(false);
  const map = scanner.locator(".web-map").first();
  await map.locator(":scope > summary").click();
  await expect(map).toContainText("/robots.txt");
  const pageEntry = map.locator(".method-result").first();
  await pageEntry.locator(":scope > summary").click();
  await pageEntry
    .getByRole("button", { name: "Подивитися відповідь", exact: true })
    .click();
  await expect(pageEntry.locator("textarea")).toHaveValue(
    /GET http:.*HTTP 200/s,
  );
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await map
    .getByRole("button", { name: "Скопіювати карту", exact: true })
    .click();
  expect(
    JSON.parse(await page.evaluate(() => navigator.clipboard.readText())).pages
      .length,
  ).toBeGreaterThan(1);
  await map.locator(":scope > summary").click();
  await scanner
    .getByText("Що саме перевірено", { exact: true })
    .first()
    .click();
  await scanner
    .getByText(/Без знайденої ознаки/)
    .first()
    .click();
  const method = scanner
    .locator(".method-result")
    .filter({ hasText: "Відкриті налаштування проєкту" })
    .first();
  await method.locator("summary").click();
  await method
    .getByRole("button", { name: "Подивитися відповідь", exact: true })
    .click();
  await expect(method.locator("textarea")).toHaveValue(
    /GET http:.*\/\.git\/config/s,
  );
  await method
    .getByRole("button", { name: "Змінити й спробувати самому", exact: true })
    .click();
  await expect(page.getByRole("button", { name: "Run Ctrl" })).toBeVisible();
  await expect(
    page.getByLabel("Scoped network", { exact: true }),
  ).toBeChecked();
  await expect(
    page.getByLabel("Scoped network", { exact: true }),
  ).toBeDisabled();
  await page.getByRole("button", { name: "Run Ctrl" }).click();
  await expect(page.locator(".terminal-head")).toContainText("Succeeded", {
    timeout: 15000,
  });

  await page.getByRole("button", { name: "Скан", exact: true }).click();

  let connected: any = null;
  await page.route("**/api/competition/connect", async (route) => {
    connected = route.request().postDataJSON();
    await route.fulfill({
      json: {
        saved: true,
        activated: false,
        message: "Дані збережено",
        round_url: "http://127.0.0.1:8878/published-round",
        submit_url: "http://127.0.0.1:8878/published-submit",
      },
    });
  });
  await page.getByRole("button", { name: "Здача флагів", exact: true }).click();
  await expect(page.getByLabel("Адреса раунду (GET)")).toBeVisible();
  await expect(
    page.getByLabel("Round mapping round", { exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("button", {
      name: "Підставити навчальні дані",
      exact: true,
    }),
  ).toHaveCount(0);
  await page
    .getByLabel("Адреса раунду (GET)")
    .fill("http://127.0.0.1:8878/published-round");
  await page
    .getByLabel("Адреса здачі флагів (POST)")
    .fill("http://127.0.0.1:8878/published-submit");
  await page
    .getByRole("button", { name: "Підключити здачу флагів", exact: true })
    .click();
  await expect(page.locator("p[role=status]")).toContainText("Дані збережено");
  expect(connected.round_url).toBe("http://127.0.0.1:8878/published-round");
  expect(connected).not.toHaveProperty("use_practice");
  await expect(page.getByLabel("Адреса раунду (GET)")).toHaveValue(
    "http://127.0.0.1:8878/published-round",
  );
  await expect(
    page.getByRole("button", { name: "Підключити здачу флагів", exact: true }),
  ).toBeEnabled();
});

test("workspace exposes exactly three tabs and restores old pages into Scan", async ({
  page,
}) => {
  await page.addInitScript(() => localStorage.setItem("adcc.page", "6"));
  await login(page);
  const nav = page.locator(".sidebar nav");
  await expect(nav.getByRole("button")).toHaveCount(3);
  await expect(nav.getByRole("button").nth(0)).toContainText("Оверв’ю");
  await expect(nav.getByRole("button").nth(1)).toContainText("Скан");
  await expect(nav.getByRole("button").nth(2)).toContainText("Налаштування");
  await nav.getByRole("button", { name: /Оверв’ю/ }).click();
  await expect(page.getByRole("heading", { name: "Оверв’ю." })).toBeVisible();
  await nav.getByRole("button", { name: /Налаштування/ }).click();
  await expect(page.getByLabel("Адреса раунду (GET)")).toBeVisible();
  await nav.getByRole("button", { name: /Скан/ }).click();
  await expect(page.getByLabel("IP або підмережа")).toBeVisible();
  await page.getByRole("button", { name: "Мої скрипти", exact: true }).click();
  await expect(nav.locator("button.selected")).toContainText("Скан");
  await expect(page.getByLabel("Project selector")).toBeVisible();
  await page
    .getByRole("button", { name: "Назад до скану", exact: true })
    .click();
  await expect(page.getByLabel("IP або підмережа")).toBeVisible();
  await page.screenshot({
    path: "test-results/three-tabs.png",
    fullPage: true,
  });
});

test("main scan launches native tools and keeps their expandable output", async ({
  page,
}) => {
  await login(page);
  await page.getByRole("button", { name: "Скан", exact: true }).click();
  await page.route("**/api/preparation/network/scan", async (route) => {
    expect(route.request().postDataJSON().native_tools).toBe(true);
    await route.fulfill({ json: { job_id: 900001 } });
  });
  await page.route("**/api/preparation/network/scans", async (route) => {
    await route.fulfill({
      json: [
        {
          id: 900001,
          body: {
            status: "Succeeded",
            check_services: true,
            native_tools: true,
            completed: 1,
            total: 1,
            results: [
              {
                host: "127.0.0.2",
                port: 8879,
                protocol: "http",
                assessment: {
                  native_runs: [
                    { engine: "nuclei", run_id: 900002, status: "Succeeded" },
                  ],
                },
              },
            ],
          },
        },
      ],
    });
  });
  await page.route("**/api/scanners/jobs", async (route) =>
    route.fulfill({ json: [] }),
  );
  await page.route("**/api/scanners/status", async (route) =>
    route.fulfill({ json: { ready: true } }),
  );
  await page.route("**/api/runs/900002", async (route) =>
    route.fulfill({
      json: { status: "Succeeded", output: "native output", error: "" },
    }),
  );
  await page.route("**/api/grep-helper/runs/900002/stdout", async (route) =>
    route.fulfill({
      json: { captured: true, output: "nuclei: verified native result" },
    }),
  );
  const scanner = page.locator(".network-discovery");
  await scanner.getByLabel("IP або підмережа").fill("127.0.0.2");
  await scanner
    .getByRole("button", { name: "Перевірити IP", exact: true })
    .click();
  const native = scanner.locator(".native-scanners");
  await native.getByRole("tab", { name: /Nuclei/ }).click();
  await expect(
    native.getByRole("heading", { name: "Звіт nuclei", exact: true }),
  ).toBeVisible();
  await expect(
    native.getByRole("button", { name: "Запустити Nuclei", exact: true }),
  ).toBeVisible();
  await native
    .getByRole("button", { name: "Повний журнал", exact: true })
    .click();
  await expect(native.locator("textarea")).toHaveValue(
    "nuclei: verified native result",
  );
  let hasCookie = false;
  let browserOpen = false;
  await page.route("**/api/scanners/auth?**", async (route) => {
    if (route.request().method() === "DELETE") hasCookie = false;
    await route.fulfill({
      json: {
        configured: hasCookie,
        count: hasCookie ? 1 : 0,
        browser_ready: true,
        browser: browserOpen ? { run_id: 900004, status: "Running" } : null,
      },
    });
  });
  await page.route("**/api/scanners/auth", async (route) => {
    expect(route.request().postDataJSON()).toEqual({
      host: "127.0.0.2",
      port: 8879,
      cookie: "session=e2e-only-cookie",
    });
    hasCookie = true;
    await route.fulfill({ json: { configured: true, count: 1 } });
  });
  await page.route("**/api/scanners/auth/browser", async (route) => {
    browserOpen = true;
    await route.fulfill({ json: { run_id: 900004 } });
  });
  await page.route(
    "**/api/scanners/auth/browser/900004/save",
    async (route) => {
      browserOpen = false;
      await route.fulfill({
        json: { saved: true, count: 1, run_id: 900005, engine: "sqlmap" },
      });
    },
  );
  await native.getByText("Вхід на сайт і кукі", { exact: true }).click();
  const cookies = native.getByLabel("Кукі для 127.0.0.2:8879");
  await expect(cookies).toHaveAttribute("type", "password");
  await cookies.fill("session=e2e-only-cookie");
  await native
    .getByRole("button", { name: "Зберегти кукі", exact: true })
    .click();
  await expect(cookies).toHaveValue("");
  await expect(native).toContainText("Вхід збережено. Кукі: 1");
  expect(await page.evaluate(() => JSON.stringify(localStorage))).not.toContain(
    "e2e-only-cookie",
  );
  await native
    .getByRole("button", { name: "Відкрити чистий браузер", exact: true })
    .click();
  await native
    .getByRole("button", {
      name: "Я ввійшов — зберегти кукі й запустити sqlmap",
      exact: true,
    })
    .click();
  await expect(native).toContainText("Кукі збережено. sqlmap запущено.");
  await native
    .getByRole("button", { name: "Видалити кукі", exact: true })
    .click();
  await expect(native).toContainText("Збережені кукі видалено.");
});

test("desktop sqlmap report is readable and downloadable", async ({ page }) => {
  await login(page);
  await page.getByRole("button", { name: "Скан", exact: true }).click();
  const jobs = [
    {
      engine: "sqlmap",
      run_id: 910001,
      status: "Partial",
      host: "127.0.0.2",
      port: 8879,
      requests: 30,
    },
  ];
  await page.route("**/api/preparation/network/scans", (r) =>
    r.fulfill({
      json: [
        {
          id: 910010,
          body: {
            status: "Partial",
            native_tools: true,
            check_services: true,
            completed: 1,
            total: 1,
            results: [
              {
                host: "127.0.0.2",
                port: 8879,
                protocol: "http",
                product: "nginx",
                version: "1.24",
                assessment: {
                  status: "Partial",
                  native_runs: jobs,
                  discovered_urls: [],
                },
              },
            ],
          },
        },
      ],
    }),
  );
  await page.route("**/api/scanners/jobs", (r) => r.fulfill({ json: jobs }));
  await page.route("**/api/scanners/status", (r) =>
    r.fulfill({ json: { ready: true } }),
  );
  await page.route("**/api/scanners/auth?**", (r) =>
    r.fulfill({
      json: {
        configured: false,
        count: 0,
        browser_ready: false,
        browser: null,
      },
    }),
  );
  await page.route("**/api/scanners/jobs/910001/report", (r) =>
    r.fulfill({
      json: {
        engine: "sqlmap",
        run_id: 910001,
        host: "127.0.0.2",
        port: 8879,
        status: "Partial",
        verdict: "needs_login",
        title: "Потрібно увійти на сайт",
        detail: "Сайт повернув HTTP 401",
        requests: 30,
        coverage_complete: false,
        finding_count: 0,
        findings: [],
        urls: ["http://127.0.0.2:8879/download?name=<script>alert(1)</script>"],
        blocked_urls: ["http://127.0.0.2:8879/download"],
        tests: [],
        csv_columns: [],
        csv_rows: [],
      },
    }),
  );
  const card = page.locator(".scan-service-card");
  await expect(
    card.getByRole("heading", { name: "Звіт sqlmap", exact: true }),
  ).toBeVisible();
  await expect(
    card.getByRole("heading", { name: "Потрібно увійти на сайт", exact: true }),
  ).toBeVisible();
  await expect(card.locator(".report-stats")).toContainText("30");
  await expect(card.locator(".run-answer textarea")).toHaveCount(0);
  await card
    .getByRole("button", { name: "Увійти на сайт", exact: true })
    .click();
  await expect(card.getByLabel("Кукі для 127.0.0.2:8879")).toBeVisible();
  await card.getByText("Вхід на сайт і кукі", { exact: true }).click();
  const event = page.waitForEvent("download");
  await card
    .getByRole("button", { name: "Завантажити звіт", exact: true })
    .click();
  const download = await event;
  expect(download.suggestedFilename()).toBe("REDLINE_sqlmap_910001.html");
  const { readFile } = await import("node:fs/promises");
  const html = await readFile((await download.path())!, "utf8");
  expect(html).toContain("Потрібно увійти на сайт");
  expect(html).toContain("&lt;script&gt;");
  expect(html).not.toContain("<script>alert(1)</script>");
  await page.screenshot({
    path: "test-results/scan-report-desktop.png",
    fullPage: true,
  });
});
