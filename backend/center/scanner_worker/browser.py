"""A fresh visible browser. All website requests pass the scoped SDK."""

import asyncio
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

from adcc import _rpc, http
from playwright.async_api import async_playwright


async def main():
    config = json.loads(sys.argv[1])
    target = urlsplit(config["url"])
    Path("/tmp/browser-runtime").mkdir(mode=0o700, exist_ok=True)
    limit = asyncio.Semaphore(2)
    async with async_playwright() as engine:
        browser = await engine.chromium.launch(
            headless=False,
            args=["--ozone-platform=wayland", "--disable-gpu", "--disable-dev-shm-usage"],
            env={k: v for k, v in os.environ.items() if not k.startswith("ADCC_")},
        )
        context = await browser.new_context(ignore_https_errors=True, service_workers="block")

        async def forward(route):
            request = route.request
            address = urlsplit(request.url)
            if (
                address.scheme,
                address.hostname,
                address.port or (443 if address.scheme == "https" else 80),
            ) != (target.scheme, target.hostname, target.port or (443 if target.scheme == "https" else 80)):
                await route.abort("blockedbyclient")
                return
            try:
                async with limit:
                    headers = {
                        k: v
                        for k, v in (await request.all_headers()).items()
                        if k.lower()
                        not in {
                            "host",
                            "content-length",
                            "transfer-encoding",
                            "connection",
                            "proxy-connection",
                            "proxy-authorization",
                        }
                    }
                    result = await asyncio.to_thread(
                        http, request.method, request.url, headers=headers, content=request.post_data_buffer
                    )
                    headers = {
                        k: v
                        for k, v in result["headers"].items()
                        if k.lower()
                        not in {"content-length", "transfer-encoding", "connection", "content-encoding"}
                    }
                    if result.get("set_cookies"):
                        headers["set-cookie"] = "\n".join(result["set_cookies"])
                    await route.fulfill(status=result["status"], headers=headers, body=result["body"])
            except Exception:
                await route.abort("failed")

        await context.route("**/*", forward)
        closed = asyncio.Event()
        browser.on("disconnected", lambda _: closed.set())
        page = await context.new_page()
        try:
            await page.goto(config["url"], wait_until="domcontentloaded", timeout=30000)
        except Exception:
            print("Сайт не відкрився. Перевір адресу або повтори завантаження у вікні.", flush=True)
        print("Браузер відкрито. Увійди на сайт, потім натисни збереження у REDLINE.", flush=True)
        reader = asyncio.StreamReader()
        transport, _ = await asyncio.get_running_loop().connect_read_pipe(
            lambda: asyncio.StreamReaderProtocol(reader), sys.stdin
        )
        command = asyncio.create_task(reader.readline())
        disconnected = asyncio.create_task(closed.wait())
        try:
            done, _ = await asyncio.wait((command, disconnected), return_when=asyncio.FIRST_COMPLETED)
            if command in done and command.result().strip() == b"save" and not closed.is_set():
                cookies = await context.cookies()
                result = await asyncio.to_thread(_rpc, "browser-cookies", cookies=cookies)
                print("Кукі збережено: " + str(result["count"]), flush=True)
            else:
                print("Браузер закрито. Кукі не збережено.", flush=True)
        finally:
            transport.close()
            for task in (command, disconnected):
                task.cancel()
            await asyncio.gather(command, disconnected, return_exceptions=True)
            if browser.is_connected():
                await browser.close()


if __name__ == "__main__":
    asyncio.run(main())
