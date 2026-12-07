"""Fixed-port localhost access to the otherwise internal-only practice network."""

import asyncio
import os

PREFIX = os.environ["LAB_PREFIX"]
ROUTES = {
    8810: (5, 8000),
    8811: (10, 8000),
    18801: (31, 8080),
    18802: (32, 8080),
    18803: (20, 8080),
    18822: (20, 2222),
    19001: (31, 9001),
    19002: (32, 9001),
}


async def relay(reader, writer, target):
    upstream = None
    try:
        async with asyncio.timeout(1200):
            other_reader, upstream = await asyncio.wait_for(
                asyncio.open_connection(f"{PREFIX}.{target[0]}", target[1]), timeout=3
            )

            async def copy(source, dest):
                while data := await source.read(32768):
                    dest.write(data)
                    await dest.drain()
                if dest.can_write_eof():
                    dest.write_eof()

            await asyncio.gather(copy(reader, upstream), copy(other_reader, writer))
    except (OSError, TimeoutError):
        pass
    finally:
        writer.close()
        if upstream:
            upstream.close()
        await writer.wait_closed()


async def main():
    servers = []
    for port, target in ROUTES.items():

        async def connected(reader, writer, target=target):
            await relay(reader, writer, target)

        servers.append(await asyncio.start_server(connected, "0.0.0.0", port))
    print("Localhost training gateway ready", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
