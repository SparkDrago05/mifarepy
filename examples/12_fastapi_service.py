"""
Example 12 — Card reader web service (FastAPI)
==============================================
A small web service in front of the reader: read and write named card fields
over HTTP, and watch taps live in a browser through server-sent events.
Built on `AsyncMifareReader`, so the reader never blocks the web server.

Tutorial: https://sparkdrago05.github.io/mifarepy/latest/tutorials/web-service/

Usage:
    pip install fastapi uvicorn
    python 12_fastapi_service.py               # find the reader, serve on http://127.0.0.1:8000
    python 12_fastapi_service.py --simulate    # no reader needed
    python 12_fastapi_service.py --port /dev/ttyUSB0 --http-port 8080

Then open http://127.0.0.1:8000 for the live page, or http://127.0.0.1:8000/docs for the API.

Endpoints:
    GET  /reader        port and firmware
    GET  /card          UID and type of the card on the reader (404 if none)
    GET  /card/fields   read the member fields
    PUT  /card/fields   write some or all member fields
    GET  /events        server-sent events: arrived / removed / disconnected / reconnected
"""

import argparse
import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.sse import EventSourceResponse, ServerSentEvent
from pydantic import BaseModel

from mifarepy import GNetPlusError, NoCardError
from mifarepy.aio import AsyncMifareReader
from mifarepy.schema import CardSchema, Field, SchemaError

MEMBER = CardSchema(
    Field('member_id', sector=1, block=0, type='uint32'),
    Field('points', sector=1, block=0, offset=4, type='uint32'),
    Field('name', sector=1, block=1, type='str', length=16),
)
KEY = bytes.fromhex('FFFFFFFFFFFF')    # use your own keys on real cards


class MemberFields(BaseModel):
    member_id: Optional[int] = None
    points: Optional[int] = None
    name: Optional[str] = None


class Hub:
    """One task watches the reader; every /events client gets a copy of each event.

    A client that connects while a card is on the reader first gets that
    card's 'arrived' event, so a page opened late still shows it.
    """

    def __init__(self) -> None:
        self.listeners: set[asyncio.Queue] = set()
        self.present = None            # the last 'arrived' event, while that card is still there

    async def watch(self, reader: AsyncMifareReader) -> None:
        async for event in reader.cards():
            self.present = event if event.kind == 'arrived' else None
            for queue in list(self.listeners):
                queue.put_nowait(event)

    async def subscribe(self) -> AsyncIterator:
        queue: asyncio.Queue = asyncio.Queue()
        if self.present is not None:
            queue.put_nowait(self.present)
        self.listeners.add(queue)
        try:
            while True:
                yield await queue.get()
        finally:
            self.listeners.discard(queue)


def create_app(open_reader) -> FastAPI:
    """Build the app. *open_reader* is an async function returning an AsyncMifareReader."""
    state = {}
    hub = Hub()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        reader = await open_reader()
        state['reader'] = reader
        watcher = asyncio.create_task(hub.watch(reader))
        yield
        watcher.cancel()
        await reader.close()

    app = FastAPI(title='mifarepy card service', lifespan=lifespan)

    def reader() -> AsyncMifareReader:
        return state['reader']

    @app.get('/reader')
    async def reader_info() -> dict:
        return {'port': reader().port, 'firmware': await reader().get_version()}

    @app.get('/card')
    async def card() -> dict:
        try:
            async with reader().session():
                kind = await reader().card_type()
                uid = await reader().get_uid()
        except NoCardError:
            raise HTTPException(404, 'no card on the reader') from None
        return {'uid': uid, 'type': kind}

    @app.get('/card/fields')
    async def read_fields() -> dict:
        try:
            return await reader().run(MEMBER.read, reader().sync, KEY)
        except NoCardError:
            raise HTTPException(404, 'no card on the reader') from None
        except GNetPlusError as exc:
            raise HTTPException(409, str(exc).splitlines()[0]) from None

    @app.put('/card/fields')
    async def write_fields(fields: MemberFields) -> dict:
        values = {k: v for k, v in fields.model_dump().items() if v is not None}
        try:
            await reader().run(MEMBER.write, reader().sync, values, KEY)
            return await reader().run(MEMBER.read, reader().sync, KEY)
        except SchemaError as exc:
            raise HTTPException(422, str(exc)) from None
        except NoCardError:
            raise HTTPException(404, 'no card on the reader') from None
        except GNetPlusError as exc:
            raise HTTPException(409, str(exc).splitlines()[0]) from None

    @app.get('/events', response_class=EventSourceResponse)
    async def events() -> AsyncIterator[ServerSentEvent]:
        async for event in hub.subscribe():
            yield ServerSentEvent(event=event.kind,
                                  data={'uid': event.uid, 'time': event.time.isoformat(timespec='seconds')})

    @app.get('/', response_class=HTMLResponse)
    async def page() -> str:
        return PAGE

    return app


PAGE = """<!doctype html>
<meta charset="utf-8"><title>Card reader</title>
<style>body{font:16px system-ui;margin:2rem;max-width:40rem}li{margin:.3rem 0}
.arrived{color:#0a7d3c}.removed{color:#777}.disconnected,.reconnected{color:#b45309}</style>
<h1>Card reader</h1><p>Tap a card.</p><ul id="log"></ul>
<script>
const log = document.getElementById('log');
const es = new EventSource('/events');
for (const kind of ['arrived', 'removed', 'disconnected', 'reconnected']) {
  es.addEventListener(kind, (e) => {
    const d = JSON.parse(e.data);
    const li = document.createElement('li');
    li.className = kind;
    li.textContent = `${d.time}  ${kind}  ${d.uid ?? ''}`;
    log.prepend(li);
  });
}
</script>
"""


def main(argv=None):
    import uvicorn

    parser = argparse.ArgumentParser(description='Card reader web service')
    parser.add_argument('--port', help='serial port (default: find the reader)')
    parser.add_argument('--simulate', action='store_true', help='use the built-in simulator')
    parser.add_argument('--http-port', type=int, default=8000)
    args = parser.parse_args(argv)

    async def open_reader():
        if args.simulate:
            return AsyncMifareReader.simulated()
        if args.port:
            return await AsyncMifareReader.open(args.port)
        return await AsyncMifareReader.auto()

    uvicorn.run(create_app(open_reader), host='127.0.0.1', port=args.http_port)


if __name__ == '__main__':
    main()
