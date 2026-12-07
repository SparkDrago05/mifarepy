# A card reader web service

Put the reader behind a small web service: read and write card fields over
HTTP, and watch taps appear live in a browser. Useful when the reader sits on
one machine (a Raspberry Pi at the door, a till) and the application runs
somewhere else. About 20 minutes.

The finished script is
[`examples/12_fastapi_service.py`](https://github.com/SparkDrago05/mifarepy/blob/main/examples/12_fastapi_service.py).
It needs FastAPI and uvicorn, which need Python 3.11 or newer:

```bash
pip install mifarepy fastapi uvicorn
python examples/12_fastapi_service.py --simulate     # no reader needed
```

Open <http://127.0.0.1:8000> for the live page and <http://127.0.0.1:8000/docs>
for the interactive API.

## 1. Await the reader

Web frameworks like FastAPI run on `asyncio`. A serial reader blocks while it
waits for an answer, so calling it directly would freeze every other request.
`AsyncMifareReader` runs the reader on its own worker thread and lets you
`await` every method:

```python
from mifarepy.aio import AsyncMifareReader

reader = await AsyncMifareReader.auto()        # or .open('/dev/ttyUSB0'), or .simulated()
uid = await reader.get_uid()
```

Commands from different requests never overlap. When several calls belong
together, hold the reader with `session()`:

```python
async with reader.session():
    kind = await reader.card_type()
    uid = await reader.get_uid()
```

Code that takes a plain reader, such as a schema or a wallet, runs through
`run()`:

```python
record = await reader.run(MEMBER.read, reader.sync, KEY)
```

## 2. Open the reader once

FastAPI's `lifespan` opens the reader when the server starts and closes it when
it stops:

```python
@asynccontextmanager
async def lifespan(app):
    reader = await AsyncMifareReader.auto()
    state['reader'] = reader
    watcher = asyncio.create_task(hub.watch(reader))
    yield
    watcher.cancel()
    await reader.close()
```

## 3. Card fields over HTTP

The card holds a member number, points and a name, described once with a
[card schema](../applications.md#named-fields-card-schemas):

```python
MEMBER = CardSchema(
    Field('member_id', sector=1, block=0, type='uint32'),
    Field('points', sector=1, block=0, offset=4, type='uint32'),
    Field('name', sector=1, block=1, type='str', length=16),
)

@app.get('/card/fields')
async def read_fields():
    return await reader().run(MEMBER.read, reader().sync, KEY)
```

```bash
curl -X PUT http://127.0.0.1:8000/card/fields -H 'Content-Type: application/json' \
     -d '{"member_id": 1042, "name": "Ayesha"}'
curl http://127.0.0.1:8000/card/fields
# {"member_id": 1042, "points": 0, "name": "Ayesha"}
```

Errors become HTTP status codes: no card is `404`, a value that doesn't fit
the field is `422`, a key or access-bit problem is `409`.

## 4. Live taps with server-sent events

One background task watches the reader with
[`cards()`](../applications.md#card-events) and hands every event to each
connected browser. (If every browser polled the reader itself, they would
compete for it.)

```python
@app.get('/events', response_class=EventSourceResponse)
async def events():
    async for event in hub.subscribe():
        yield ServerSentEvent(event=event.kind, data={'uid': event.uid, 'time': ...})
```

In the browser, a few lines of JavaScript show them:

```js
const es = new EventSource('/events');
es.addEventListener('arrived', (e) => console.log(JSON.parse(e.data).uid));
```

Unplug the reader while the page is open: it shows `disconnected`, then
`reconnected` when the reader is back.

## Before you deploy it

* The example listens on `127.0.0.1` only. Before opening it to the network,
  put it behind authentication (a reverse proxy, or FastAPI's security
  utilities): anyone who can reach it can rewrite cards.
* Replace the factory key with your own keys
  (see [Keys and access bits](../keys-and-access.md)).
* Run it as a service, like the
  [attendance terminal](attendance.md#5-start-it-at-boot).
