# mifarepy -- Python library for MIFARE readers that speak the GNetPlus protocol
# Copyright (C) 2025-2026 Spark Drago <https://github.com/SparkDrago05>
#
# This library is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at your
# option) any later version. See the LICENSE and COPYING files for details.
# SPDX-License-Identifier: LGPL-3.0-or-later

"""An asyncio front-end for `MifareReader`: every reader method can be awaited.

```python
import asyncio
from mifarepy.aio import AsyncMifareReader

async def main():
    async with await AsyncMifareReader.auto() as reader:
        print(await reader.get_uid())
        async with reader.session():                 # nothing else runs in between
            await reader.authenticate_sector(1, bytes.fromhex('FFFFFFFFFFFF'))
            print(await reader.read_block(0, raw=True))
        async for event in reader.cards():
            print(event.kind, event.uid)

asyncio.run(main())
```

Serial I/O runs on one worker thread owned by the reader, so the event loop
never blocks and commands never overlap. Any `MifareReader` method can be
awaited under the same name. To run code that takes a reader, such as a
`Wallet` or a `CardSchema`, use `run()`:

```python
balance = await reader.run(wallet.spend, 120)
record = await reader.run(STUDENT.read, reader.sync)
```
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import functools
from typing import Any, AsyncIterator, Callable, Optional, TypeVar

from .reader import CardEvent, MifareReader, _Tracker

__all__ = ['AsyncMifareReader']

_T = TypeVar('_T')

# Methods that only build objects or read attributes: no need for the worker thread.
_SYNC_ATTRIBUTES = frozenset({'port', 'baudrate', 'deviceaddr', 'value_ops', 'serial', 'key_load_delay'})


class AsyncMifareReader:
    """Wrap a `MifareReader` so its methods can be awaited.

    Args:
        reader: The reader to wrap. It is used from a single worker thread from now on.

    Attributes:
        sync: The wrapped `MifareReader`, for passing to code that expects one
            (inside `run()` only).
    """

    def __init__(self, reader: MifareReader) -> None:
        self.sync = reader
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix='mifarepy')
        self._lock: Optional[asyncio.Lock] = None
        self._owner: Optional[asyncio.Task[Any]] = None

    # -- creating ------------------------------------------------------------------

    @classmethod
    async def auto(cls, **kwargs: Any) -> AsyncMifareReader:
        """Find and open a reader without blocking the event loop (see `MifareReader.auto()`)."""
        loop = asyncio.get_running_loop()
        reader = await loop.run_in_executor(None, functools.partial(MifareReader.auto, **kwargs))
        return cls(reader)

    @classmethod
    async def open(cls, port: str, **kwargs: Any) -> AsyncMifareReader:
        """Open the reader on *port* without blocking the event loop."""
        loop = asyncio.get_running_loop()
        reader = await loop.run_in_executor(None, functools.partial(MifareReader, port, **kwargs))
        return cls(reader)

    @classmethod
    def simulated(cls, card: Any = None, **kwargs: Any) -> AsyncMifareReader:
        """An async reader connected to the built-in simulator (see `MifareReader.simulated()`)."""
        return cls(MifareReader.simulated(card, **kwargs))

    # -- running -------------------------------------------------------------------

    def _get_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def _call(self, fn: Callable[..., _T], *args: Any, **kwargs: Any) -> _T:
        loop = asyncio.get_running_loop()
        job = functools.partial(fn, *args, **kwargs)
        if self._owner is not None and self._owner is asyncio.current_task():
            return await loop.run_in_executor(self._executor, job)
        async with self._get_lock():
            return await loop.run_in_executor(self._executor, job)

    async def run(self, fn: Callable[..., _T], *args: Any, **kwargs: Any) -> _T:
        """Run any blocking function on the reader's worker thread, e.g. ``run(wallet.spend, 120)``."""
        return await self._call(fn, *args, **kwargs)

    @contextlib.asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncMifareReader]:
        """Hold the reader for a sequence of awaited calls that must not be interleaved.

        Other tasks' calls wait until the block ends. Calls inside the block,
        from the same task, run straight away.
        """
        if self._owner is asyncio.current_task():
            yield self
            return
        async with self._get_lock():
            self._owner = asyncio.current_task()
            try:
                yield self
            finally:
                self._owner = None

    def __getattr__(self, name: str) -> Any:
        if name == 'card_events':
            raise AttributeError('use `async for event in reader.cards()` on an AsyncMifareReader')
        if name == 'wait_for_card_async':
            name = 'wait_for_card'
        target = getattr(self.sync, name)
        if name in _SYNC_ATTRIBUTES or not callable(target):
            return target

        @functools.wraps(target)
        async def method(*args: Any, **kwargs: Any) -> Any:
            return await self._call(target, *args, **kwargs)
        return method

    # -- events --------------------------------------------------------------------

    async def cards(
        self,
        interval: float = 0.25,
        *,
        removal_polls: int = 2,
        reconnect: bool = True,
        reconnect_interval: float = 1.0,
    ) -> AsyncIterator[CardEvent]:
        """Yield `CardEvent`s as cards arrive and leave (see `MifareReader.card_events()`)."""
        t = _Tracker(removal_polls)
        while True:
            for event in await self._call(self.sync._poll_step, t, reconnect):
                yield event
            await asyncio.sleep(reconnect_interval if t.lost else interval)

    # -- closing -------------------------------------------------------------------

    async def close(self) -> None:
        """Close the reader and stop the worker thread."""
        try:
            await self._call(self.sync.close)
        finally:
            self._executor.shutdown(wait=False)

    async def __aenter__(self) -> AsyncMifareReader:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    def __repr__(self) -> str:
        return f'Async{self.sync!r}'
