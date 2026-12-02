# mifarepy -- Python library for MIFARE readers that speak the GNetPlus protocol
# Copyright (C) 2025-2026 Spark Drago <https://github.com/SparkDrago05>
#
# Based on gnetplus (https://github.com/harishpillay/gnetplus)
# Copyright (C) 2013 Red Hat Inc. -- Chow Loong Jin, Harish Pillay
# (originally released under LGPL-2.1-or-later)
#
# This library is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at your
# option) any later version. See the LICENSE and COPYING files for details.
# SPDX-License-Identifier: LGPL-3.0-or-later


"""High-level reader API for MIFARE readers that speak the GNetPlus® protocol.

```python
from mifarepy import MifareReader

with MifareReader('/dev/ttyUSB0') as reader:
    print('UID:', reader.get_uid())
```
"""

import asyncio
import contextlib
import errno
import functools
import logging
import os
import stat
import struct
import sys
import threading
import time
import warnings
from dataclasses import dataclass
from datetime import datetime
from typing import Any, AsyncIterator, Callable, Iterator, Literal, Optional, TypeVar, Union, overload

import serial

from . import layout
from .access import AccessBits, check_trailer
from .keys import KeyRing, parse_key
from .protocol import (
    AccessDeniedError,
    CardInfo,
    CardWriteError,
    GNetPlusError,
    InvalidMessage,
    NotAuthenticatedError,
    QueryMessage,
    ReaderConnectionError,
    ReaderNotFoundError,
    ResponseMessage,
    SectorAuth,
    error_for_nak,
)
from .trace import log_frame

logger = logging.getLogger(__name__)

#: Operation codes for the SET_VALUE / SET_VALUEEX commands.
VALUE_INCREMENT = 0xC1
VALUE_DECREMENT = 0xC0

#: NAK codes meaning "this reader does not implement that command".
_UNSUPPORTED_COMMAND_NAKS = frozenset({0xE1, 0xE6})

ValueOps = Literal['auto', 'native', 'software']

EventKind = Literal['arrived', 'removed', 'disconnected', 'reconnected']

#: Errors that mean the serial connection itself is gone (USB unplugged, ...).
_CONNECTION_ERRORS = (serial.SerialException, OSError)

_F = TypeVar('_F', bound=Callable[..., Any])
_T = TypeVar('_T')


def _locked(method: _F) -> _F:
    """Run *method* while holding the reader's lock, so threads don't interleave frames."""
    @functools.wraps(method)
    def wrapper(self: 'MifareReader', *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapper  # type: ignore[return-value]


@dataclass(frozen=True)
class CardEvent:
    """Something that happened at the reader, from `MifareReader.card_events()` / `cards()`.

    Attributes:
        kind: ``'arrived'`` (a card was placed), ``'removed'`` (it was taken
            away), ``'disconnected'`` (the reader stopped answering, e.g. the USB
            cable was pulled) or ``'reconnected'`` (it is back).
        uid: The card UID for ``arrived`` / ``removed``, else None.
        time: When the event was seen.
    """

    kind: EventKind
    uid: Optional[str]
    time: datetime


class _Tracker:
    """State of one card_events() / cards() loop."""

    def __init__(self, removal_polls: int) -> None:
        if removal_polls < 1:
            raise ValueError('removal_polls must be at least 1')
        self.removal_polls = removal_polls
        self.uid: Optional[str] = None
        self.absent = 0
        self.bad_frames = 0
        self.lost = False


def _linux_permission_hint(port: str) -> str:
    """Permission hint for Linux: join the port's group, or fix its mode if already a member."""
    group = 'dialout'
    try:
        st = os.stat(port)
        import grp
        group = grp.getgrgid(st.st_gid).gr_name
        if st.st_gid in os.getgroups() and st.st_mode & 0o060 != 0o060:
            return (f'Permission denied. You are in the {group} group, but the port does not '
                    f'allow group access (mode {stat.S_IMODE(st.st_mode):o}). Unplug and replug '
                    f'the reader, or run: sudo chmod 660 {port}')
    except (OSError, KeyError, ImportError):
        pass
    return (f'Permission denied. Add yourself to the {group} group '
            f'(sudo usermod -aG {group} "$USER"), then log out and back in.')


def _open_hint(port: str, exc: Exception) -> str:
    """Suggest a fix for a serial port that failed to open."""
    code = getattr(exc, 'errno', None)
    text = str(exc).lower()
    if code in (errno.EACCES, errno.EPERM) or 'permission' in text or 'access is denied' in text:
        if sys.platform.startswith('linux'):
            return _linux_permission_hint(port)
        return 'Permission denied. Close other programs using the port and try again.'
    # EAGAIN: pyserial's exclusive=True found another process holding the lock.
    if code in (errno.EBUSY, errno.EAGAIN) or 'busy' in text or 'exclusively lock' in text:
        return 'The port is in use by another program. Close it and try again.'
    if code == errno.ENOENT or 'no such file' in text or 'cannot find' in text or 'filenotfound' in text:
        return ('That port does not exist. Use MifareReader.auto() to find the reader, '
                'or run: python -m serial.tools.list_ports -v')
    return 'Check the cable and port name, or use MifareReader.auto() to find the reader.'


class MifareReader:
    """
    Class for interfacing with the RFID card reader.

    Can be used as a context manager to ensure the serial port is closed:

    ```python
    with MifareReader('/dev/ttyUSB0') as reader:
        uid = reader.get_uid()

    with MifareReader.auto() as reader:          # find the reader automatically
        uid = reader.get_uid()
    ```
    """

    _reopen: Optional[Callable[[], Any]]

    def __init__(
        self,
        port: str = '/dev/ttyUSB0',
        baudrate: int = 19200,
        deviceaddr: int = 0,
        *,
        value_ops: ValueOps = 'auto',
        **kwargs: Any,
    ) -> None:
        """
        Initialize the RFID reader connection.

        Args:
            port: Serial port name (e.g., '/dev/ttyUSB0').
            baudrate: Baudrate for interfacing with the device. Don't change this unless you know what you're doing.
            deviceaddr: Device address (default: 0).
            value_ops: How value-block arithmetic is performed.
                ``'auto'`` (default) increments and decrements by
                read-modify-write, and uses the native RESTORE / TRANSFER
                commands for `transfer()` / `restore()`, verifying the result
                and falling back to read-modify-write if they fail.
                ``'native'`` uses only the native commands, including
                SET_VALUE for increment/decrement; ``'software'`` uses only
                read-modify-write (the behaviour before 3.1).
            **kwargs: Extra keyword arguments passed to `serial.Serial`.

        Raises:
            ReaderConnectionError: If the serial port cannot be opened (a
                `RuntimeError` subclass whose message includes a fix hint).
        """
        self._init_state(port, baudrate, deviceaddr, value_ops)
        try:
            self.serial = serial.Serial(port, baudrate=baudrate, **kwargs)
        except (serial.SerialException, OSError) as exc:
            raise ReaderConnectionError(port, str(exc), _open_hint(port, exc)) from exc
        self._reopen = functools.partial(serial.Serial, port, baudrate=baudrate, **kwargs)

    def _init_state(self, port: str, baudrate: int, deviceaddr: int, value_ops: ValueOps) -> None:
        if value_ops not in ('auto', 'native', 'software'):
            raise ValueError("value_ops must be 'auto', 'native' or 'software'")
        self.port = port
        self.baudrate = baudrate
        self.deviceaddr = deviceaddr
        self.value_ops: ValueOps = value_ops
        # None = not yet known; True/False once the reader has shown whether
        # native value commands work.
        self._native_values_ok: Optional[bool] = None
        # Sector and key type of the most recent successful authentication.
        self._auth_sector: Optional[int] = None
        self._auth_key_type: Literal['A', 'B'] = 'A'
        self._auth_key: Optional[bytes] = None
        #: Seconds to wait after SAVE_KEY for the reader to store the key.
        self.key_load_delay: float = 0.05
        # Held for every command, so several threads can share one reader.
        self._lock = threading.RLock()
        # Opens a fresh serial port for reconnect(); None reopens self.serial.
        self._reopen = None

    # ------------------------------------------------------------------
    # Other ways to connect
    # ------------------------------------------------------------------

    @classmethod
    def from_serial(
        cls,
        serial_port: Any,
        *,
        deviceaddr: int = 0,
        value_ops: ValueOps = 'auto',
    ) -> 'MifareReader':
        """Use an already-open serial port (or any object with the same interface).

        The object needs ``read(n)``, ``write(data)``, a ``timeout`` attribute,
        and ideally ``reset_input_buffer()``, ``close()`` and ``is_open``.
        This is how `simulated()` plugs in a `SimulatedReader`.

        Args:
            serial_port: An open `serial.Serial` or compatible object.
            deviceaddr: Device address (default: 0).
            value_ops: See the constructor.
        """
        reader = cls.__new__(cls)
        port = getattr(serial_port, 'port', None) or repr(serial_port)
        reader._init_state(str(port), getattr(serial_port, 'baudrate', 19200), deviceaddr, value_ops)
        reader.serial = serial_port
        return reader

    @classmethod
    def simulated(cls, card: Any = None, *, empty: bool = False, **kwargs: Any) -> 'MifareReader':
        """Create a reader connected to a `mifarepy.simulator.SimulatedReader`.

        No hardware is needed: use it in tests, demos and CI. The simulator
        is available as ``reader.serial``, so you can place and remove cards:

        ```python
        from mifarepy import MifareReader
        from mifarepy.simulator import SimulatedCard

        reader = MifareReader.simulated()            # a blank 1K card is in the field
        reader.serial.place_card(SimulatedCard(uid='0x11223344', size='4K'))
        ```

        Args:
            card: A `SimulatedCard` to put in the field. Defaults to a new blank 1K card.
            empty: Start with no card in the field instead.
            **kwargs: Passed to `from_serial()` (``deviceaddr``, ``value_ops``).
        """
        from .simulator import SimulatedCard, SimulatedReader

        if card is None and not empty:
            card = SimulatedCard()
        reader = cls.from_serial(SimulatedReader(card), **kwargs)
        reader.key_load_delay = 0.0   # the simulator stores keys instantly
        return reader

    @classmethod
    def auto(
        cls,
        *,
        probe: bool = True,
        include_all: bool = False,
        **kwargs: Any,
    ) -> 'MifareReader':
        """Find a connected reader and open it.

        Looks for serial ports whose USB IDs match the bridge used in PROMAG
        readers (Prolific PL2303), and, with ``probe=True``, checks that each
        one answers a GNetPlus POLLING command before returning it.

        ```python
        with MifareReader.auto() as reader:
            print(reader.port, reader.get_version())
        ```

        Args:
            probe: Confirm each candidate answers before using it. Set to
                False to open the first matching port without sending anything.
            include_all: Also try ports that don't look like a PROMAG reader,
                such as RS-232 adapters with other chips. Probing sends a few
                bytes to each port, so only use this when no other serial
                devices could be disturbed.
            **kwargs: Passed to the constructor (``baudrate``, ``value_ops``,
                ``timeout``, ...).

        Raises:
            ReaderNotFoundError: If no reader was found. Its message lists the
                serial ports that were seen.
        """
        from .discovery import find_ports

        candidates = find_ports(include_all=include_all)
        tried: list[str] = []
        for info in candidates:
            try:
                reader = cls(info.device, **kwargs)
            except ReaderConnectionError as exc:
                tried.append(f'{info.device}: {exc.hint or exc}')
                continue
            if not probe or reader._probe():
                # The port name can change when the reader is plugged in again
                # (ttyUSB0 -> ttyUSB1), so reconnect() looks for it afresh.
                reader._reopen = functools.partial(cls._find_serial, probe, include_all, kwargs)
                return reader
            tried.append(f'{info.device}: no answer to POLLING')
            reader.serial.close()

        seen = find_ports(include_all=True)
        lines = ['No MIFARE reader found.']
        if tried:
            lines.append('Tried: ' + '; '.join(tried))
        if seen:
            # Linux lists many built-in UART slots (/dev/ttyS*) that report no
            # hardware; name only ports with USB IDs or a real description.
            named = [p for p in seen if p.vid is not None or p.description not in ('', 'n/a')]
            hidden = len(seen) - len(named)
            builtin = f'{hidden} built-in port{"s" if hidden != 1 else ""} that report no hardware'
            if named:
                listing = ', '.join(f'{p.device} ({p.description})' for p in named)
                if hidden:
                    listing += f' (and {builtin})'
                lines.append('Serial ports on this computer: ' + listing)
            else:
                lines.append(f'No USB serial ports were found, only {builtin}. '
                             'Check the USB cable and driver.')
            if not include_all:
                lines.append('If your reader uses a different USB-serial chip, '
                             'try MifareReader.auto(include_all=True) or pass the port name.')
        else:
            lines.append('No serial ports were found. Check the USB cable and driver.')
        raise ReaderNotFoundError('\n'.join(lines), ports=[(p.device, p.description) for p in seen])

    @classmethod
    def _find_serial(cls, probe: bool, include_all: bool, kwargs: dict[str, Any]) -> Any:
        found = cls.auto(probe=probe, include_all=include_all, **kwargs)
        return found.serial

    def _probe(self, timeout: float = 0.5) -> bool:
        """Return True if a GNetPlus device answers POLLING within *timeout*."""
        orig = getattr(self.serial, 'timeout', None)
        self.serial.timeout = timeout
        try:
            try:
                self.serial.reset_input_buffer()
            except (AttributeError, OSError):
                pass
            return self.ping()
        except (InvalidMessage, OSError, serial.SerialException):
            return False
        finally:
            self.serial.timeout = orig

    # ------------------------------------------------------------------
    # Resource management
    # ------------------------------------------------------------------

    def close(self) -> None:
        """Reset auto mode then close the underlying serial port.

        Disabling auto mode before closing ensures the reader is left in a
        clean, command-driven state so the next session does not receive
        spurious EVN events or NAK responses from a lingering event mode.
        """
        if hasattr(self, 'serial') and getattr(self.serial, 'is_open', False):
            try:
                self.set_auto_mode(False)
            except Exception:
                pass  # best-effort; don't mask the real reason for close
            self.serial.close()

    def reconnect(self, attempts: int = 1, interval: float = 1.0) -> None:
        """Open the connection to the reader again, e.g. after the USB cable was unplugged.

        A reader made with `auto()` is searched for again, because its port
        name may change; one opened by port name reopens that port. The reader
        must answer POLLING. Authentication is cleared.

        ```python
        try:
            uid = reader.get_uid()
        except (serial.SerialException, OSError):
            reader.reconnect(attempts=10)
        ```

        Args:
            attempts: How many times to try.
            interval: Seconds between attempts.

        Raises:
            ReaderConnectionError: If the reader could not be reached.
        """
        with self._lock:
            last: Optional[BaseException] = None
            for attempt in range(attempts):
                if attempt:
                    time.sleep(interval)
                try:
                    with contextlib.suppress(Exception):
                        self.serial.close()
                    if self._reopen is not None:
                        self.serial = self._reopen()
                    else:
                        self.serial.open()
                    self.port = str(getattr(self.serial, 'port', None) or self.port)
                    self._auth_sector = None
                    if self._probe():
                        return
                    last = None
                except (ReaderConnectionError, ReaderNotFoundError, *_CONNECTION_ERRORS) as exc:
                    last = exc
            reason = str(last).splitlines()[0] if last else 'the reader did not answer'
            raise ReaderConnectionError(self.port, reason, 'Check the USB cable, then try again.') from last

    @contextlib.contextmanager
    def session(self) -> Iterator['MifareReader']:
        """Hold the reader for a sequence of commands that must not be interrupted.

        Every method already holds the reader's lock while it runs, so threads
        sharing one reader never mix up frames. Use a session when several
        calls belong together, such as authenticating a sector and then
        reading it, so another thread can't authenticate a different sector in
        between:

        ```python
        with reader.session():
            reader.authenticate_sector(1, key)
            data = reader.read_block(0)
        ```
        """
        with self._lock:
            yield self

    # ------------------------------------------------------------------
    # Card events
    # ------------------------------------------------------------------

    def _poll_step(self, t: _Tracker, reconnect: bool) -> list[CardEvent]:
        """One poll of a card_events() / cards() loop."""
        now = datetime.now()
        if t.lost:
            try:
                self.reconnect()
            except ReaderConnectionError:
                return []
            t.lost, t.bad_frames = False, 0
            return [CardEvent('reconnected', None, now)]
        try:
            uid = self.get_uid()
        except GNetPlusError:
            t.bad_frames = 0
            t.absent += 1
            if t.uid is not None and t.absent >= t.removal_polls:
                gone, t.uid = t.uid, None
                return [CardEvent('removed', gone, now)]
            return []
        except (InvalidMessage, *_CONNECTION_ERRORS) as exc:
            if isinstance(exc, InvalidMessage):
                t.bad_frames += 1
                if t.bad_frames < 3:      # one garbled or missing answer is not a lost reader
                    return []
            if not reconnect:
                raise
            t.lost = True
            events = []
            if t.uid is not None:
                events.append(CardEvent('removed', t.uid, now))
                t.uid = None
            events.append(CardEvent('disconnected', None, now))
            return events
        t.absent = t.bad_frames = 0
        if uid == t.uid:
            return []
        events = []
        if t.uid is not None:
            events.append(CardEvent('removed', t.uid, now))
        t.uid = uid
        events.append(CardEvent('arrived', uid, now))
        return events

    def card_events(
        self,
        interval: float = 0.25,
        *,
        removal_polls: int = 2,
        reconnect: bool = True,
        reconnect_interval: float = 1.0,
        stop: Optional[threading.Event] = None,
    ) -> Iterator[CardEvent]:
        """Yield a `CardEvent` each time a card arrives or leaves, polling the reader.

        A card resting on the reader is reported once. If the reader stops
        answering (USB cable pulled), a ``'disconnected'`` event is yielded
        and the reader is reopened every *reconnect_interval* seconds until it
        is back (``'reconnected'``).

        ```python
        for event in reader.card_events():
            if event.kind == 'arrived':
                print('Card', event.uid)
        ```

        Args:
            interval: Seconds between polls.
            removal_polls: Polls in a row without the card before it counts as
                removed (default 2, so a flicker in the field is ignored).
            reconnect: Reconnect after the reader is lost. If False, the
                serial error is raised instead.
            reconnect_interval: Seconds between reconnection attempts.
            stop: Optional `threading.Event`; set it to end the loop.
        """
        t = _Tracker(removal_polls)
        while stop is None or not stop.is_set():
            yield from self._poll_step(t, reconnect)
            time.sleep(reconnect_interval if t.lost else interval)

    async def cards(
        self,
        interval: float = 0.25,
        *,
        removal_polls: int = 2,
        reconnect: bool = True,
        reconnect_interval: float = 1.0,
    ) -> AsyncIterator[CardEvent]:
        """Async version of `card_events()`: serial I/O runs in a worker thread.

        ```python
        async for event in reader.cards():
            if event.kind == 'arrived':
                await handle(event.uid)
        ```

        Stop by breaking out of the loop or cancelling the task. Arguments
        are as for `card_events()`.
        """
        t = _Tracker(removal_polls)
        while True:
            for event in await asyncio.to_thread(self._poll_step, t, reconnect):
                yield event
            await asyncio.sleep(reconnect_interval if t.lost else interval)

    def __enter__(self) -> 'MifareReader':
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __repr__(self) -> str:
        state = 'open' if (hasattr(self, 'serial') and getattr(self.serial, 'is_open', False)) else 'closed'
        return f'MifareReader(port={self.port!r}, baudrate={self.baudrate}, addr={self.deviceaddr}, {state})'

    # ------------------------------------------------------------------
    # Low-level send / receive
    # ------------------------------------------------------------------

    def sendmsg(self, function: int, data: bytes = b'') -> None:
        """
        Construct and send a QueryMessage to the RFID reader.

        Args:
            function: @see Message.function
            data: @see Message.data
        """
        frame = bytes(QueryMessage(self.deviceaddr, function, data))
        log_frame('TX', frame)
        self.serial.write(frame)

    def readmsg(self, sink_events: bool = False) -> ResponseMessage:
        """
        Read a message, optionally ignoring EVN (event) messages which are
        device-driven.

        Args:
            sink_events: If True, silently discard EVN messages.

        Returns:
            Constructed ResponseMessage instance.

        Raises:
            GNetPlusError: If a NAK response is received.
        """
        while True:
            try:
                response = ResponseMessage.readfrom(self.serial)
            except InvalidMessage as exc:
                if exc.raw_bytes:
                    log_frame('RX', exc.raw_bytes)
                raise
            log_frame('RX', bytes(response))

            if sink_events and response.function == ResponseMessage.EVN:
                continue

            break

        error = response.to_error()
        if error is not None:
            raise error

        return response

    def _readmsg_ctx(self, context: str, action: Optional[str] = None) -> ResponseMessage:
        """`readmsg()`, adding *context* (e.g. ``'sector 3, key A'``) to NAK errors.

        With *action* (``'read'`` or ``'write'``), a "not authenticated" NAK
        while a sector is authenticated becomes `AccessDeniedError`: that is
        how PGM0487 firmware reports a command the access bits refuse.
        """
        try:
            return self.readmsg()
        except GNetPlusError as exc:
            if not exc.raw:
                raise
            error = error_for_nak(exc.raw, context)
            sector, kt = self._auth_sector, self._auth_key_type
            if action:
                self._auth_sector = None          # after a refused block command the card is idle
            if action and isinstance(error, NotAuthenticatedError) and sector is not None:
                error = AccessDeniedError(
                    f'NAK received — access denied: Key {kt} may not {action} {context} (raw={exc.raw!r})',
                    raw=exc.raw,
                    hint=(f"The access bits of sector {sector} don't let Key {kt} {action} this block. "
                          f'Check them with reader.read_access().describe() or `mifarepy access {sector}`, '
                          'and use the other key if it is allowed. Authenticate again before the next '
                          'command.'))
            raise error from None

    def _resolve_per_sector_param(self, param, sector, default):
        """
        Resolve a parameter that can be either a scalar (applied to all sectors)
        or a dict mapping sector number to a per-sector value.

        Args:
            param: Scalar value or dict[sector -> value].
            sector: Current sector number being processed.
            default: Fallback if param is None or sector not in dict.

        Returns:
            Resolved value for this sector.
        """
        if isinstance(param, dict):
            return param.get(sector, default)
        return param if param is not None else default

    # ------------------------------------------------------------------
    # Card discovery — private helpers
    # ------------------------------------------------------------------

    def _detect_card_uid(self) -> bytes:
        """Send REQUEST + ANTI_COLLISION; return the raw 4-byte UID bytes."""
        self._auth_sector = None          # a new REQUEST ends any authentication
        self.sendmsg(QueryMessage.REQUEST)
        self.readmsg(sink_events=True)
        self.sendmsg(QueryMessage.ANTI_COLLISION)
        return self.readmsg(sink_events=True).data

    def _detect_card_uid_all(self) -> bytes:
        """Send REQUEST_ALL + ANTI_COLLISION; return the raw 4-byte UID bytes.

        Unlike `_detect_card_uid()`, this wakes HALT-state cards too.
        """
        self._auth_sector = None          # a new REQUEST ends any authentication
        self.sendmsg(QueryMessage.REQUEST_ALL)
        self.readmsg(sink_events=True)
        self.sendmsg(QueryMessage.ANTI_COLLISION)
        return self.readmsg(sink_events=True).data

    # ------------------------------------------------------------------
    # Card discovery — public API
    # ------------------------------------------------------------------

    def get_sn(self, endian: str = 'little', as_string: bool = True) -> Union[str, int]:
        """
        Get the serial number of the card currently in the RF field.

        Warning: Deprecated
            Use `get_uid()` (returns ``'0xAABBCCDD'`` string) or
            `get_uid_int()` (returns unsigned integer) instead.

        Args:
            endian: ``'big'`` or ``'little'``.  Selects byte order for the
                4-byte UID from the ANTI_COLLISION response.
            as_string: If ``True`` returns ``'0xAABBCCDD'`` hex string;
                otherwise an unsigned integer.

        Returns:
            Card UID as hex string or integer.
        """
        warnings.warn(
            'get_sn() is deprecated and will be removed in a future version. '
            'Use get_uid() or get_uid_int() instead.',
            DeprecationWarning,
            stacklevel=2,
        )
        uid_bytes = self._detect_card_uid()
        uid = struct.unpack('>L' if endian == 'big' else '<L', uid_bytes)[0]
        return f'0x{uid:08X}' if as_string else uid

    def get_uid(self) -> str:
        """
        Return the 4-byte UID of the card currently in the RF field as a
        zero-padded upper-case hex string (e.g. ``'0xEDCEF8C3'``).

        Internally runs REQUEST → ANTI_COLLISION.  Does *not* call SELECT;
        use `scan_tag()` or `select_card()` when you need the card
        to be in an active/authenticated state.

        Returns:
            UID string like ``'0xAABBCCDD'``.

        Raises:
            GNetPlusError: If no card is present or the reader returns NAK.
        """
        uid_bytes = self._detect_card_uid()
        uid = struct.unpack('<L', uid_bytes)[0]
        return f'0x{uid:08X}'

    def get_uid_int(self) -> int:
        """
        Return the 4-byte UID of the card currently in the RF field as an
        unsigned 32-bit integer (little-endian byte order).

        Returns:
            Unsigned 32-bit UID integer.

        Raises:
            GNetPlusError: If no card is present or the reader returns NAK.
        """
        uid_bytes = self._detect_card_uid()
        return struct.unpack('<L', uid_bytes)[0]

    def request_all(self, endian: str = 'little', as_string: bool = True) -> Union[str, int]:
        """
        Enumerate *all* cards in field (REQUEST_ALL + ANTI_COLLISION), including
        cards in HALT state.  Useful for multi-card scanning.

        Args:
            endian: ``'big'`` or ``'little'`` byte order for the 4-byte UID.
            as_string: If ``True`` returns hex string; otherwise integer.

        Returns:
            Card UID as hex string or integer.
        """
        uid_bytes = self._detect_card_uid_all()
        uid = struct.unpack('>L' if endian == 'big' else '<L', uid_bytes)[0]
        return f'0x{uid:08X}' if as_string else uid

    @overload
    def get_second_sn(self, as_string: Literal[True]) -> str: ...
    @overload
    def get_second_sn(self, as_string: Literal[False]) -> bytes: ...
    @overload
    def get_second_sn(self, as_string: bool = ...) -> Union[str, bytes]: ...
    def get_second_sn(self, as_string: bool = True) -> Union[str, bytes]:
        """
        Retrieve the secondary serial number (7-byte UID for MIFARE UltraLight /
        DESFire and other ISO 14443-3 compliant cards).

        Args:
            as_string: If ``True`` returns hex string; otherwise raw bytes.

        Returns:
            Secondary serial number as hex string or bytes.
        """
        self.sendmsg(QueryMessage.GET_SECOND_SN)
        response = self.readmsg()
        return response.data.hex() if as_string else response.data

    def select_card(self) -> bytes:
        """
        Run REQUEST → ANTI_COLLISION → SELECT_CARD to bring a card into
        the active state ready for authentication and block operations.

        Called automatically by `authenticate_sector()` before every
        key-load / authenticate sequence, so you normally do not need to
        call this directly.  It is still public for advanced multi-card
        workflows (see example 08).

        Returns:
            ACK payload bytes from the SELECT_CARD response.

        Raises:
            GNetPlusError: If any step returns a NAK.
        """
        uid_bytes = self._detect_card_uid()
        self.sendmsg(QueryMessage.SELECT_CARD, uid_bytes)
        return self.readmsg().data

    def card_type(self) -> Literal['1K', '4K', 'Ultralight', 'unknown']:
        """Tell what kind of card is on the reader.

        Uses the card's answer to REQUEST (ATQA) and SELECT (SAK): ATQA
        ``44 00`` is a MIFARE Ultralight, SAK ``0x08`` a Classic 1K and SAK
        ``0x18`` a Classic 4K. Clears the current authentication.

        Returns:
            ``'1K'``, ``'4K'``, ``'Ultralight'`` or ``'unknown'``.

        Raises:
            NoCardError: If there is no card.
        """
        self._auth_sector = None
        self.sendmsg(QueryMessage.REQUEST)
        atqa = self.readmsg(sink_events=True).data
        if atqa[:1] == b'\x44':
            return 'Ultralight'
        sak = self.select_card()[:1]
        if sak in (b'\x08', b'\x88', b'\x09'):
            return '1K'
        if sak in (b'\x18', b'\x98', b'\x38'):
            return '4K'
        if atqa[:1] == b'\x02':
            return '4K'
        if atqa[:1] == b'\x04' and not sak:
            return '1K'
        return 'unknown'

    def ping(self) -> bool:
        """
        Send a POLLING heartbeat to the reader and return ``True`` if it
        responds with ACK.

        Use this to verify the serial connection is alive without interacting
        with any card.  The reader responds even when no card is present.

        Returns:
            ``True`` if the reader acknowledged the POLLING command.

        Raises:
            GNetPlusError: If the reader explicitly NAKs (unusual).
        """
        try:
            self.sendmsg(QueryMessage.POLLING)
            self.readmsg(sink_events=True)
            return True
        except GNetPlusError:
            return False

    def is_card_present(self) -> bool:
        """
        Non-blocking check: send a single REQUEST and return whether any
        card responded.

        Does **not** select or authenticate the card — use `scan_tag()`
        or `select_card()` for that.

        Returns:
            ``True`` if a card is in the RF field, ``False`` otherwise.
        """
        try:
            self.sendmsg(QueryMessage.REQUEST)
            self.readmsg(sink_events=True)
            return True
        except GNetPlusError:
            return False

    def scan_tag(self) -> CardInfo:
        """
        One-shot card detection: REQUEST → ANTI_COLLISION → SELECT_CARD.

        Returns a `CardInfo` dataclass with the
        UID available in multiple representations.  The card is left in
        the *active* state so you can immediately call
        `authenticate_sector()` / `read_block()` etc.

        Usage example:

        ```python
        card = reader.scan_tag()
        print(card)            # '0xEDCEF8C3'
        print(card.uid_int)    # 3989956803
        ```

        Returns:
            `CardInfo` with ``uid``, ``uid_int``, and ``uid_bytes``.

        Raises:
            GNetPlusError: If no card is present or any step fails.
        """
        uid_bytes = self._detect_card_uid()
        self.sendmsg(QueryMessage.SELECT_CARD, uid_bytes)
        self.readmsg()
        uid_int = struct.unpack('<L', uid_bytes)[0]
        return CardInfo(
            uid=f'0x{uid_int:08X}',
            uid_int=uid_int,
            uid_bytes=uid_bytes,
        )

    def wait_for_card(self, timeout: float = 10.0) -> str:
        """
        Check if a card is already present; if not, wait for a card-insert event.

        Args:
            timeout: Maximum time to wait in seconds (default: 10).

        Returns:
            Card serial number string.

        Raises:
            TimeoutError: If no card is detected within the timeout.
        """
        try:
            card_sn = self.get_uid()
            if card_sn:
                logger.info('Card already present: %s', card_sn)
                return card_sn
        except GNetPlusError:
            pass  # No card yet; wait for EVN

        # Enable events only after the presence check: on PGM0487 V1.4R0 a
        # REQUEST that finds no card stops EVN events until auto mode is set
        # again. A card that arrived in between is reported as soon as auto
        # mode is enabled.
        self.set_auto_mode()

        # Bound every read by the time left, otherwise a blocking serial port
        # (timeout=None, the default) waits for an event forever.
        deadline = time.monotonic() + timeout
        orig_timeout = getattr(self.serial, 'timeout', None)
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.serial.timeout = remaining
                try:
                    response = self.readmsg()
                except InvalidMessage:
                    continue  # read timed out (or a partial frame); re-check the deadline
                if (response.function == ResponseMessage.EVN
                        and ResponseMessage.EVN_CARD_IN in response.data):
                    logger.info('Card insertion event received')
                    self.serial.timeout = orig_timeout
                    return self.get_uid()
        finally:
            self.serial.timeout = orig_timeout

        raise TimeoutError('No card detected within the time limit')

    async def wait_for_card_async(self, timeout: float = 10.0) -> str:
        """
        Async variant of ``wait_for_card``. Does not block the event loop —
        serial I/O runs in a thread-pool executor.

        Suitable for use inside ``asyncio``-based applications (FastAPI,
        Django async views, automation scripts using ``asyncio.run``).

        Usage example:

        ```python
        import asyncio
        from mifarepy import MifareReader

        async def main():
            with MifareReader('/dev/ttyUSB0') as reader:
                uid = await reader.wait_for_card_async(timeout=15)
                print('Card:', uid)

        asyncio.run(main())
        ```

        Args:
            timeout: Maximum seconds to wait (default: 10).

        Returns:
            Card UID as hex string.

        Raises:
            TimeoutError: If no card is detected within the timeout.
        """
        loop = asyncio.get_event_loop()
        return await asyncio.wait_for(
            loop.run_in_executor(None, lambda: self.wait_for_card(timeout)),
            timeout=timeout + 1,  # give the inner timeout a chance to fire first
        )

    # ------------------------------------------------------------------
    # Reader control
    # ------------------------------------------------------------------

    def get_version(self) -> str:
        """
        Get product version string.

        Returns:
            Firmware/hardware version string from the connected reader.
        """
        self.sendmsg(QueryMessage.GET_VERSION)
        response = self.readmsg().data
        # PGM0487 firmware pads the string with a trailing NUL.
        return response.decode('latin1', errors='ignore').strip('\x00 \t\r\n')

    def set_auto_mode(self, enabled: bool = True) -> bytes:
        """
        Toggle auto mode — whether the device emits EVN events when a card enters field.

        Args:
            enabled: True to enable, False to disable.

        Returns:
            Confirmed mode byte from the device.

        Raises:
            GNetPlusError: If the device reports failure to set the mode.
        """
        mode = b'\x01' if enabled else b'\x00'
        self.sendmsg(QueryMessage.AUTO_MODE, mode)
        response = self.readmsg(sink_events=True)

        if response.data != mode:
            raise GNetPlusError('Failed to set auto mode')
        return response.data

    def halt(self) -> None:
        """
        Send HALT to deselect the current card and put it into HALT state.

        The card will not respond to subsequent REQUEST commands (only REQUEST_ALL).
        Call this after finishing operations on a card in multi-card scenarios.

        Raises:
            GNetPlusError: If the reader returns a NAK.
        """
        self._auth_sector = None
        self.sendmsg(QueryMessage.HALT)
        self.readmsg()

    def rf_power(self, on: bool) -> None:
        """
        Switch the RF field power on or off.

        Turning the RF field off and back on can reset cards that are in an
        inconsistent state without physically removing them.

        Args:
            on: True to power on the RF field, False to power it off.

        Raises:
            GNetPlusError: If the reader returns a NAK.
        """
        self._auth_sector = None
        self.sendmsg(QueryMessage.RF_POWER_ONOFF, b'\x01' if on else b'\x00')
        self.readmsg()

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    def authenticate_sector(
        self,
        sector: int,
        key: bytes,
        key_type: str = 'A',
        timeout: float = 1.0,
        flush: bool = True,
    ) -> None:
        """
        Load a key into the reader and authenticate the specified MIFARE Classic sector.

        Args:
            sector: Sector number to authenticate (0-15 for 1K; 0-39 for 4K).
            key: 6-byte authentication key.
            key_type: 'A' for Key A (0x60) or 'B' for Key B (0x61).
            timeout: Timeout in seconds for reader responses.
            flush: Whether to flush the input buffer before reading responses.

        Raises:
            ValueError: If key_type is invalid or key length is not 6 bytes.
            GNetPlusError: If the reader returns NAK during key load or authentication.
        """
        if key_type not in ('A', 'B'):
            raise ValueError("key_type must be 'A' or 'B'")
        if len(key) != 6:
            raise ValueError('key must be exactly 6 bytes long')

        # Re-select the card so this call is safe after any write operation.
        # MIFARE cards fall back to IDLE after writes; without SELECT they will
        # refuse the subsequent AUTHENTICATE with NAK 0x04 (authenticate error).
        self.select_card()

        auth_code = 0x60 if key_type == 'A' else 0x61

        # --- SAVE_KEY: load the key into the reader ---
        # Data format: [KeyTypeCode, SectorNumber] + KeyBytes
        payload = bytes([auth_code, sector]) + key
        self.sendmsg(QueryMessage.SAVE_KEY, payload)
        if flush:
            try:
                self.serial.reset_input_buffer()
            except AttributeError:
                pass
        # Brief pause to allow reader to complete internal key load
        if self.key_load_delay:
            time.sleep(self.key_load_delay)

        orig_timeout = getattr(self.serial, 'timeout', None)
        self.serial.timeout = timeout
        try:
            self.readmsg()
        finally:
            self.serial.timeout = orig_timeout

        # --- AUTHENTICATE: authenticate the sector ---
        # Data format: [KeyTypeCode, SectorNumber]
        payload = bytes([auth_code, sector])
        self.sendmsg(QueryMessage.AUTHENTICATE, payload)
        orig_timeout = getattr(self.serial, 'timeout', None)
        self.serial.timeout = timeout
        try:
            self._readmsg_ctx(f'sector {sector}, key {key_type}')
        finally:
            self.serial.timeout = orig_timeout
        self._remember_auth(sector, key_type, key)

    def authenticate_sector_cached(
        self,
        sector: int,
        key_type: Literal['A', 'B'] = 'A',
        timeout: float = 1.0,
    ) -> None:
        """Authenticate a sector using the key the reader already stores for it.

        The reader keeps one key per sector and key type. `authenticate_sector()`
        saves the key for that sector (SAVE_KEY, opcode 0x2B); this method skips
        that step and sends AUTHENTICATE (opcode 0x23), which uses the stored
        key. It saves about 50 ms per call.

        ```python
        reader.authenticate_sector(2, key)           # stores key for sector 2, key A
        ...
        reader.authenticate_sector_cached(2)         # re-authenticates sector 2 later
        ```

        Note:
            The key is stored per sector. Authenticating sector 1 does not
            store a key for sector 2, so `authenticate_sector_cached(2)` uses
            whatever key was saved for sector 2 before, if any. Call
            `authenticate_sector()` once for each sector first.

        Args:
            sector: Sector to authenticate (0-15 for 1K; 0-39 for 4K).
            key_type: ``'A'`` for Key A (0x60) or ``'B'`` for Key B (0x61).
            timeout: Timeout in seconds for the reader response.

        Raises:
            ValueError: If ``key_type`` is invalid.
            AuthenticationError: If the stored key does not match the card.
            GNetPlusError: If the reader returns another NAK.
        """
        if key_type not in ('A', 'B'):
            raise ValueError("key_type must be 'A' or 'B'")

        self.select_card()

        auth_code = 0x60 if key_type == 'A' else 0x61
        payload = bytes([auth_code, sector])
        # Not AUTHENTICATE_KEY (0x2E): on PGM0487 firmware that command needs
        # the key in its payload and fails without it.
        self.sendmsg(QueryMessage.AUTHENTICATE, payload)

        orig_timeout = getattr(self.serial, 'timeout', None)
        self.serial.timeout = timeout
        try:
            self._readmsg_ctx(f'sector {sector}, stored key {key_type}')
        finally:
            self.serial.timeout = orig_timeout
        self._remember_auth(sector, key_type)

    def _remember_auth(self, sector: int, key_type: str, key: Optional[bytes] = None) -> None:
        self._auth_key = key              # None when the reader's stored key was used
        self._auth_sector = sector
        self._auth_key_type = 'B' if key_type == 'B' else 'A'

    def _block_context(self, block: int) -> str:
        if self._auth_sector is None:
            return f'block {block}, no sector authenticated'
        return f'block {block} of sector {self._auth_sector}'

    def _sector_or_current(self, sector: Optional[int]) -> Optional[int]:
        """Return *sector* if given, else the most recently authenticated sector."""
        return sector if sector is not None else self._auth_sector

    def _data_blocks(self, sector: Optional[int]) -> range:
        """Relative data-block numbers for *sector* (3 blocks when unknown)."""
        target = self._sector_or_current(sector)
        return layout.data_blocks(target) if target is not None else range(3)

    @overload
    def read_block(self, block: int, raw: Literal[True]) -> bytes: ...
    @overload
    def read_block(self, block: int, raw: Literal[False] = ...) -> str: ...
    @overload
    def read_block(self, block: int, raw: bool = ...) -> Union[bytes, str]: ...
    def read_block(self, block: int, raw: bool = False) -> Union[bytes, str]:
        """
        Read a single 16-byte block from the currently authenticated sector.

        Args:
            block: Block index relative to the authenticated sector (0-3).
            raw: If True returns bytes; if False returns hex string.

        Returns:
            Block data as bytes (raw=True) or hex string (raw=False).

        Raises:
            GNetPlusError: If the read fails.
        """
        self.sendmsg(QueryMessage.READ_BLOCK, bytes([block]))
        response = self._readmsg_ctx(self._block_context(block), 'read')
        return response.data if raw else response.data.hex()

    def write_block(self, block: int, data: "Union[str, bytes]") -> str:
        """
        Write a 16-byte block to the currently authenticated sector.

        Args:
            block: Block index relative to the authenticated sector (0-3).
            data: Data to write -- exactly 16 bytes or a 32-character hex string.

        Returns:
            Reader's echoed data in hex format.

        Raises:
            ValueError: If data is not exactly 16 bytes.
            GNetPlusError: If the write fails.
        """
        if isinstance(data, str):
            data = bytes.fromhex(data)
        if len(data) != 16:
            raise ValueError('Data must be exactly 16 bytes long')
        if self._auth_sector is not None and layout.is_trailer(self._auth_sector, block):
            try:
                check_trailer(data)
            except ValueError as exc:
                raise type(exc)(f'{exc} Refusing to write the trailer of sector {self._auth_sector}; '
                                'use write_trailer() to change keys and access bits.') from None
        self.sendmsg(QueryMessage.WRITE_BLOCK, bytes([block]) + data)
        return self._readmsg_ctx(self._block_context(block), 'write').data.hex()

    # ------------------------------------------------------------------
    # Sector trailers: keys and access bits
    # ------------------------------------------------------------------

    def read_access(self, sector: Optional[int] = None) -> AccessBits:
        """Read and decode the access bits of the authenticated sector.

        ```python
        reader.authenticate_sector(1, key)
        print(reader.read_access().describe())
        ```

        Args:
            sector: The sector, which must be the one authenticated last
                (default: that one).

        Raises:
            ValueError: If no sector (or a different one) is authenticated.
            UnsafeTrailerError: If the trailer holds invalid access bits.
            GNetPlusError: If the read fails.
        """
        target = self._require_auth(sector)
        return AccessBits.from_bytes(self.read_block(layout.trailer_block(target), raw=True))

    def write_trailer(
        self,
        key_a: Union[bytes, str],
        key_b: Union[bytes, str],
        access: Union[AccessBits, bytes, None] = None,
        *,
        sector: Optional[int] = None,
        allow_permanent: bool = False,
        verify: bool = True,
    ) -> None:
        """Change the keys and access bits of the authenticated sector.

        The new trailer is checked first: invalid access bits are always
        refused, and access bits that can never be changed again are refused
        unless *allow_permanent* is True. With *verify*, the sector is then
        authenticated again with the new key and the access bits are read back.

        ```python
        from mifarepy.access import AccessBits

        reader.authenticate_sector(1, bytes.fromhex('FFFFFFFFFFFF'))
        reader.write_trailer(new_a, new_b, AccessBits.build(data='write-b', trailer='key-b'))
        ```

        Note:
            Keep the new keys somewhere safe before calling this. A sector
            whose keys are lost cannot be opened again.

        Args:
            key_a: New Key A (6 bytes or 12 hex digits).
            key_b: New Key B.
            access: New access bits (`AccessBits` or 4 bytes). Default: keep
                the current ones (read from the card).
            sector: The sector, which must be the one authenticated last
                (default: that one).
            allow_permanent: Allow access bits that can never be changed.
            verify: Re-authenticate with the new key and check the access bits.

        Raises:
            UnsafeTrailerError: If the trailer would lock the sector.
            ValueError: If no sector (or a different one) is authenticated, or
                a key is malformed.
            AccessDeniedError: If the key in use may not change this trailer.
            CardWriteError: If verification fails.
            GNetPlusError: For other reader errors.
        """
        target = self._require_auth(sector)
        new_a, new_b = parse_key(key_a), parse_key(key_b)
        used_type = self._auth_key_type
        if access is None:
            access = self.read_access(target)
        bits = access if isinstance(access, AccessBits) else AccessBits.from_bytes(bytes(access))
        trailer = new_a + bits.to_bytes() + new_b
        check_trailer(trailer, allow_permanent=allow_permanent)
        self.write_block(layout.trailer_block(target), trailer)
        if not verify:
            return
        # After the change, use the same key type if it still gives access.
        verify_type = 'A' if (used_type == 'B' and bits.key_b_readable) else used_type
        self.authenticate_sector(target, new_a if verify_type == 'A' else new_b, verify_type)
        if bits.allows('read_access', verify_type):
            written = AccessBits.from_bytes(self.read_block(layout.trailer_block(target), raw=True))
            if written.to_bytes()[:3] != bits.to_bytes()[:3]:
                raise CardWriteError(f'Trailer check failed (sector {target}): access bits read back '
                                     f'as {written}, expected {bits}', b'\x0f')

    def _require_auth(self, sector: Optional[int]) -> int:
        if self._auth_sector is None:
            raise ValueError('authenticate a sector first')
        if sector is not None and sector != self._auth_sector:
            raise ValueError(f'sector {sector} is not authenticated (the last authenticated sector is '
                             f'{self._auth_sector})')
        return self._auth_sector

    # ------------------------------------------------------------------
    # Keys
    # ------------------------------------------------------------------

    def open_sector(
        self,
        sector: int,
        keys: "Union[KeyRing, list[bytes], tuple[bytes, ...], bytes, None]" = None,
        key_type: Optional[str] = None,
    ) -> tuple[str, bytes]:
        """Authenticate *sector* with the first key that works.

        ```python
        ring = KeyRing.load('keys.dic')
        key_type, key = reader.open_sector(4, ring)
        ```

        Args:
            sector: Sector to open.
            keys: A `KeyRing`, a list of keys, or one key (default: ``FFFFFFFFFFFF``).
            key_type: Only try ``'A'`` or ``'B'`` (default: Key A, then Key B).

        Returns:
            ``(key_type, key)`` that opened the sector.

        Raises:
            AuthenticationError: If no key opened it (the error of the last attempt).
            NoCardError: If there is no card.
        """
        ring = _as_keyring(keys)
        last: Optional[GNetPlusError] = None
        for kt, key in ring.candidates(sector, key_type):
            try:
                self.authenticate_sector(sector, key, kt)
                return kt, key
            except GNetPlusError as exc:
                if exc.nak_code in (0x03, 0x1F) and not self.is_card_present():
                    raise
                last = exc
        if last is None:
            raise ValueError('no keys to try')
        raise last

    def try_keys(
        self,
        sector: int,
        keys: "Union[KeyRing, list[bytes], tuple[bytes, ...], bytes, None]",
        action: Callable[[], _T],
    ) -> _T:
        """Run *action* with *sector* authenticated, switching keys if the access bits refuse it.

        Uses the current authentication if it is for *sector* and was made
        with one of *keys*. If the card
        answers `AccessDeniedError`, each key in *keys* is tried in turn (Key A
        and Key B), so a write that only Key B may do still works when Key A
        opened the sector first.

        ```python
        ring = KeyRing(sectors={2: {'A': key_a, 'B': key_b}})
        reader.try_keys(2, ring, lambda: reader.write_block(0, data))   # uses Key B if it must
        ```

        Args:
            sector: The sector *action* works on.
            keys: A `KeyRing`, a list of keys, or one key (default ``FFFFFFFFFFFF``).
            action: A function that reads or writes blocks of *sector*.

        Returns:
            What *action* returned.

        Raises:
            AccessDeniedError: If no key may do it.
            AuthenticationError: If no key opens the sector.
        """
        refused: Optional[GNetPlusError] = None
        candidates = _as_keyring(keys).candidates(sector)
        if self._auth_sector == sector and (self._auth_key_type, self._auth_key) in candidates:
            try:
                return action()
            except AccessDeniedError as exc:
                refused = exc
        failed: Optional[GNetPlusError] = None
        for kt, key in candidates:
            try:
                self.authenticate_sector(sector, key, kt)
            except GNetPlusError as exc:
                failed = exc
                continue
            try:
                return action()
            except AccessDeniedError as exc:
                refused = refused or exc
        if refused is not None:
            raise refused
        if failed is not None:
            raise failed
        raise ValueError('no keys to try')

    def store_keys(self, keys: KeyRing, sectors: "Optional[Union[int, list[int]]]" = None) -> None:
        """Save known keys in the reader, for `authenticate_sector_cached()`.

        For each sector, the sector's known Key A and Key B from *keys* are
        saved (SAVE_KEY); sectors without known keys get the ring's first
        general key, if any.

        Args:
            keys: The keys to store.
            sectors: Sectors to store keys for: a list, a count (16 for 1K,
                40 for 4K), or None for 16.
        """
        if sectors is None:
            sectors = 16
        targets = list(range(sectors)) if isinstance(sectors, int) else list(sectors)
        fallback = keys.keys[0] if keys.keys else None
        for sector in targets:
            for kt, code in (('A', 0x60), ('B', 0x61)):
                key = keys.get(sector, kt) or fallback
                if key is None:
                    continue
                self.sendmsg(QueryMessage.SAVE_KEY, bytes([code, sector]) + key)
                if self.key_load_delay:
                    time.sleep(self.key_load_delay)
                self.readmsg()

    # ------------------------------------------------------------------
    # Value block operations
    # ------------------------------------------------------------------

    def read_value(self, block: int) -> int:
        """
        Read a signed 32-bit value from a MIFARE value block.

        Args:
            block: Block index relative to the authenticated sector (0-2).

        Returns:
            Signed 32-bit integer stored in the value block.

        Raises:
            GNetPlusError: If the read fails.
        """
        self.sendmsg(QueryMessage.READ_VALUE, bytes([block]))
        response = self._readmsg_ctx(self._block_context(block), 'read')
        return struct.unpack('<i', response.data[:4])[0]

    def write_value(self, block: int, value: int) -> None:
        """
        Write a signed 32-bit value to a MIFARE value block.

        Delegates to CREATE_VALUE_BLOCK (0x28) which both creates and
        updates value blocks and is universally supported across all
        GNetPlus firmware versions.

        Args:
            block: Block index relative to the authenticated sector (0-2).
            value: Signed 32-bit integer to store.

        Raises:
            ValueError: If value is outside signed 32-bit range.
            GNetPlusError: If the write fails.
        """
        if not (-2**31 <= value <= 2**31 - 1):
            raise ValueError('value must be a signed 32-bit integer')
        self.create_value_block(block, value)

    def create_value_block(self, block: int, initial_value: int = 0) -> None:
        """
        Initialize a block as a MIFARE value block with the GNetPlus redundant
        format (value stored three times: twice normal, once inverted).

        Must authenticate the sector before calling.

        Args:
            block: Block index relative to the authenticated sector (0-2).
            initial_value: Signed 32-bit starting value (default: 0).

        Raises:
            ValueError: If initial_value is outside signed 32-bit range.
            GNetPlusError: If the operation fails.
        """
        if not (-2**31 <= initial_value <= 2**31 - 1):
            raise ValueError('initial_value must be a signed 32-bit integer')
        payload = bytes([block]) + struct.pack('<i', initial_value)
        self.sendmsg(QueryMessage.CREATE_VALUE_BLOCK, payload)
        self._readmsg_ctx(self._block_context(block), 'write')

    # ------------------------------------------------------------------
    # Value-block arithmetic: native commands with verification + fallback
    # ------------------------------------------------------------------

    def _use_native_values(self) -> bool:
        if self.value_ops == 'software':
            return False
        if self.value_ops == 'native':
            return True
        return self._native_values_ok is not False

    def _recover_after_nak(self) -> None:
        """Re-authenticate after a failed native command (the card drops to IDLE)."""
        if self._auth_sector is None:
            raise RuntimeError(
                'Cannot fall back to read-modify-write: no sector has been authenticated '
                'on this reader yet. Call authenticate_sector() first.'
            )
        self.authenticate_sector_cached(self._auth_sector, self._auth_key_type)

    def _run_native(self, commands: "list[tuple[int, bytes]]") -> Optional[GNetPlusError]:
        """Send native value commands. Returns the NAK raised, or None on success."""
        try:
            for function, payload in commands:
                self.sendmsg(function, payload)
                self.readmsg()
        except GNetPlusError as err:
            return err
        return None

    def _value_operation(
        self,
        block: int,
        expected: int,
        commands: "list[tuple[int, bytes]]",
        verify_block: Optional[int] = None,
    ) -> None:
        """Apply *commands* natively, verify *verify_block* holds *expected*, else fall back.

        The fallback writes *expected* with CREATE_VALUE_BLOCK, which is how
        mifarepy performed value arithmetic before native support existed.
        """
        target = block if verify_block is None else verify_block
        if not self._use_native_values():
            self.write_value(target, expected)
            return

        err = self._run_native(commands)
        if err is not None:
            if self.value_ops == 'native':
                raise err
            if err.nak_code in _UNSUPPORTED_COMMAND_NAKS:
                self._native_values_ok = False
                logger.info('Reader does not support native value commands; using read-modify-write')
            else:
                logger.debug('Native value command failed (%s); retrying as read-modify-write', err)
            self._recover_after_nak()
            self.write_value(target, expected)
            return

        actual = self.read_value(target)
        if actual == expected:
            self._native_values_ok = True
            return

        message = (
            f'Native value command left block {target} at {actual}, expected {expected}'
        )
        if self.value_ops == 'native':
            raise GNetPlusError(message)
        logger.warning('%s; correcting it and switching to read-modify-write', message)
        self._native_values_ok = False
        self.write_value(target, expected)

    @staticmethod
    def _check_delta(delta: int) -> None:
        if delta <= 0 or delta > 2**31 - 1:
            raise ValueError('delta must be a positive 32-bit integer')

    def _set_value(self, block: int, op: int, delta: int, expected: int) -> None:
        """Increment/decrement *block* by *delta*, leaving it at *expected*."""
        # SET_VALUE is only sent when value_ops='native'. PGM0487 V1.4R0
        # firmware masks bit 7 of every delta byte and drops carries, so a
        # wrong value would sit on the card until read-back corrected it.
        if self.value_ops != 'native':
            self.write_value(block, expected)
            return
        payload = bytes([block, op]) + struct.pack('<i', delta)
        self._value_operation(block, expected, [(QueryMessage.SET_VALUE, payload)])

    def increment_value(self, block: int, delta: int) -> None:
        """
        Add *delta* to a MIFARE value block.

        Reads the current value and writes the new one (read-modify-write).
        With ``value_ops='native'`` the reader's SET_VALUE command
        (increment + transfer) is sent instead and the result is read back
        to confirm it; a NAK or a wrong result raises `GNetPlusError`.

        Args:
            block: Block index relative to the authenticated sector.
            delta: Positive integer amount to add.

        Raises:
            ValueError: If delta ≤ 0 or if the result overflows int32.
            GNetPlusError: If the reader returns a NAK.
        """
        self._check_delta(delta)
        current = self.read_value(block)
        new_val = current + delta
        if new_val > 2**31 - 1:
            raise ValueError(
                f'Increment overflows signed 32-bit range: {current} + {delta} = {new_val}'
            )
        self._set_value(block, VALUE_INCREMENT, delta, new_val)

    def decrement_value(self, block: int, delta: int) -> None:
        """
        Subtract *delta* from a MIFARE value block.

        Reads the current value and writes the new one (read-modify-write),
        so the block's access conditions must allow writing. With
        ``value_ops='native'`` the reader's SET_VALUE command (decrement +
        transfer) is sent instead, which also works on decrement-only blocks
        (for example prepaid balances) if your reader's firmware computes it
        correctly; see `increment_value()`.

        Args:
            block: Block index relative to the authenticated sector.
            delta: Positive integer amount to subtract.

        Raises:
            ValueError: If delta ≤ 0 or if the result underflows int32.
            GNetPlusError: If the reader returns a NAK.
        """
        self._check_delta(delta)
        current = self.read_value(block)
        new_val = current - delta
        if new_val < -2**31:
            raise ValueError(
                f'Decrement underflows signed 32-bit range: {current} - {delta} = {new_val}'
            )
        self._set_value(block, VALUE_DECREMENT, delta, new_val)

    def transfer(self, source_block: int, dest_block: int) -> None:
        """
        Copy the value in *source_block* to *dest_block*.

        Uses the card's RESTORE (load source into the transfer buffer) and
        TRANSFER (write buffer to destination) commands, then verifies the
        destination. Both blocks must be value blocks in the authenticated
        sector.

        Args:
            source_block: Value block to copy from.
            dest_block: Value block to copy to.

        Raises:
            GNetPlusError: If either block cannot be read or written.
        """
        value = self.read_value(source_block)
        self._value_operation(
            source_block,
            value,
            [
                (QueryMessage.RESTORE, bytes([source_block])),
                (QueryMessage.TRANSFER, bytes([dest_block])),
            ],
            verify_block=dest_block,
        )

    def restore(self, block: int) -> None:
        """
        Re-commit a value block: RESTORE it into the transfer buffer and
        TRANSFER it back, rewriting the block in valid value format.

        Useful to repair a value block after an interrupted operation, as long
        as its value can still be read.

        Args:
            block: Value block relative to the authenticated sector.

        Raises:
            GNetPlusError: If the reader returns a NAK.
        """
        value = self.read_value(block)
        self._value_operation(
            block,
            value,
            [
                (QueryMessage.RESTORE, bytes([block])),
                (QueryMessage.TRANSFER, bytes([block])),
            ],
        )

    # ------------------------------------------------------------------
    # Sector-level read / write
    # ------------------------------------------------------------------

    def read_sector(
        self,
        sector: "Optional[int]" = None,
        raw: bool = False,
        combine: bool = False,
    ) -> "Union[dict[int, Union[str, bytes]], Union[str, bytes]]":
        """
        Read every data block of the authenticated sector (the trailer is skipped).

        That is blocks 0-2 for sectors 0-31, and blocks 0-14 for the large
        sectors 32-39 of a MIFARE Classic 4K card.

        Authenticate the sector with ``authenticate_sector`` before calling this.

        Args:
            sector: Sector whose layout to use. Defaults to the sector most
                recently authenticated on this reader (or a 4-block sector if
                none has been). It does not authenticate for you.
            raw: If True returns bytes; otherwise hex strings.
            combine: If True concatenates all data blocks into a single value.

        Returns:
            Dict mapping relative block index to data, or the combined value.

        Raises:
            GNetPlusError: If any block read fails.
        """
        results: dict[int, Union[str, bytes]] = {}

        for block in self._data_blocks(sector):
            results[block] = self.read_block(block, raw=raw)

        if combine:
            return b''.join(results.values()) if raw else ''.join(results.values())  # type: ignore[arg-type]

        return results

    def write_sector(
        self,
        data: "Union[str, bytes, dict[int, Union[str, bytes]]]",
        sector: "Optional[int]" = None,
    ) -> None:
        """
        Write data blocks of the authenticated sector. The trailer is never written.

        Supported data shapes (*n* = number of data blocks: 3, or 15 for 4K sectors 32-39):
          - **16 bytes** / **32-char hex** -- the same blob written to every data block.
          - **16 × k bytes** (k ≤ *n*) -- split into 16-byte chunks for blocks 0 … k-1.
          - **dict** mapping data-block indices to 16-byte blobs or hex strings.

        Args:
            data: The data to write, in one of the shapes above.
            sector: Sector whose layout to use. Defaults to the most recently
                authenticated sector.

        Raises:
            ValueError: If data is an invalid size or a dict key is not a data block.
            GNetPlusError: If any write fails.
        """
        blocks = self._data_blocks(sector)

        if isinstance(data, str):
            data = bytes.fromhex(data)

        if isinstance(data, dict):
            for block in data:
                if block not in blocks:
                    raise ValueError(
                        f'Block key {block!r} invalid; must be {blocks.start}-{blocks.stop - 1} '
                        f'(block {blocks.stop} is the sector trailer)'
                    )
            for block, blob in data.items():
                if isinstance(blob, str):
                    blob = bytes.fromhex(blob)
                self.write_block(block, blob)
            return

        if isinstance(data, (bytes, bytearray)) and len(data) == 16:
            for block in blocks:
                self.write_block(block, data)
            return

        if (isinstance(data, (bytes, bytearray)) and data
                and len(data) % 16 == 0 and len(data) // 16 <= len(blocks)):
            for i in range(len(data) // 16):
                self.write_block(blocks[i], data[i * 16:(i + 1) * 16])
            return

        length = len(data) if isinstance(data, (bytes, bytearray)) else 'unknown'
        raise ValueError(
            f'Unsupported data: must be 16 bytes or a multiple of 16 up to {16 * len(blocks)} bytes '
            f'(or equivalent hex), or a dict of block->16-byte blobs. Got length={length!r}'
        )

    def write_sector_uniform(self, data: Union[str, bytes], sector: "Optional[int]" = None) -> None:
        """Write the same 16 bytes to every data block of the authenticated sector.

        This is an explicit, intent-revealing alias for the 16-byte dispatch
        path of `write_sector()`. Use it when you deliberately want every
        data block in the sector to hold identical content (e.g. bulk wipe /
        factory-reset workflows).

        Args:
            data: Exactly 16 bytes or a 32-character hex string.
            sector: Sector whose layout to use. Defaults to the most recently
                authenticated sector.

        Raises:
            ValueError: If *data* is not exactly 16 bytes.
            GNetPlusError: If any block write fails.
        """
        if isinstance(data, str):
            data = bytes.fromhex(data)
        if len(data) != 16:
            raise ValueError('data must be exactly 16 bytes')
        for block in self._data_blocks(sector):
            self.write_block(block, data)

    # ------------------------------------------------------------------
    # Multi-sector bulk read / write
    # ------------------------------------------------------------------

    def read_blocks(
        self,
        mapping: "dict[int, list[int]]",
        raw: bool = False,
        combine: bool = False,
        keys: "Optional[Union[bytes, dict[int, bytes]]]" = None,
        key_types: "Union[str, dict[int, str]]" = 'A',
        timeout: "Union[float, dict[int, float]]" = 1.0,
        flush: "Union[bool, dict[int, bool]]" = True,
        auth: "Optional[dict[int, SectorAuth]]" = None,
    ) -> "Union[dict[int, dict[int, Union[str, bytes]]], Union[str, bytes]]":
        """
        Read multiple blocks across sectors with optional per-sector authentication.

        Authentication can be supplied two ways (mutually exclusive; ``auth``
        takes precedence when both are given):

        **New style** — ``auth`` dict of `SectorAuth`:

        ```python
        results = reader.read_blocks(
            {1: [0, 1], 2: [0]},
            auth={
                1: SectorAuth(key=bytes.fromhex('FFFFFFFFFFFF')),
                2: SectorAuth(key=bytes.fromhex('A0A1A2A3A4A5'), key_type='B'),
            },
        )
        ```

        **Legacy style** — ``keys`` + ``key_types`` + ``timeout`` + ``flush``
        (still fully supported).

        Args:
            mapping: ``{sector: [block, ...]}`` blocks to read per sector.
            raw: ``True`` → bytes; ``False`` → hex strings.
            combine: ``True`` → concatenate all results into one value.
            keys: Global 6-byte key or ``{sector: key}`` per-sector.
            key_types: ``'A'``/``'B'`` globally or per-sector dict.
            timeout: Auth timeout globally or per-sector dict.
            flush: Buffer-flush flag globally or per-sector dict.
            auth: ``{sector: SectorAuth}`` — new-style per-sector auth.

        Returns:
            ``{sector: {block: data}}`` or combined bytes/hex string.

        Raises:
            GNetPlusError: If authentication or any block read fails.
        """
        results: dict[int, dict[int, Union[str, bytes]]] = {}

        for sector, blocks in mapping.items():
            if auth is not None and sector in auth:
                sa = auth[sector]
                self.authenticate_sector(sector, sa.key, sa.key_type, sa.timeout, sa.flush)
            else:
                key = self._resolve_per_sector_param(keys, sector, None)
                ktype = self._resolve_per_sector_param(key_types, sector, 'A')
                ktout = self._resolve_per_sector_param(timeout, sector, 1.0)
                kflush = self._resolve_per_sector_param(flush, sector, True)
                if key is not None:
                    self.authenticate_sector(sector, key, ktype, ktout, kflush)

            results[sector] = {}
            for block in blocks:
                results[sector][block] = self.read_block(block, raw=raw)

        if combine:
            if raw:
                return b''.join(
                    results[s][b] for s, blocks in mapping.items() for b in blocks  # type: ignore[misc]
                )
            return ''.join(
                results[s][b] for s, blocks in mapping.items() for b in blocks  # type: ignore[misc]
            )

        return results

    def write_blocks(
        self,
        mapping: "dict[int, Union[bytes, str, dict[int, Union[str, bytes]]]]",
        keys: "Optional[Union[bytes, dict[int, bytes]]]" = None,
        key_types: "Union[str, dict[int, str]]" = 'A',
        timeout: "Union[float, dict[int, float]]" = 1.0,
        flush: "Union[bool, dict[int, bool]]" = True,
        auth: "Optional[dict[int, SectorAuth]]" = None,
    ) -> None:
        """
        Write multiple blocks across sectors with optional per-sector authentication.

        Authentication can be supplied two ways (mutually exclusive; ``auth``
        takes precedence when both are given):

        **New style** — ``auth`` dict of `SectorAuth`:

        ```python
        reader.write_blocks(
            {1: b'\x00' * 48, 2: {0: b'\xAA' * 16}},
            auth={
                1: SectorAuth(key=bytes.fromhex('FFFFFFFFFFFF')),
                2: SectorAuth(key=bytes.fromhex('A0A1A2A3A4A5'), key_type='B'),
            },
        )
        ```

        **Legacy style** — ``keys`` + ``key_types`` + ``timeout`` + ``flush``
        (still fully supported).

        Args:
            mapping: ``{sector: blob_or_dict}`` data to write per sector.
            keys: Global 6-byte key or ``{sector: key}`` per-sector.
            key_types: ``'A'``/``'B'`` globally or per-sector dict.
            timeout: Auth timeout globally or per-sector dict.
            flush: Buffer-flush flag globally or per-sector dict.
            auth: ``{sector: SectorAuth}`` — new-style per-sector auth.

        Raises:
            ValueError: If any block data is not exactly 16 bytes.
            GNetPlusError: If authentication or any block write fails.
        """
        for sector, spec in mapping.items():
            if auth is not None and sector in auth:
                sa = auth[sector]
                self.authenticate_sector(sector, sa.key, sa.key_type, sa.timeout, sa.flush)
            else:
                key = self._resolve_per_sector_param(keys, sector, None)
                ktype = self._resolve_per_sector_param(key_types, sector, 'A')
                ktout = self._resolve_per_sector_param(timeout, sector, 1.0)
                kflush = self._resolve_per_sector_param(flush, sector, True)
                if key is not None:
                    self.authenticate_sector(sector, key, ktype, ktout, kflush)

            if isinstance(spec, dict):
                for block, data in spec.items():
                    self.write_block(block, data)
            else:
                self.write_sector(spec, sector=sector)


# Every method that talks to the reader runs under the reader's lock.
for _name in (
    'sendmsg', 'readmsg', 'get_sn', 'get_uid', 'get_uid_int', 'request_all', 'get_second_sn',
    'select_card', 'card_type', 'ping', 'is_card_present', 'scan_tag', 'wait_for_card',
    'get_version', 'set_auto_mode', 'halt', 'rf_power', 'authenticate_sector',
    'authenticate_sector_cached', 'read_block', 'write_block', 'read_access', 'write_trailer',
    'open_sector', 'try_keys', 'store_keys', 'read_value', 'write_value', 'create_value_block',
    'increment_value', 'decrement_value', 'transfer', 'restore', 'read_sector', 'write_sector',
    'write_sector_uniform', 'read_blocks', 'write_blocks', 'close',
):
    setattr(MifareReader, _name, _locked(getattr(MifareReader, _name)))


def _as_keyring(keys: "Union[KeyRing, list[bytes], tuple[bytes, ...], bytes, None]") -> KeyRing:
    if keys is None:
        return KeyRing()
    if isinstance(keys, KeyRing):
        return keys
    if isinstance(keys, (bytes, bytearray)):
        return KeyRing(keys=[bytes(keys)])
    return KeyRing(keys=list(keys))
