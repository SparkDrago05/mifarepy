# mifarepy -- Python library for MIFARE readers that speak the GNetPlus protocol
# Copyright (C) 2025-2026 Spark Drago <https://github.com/SparkDrago05>
#
# This library is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at your
# option) any later version. See the LICENSE and COPYING files for details.
# SPDX-License-Identifier: LGPL-3.0-or-later

"""Card schemas: describe what your card holds once, then read and write it by name.

```python
from mifarepy.schema import CardSchema, Field

STUDENT = CardSchema(
    Field('student_id', sector=1, block=0, type='uint32'),
    Field('name', sector=1, block=1, type='str', length=16),
    Field('valid_until', sector=1, block=2, type='date'),
    Field('active', sector=1, block=2, offset=4, type='bool'),
)

STUDENT.write(reader, {'student_id': 1042, 'name': 'Ayesha Khan', 'active': True})
record = STUDENT.read(reader)      # {'student_id': 1042, 'name': 'Ayesha Khan', ...}
```

Field types:

| Type | Bytes | Python value |
|---|---|---|
| ``uint8``, ``uint16``, ``uint32``, ``uint64`` | 1, 2, 4, 8 | ``int`` (0 and up) |
| ``int8``, ``int16``, ``int32``, ``int64`` | 1, 2, 4, 8 | ``int`` (signed) |
| ``bool`` | 1 | ``bool`` |
| ``date`` | 2 | ``datetime.date``: days since 2000-01-01 |
| ``datetime`` | 4 | ``datetime.datetime``: seconds since 1970 (UTC, no time zone) |
| ``str`` | *length* | ``str``, zero-padded, encoded with *encoding* (UTF-8) |
| ``bytes`` | *length* | ``bytes``, zero-padded |

A field sits inside one 16-byte data block. Integers are little-endian unless
``byteorder='big'``. Sector trailers and block 0 of sector 0 can't hold fields.
"""

from __future__ import annotations

import datetime as dt
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, Optional, Union

from . import layout

if TYPE_CHECKING:  # pragma: no cover
    from .keys import KeyRing
    from .reader import MifareReader

__all__ = ['CardSchema', 'Field', 'SchemaError']

FieldType = Literal['uint8', 'uint16', 'uint32', 'uint64', 'int8', 'int16', 'int32', 'int64',
                    'bool', 'date', 'datetime', 'str', 'bytes']

_INT_SIZES = {'8': 1, '16': 2, '32': 4, '64': 8}
_EPOCH_DATE = dt.date(2000, 1, 1)
_EPOCH = dt.datetime(1970, 1, 1)

Keys = Union['KeyRing', list[bytes], bytes, None]


class SchemaError(ValueError):
    """A schema or a value that does not fit it."""


@dataclass(frozen=True)
class Field:
    """One named value stored on the card.

    Args:
        name: The name you read and write it by.
        sector: Sector that holds it.
        block: Data block, relative to the sector.
        offset: First byte inside the block (0-15).
        type: One of the types in the module docs.
        length: Size in bytes, for ``str`` and ``bytes`` (1-16).
        encoding: Text encoding for ``str``.
        byteorder: ``'little'`` (default) or ``'big'`` for integers.
    """

    name: str
    sector: int
    block: int
    offset: int = 0
    type: FieldType = 'bytes'
    length: Optional[int] = None
    encoding: str = 'utf-8'
    byteorder: Literal['little', 'big'] = 'little'

    @property
    def size(self) -> int:
        """Number of bytes the field takes."""
        if self.type in ('str', 'bytes'):
            if self.length is None:
                raise SchemaError(f'field {self.name!r}: type {self.type} needs a length')
            return self.length
        if self.type == 'bool':
            return 1
        if self.type == 'date':
            return 2
        if self.type == 'datetime':
            return 4
        return _INT_SIZES[self.type.replace('uint', '').replace('int', '')]

    def _check(self) -> None:
        if self.type not in FieldType.__args__:  # type: ignore[attr-defined]
            raise SchemaError(f'field {self.name!r}: unknown type {self.type!r}')
        if self.byteorder not in ('little', 'big'):
            raise SchemaError(f'field {self.name!r}: byteorder must be little or big')
        try:
            data_blocks = layout.data_blocks(self.sector)
        except ValueError as exc:
            raise SchemaError(f'field {self.name!r}: {exc}') from None
        if self.block not in data_blocks:
            raise SchemaError(f'field {self.name!r}: sector {self.sector} has data blocks '
                              f'0-{len(data_blocks) - 1}; trailers cannot hold fields')
        if self.type in ('str', 'bytes') and self.length is None:
            raise SchemaError(f'field {self.name!r}: type {self.type} needs a length')
        if (self.sector, self.block) == (0, 0):
            raise SchemaError(f'field {self.name!r}: block 0 of sector 0 is the read-only manufacturer block')
        if self.type in ('str', 'bytes') and not (self.length and 1 <= self.length <= 16):
            raise SchemaError(f'field {self.name!r}: length must be 1-16')
        if not 0 <= self.offset or self.offset + self.size > 16:
            raise SchemaError(f'field {self.name!r}: bytes {self.offset}-{self.offset + self.size - 1} '
                              'do not fit in a 16-byte block')

    # -- conversion --------------------------------------------------------------

    def encode(self, value: Any) -> bytes:
        """Turn *value* into the field's bytes.

        Raises:
            SchemaError: If the value has the wrong type or does not fit.
        """
        t = self.type
        try:
            if t == 'str':
                if not isinstance(value, str):
                    raise TypeError
                raw = value.encode(self.encoding)
                return self._pad(raw, f'{len(raw)} bytes of text')
            if t == 'bytes':
                if not isinstance(value, (bytes, bytearray)):
                    raise TypeError
                return self._pad(bytes(value), f'{len(value)} bytes')
            if t == 'bool':
                if not isinstance(value, bool):
                    raise TypeError
                return b'\x01' if value else b'\x00'
            if t == 'date':
                if not isinstance(value, dt.date) or isinstance(value, dt.datetime):
                    raise TypeError
                return self._int((value - _EPOCH_DATE).days, signed=False, what=value.isoformat())
            if t == 'datetime':
                if not isinstance(value, dt.datetime):
                    raise TypeError
                if value.tzinfo is not None:
                    value = value.astimezone(dt.timezone.utc).replace(tzinfo=None)
                seconds = int((value - _EPOCH).total_seconds())
                return self._int(seconds, signed=False, what=value.isoformat())
            if not isinstance(value, int) or isinstance(value, bool):
                raise TypeError
            return self._int(value, signed=not t.startswith('u'), what=str(value))
        except TypeError:
            raise SchemaError(f'field {self.name!r} ({t}) cannot hold {type(value).__name__} '
                              f'{value!r}') from None

    def _pad(self, raw: bytes, what: str) -> bytes:
        if len(raw) > self.size:
            raise SchemaError(f'field {self.name!r} holds {self.size} bytes, got {what}')
        return raw.ljust(self.size, b'\x00')

    def _int(self, number: int, signed: bool, what: str) -> bytes:
        try:
            return number.to_bytes(self.size, self.byteorder, signed=signed)
        except OverflowError:
            raise SchemaError(f'field {self.name!r} ({self.type}) cannot hold {what}') from None

    def decode(self, raw: bytes) -> Any:
        """Turn the field's bytes back into a Python value."""
        t = self.type
        if t == 'str':
            return raw.rstrip(b'\x00').decode(self.encoding, errors='replace')
        if t == 'bytes':
            return raw
        if t == 'bool':
            return raw != b'\x00'
        if t == 'date':
            return _EPOCH_DATE + dt.timedelta(days=int.from_bytes(raw, self.byteorder))
        if t == 'datetime':
            return _EPOCH + dt.timedelta(seconds=int.from_bytes(raw, self.byteorder))
        return int.from_bytes(raw, self.byteorder, signed=not t.startswith('u'))


class CardSchema:
    """A set of `Field`s that describes the data on your cards.

    Args:
        *fields: The fields. Names must be unique and fields may not overlap.

    Raises:
        SchemaError: If a field is invalid, a name is repeated, or two fields overlap.
    """

    def __init__(self, *fields: Field) -> None:
        self.fields: dict[str, Field] = {}
        used: dict[tuple[int, int], list[tuple[int, int, str]]] = defaultdict(list)
        for f in fields:
            if f.name in self.fields:
                raise SchemaError(f'field name {f.name!r} is used twice')
            f._check()
            start, end = f.offset, f.offset + f.size
            for other_start, other_end, other in used[(f.sector, f.block)]:
                if start < other_end and other_start < end:
                    raise SchemaError(f'fields {other!r} and {f.name!r} overlap in sector {f.sector}, '
                                      f'block {f.block}')
            used[(f.sector, f.block)].append((start, end, f.name))
            self.fields[f.name] = f

    @property
    def blocks(self) -> list[tuple[int, int]]:
        """``(sector, block)`` pairs the schema uses, in order."""
        return sorted({(f.sector, f.block) for f in self.fields.values()})

    @property
    def sectors(self) -> list[int]:
        """Sectors the schema uses, in order."""
        return sorted({f.sector for f in self.fields.values()})

    def decode(self, blocks: dict[tuple[int, int], bytes]) -> dict[str, Any]:
        """Decode field values from ``{(sector, block): 16 bytes}``."""
        out = {}
        for name, f in self.fields.items():
            data = blocks[(f.sector, f.block)]
            out[name] = f.decode(data[f.offset:f.offset + f.size])
        return out

    def encode(
        self, values: dict[str, Any], base: Optional[dict[tuple[int, int], bytes]] = None,
    ) -> dict[tuple[int, int], bytes]:
        """Encode *values* into the blocks they touch.

        Args:
            values: ``{field name: value}``; fields not given keep the bytes in *base*.
            base: Current contents of the blocks (default: zeros).

        Returns:
            ``{(sector, block): 16 bytes}`` for every block a given field is in.

        Raises:
            SchemaError: For unknown field names or values that don't fit.
        """
        unknown = set(values) - set(self.fields)
        if unknown:
            raise SchemaError(f'unknown field(s): {", ".join(sorted(unknown))}')
        out: dict[tuple[int, int], bytearray] = {}
        for name, value in values.items():
            f = self.fields[name]
            key = (f.sector, f.block)
            if key not in out:
                out[key] = bytearray((base or {}).get(key, bytes(16)))
            out[key][f.offset:f.offset + f.size] = f.encode(value)
        return {k: bytes(v) for k, v in out.items()}

    # -- on the card -------------------------------------------------------------

    def read(self, reader: MifareReader, keys: Keys = None) -> dict[str, Any]:
        """Read every field from the card on *reader*.

        Args:
            reader: An open reader with the card in its field.
            keys: Keys to open the sectors: a `KeyRing`, a list, or one key
                (default ``FFFFFFFFFFFF``).
        """
        with reader.session():
            return self.decode(self._read_blocks(reader, self.blocks, keys))

    def write(self, reader: MifareReader, values: dict[str, Any], keys: Keys = None,
              verify: bool = True) -> None:
        """Write the given fields to the card; other bytes in their blocks are kept.

        Each block is read, patched and written, then read back when *verify*
        is True.

        Raises:
            SchemaError: For unknown fields or values that don't fit (before
                anything is written).
            CardWriteError: If a block reads back differently.
        """
        from .protocol import CardWriteError

        touched = sorted(self.encode(values).keys())       # validates everything first
        with reader.session():
            current = self._read_blocks(reader, touched, keys)
            new = self.encode(values, current)
            for (sector, block), data in sorted(new.items()):
                if data == current[(sector, block)]:
                    continue

                def write(block: int = block, data: bytes = data) -> bytes:
                    reader.write_block(block, data)
                    return reader.read_block(block, raw=True) if verify else data
                if reader.try_keys(sector, keys, write) != data:
                    raise CardWriteError(f'Field write failed: sector {sector}, block {block} reads back '
                                         'differently', b'\x0f')

    def _read_blocks(self, reader: MifareReader, wanted: list[tuple[int, int]],
                     keys: Keys) -> dict[tuple[int, int], bytes]:
        blocks = {}
        for sector, block in wanted:
            def read(block: int = block) -> bytes:
                return reader.read_block(block, raw=True)
            blocks[(sector, block)] = reader.try_keys(sector, keys, read)
        return blocks

    def __repr__(self) -> str:
        return f'CardSchema({", ".join(self.fields)})'
