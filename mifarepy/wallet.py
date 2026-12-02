# mifarepy -- Python library for MIFARE readers that speak the GNetPlus protocol
# Copyright (C) 2025-2026 Spark Drago <https://github.com/SparkDrago05>
#
# This library is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at your
# option) any later version. See the LICENSE and COPYING files for details.
# SPDX-License-Identifier: LGPL-3.0-or-later

"""A stored-value wallet that survives a card pulled away mid-write.

The balance is kept twice, in a main block and a backup block of one sector,
as MIFARE value blocks. Each copy carries a counter that goes up with every
change. A change writes the main block, checks it, then writes the backup.
If the card leaves the field half-way, the next read sees which copy is
whole and newer, and repairs the other one:

* main block damaged: the change did not happen; the backup restores it.
* backup damaged or older: the change happened; the main block is copied over.

```python
from mifarepy.wallet import Wallet

wallet = Wallet(reader, sector=2, keys=ring)
wallet.create(0)            # once, on a new card
wallet.top_up(500)          # returns the new balance
wallet.spend(120)           # raises InsufficientFundsError if the balance is too low
print(wallet.balance())     # 380
```

Balances are whole numbers (store cents, not dollars) from 0 to 2,147,483,647.

Note:
    Every change writes both blocks, so one of your keys needs the **write**
    right on them: with the ``value`` or ``write-b`` access presets, that is
    Key B. The wallet reads with whichever key opens the sector and switches
    to the other key when the card refuses a write. The card
    alone cannot stop a cloned or replayed card; for money, keep the
    authoritative balance on your server too.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional, Union

from . import layout
from .protocol import GNetPlusError

if TYPE_CHECKING:  # pragma: no cover
    from .keys import KeyRing
    from .reader import MifareReader

__all__ = ['InsufficientFundsError', 'Wallet', 'WalletError', 'decode_value_block', 'encode_value_block']

MAX_BALANCE = 2**31 - 1


class WalletError(GNetPlusError):
    """Neither copy of the balance could be read as a valid value block."""

    default_hint = ('The wallet blocks hold no valid balance. Check the sector and block numbers, '
                    'or call create() on a new card.')


class InsufficientFundsError(ValueError):
    """`Wallet.spend()` was asked for more than the balance."""

    def __init__(self, balance: int, amount: int) -> None:
        self.balance = balance
        self.amount = amount
        super().__init__(f'balance is {balance}, cannot spend {amount}')


def encode_value_block(value: int, address: int = 0) -> bytes:
    """Encode a MIFARE value block: the value three times (once inverted) and an address byte four times.

    Args:
        value: Signed 32-bit value.
        address: The address byte (0-255). The card does not use it; the
            wallet stores its change counter there.
    """
    if not -2**31 <= value < 2**31:
        raise ValueError('value must be a signed 32-bit integer')
    if not 0 <= address <= 255:
        raise ValueError('address must be 0-255')
    v = struct.pack('<i', value)
    inv = bytes(b ^ 0xFF for b in v)
    return v + inv + v + bytes([address, address ^ 0xFF, address, address ^ 0xFF])


def decode_value_block(data: bytes) -> Optional[tuple[int, int]]:
    """Decode a value block as ``(value, address)``, or None if *data* is not a valid one."""
    if len(data) != 16:
        return None
    v, inv, v2 = data[0:4], data[4:8], data[8:12]
    if v != v2 or any((x ^ 0xFF) != y for x, y in zip(v, inv)):
        return None
    if data[12] != data[14] or data[13] != data[15] or data[12] ^ 0xFF != data[13]:
        return None
    return int(struct.unpack('<i', v)[0]), data[12]


def _newer(a: int, b: int) -> bool:
    """True if counter *a* comes after *b* (counters wrap at 256)."""
    return 0 < (a - b) % 256 < 128


@dataclass(frozen=True)
class Recovery:
    """What `Wallet.balance()` repaired, if anything."""

    copied_to: str      # 'main' or 'backup'
    reason: str


class Wallet:
    """A balance stored on the card with a backup copy.

    Args:
        reader: An open reader.
        sector: Sector that holds the wallet.
        block: Data block for the main copy (relative to the sector).
        backup_block: Data block for the backup copy.
        keys: Keys to open the sector: a `KeyRing`, a list, or one key
            (default ``FFFFFFFFFFFF``). The key used needs the write right.
        max_balance: Refuse top-ups above this.

    Attributes:
        last_recovery: What the most recent read repaired (a `Recovery`), or None.
    """

    def __init__(
        self,
        reader: MifareReader,
        sector: int,
        block: int = 0,
        backup_block: int = 1,
        keys: Union[KeyRing, list[bytes], bytes, None] = None,
        max_balance: int = MAX_BALANCE,
    ) -> None:
        data = layout.data_blocks(sector)
        if block not in data or backup_block not in data:
            raise ValueError(f'sector {sector} has data blocks 0-{len(data) - 1}')
        if block == backup_block:
            raise ValueError('block and backup_block must differ')
        if sector == 0 and 0 in (block, backup_block):
            raise ValueError('block 0 of sector 0 is the read-only manufacturer block')
        if not 0 < max_balance <= MAX_BALANCE:
            raise ValueError(f'max_balance must be 1-{MAX_BALANCE}')
        self.reader = reader
        self.sector = sector
        self.block = block
        self.backup_block = backup_block
        self.keys = keys
        self.max_balance = max_balance
        self.last_recovery: Optional[Recovery] = None

    # -- public --------------------------------------------------------------------

    def create(self, balance: int = 0) -> None:
        """Set up the wallet on a card, overwriting both blocks."""
        self._check_balance(balance)
        with self.reader.session():
            self._commit(balance, 0)

    def balance(self) -> int:
        """Read the balance, repairing a copy a pulled-away card left behind.

        Raises:
            WalletError: If neither copy is a valid value block.
        """
        with self.reader.session():
            return self._state()[0]

    def top_up(self, amount: int) -> int:
        """Add *amount* and return the new balance.

        Raises:
            ValueError: If *amount* is not positive or the result would exceed *max_balance*.
        """
        if amount <= 0:
            raise ValueError('amount must be positive')
        with self.reader.session():
            balance, counter = self._state()
            new = balance + amount
            self._check_balance(new)
            self._commit(new, (counter + 1) % 256)
            return new

    def spend(self, amount: int) -> int:
        """Subtract *amount* and return the new balance.

        Raises:
            ValueError: If *amount* is not positive.
            InsufficientFundsError: If the balance is lower than *amount* (nothing is written).
        """
        if amount <= 0:
            raise ValueError('amount must be positive')
        with self.reader.session():
            balance, counter = self._state()
            if amount > balance:
                raise InsufficientFundsError(balance, amount)
            new = balance - amount
            self._commit(new, (counter + 1) % 256)
            return new

    # -- internals -----------------------------------------------------------------

    def _check_balance(self, balance: int) -> None:
        if not 0 <= balance <= self.max_balance:
            raise ValueError(f'balance must be 0-{self.max_balance}, got {balance}')

    def _read(self, block: int) -> Optional[tuple[int, int]]:
        data = self.reader.try_keys(self.sector, self.keys, lambda: self.reader.read_block(block, raw=True))
        return decode_value_block(data)

    def _write(self, block: int, value: int, counter: int) -> None:
        from .protocol import CardWriteError

        data = encode_value_block(value, counter)

        def write() -> bytes:
            self.reader.write_block(block, data)
            return self.reader.read_block(block, raw=True)
        if self.reader.try_keys(self.sector, self.keys, write) != data:
            raise CardWriteError(f'Wallet write failed: sector {self.sector}, block {block} reads back '
                                 'differently', b'\x0f')

    def _commit(self, value: int, counter: int) -> None:
        self._write(self.block, value, counter)       # the change counts once this is written
        self._write(self.backup_block, value, counter)

    def _state(self) -> tuple[int, int]:
        """Return ``(balance, counter)``, repairing the other copy if needed."""
        self.last_recovery = None
        main = self._read(self.block)
        backup = self._read(self.backup_block)
        if main is None and backup is None:
            raise WalletError(f'Wallet in sector {self.sector}: neither block {self.block} nor '
                              f'block {self.backup_block} holds a valid balance')
        if main is None:
            assert backup is not None
            self._repair('main', 'the main block was damaged (an interrupted change); restored '
                         'the balance from the backup', backup)
            return backup
        if backup is None or _newer(main[1], backup[1]) or (main[1] == backup[1] and main != backup):
            reason = ('the backup block was damaged' if backup is None
                      else 'the backup block was older (an interrupted change)')
            self._repair('backup', reason + '; copied the main block over it', main)
            return main
        if _newer(backup[1], main[1]):
            self._repair('main', 'the backup block was newer than the main block; copied it over',
                         backup)
            return backup
        return main

    def _repair(self, target: str, reason: str, good: tuple[int, int]) -> None:
        block = self.block if target == 'main' else self.backup_block
        self._write(block, good[0], good[1])
        self.last_recovery = Recovery(target, reason)

    def __repr__(self) -> str:
        return f'Wallet(sector={self.sector}, block={self.block}, backup_block={self.backup_block})'
