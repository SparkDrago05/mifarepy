# mifarepy -- Python library for MIFARE readers that speak the GNetPlus protocol
# Copyright (C) 2025-2026 Spark Drago <https://github.com/SparkDrago05>
#
# This library is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at your
# option) any later version. See the LICENSE and COPYING files for details.
# SPDX-License-Identifier: LGPL-3.0-or-later

"""A hardware self-test: check a reader and a card, and produce a report to share.

```text
$ mifarepy selftest              # reads only
$ mifarepy selftest --write      # also writes one sector, then puts it back
```

Without ``--write`` nothing is written. With ``--write``, one sector (the last
one by default: 15 on a 1K card, 39 on a 4K card) must open with the given key
and allow writing; its data blocks are saved, overwritten with test data and
value blocks, and then restored and checked. Sector trailers are never written.
"""

from __future__ import annotations

import platform
import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from . import __version__, layout
from .access import AccessBits, UnsafeTrailerError
from .keys import KeyRing
from .protocol import GNetPlusError, InvalidMessage, QueryMessage

__all__ = ['Check', 'SelftestReport', 'run_selftest']

PASS, FAIL, SKIP, INFO = 'PASS', 'FAIL', 'SKIP', 'INFO'


@dataclass
class Check:
    """One line of the report."""

    name: str
    status: str
    detail: str = ''


@dataclass
class SelftestReport:
    """The result of `run_selftest()`."""

    checks: list[Check] = field(default_factory=list)
    environment: dict[str, str] = field(default_factory=dict)
    restored: Optional[bool] = None

    @property
    def ok(self) -> bool:
        """True if no check failed."""
        return all(c.status != FAIL for c in self.checks)

    def add(self, name: str, status: str, detail: str = '') -> Check:
        check = Check(name, status, detail)
        self.checks.append(check)
        return check

    def to_text(self) -> str:
        """The report as text, ready to paste into a GitHub issue."""
        lines = ['mifarepy selftest', '=' * 17]
        lines += [f'{k:<10} {v}' for k, v in self.environment.items()]
        lines.append('')
        width = max((len(c.name) for c in self.checks), default=10)
        for c in self.checks:
            lines.append(f'[{c.status}] {c.name:<{width}}  {c.detail}'.rstrip())
        failed = sum(c.status == FAIL for c in self.checks)
        lines.append('')
        lines.append('Result: ' + ('all checks passed' if not failed else f'{failed} check(s) failed'))
        if self.restored is False:
            lines.append('WARNING: the test sector could not be restored; see the lines above.')
        return '\n'.join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            'environment': self.environment,
            'checks': [c.__dict__ for c in self.checks],
            'ok': self.ok,
            'restored': self.restored,
        }


def _try(report: SelftestReport, name: str, fn: Callable[[], str]) -> bool:
    try:
        detail = fn()
    except (GNetPlusError, InvalidMessage, ValueError, OSError) as exc:
        report.add(name, FAIL, f'{type(exc).__name__}: {str(exc).splitlines()[0]}')
        return False
    report.add(name, PASS, detail)
    return True


def run_selftest(
    reader: Any,
    *,
    write: bool = False,
    sector: Optional[int] = None,
    keys: Optional[KeyRing] = None,
    progress: Optional[Callable[[str], None]] = None,
) -> SelftestReport:
    """Check the reader and the card on it.

    Args:
        reader: An open `MifareReader` with a card on it.
        write: Also write and restore one sector.
        sector: The sector for the write test (default: the last one).
        keys: Keys to try (default ``FFFFFFFFFFFF``).
        progress: Called with a short message before each step.

    Returns:
        A `SelftestReport`; `SelftestReport.to_text()` gives the text to share.
    """
    keys = keys or KeyRing()
    say = progress or (lambda _msg: None)
    report = SelftestReport()
    report.environment = {
        'mifarepy': __version__,
        'python': platform.python_version(),
        'os': f'{platform.system()} {platform.release()} ({platform.machine()})',
        'port': str(getattr(reader, 'port', '?')),
    }

    say('reader')
    try:
        report.environment['firmware'] = reader.get_version()
        report.add('reader answers', PASS, report.environment['firmware'])
    except (GNetPlusError, InvalidMessage, OSError) as exc:
        report.add('reader answers', FAIL, f'{type(exc).__name__}: {exc}')
        return report

    say('card')
    try:
        reader._auth_sector = None
        reader.sendmsg(QueryMessage.REQUEST)
        atqa = reader.readmsg(sink_events=True).data
        reader.sendmsg(QueryMessage.ANTI_COLLISION)
        uid = reader.readmsg(sink_events=True).data
        reader.sendmsg(QueryMessage.SELECT_CARD, uid)
        sak = reader.readmsg().data
    except (GNetPlusError, InvalidMessage) as exc:
        report.add('card present', FAIL, f'{type(exc).__name__}: {str(exc).splitlines()[0]}')
        return report
    uid_str = f"0x{struct.unpack('<L', uid[:4])[0]:08X}" if len(uid) >= 4 else uid.hex()
    report.add('card present', PASS, f'UID {uid_str}, ATQA {atqa.hex().upper()}, SAK {sak.hex().upper()}')
    kind = reader.card_type()
    report.environment['card'] = kind
    if kind not in ('1K', '4K'):
        report.add('card type', FAIL, f'{kind}: the self-test needs a MIFARE Classic 1K or 4K card')
        return report
    report.add('card type', PASS, f'MIFARE Classic {kind}')

    sectors = layout.SECTORS_1K if kind == '1K' else layout.SECTORS_4K
    say('reading every sector')
    opened, refused, bad_bits = [], [], []
    access: dict[int, AccessBits] = {}
    for s in range(sectors):
        try:
            reader.open_sector(s, keys)
        except (GNetPlusError, ValueError):
            refused.append(s)
            continue
        try:
            for b in range(layout.blocks_in_sector(s)):
                data = reader.read_block(b, raw=True)
            access[s] = AccessBits.from_bytes(data)
            opened.append(s)
        except UnsafeTrailerError:
            bad_bits.append(s)
        except GNetPlusError:
            refused.append(s)
    detail = f'{len(opened)} of {sectors} sectors opened and read'
    if refused:
        detail += f'; no given key could read sector(s) {_ranges(refused)}'
    report.add('read all sectors', PASS if opened else FAIL, detail)
    if bad_bits:
        report.add('access bits', FAIL, f'invalid access bits in sector(s) {_ranges(bad_bits)}')
    elif access:
        report.add('access bits', PASS, f'decoded in {len(access)} sector(s)')

    if kind == '4K':
        big = [s for s in opened if s >= 32]
        status = PASS if len(big) == 8 else (FAIL if not big else INFO)
        report.add('4K large sectors', status,
                   f'{len(big)} of 8 large sectors (32-39, 16 blocks each) read')

    if not write:
        report.add('write test', SKIP, 'run with --write to write and restore one sector')
        return report

    target = sectors - 1 if sector is None else sector
    _write_test(reader, report, target, keys, access.get(target), say)
    return report


def _write_test(reader: Any, report: SelftestReport, sector: int, keys: KeyRing,
                bits: Optional[AccessBits], say: Callable[[str], None]) -> None:
    name = f'write test (sector {sector})'
    if bits is None:
        report.add(name, SKIP, 'the sector could not be read with the given keys')
        return
    blocks = list(layout.data_blocks(sector))
    groups = [b if len(blocks) == 3 else b // 5 for b in blocks]
    if any(bits.data[g] != '000' for g in set(groups)):
        report.add(name, SKIP, f'access bits {bits} do not allow free writing; pick another sector')
        return
    say(f'write test on sector {sector}')
    reader.open_sector(sector, keys)
    backup = {b: reader.read_block(b, raw=True) for b in blocks}
    report.restored = False
    try:
        def patterns() -> str:
            for b in blocks:
                pattern = bytes([(b * 17 + i) & 0xFF for i in range(16)])
                reader.write_block(b, pattern)
                if reader.read_block(b, raw=True) != pattern:
                    raise ValueError(f'block {b} read back differently')
            return f'wrote and read back {len(blocks)} block(s)'
        _try(report, 'write and read blocks', patterns)

        vb, vb2 = blocks[0], blocks[1]

        def values() -> str:
            reader.create_value_block(vb, 1000)
            reader.increment_value(vb, 250)
            reader.decrement_value(vb, 100)
            got = reader.read_value(vb)
            if got != 1150:
                raise ValueError(f'1000 + 250 - 100 gave {got}')
            return f'1000 + 250 - 100 = {got} (value_ops={reader.value_ops!r})'
        _try(report, 'value block arithmetic', values)

        def transfer() -> str:
            reader.create_value_block(vb2, 0)
            reader.transfer(vb, vb2)
            got = reader.read_value(vb2)
            if got != 1150:
                raise ValueError(f'transfer gave {got}')
            return 'RESTORE + TRANSFER copied the value'
        _try(report, 'value transfer', transfer)
    finally:
        say('restoring the test sector')
        try:
            reader.open_sector(sector, keys)
            for b, data in backup.items():
                reader.write_block(b, data)
            same = all(reader.read_block(b, raw=True) == data for b, data in backup.items())
        except (GNetPlusError, InvalidMessage) as exc:
            report.add('restore sector', FAIL, f'{type(exc).__name__}: {str(exc).splitlines()[0]}')
        else:
            report.restored = same
            report.add('restore sector', PASS if same else FAIL,
                       'original data written back and checked' if same else 'data differs after restore')


def _ranges(numbers: list[int]) -> str:
    """Format ``[1, 2, 3, 7]`` as ``'1-3, 7'``."""
    runs: list[list[int]] = []
    for n in sorted(numbers):
        if runs and n == runs[-1][-1] + 1:
            runs[-1].append(n)
        else:
            runs.append([n])
    return ', '.join(str(r[0]) if len(r) == 1 else f'{r[0]}-{r[-1]}' for r in runs)
