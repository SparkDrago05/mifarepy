# Changelog

All notable changes to mifarepy are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- The attendance, canteen wallet and door access examples now close their
  SQLite connections, so copies of them no longer leak a connection per run.

## [3.8.1] - 2026-12-23

A fix for `mifarepy selftest --write`, checked on a PROMAG PCR310U (firmware
`PGM0487 V1.4R0`).

### Fixed
- `mifarepy selftest --write` no longer swallows an error or Ctrl+C from the
  write test when restoring the test sector also fails. This also removes the
  `'return' in a 'finally' block` warning on Python 3.14.

## [3.8.0] - 2026-12-09

The first community contributions. `dump --sector` was checked on a PROMAG
PCR310U (firmware `PGM0487 V1.4R0`), including restoring a partial dump.

### Added
- Repeatable `mifarepy dump --sector N` option and `read_card(sectors=...)` to
  read selected sectors only; unselected blocks stay empty in the dump, and
  partial dumps refuse raw formats (`.bin`, `.mfd`, `.dump`) whose zeros would
  overwrite data on restore. Progress lines show the sector number, e.g.
  `reading sector 5 (2/2)` (#12, thanks @KalyanArava).
- Expanded the Windows hardware guide with PL2303 driver installation, COM port
  checks and fixes for missing, busy and incorrectly identified ports
  (#13, thanks @qorud02).

### Changed
- `mifarepy dump` and `restore` progress lines now include the sector number
  (`reading sector 0 (1/16)`).

## [3.7.0] - 2026-12-08

Door access, and guidelines for contributors. The door example was run on a
PROMAG PCR310U (firmware `PGM0487 V1.4R0`): enrol, open, revoke, re-enrol and
reset.

### Added
- Tutorial "Door access controller" and `examples/13_door_access.py`: per-card
  keys, an allow-list with days, hours and end dates, instant revocation, a
  log of every attempt, and a stand-in for the door relay (`demo` runs it on
  the simulator).
- Contributing guide section "AI-assisted contributions": AI tools are
  welcome, contributors stay responsible for what they submit, and hardware
  results must come from real, unedited runs. Pull-request template
  checklist; the hardware-report form asks to confirm a real run.
- Contributing guide section "Test on your hardware"; pinned GitHub issues
  asking for `mifarepy selftest` reports from MIFARE Classic 4K cards and from
  readers other than the PCR310U.

## [3.6.0] - 2026-12-07

Async and web: an asyncio reader, a self-test to share, and a web service tutorial.
Checked on a PROMAG PCR310U (firmware `PGM0487 V1.4R0`): `selftest --write`,
concurrent async sessions, and the web service with live events.

### Added
- `mifarepy.aio.AsyncMifareReader`: every `MifareReader` method can be awaited;
  serial I/O runs on the reader's own worker thread. `async with
  reader.session()`, `await reader.run(fn, ...)` for sync code such as
  schemas and wallets, `async for event in reader.cards()`,
  `AsyncMifareReader.auto()`, `.open(port)`, `.simulated()`.
- `mifarepy selftest [--write]` and `mifarepy.selftest.run_selftest()`: check
  the reader and card (card type, every sector, access bits, the large 4K
  sectors) and print a report to share. `--write` writes test data and value
  blocks to one sector and puts it back; trailers are never written.
- GitHub issue form "Hardware test report".
- Tutorial "A card reader web service" and `examples/12_fastapi_service.py`
  (FastAPI: card fields over HTTP, live taps via server-sent events).

## [3.5.1] - 2026-12-02

Tutorials, and a fix for wallets and schemas on cards where only Key B may
write. Both tutorial examples were run on a PROMAG PCR310U (firmware
`PGM0487 V1.4R0`).

### Added
- `MifareReader.try_keys(sector, keys, action)` runs a read or write with the
  sector authenticated and, when the access bits refuse it, tries the other
  keys (for example Key B for a write).
- Tutorials: "RFID attendance on a Raspberry Pi" and "Cashless canteen
  wallet", with runnable examples `10_attendance.py` and
  `11_canteen_wallet.py` (`demo` runs them on the simulator).

### Fixed
- `Wallet` and `CardSchema` failed with `AccessDeniedError` when the key that
  opened the sector may read but not write (e.g. the `write-b` preset with a
  ring holding Key A and Key B). They now switch to the key that may write.

## [3.5.0] - 2026-11-30

Applications: card events, reconnecting after a USB unplug, thread-safe
sessions, card schemas and a wallet that survives a card pulled mid-write.

### Added
- `MifareReader.card_events()` and `async for event in reader.cards()` yield
  `CardEvent`s (`arrived`, `removed`, `disconnected`, `reconnected`), polling
  the reader; a resting card is reported once, and the reader is reopened
  after it is unplugged.
- `MifareReader.reconnect()` reopens the reader; one made with `auto()` is
  searched for again, since its port name may change.
- Every reader method holds a lock, so threads can share a reader;
  `with reader.session():` holds it for a sequence of calls.
- `mifarepy.schema`: `CardSchema` and `Field` read and write named, typed
  fields (integers, bool, date, datetime, str, bytes) on blocks, keeping the
  other bytes of each block and verifying writes.
- `mifarepy.wallet`: `Wallet` keeps a balance in a main and a backup value
  block with a change counter, and repairs them after an interrupted write
  (`create()`, `balance()`, `top_up()`, `spend()`, `InsufficientFundsError`,
  `last_recovery`). `encode_value_block()` / `decode_value_block()`.
- Simulator: `tear_next_write()` stops the next block write part-way as if
  the card left; `unplug()`, `replug()` and `open()` act like pulling and
  reconnecting the USB cable.
- `mifarepy watch --removals`; `watch` keeps running when the reader is
  unplugged and plugged back in.
- Docs page "Building applications".
- NAK `0x05` ("Card communication error", seen on PGM0487 firmware when the
  card leaves the field mid-command) raises `CardTimeoutError`.

### Changed
- `mifarepy watch --json` lines include an `event` field.
- After a failed block command the reader forgets the authenticated sector
  (the card is idle), and `halt()` / `rf_power()` do too, so a later refusal
  is not misreported as `AccessDeniedError`.

## [3.4.0] - 2026-11-27

Safe cards: change keys and access bits without locking a sector, key files,
per-card keys, and card-type detection. Checked on a PROMAG PCR310U
(firmware `PGM0487 V1.4R0`): keys and access bits changed on a spare card and
changed back.

### Added
- `mifarepy.access`: `AccessBits` builds access bits from named presets
  (`open`, `read-only`, `write-b`, `value`, `value-decrement`, `key-b`,
  `read-b`, `locked` for data; `transport`, `key-b`, `fixed-keys`, … for the
  trailer), decodes them, and explains them in plain language (`describe()`,
  `allows()`). `build_trailer()`, `decode_trailer()`, `check_trailer()`.
- `MifareReader.write_trailer()` changes a sector's keys and access bits, then
  re-authenticates with the new key and reads the access bits back.
  `read_access()` decodes the authenticated sector's access bits.
- Anti-brick guard: `write_trailer()`, `build_trailer()` and `write_block()` on
  a trailer block refuse invalid access bits (which block a sector for good)
  and, unless `allow_permanent=True`, access bits that can never be changed
  again. They raise `UnsafeTrailerError` (a `ValueError`).
- `mifarepy.keys`: `KeyRing` with per-sector keys and keys to try everywhere,
  loaded from key lists (MIFARE Classic Tool / Proxmark3 `.keys`, `.dic`) or
  JSON; `diversify_key()` derives per-card keys from a master secret
  (HMAC-SHA256; a mifarepy pattern, not NXP AN10922); `parse_key()`.
- `MifareReader.open_sector()` tries a ring's keys; `store_keys()` saves them
  in the reader for `authenticate_sector_cached()`.
- `MifareReader.card_type()` returns `'1K'`, `'4K'`, `'Ultralight'` or
  `'unknown'`; `mifarepy info` shows it.
- CLI: `mifarepy access [SECTOR ...]` explains each sector's access bits
  (`--decode HEX` works without a reader); `--keys FILE` on every command
  that opens sectors.
- `AccessDeniedError` (a `NotAuthenticatedError` subclass): raised when the
  access bits refuse a read or write of an authenticated sector, with a hint
  naming the key and block. A PCR310U reports these as NAK `0x0C` / `0x0A`,
  the codes it also uses for "not authenticated".
- NAK `0x06` ("Value operation refused", seen on PGM0487 firmware) raises
  `ValueBlockError`.
- The simulator enforces access bits: reads, writes, value commands and
  trailer changes are refused when the key type in use may not do them, with
  the same NAK codes as a PCR310U (`0x0C`, `0x0A`, `0x06`).
- Docs page "Keys and access bits".

### Changed
- `read_card()`, `write_card()` and `mifarepy read` / `write` try the other
  keys for a block when the key that opened its sector may not read or write
  it. `read_card()` / `write_card()` also accept a `KeyRing`. `mifarepy read`
  shows a block no key may read as refused and exits with code 3.
- `AccessBits`, `KeyRing` and `UnsafeTrailerError` are exported from the
  package root.
- The demo GIF in the README and on the docs home page now shows the
  command-line tool (`mifarepy watch`, then `mifarepy read`), recorded on a
  PROMAG PCR310U. `docs/assets/record.sh` records it.

## [3.3.0] - 2026-11-25

A command-line tool, and whole-card dump and restore.

### Added
- `mifarepy` command (also `python -m mifarepy`): `info`, `scan`, `watch`,
  `read`, `write`, `dump`, `restore`. Finds the reader automatically; options
  `--port`, `--simulate` (no hardware), `--json`, `--trace`, `--key` (repeatable),
  `--key-type`. `write` and `restore` ask before writing (`--yes` to skip),
  verify what they write, and never write sector trailers or the manufacturer
  block.
- `mifarepy.dump`: `read_card()` reads every sector the given keys open into a
  `CardDump`; `write_card()` writes the data blocks back (to the same or another
  card). Dumps save and load as mifarepy JSON, raw `.bin`/`.mfd` (Proxmark3,
  libnfc) and `.mct` (MIFARE Classic Tool). `detect_size()` tells 1K from 4K.
- `MifareReader.key_load_delay` (default 0.05 s): the pause after SAVE_KEY.
  Simulated readers set it to 0, which makes simulator tests much faster.

### Changed
- The simulator reports SAK `0x18` for 4K cards (the standard value) instead
  of `0x20`.

## [3.2.0] - 2026-11-25

Zero-config: find the reader automatically, test without hardware, and get
errors that say what went wrong and how to fix it. Checked on a PROMAG
PCR310U (firmware `PGM0487 V1.4R0`); the simulator answers byte for byte like
that reader.

### Added
- `MifareReader.auto()` finds a PROMAG reader by its USB-serial chip
  (Prolific PL2303) and checks it answers before returning it; raises
  `ReaderNotFoundError` listing the ports it saw (empty built-in `/dev/ttyS*`
  slots are counted, not listed). `mifarepy.discovery.find_ports()`
  lists candidate ports.
- `mifarepy.simulator`: `SimulatedReader` and `SimulatedCard` (1K/4K) answer
  GNetPlus commands like a real reader, including keys, value blocks, HALT,
  RF power and card-arrival events. `MifareReader.simulated()` and
  `MifareReader.from_serial()` connect to it (or to any serial-like object).
- pytest plugin with `mifare_card`, `mifare_simulator` and `mifare_reader`
  fixtures, registered automatically when mifarepy is installed.
- Specific error classes for reader NAKs, all subclasses of `GNetPlusError`:
  `NoCardError`, `AuthenticationError`, `NotAuthenticatedError`,
  `CardReadError`, `CardWriteError`, `ValueBlockError`, `CardTimeoutError`,
  `ReaderProtocolError`, `ReaderAccessError`. Each has a `hint`; errors from
  authentication and block access say which sector, key and block.
- `ReaderConnectionError` (a `RuntimeError`, as before) when a port can't be
  opened, with a hint for permission, busy and missing-port problems. On
  Linux the permission hint checks whether you are already in the port's group
  and, if so, points at the port's mode instead of `usermod`. Opening
  with `exclusive=True` while another program holds the port gives the
  "in use" hint.
- Frame tracing: every frame is logged, decoded, on the `mifarepy.wire`
  logger; `enable_wire_trace()` prints it. Card keys are hidden unless
  `show_keys=True`.
- Docs page "Testing without hardware".

### Changed
- `GNetPlusError` messages now end with a `Hint:` line when a hint is known.
  `raw`, `nak_code` and `code_description` are unchanged.
- CI measures coverage with `coverage run`, because mifarepy's pytest plugin
  loads the package before `pytest --cov` starts.
- NAK `0x0C` (read without authentication, as PGM0487 firmware returns) now
  raises `NotAuthenticatedError`, and `0x0B` raises `ReaderProtocolError`.
  Docs list `0x09` as the wrong-key code on the PCR310U.

### Fixed
- `authenticate_sector_cached()` failed with NAK `0x09` on PGM0487 firmware,
  even for the sector just authenticated: it used AUTHENTICATE_KEY (`0x2E`),
  which needs the key in its payload. It now sends AUTHENTICATE (`0x23`),
  which uses the key the reader stores for that sector. This also fixes the
  re-authentication after a failed native value command.
- Errors after `scan_tag()` / `get_uid()` named the sector of an earlier,
  no longer valid authentication.

## [3.1.1] - 2026-11-05

Verified on a PROMAG PCR310U (firmware `PGM0487 V1.4R0`). Upgrade from 3.1.0
is recommended if you use `increment_value()` / `decrement_value()`.

### Added
- Terminal demo GIF in the README and on the docs home page, recorded with a
  real reader and card (`docs/assets/record.sh` re-records it).

### Fixed
- `increment_value()` / `decrement_value()` no longer send SET_VALUE (`0x26`)
  in the default `value_ops='auto'` mode; they use read-modify-write again.
  Tested on a PROMAG PCR310U with firmware `PGM0487 V1.4R0`, SET_VALUE drops
  bit 7 of each delta byte and loses carries (1000 + 250 gave 866), and some
  decrements are rejected with NAK `0x06`. In 3.1.0 the wrong value stayed on
  the card until the read-back check rewrote it. SET_VALUE is still used with
  `value_ops='native'`. `transfer()` / `restore()` keep using native
  RESTORE + TRANSFER, which work correctly on that firmware.
- `wait_for_card()` now honours `timeout`. Before, it blocked forever on a
  serial port opened without a read timeout (the default) if no card arrived.
  It also enables auto mode only after checking for a card: on PGM0487
  V1.4R0 a REQUEST that finds no card stopped insert events, so a card
  tapped afterwards was never seen.
  `wait_for_card_async()` no longer truncates fractional timeouts.
- `get_version()` strips the trailing NUL that PGM0487 firmware appends.

## [3.1.0] - 2026-11-03

### Added
- Native value-block arithmetic: `increment_value()` / `decrement_value()` use
  the reader's SET_VALUE command, and `transfer()` / `restore()` use
  RESTORE + TRANSFER. This means decrement-only value blocks (access bits
  `001`) now work. Every result is verified by reading the block back.
- `MifareReader(value_ops=...)`: `'auto'` (default; native with automatic
  fallback to read-modify-write if the reader rejects the commands or the
  result is unexpected), `'native'` or `'software'` (previous behaviour).
- `mifarepy.layout`: helpers for MIFARE Classic 1K/4K block arithmetic
  (`blocks_in_sector`, `data_blocks`, `trailer_block`, `absolute_block`,
  `sector_of`, `is_trailer`).
- `SECURITY.md`, `llms.txt`, coverage badge, CI on Windows and macOS.

### Changed
- `read_sector()`, `write_sector()` and `write_sector_uniform()` follow the
  layout of the most recently authenticated sector (or `sector=`), so the
  15 data blocks of 4K sectors 32–39 are handled. 1K behaviour is unchanged.
- `write_sector()` accepts any multiple of 16 bytes up to the sector's data
  size, and validates dict keys before writing anything.
- Docs are versioned per release (`3.0.1`, `3.0.0`, …) with `latest` as the
  default, and unreleased docs live under `dev`.

## [3.0.1] - 2026-11-03

### Fixed
- NAK error descriptions now follow the vendor error-code table. Several codes
  were mislabelled before: `0x04` is an authentication error (was "Invalid
  address"), `0x1F` means no tag in the field, and `0xE0`–`0xE6` are GNetPlus
  framing errors. `GNetPlusError.code_description` changes accordingly;
  `nak_code` and `raw` are unchanged.
- `wait_for_card()` is annotated as returning `str` and accepting a `float`
  timeout (it raises `TimeoutError` rather than returning `None`).
- Use `serial.is_open` instead of the deprecated `isOpen()`.
- Docstring for `authenticate_sector_cached()` named the wrong SAVE_KEY opcode.

### Changed
- README rewritten: correct Python 3.9+ requirement, accurate feature and
  hardware lists, links to the documentation.
- Documentation rebuilt: new GNetPlus protocol reference, MIFARE Classic
  primer, hardware & troubleshooting guide and credits page replace the links
  to vendor PDFs; the API reference is generated from docstrings.
- Docstrings converted to Google style; full license headers with SPDX IDs.
- CI tests Python 3.9–3.14 and runs ruff, mypy and coverage.

### Added
- `__all__` in the package root, `AUTHORS.md`, this changelog, and `dev` /
  `docs` optional dependency groups.

## [3.0.0] - 2026-06-04

A developer-experience overhaul of the API, plus a test suite, runnable
examples, a documentation site and CI.

### Added
- `get_uid()` returns the UID as `'0xAABBCCDD'` (always little-endian);
  `get_uid_int()` returns it as an unsigned 32-bit integer.
- `scan_tag()` runs REQUEST, ANTI_COLLISION and SELECT in one call and returns
  a `CardInfo` (`uid`, `uid_int`, `uid_bytes`).
- `ping()` and `is_card_present()` return a bool without raising.
- `SectorAuth` for per-sector authentication settings, accepted by
  `read_blocks(auth=...)` and `write_blocks(auth=...)`.
- `authenticate_sector_cached()` authenticates with a key already stored in
  the reader (AUTHENTICATE_KEY, `0x2E`).
- `write_sector_uniform()`, an explicit helper for writing the same 16 bytes
  to a whole sector.
- `InvalidMessage.raw_bytes` and `GNetPlusError.nak_code` for error context.
- Type hints (`py.typed`) and `@overload` on `read_block()`.
- pytest suite, nine examples, MkDocs documentation site, CI.

### Fixed
- `read_sector()` no longer inserts a separator when joining blocks.

### Deprecated
- `get_sn()` emits a `DeprecationWarning`; use `get_uid()` or `get_uid_int()`.

## [2.0] - 2025-06-15

### Added
- `MifareReader` class for card operations.
- Custom timeouts for reader responses.
- Low-level send/receive API (`sendmsg()` / `readmsg()`) for advanced use.
- `DummySerial` test helper and an expanded offline test suite.

### Changed
- **Breaking:** `Handle` renamed to `MifareReader`.
- **Breaking:** `Card.read_block()` renamed to `read_sector()`.
- Code restructured into the `mifarepy/` package; packaging via
  `pyproject.toml` only.
- Versioned documentation on GitHub Pages.

## [1.0.3] - 2025-03-21

### Changed
- Documentation migrated to MkDocs (Material theme) and published on
  GitHub Pages: installation, usage, API reference and contributing guides.
- Packaging moved from `setup.py` to a PEP 621 `pyproject.toml`.
  No library code changes.

## [1.0.2] - 2025-03-15

First stable release on PyPI, renamed from `pymifare` to `mifarepy`.

### Added
- Python 3 port of gnetplus: GNetPlus protocol framing and CRC, reading card
  serial numbers over USB or RS-232 serial.

[3.8.1]: https://github.com/SparkDrago05/mifarepy/compare/v3.8.0...v3.8.1
[3.8.0]: https://github.com/SparkDrago05/mifarepy/compare/v3.7.0...v3.8.0
[3.7.0]: https://github.com/SparkDrago05/mifarepy/compare/v3.6.0...v3.7.0
[3.6.0]: https://github.com/SparkDrago05/mifarepy/compare/v3.5.1...v3.6.0
[3.5.1]: https://github.com/SparkDrago05/mifarepy/compare/v3.5.0...v3.5.1
[3.5.0]: https://github.com/SparkDrago05/mifarepy/compare/v3.4.0...v3.5.0
[3.4.0]: https://github.com/SparkDrago05/mifarepy/compare/v3.3.0...v3.4.0
[3.3.0]: https://github.com/SparkDrago05/mifarepy/compare/v3.2.0...v3.3.0
[3.2.0]: https://github.com/SparkDrago05/mifarepy/compare/v3.1.1...v3.2.0
[3.1.1]: https://github.com/SparkDrago05/mifarepy/compare/v3.1.0...v3.1.1
[3.1.0]: https://github.com/SparkDrago05/mifarepy/compare/v3.0.1...v3.1.0
[3.0.1]: https://github.com/SparkDrago05/mifarepy/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/SparkDrago05/mifarepy/compare/v2.0...v3.0.0
[2.0]: https://github.com/SparkDrago05/mifarepy/compare/v1.0.3...v2.0
[1.0.3]: https://github.com/SparkDrago05/mifarepy/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/SparkDrago05/mifarepy/releases/tag/v1.0.2
