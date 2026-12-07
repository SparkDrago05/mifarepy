---
hide:
  - navigation
  - toc
---

<div class="mp-hero" markdown>

# mifarepy

Read, write and manage MIFARE® Classic cards from Python, using PROMAG and
other GIGA-TMS readers that speak the GNetPlus® serial protocol. Typed,
tested and dependency-light: the only dependency is `pyserial`.

[Get started](installation.md){ .md-button .md-button--primary }
[API reference](api.md){ .md-button }
[GitHub](https://github.com/SparkDrago05/mifarepy){ .md-button }

</div>

![Terminal demo: mifarepy watch prints a card UID each time a card is tapped, then mifarepy read shows block 0 of sector 1](assets/demo.gif)

```bash
pip install mifarepy
```

```python
from mifarepy import MifareReader

KEY = bytes.fromhex('FFFFFFFFFFFF')   # factory default key

with MifareReader.auto() as reader:      # or MifareReader('/dev/ttyUSB0')
    print('Reader:', reader.get_version())
    print('Card UID:', reader.get_uid())          # e.g. '0xEDCEF8C3'

    reader.authenticate_sector(1, KEY)
    print('Block 0:', reader.read_block(0))       # 32-char hex string
    reader.write_block(0, bytes(range(16)))
```

## What you can do

<div class="grid cards" markdown>

-   :material-card-search-outline:{ .lg .middle } __Detect cards__

    ---

    Read UIDs, check whether a card is present, block or `await` until one
    is tapped, and enumerate several cards at once.

    [:octicons-arrow-right-24: Card detection](usage.md#card-detection)

-   :material-key-variant:{ .lg .middle } __Authenticate__

    ---

    Unlock sectors with Key A or Key B, or re-use a key that is already
    loaded in the reader.

    [:octicons-arrow-right-24: Authentication](usage.md#authentication)

-   :material-database-edit-outline:{ .lg .middle } __Read & write__

    ---

    Single 16-byte blocks, whole sectors, or arbitrary block maps across
    several sectors with per-sector keys.

    [:octicons-arrow-right-24: Reading and writing](usage.md#reading-and-writing)

-   :material-wallet-outline:{ .lg .middle } __Value blocks__

    ---

    Stored-value counters for wallets, credits and loyalty points, with
    overflow checks.

    [:octicons-arrow-right-24: Value blocks](usage.md#value-blocks)

-   :material-console:{ .lg .middle } __Command line__

    ---

    `mifarepy watch`, `read`, `write`, `dump` and `restore`, straight
    from your terminal. Dumps work with Proxmark3 and MIFARE Classic Tool.

    [:octicons-arrow-right-24: Command line](cli.md)

-   :material-lightning-bolt-outline:{ .lg .middle } __Events & async__

    ---

    Let the reader announce cards by itself, or wait for one without
    blocking your asyncio event loop.

    [:octicons-arrow-right-24: Waiting for cards](usage.md#wait-for-card-blocking-async)

-   :material-shield-check-outline:{ .lg .middle } __Typed & safe__

    ---

    Full type hints, `py.typed`, errors that name the problem and suggest
    a fix, and guards that never touch sector trailers by accident.

    [:octicons-arrow-right-24: Error handling](usage.md#error-handling)

-   :material-flask-outline:{ .lg .middle } __Test without hardware__

    ---

    A built-in simulated reader and cards, with ready-made pytest
    fixtures, so your tests and CI need no reader.

    [:octicons-arrow-right-24: Testing without hardware](testing.md)

-   :material-magnify-scan:{ .lg .middle } __Zero-config__

    ---

    `MifareReader.auto()` finds the reader, and `enable_wire_trace()`
    shows every frame when something goes wrong.

    [:octicons-arrow-right-24: Find the reader](hardware.md#find-the-reader-automatically)

</div>

## Supported hardware

| Reader | Interface | Notes |
|---|---|---|
| PROMAG **PCR310U** | USB (PL2303 USB-serial) | Desktop reader; appears as `/dev/ttyUSB*` or `COMx` |
| PROMAG **MF5** | RS-232 / TTL | OEM read/write module |
| PROMAG **MF10** | RS-232 / TTL | OEM read/write module |
| Other GNetPlus® devices | Serial | Anything implementing the GNetPlus MIFARE command set |

Cards: MIFARE Classic 1K and 4K. See [Hardware & setup](hardware.md) to get
connected, and the [MIFARE Classic primer](mifare-classic.md) if you are new
to sectors, keys and access bits.

## Learn more

<div class="grid cards" markdown>

-   :material-book-open-variant:{ .lg .middle } [__Usage guide__](usage.md)

    Every feature, with worked examples.

-   :material-chip:{ .lg .middle } [__GNetPlus protocol__](protocol.md)

    Frame format, CRC, command and error-code tables.

-   :material-school-outline:{ .lg .middle } [__MIFARE Classic primer__](mifare-classic.md)

    Memory layout, keys, access conditions and value blocks.

-   :material-play-box-multiple-outline:{ .lg .middle } [__Examples__](examples.md)

    Thirteen runnable scripts, from reading a UID to an attendance terminal, a canteen wallet, a web service and a door controller.

</div>
