# Command line

Installing mifarepy also installs the `mifarepy` command. It finds the reader
for you, so most commands need no options at all.

```text
$ mifarepy info
Reader:   /dev/ttyUSB0
Firmware: PGM0487 V1.4R0 (Build:110609)
Card:     0xD39BC634 (MIFARE Classic 1K)
```

Every command also runs with `python -m mifarepy`.

!!! tip "No reader? Add `--simulate`"
    Every command accepts `--simulate`, which uses the built-in simulated
    reader with a demo card in it. It's the quickest way to try the commands.

## Commands

| Command | What it does |
|---|---|
| [`info`](#info) | Show the reader, its firmware and the card on it |
| [`scan`](#scan) | Print the UID of the card on the reader |
| [`watch`](#watch) | Print each card as it is tapped |
| [`read`](#read) | Show the blocks of one or more sectors |
| [`write`](#write) | Write one data block |
| [`dump`](#dump) | Save the whole card to a file |
| [`restore`](#restore) | Write a saved dump's data blocks to a card |
| [`access`](#access) | Explain who may read, write and change each block |
| [`selftest`](#selftest) | Check the reader and card and print a report to share |

### Options for every command

| Option | Meaning |
|---|---|
| `--port PORT` | Use this serial port (e.g. `/dev/ttyUSB0`, `COM3`). By default the reader is [found automatically](hardware.md#find-the-reader-automatically). |
| `--simulate` | Use the simulated reader instead of hardware |
| `--json` | Print JSON lines instead of text, for scripts |
| `--trace` | Print every frame sent and received, with keys hidden ([frame tracing](usage.md#frame-tracing)) |

Commands that open sectors (`read`, `write`, `dump`, `restore`, `access`) also take:

| Option | Meaning |
|---|---|
| `--key HEX` | Key to try, 12 hex digits. Repeat to try several. Default `FFFFFFFFFFFF`. |
| `--keys FILE` | Keys from a file: one hex key per line (`.keys`, `.dic`, `.txt`), or JSON with per-sector keys ([format](keys-and-access.md#key-sets-and-key-files)). Repeat for several files. |
| `--key-type A\|B` | Only try this key type. By default each key is tried as Key A, then Key B. |

## info

```text
$ mifarepy info
Reader:   /dev/ttyUSB0
Firmware: PGM0487 V1.4R0 (Build:110609)
Card:     0xD39BC634 (MIFARE Classic 1K)
```

## scan

Prints the UID and exits. Exit code 1 means there was no card.

```text
$ mifarepy scan
0xD39BC634

$ mifarepy scan --wait 10      # wait up to 10 seconds for a card
$ mifarepy scan --json
{"uid": "0xD39BC634"}
```

## watch

Prints a line each time a card is placed on the reader, until you press
++ctrl+c++. Leaving a card on the reader doesn't repeat it.

```text
$ mifarepy watch
Waiting for cards (Ctrl+C to stop)...
2026-11-25T12:30:01  0xD39BC634
2026-11-25T12:30:07  0x5E1A2B3C
```

`--removals` also prints a line when a card is taken away. If the reader is
unplugged, `watch` says so and carries on when it is plugged back in.

`--json` prints one JSON object per event (`{"time": ..., "event": "arrived",
"uid": ...}`; also `removed` with `--removals`, `disconnected` and
`reconnected`), which is handy to pipe into another program. `--count N` stops
after N cards. The same events are available in Python: see
[Card events](applications.md#card-events).

## read

Shows the blocks of the sectors you name, or of every sector.

```text
$ mifarepy read 1
Sector 1 (Key A)
   0  48656C6C6F2C206D6966617265707921  Hello, mifarepy!
   1  00000000000000000000000000000000  ................
   2  00000000000000000000000000000000  ................
   3  000000000000FF078069FFFFFFFFFFFF  (trailer: Key A | access bits | Key B)

$ mifarepy read 1 2 --key A0A1A2A3A4A5     # sectors 1 and 2 with your key
$ mifarepy read 1 --block 0 --json
```

Key A always reads as zeros: cards never reveal it.

If the access bits stop the key that opened a sector from reading a block, the
other keys you gave are tried for that block. A block no key may read is shown
as refused, and the exit code is 3.

## write

Writes 16 bytes to one data block, then reads it back to verify.

```text
$ mifarepy write 1 1 --text "Badge 0042"
Write 42616467652030303432000000000000 to sector 1, block 1 of card 0xD39BC634? [y/N] y
Wrote and verified sector 1, block 1.

$ mifarepy write 1 2 00112233445566778899AABBCCDDEEFF --yes
```

`--text` writes up to 16 bytes of text, padded with zeros. `--yes` skips the
question (needed in scripts).

!!! success "Safe by design"
    `write` refuses sector trailers (keys and access bits, where a mistake can
    lock a sector for good) and the read-only manufacturer block.

## dump

Reads the whole card, or only selected sectors, and saves the result. Use `--sector N` to select a sector; repeat the option to select multiple sectors. The file type follows the extension:

| Extension | Format |
|---|---|
| `.json` | mifarepy's format: UID, size, every block, and the keys that worked |
| `.bin`, `.mfd` | Raw memory image (1024 or 4096 bytes), as used by Proxmark3 and libnfc tools |
| `.mct` | Text format of the MIFARE Classic Tool Android app |

```text
$ mifarepy dump card.json
  reading sector 0 (1/16): Key A
  ...
  reading sector 15 (16/16): Key A
Saved 1K card 0xD39BC634 to card.json

$ mifarepy dump card.mfd --key A0A1A2A3A4A5 --key FFFFFFFFFFFF

$ mifarepy dump selected.json --sector 1 --sector 2
  reading sector 1 (1/2): Key A
  reading sector 2 (2/2): Key A
Saved 1K card 0xD39BC634 to selected.json
```

A partial dump cannot be saved as `.bin`, `.mfd` or `.dump`: raw formats
represent unread blocks as zeros, which could overwrite data during restore.
Use `.json` or `.mct` to preserve unread blocks.

Only the selected sectors are read when `--sector` is used. All other
blocks remain empty (`None` in JSON dumps). If no key opens a selected sector,
the dump says so and exits with code 3. Unselected sectors do not cause this
warning.

Pass every key you use with `--key`. Since Key A can't be read from a card,
the dump stores the key that opened the sector in its trailer.

## restore

Writes the data blocks of a dump to the card on the reader, for example to
copy one card's contents to another.

```text
$ mifarepy restore card.json
Write the data blocks of card.json to card 0x5E1A2B3C (the dump is from 0xD39BC634)?
Trailers and the manufacturer block are not written. [y/N] y
Restored card.json to 0x5E1A2B3C.

$ mifarepy restore card.json --sector 1 --sector 2 --yes
```

Sector trailers and the manufacturer block are never written, so `restore`
cannot change keys or lock a sector. The UID is not copied: it's fixed at the
factory. Keys are tried from `--key` and from the dump itself.

## access

Explains the access bits of each sector in plain language: who may read,
write, increment and decrement each block, and who may change the keys.

```text
$ mifarepy access 1
Sector 1 (Key A), access bits FF078069
  Block 0 (000, open): read: A, write: A, increment: A, decrement: A
  Block 1 (000, open): read: A, write: A, increment: A, decrement: A
  Block 2 (000, open): read: A, write: A, increment: A, decrement: A
  Trailer (001, transport): change Key A: A, read access bits: A, change access bits: A, read Key B: A, change Key B: A
  Key B is readable, so it is stored as data and gives no access.

$ mifarepy access --decode 7F078869          # no reader needed
$ mifarepy access --json                      # every sector, as JSON lines
```

To change keys and access bits, use `write_trailer()` from Python: see
[Keys and access bits](keys-and-access.md).

## selftest

Checks the reader and the card on it and prints a report you can paste into a
[hardware report](https://github.com/SparkDrago05/mifarepy/issues/new?template=hardware-report.yml).
Without `--write` it only reads.

```text
$ mifarepy selftest --write
mifarepy selftest
=================
mifarepy   3.6.0
python     3.13.15
os         Linux 7.0.0-44-generic (x86_64)
port       /dev/ttyUSB0
firmware   PGM0487 V1.4R0 (Build:110609)
card       1K

[PASS] reader answers          PGM0487 V1.4R0 (Build:110609)
[PASS] card present            UID 0x33EB1430, ATQA 0400, SAK 08
[PASS] card type               MIFARE Classic 1K
[PASS] read all sectors        16 of 16 sectors opened and read
[PASS] access bits             decoded in 16 sector(s)
[PASS] write and read blocks   wrote and read back 3 block(s)
[PASS] value block arithmetic  1000 + 250 - 100 = 1150 (value_ops='auto')
[PASS] value transfer          RESTORE + TRANSFER copied the value
[PASS] restore sector          original data written back and checked

Result: all checks passed
```

* `--write` saves the data blocks of one sector (the last one by default:
  15 on a 1K card, 39 on a 4K card; choose with `--sector N`), writes test
  data and value blocks, then writes the original data back and checks it.
  Sector trailers are never written. It asks before writing (`--yes` to skip).
* The sector must open with your keys (`--key`, `--keys`) and allow writing;
  otherwise the write test is skipped.
* On a 4K card it also checks the eight large sectors (32-39).
* `--json` prints the report as JSON. The exit code is 1 if a check failed.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Error (no reader, no card, wrong key, refused write, …). The message says why. |
| 2 | Invalid command or options |
| 3 | Partly done: `dump` or `restore` could not open some sectors, `read` could not read some blocks, or `access` could not read some trailers |
| 130 | Interrupted with ++ctrl+c++ |

## From Python

`dump` and `restore` are built on `mifarepy.dump`, which you can use directly:

```python
from mifarepy import MifareReader
from mifarepy.dump import CardDump, read_card, write_card

with MifareReader.auto() as reader:
    dump = read_card(reader, keys=[bytes.fromhex('FFFFFFFFFFFF')])
    dump.save('card.json')

    write_card(reader, CardDump.load('card.json'))
```
