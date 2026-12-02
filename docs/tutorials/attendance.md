# RFID attendance on a Raspberry Pi

Build a staff attendance terminal: a Raspberry Pi with a PROMAG reader logs a
check-in or check-out each time someone taps their card, and keeps running
when the USB cable is knocked out. About 30 minutes.

The finished script is
[`examples/10_attendance.py`](https://github.com/SparkDrago05/mifarepy/blob/main/examples/10_attendance.py).
Try it first without any hardware:

```text
$ python examples/10_attendance.py demo
Enrolled card 0x0A0B0C01: 1042 Ayesha Khan
Enrolled card 0x0A0B0C02: 1077 Bilal Ahmed
Tap a card (Ctrl+C to stop)...
2026-12-02T10:55:00  Ayesha Khan      #1042   IN
2026-12-02T14:55:00  Bilal Ahmed      #1077   IN
2026-12-02T18:55:00  Ayesha Khan      #1042   OUT
```

## What you need

* A Raspberry Pi (any model with USB) running Raspberry Pi OS, or any Linux
  or Windows computer.
* A PROMAG PCR310U, MF5 or MF10 reader on USB.
* MIFARE Classic 1K cards, one per person.

## 1. Set up the Pi

```bash
sudo apt install python3-venv
python3 -m venv ~/attendance && source ~/attendance/bin/activate
pip install mifarepy
sudo usermod -aG dialout $USER        # then log out and back in
mifarepy info                         # should show the reader and firmware
```

If `mifarepy info` can't open the port, see
[Hardware & setup](../hardware.md).

## 2. Decide what goes on the card

Each card stores who it belongs to. A [card schema](../applications.md#named-fields-card-schemas)
names the fields and where they live, so the rest of the code never deals with
block numbers:

```python
from mifarepy.schema import CardSchema, Field

EMPLOYEE = CardSchema(
    Field('employee_id', sector=1, block=0, type='uint32'),
    Field('enrolled', sector=1, block=0, offset=4, type='date'),
    Field('name', sector=1, block=1, type='str', length=16),
)
```

Writing is one call, and reading gives back a dictionary:

```python
EMPLOYEE.write(reader, {'employee_id': 1042, 'name': 'Ayesha Khan', 'enrolled': date.today()})
EMPLOYEE.read(reader)    # {'employee_id': 1042, 'enrolled': ..., 'name': 'Ayesha Khan'}
```

## 3. Enrol the cards

```bash
python examples/10_attendance.py enrol 1042 "Ayesha Khan"
python examples/10_attendance.py enrol 1077 "Bilal Ahmed"
```

Each command waits for a card, writes the fields, and reads them back to check.

## 4. Log the taps

The terminal loop is built on [`card_events()`](../applications.md#card-events):

```python
for event in reader.card_events():
    if event.kind == 'arrived':
        record_tap(db, reader, event.uid, datetime.now())
```

`card_events()` reports a card once, however long it rests on the reader, and
when the reader disappears it reports `disconnected` and keeps trying until
the reader is back. `record_tap()`:

1. ignores a second tap from the same card within a minute,
2. reads the card's fields,
3. logs `in`, or `out` if that person's last record today was `in`,
4. saves the row in SQLite.

```bash
python examples/10_attendance.py run       # Ctrl+C to stop
python examples/10_attendance.py report    # today's records
```

If someone pulls the card away before it has been read, the script prints
"tap again" instead of logging a half-read card.

## 5. Start it at boot

Save as `/etc/systemd/system/attendance.service` (adjust the user and paths):

```ini
[Unit]
Description=RFID attendance
After=multi-user.target

[Service]
User=pi
WorkingDirectory=/home/pi
ExecStart=/home/pi/attendance/bin/python /home/pi/10_attendance.py run --db /home/pi/attendance.db
Restart=always

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable --now attendance
journalctl -u attendance -f      # watch the taps
```

## 6. Lock the cards

With the factory key, anyone with a reader can rewrite a card's name or
number. Before you hand cards out, give sector 1 your own keys so the
terminal can only read it, and only your enrolment station can write:

```python
from mifarepy.access import AccessBits

reader.authenticate_sector(1, bytes.fromhex('FFFFFFFFFFFF'))
reader.write_trailer(KEY_A, KEY_B, AccessBits.build(data='write-b', trailer='key-b'))
```

Then pass `keys=KEY_A` when the terminal reads, and a ring with both keys when
you enrol. [Keys and access bits](../keys-and-access.md) explains the presets
and how to keep keys off the cards.

!!! note "A card is an ID, not a proof"
    MIFARE Classic cards can be copied. For attendance that is usually fine;
    for doors or payroll, add a second factor or keep the system of record on
    a server.
