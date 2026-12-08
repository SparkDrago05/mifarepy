# Door access controller

Build the logic of a door controller: cards with their own keys, an allow-list
with days and hours for each person, instant revocation, and a log of every
attempt. About 30 minutes.

The finished script is
[`examples/13_door_access.py`](https://github.com/SparkDrago05/mifarepy/blob/main/examples/13_door_access.py).
Try it without any hardware:

```text
$ python examples/13_door_access.py demo
Enrolled Ayesha Khan (#1042) on card 0x0D000001: mon-fri 8-18h, until 2027-06-30
Enrolled Bilal Ahmed (#1077) on card 0x0D000002: sat-sun 10-14h

2026-12-07 09:00  0x0D000001  OPEN Ayesha Khan
  >>> door unlocked for 3 s
2026-12-07 09:05  0x0D000002  DENY Bilal Ahmed: not allowed on mon
2026-12-07 19:30  0x0D000001  DENY Ayesha Khan: allowed 8:00-18:00 only
2026-12-07 09:10  0x0D000003  DENY card not issued by this system
2026-12-12 11:00  0x0D000002  OPEN Bilal Ahmed
  >>> door unlocked for 3 s
Revoked #1042
2026-12-08 09:00  0x0D000001  DENY Ayesha Khan: card revoked

Door opened 2 times.
```

## The design

| Piece | Where it lives | Why |
|---|---|---|
| Who the card belongs to (person number) | On the card, sector 3, behind keys unique to that card | A card copied from the factory defaults, or made by another system, can't be read |
| Who may enter, and when | In the controller's database | Revoking someone or changing their hours needs no access to their card |
| What happened | A log table | Every attempt, allowed or not, is recorded |

The card only proves *which* person it is. The decision is always made by the
controller, so a cloned card stops working the moment you revoke it.

## 1. A master secret

```bash
pip install mifarepy
export DOOR_MASTER_KEY=$(python -c "import os; print(os.urandom(16).hex())")
```

Each card's keys are derived from this secret and the card's UID with
[`diversify_key()`](../keys-and-access.md#one-key-per-card). Keep the secret on
the controller only.

## 2. Enrol a card

```bash
python examples/13_door_access.py enrol 1042 "Ayesha Khan" --days mon-fri --hours 8-18 --until 2027-06-30
```

`enrol`:

1. derives the card's Key A and Key B and writes them, with access bits that
   let Key A read and only Key B write or change keys
   ([`write_trailer()`](../keys-and-access.md#change-keys-and-access-bits)
   refuses settings that would lock the sector, and checks the result);
2. writes the person number with a [card schema](../applications.md#named-fields-card-schemas);
3. adds the person, their card's UID, days, hours and end date to the allow-list.

Enrolling a card that is already enrolled re-issues it with the new details.

## 3. Open the door

```bash
python examples/13_door_access.py run
```

For every card that [arrives](../applications.md#card-events), the controller:

1. reads the person number with the card's own keys; a card that doesn't open
   with them is denied ("card not issued by this system");
2. checks the allow-list: enrolled, not revoked, the same card UID that was
   enrolled, before the end date, on an allowed day, inside the allowed hours;
3. logs the attempt, and unlocks the door if everything passed.

If the reader is unplugged, `card_events()` reports it and the door stays
locked until the reader is back.

## 4. Revoke and review

```bash
python examples/13_door_access.py revoke 1042     # effective on the next tap
python examples/13_door_access.py log             # the last 20 attempts
```

## 5. Connect a real door

The example's `Door` class only prints. Replace `unlock()` with the code for
your lock: a relay on a Raspberry Pi GPIO pin, a lock controller on a serial
or network port, or a call to a building-management API.

```python
class Door:
    def unlock(self, seconds):
        relay.on()                 # your relay library
        time.sleep(seconds)
        relay.off()
```

!!! warning "Safety"
    For a real door, use a lock and controller rated for it, follow your local
    fire-safety rules (doors must open from the inside without a card), and
    keep the controller's database and master secret off any shared machine.

!!! note "MIFARE Classic is not strong cryptography"
    Per-card keys and a controller-side allow-list make copying one card much
    less useful, but MIFARE Classic's own encryption is broken. For
    high-security doors, use cards with modern cryptography (MIFARE DESFire)
    and a matching reader.

## 6. Return a spare card to factory settings

```bash
python examples/13_door_access.py reset
```
