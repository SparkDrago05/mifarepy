"""
Example 13 — Door access controller
===================================
A door controller: enrol cards with their own keys, give each person days and
hours when the door opens for them, revoke a card at once, and keep a log of
every attempt. The door relay is a stand-in class you replace with your own
(see the tutorial).

Tutorial: https://sparkdrago05.github.io/mifarepy/latest/tutorials/door-access/

Usage:
    export DOOR_MASTER_KEY=$(python -c "import os; print(os.urandom(16).hex())")   # once; keep it safe
    python 13_door_access.py enrol 1042 "Ayesha Khan" --days mon-fri --hours 8-18 --until 2027-06-30
    python 13_door_access.py run                 # open the door for allowed cards (Ctrl+C to stop)
    python 13_door_access.py revoke 1042         # takes effect on the next tap
    python 13_door_access.py log                 # recent attempts
    python 13_door_access.py demo                # no reader needed

Options: --port PORT (default: find the reader), --db FILE (default door.db).

The card stores the person's number in sector 3, under keys derived from the
master secret and the card's UID. Who may enter, and when, lives in the
controller's database, so revoking a card needs no access to the card.
"""

import argparse
import datetime as dt
import os
import sqlite3
import sys
import time
from contextlib import closing

from mifarepy import AccessBits, AuthenticationError, KeyRing, MifareReader
from mifarepy.keys import diversify_key
from mifarepy.protocol import GNetPlusError
from mifarepy.schema import CardSchema, Field

SECTOR = 3
FACTORY = bytes.fromhex('FFFFFFFFFFFF')
BADGE = CardSchema(
    Field('person_id', sector=SECTOR, block=0, type='uint32'),
    Field('issued', sector=SECTOR, block=0, offset=4, type='date'),
)
# Block 0: Key A reads, Key B writes. Trailer: only Key B changes keys and access bits.
ACCESS = AccessBits.build(data='write-b', trailer='key-b')
DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']
UNLOCK_SECONDS = 3


class Door:
    """Stand-in for the door relay. Replace unlock() with your relay or lock controller."""

    def __init__(self) -> None:
        self.opened = 0

    def unlock(self, seconds: float) -> None:
        self.opened += 1
        print(f'  >>> door unlocked for {seconds} s')


# -- database -------------------------------------------------------------------------

def open_db(path):
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS people (person_id INTEGER PRIMARY KEY, name TEXT, uid TEXT,
            days INTEGER, start_hour INTEGER, end_hour INTEGER, valid_until TEXT, revoked INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS log (at TEXT, uid TEXT, person_id INTEGER, result TEXT);
    """)
    return db


def parse_days(text):
    """'mon-fri' or 'mon,wed,sat' -> bit mask (Monday = bit 0)."""
    mask = 0
    for part in text.lower().split(','):
        first, _, last = part.partition('-')
        a, b = DAYS.index(first), DAYS.index(last or first)
        for d in range(a, b + 1):
            mask |= 1 << d
    return mask


# -- keys -----------------------------------------------------------------------------

def card_keys(master, uid):
    return diversify_key(master, uid, SECTOR, 'A'), diversify_key(master, uid, SECTOR, 'B')


def ring_for(master, uid):
    key_a, key_b = card_keys(master, uid)
    return KeyRing(keys=[], sectors={SECTOR: {'A': key_a, 'B': key_b}})


# -- commands -------------------------------------------------------------------------

def enrol(reader, master, db, person_id, name, days='mon-fri', hours='8-18', until=None):
    """Give the card its own keys, write the person's number, and add them to the allow-list."""
    uid = reader.get_uid()
    key_a, key_b = card_keys(master, uid)
    try:
        reader.authenticate_sector(SECTOR, FACTORY)
        reader.write_trailer(key_a, key_b, ACCESS)
    except AuthenticationError:
        reader.open_sector(SECTOR, ring_for(master, uid))      # already enrolled: re-issue
    BADGE.write(reader, {'person_id': person_id, 'issued': dt.date.today()}, keys=ring_for(master, uid))
    start, _, end = hours.partition('-')
    db.execute('INSERT OR REPLACE INTO people VALUES (?, ?, ?, ?, ?, ?, ?, 0)',
               (person_id, name, uid, parse_days(days), int(start), int(end), until))
    db.commit()
    print(f'Enrolled {name} (#{person_id}) on card {uid}: {days} {hours}h'
          + (f', until {until}' if until else ''))


def decide(db, uid, person_id, now):
    """Return (allowed, reason)."""
    row = db.execute('SELECT name, uid, days, start_hour, end_hour, valid_until, revoked '
                     'FROM people WHERE person_id = ?', (person_id,)).fetchone()
    if row is None:
        return False, 'not on the allow-list'
    name, enrolled_uid, days, start, end, until, revoked = row
    if revoked:
        return False, f'{name}: card revoked'
    if enrolled_uid != uid:
        return False, f'{name}: a different card than the one enrolled'
    if until and now.date() > dt.date.fromisoformat(until):
        return False, f'{name}: access expired on {until}'
    if not days & (1 << now.weekday()):
        return False, f'{name}: not allowed on {DAYS[now.weekday()]}'
    if not start <= now.hour < end:
        return False, f'{name}: allowed {start}:00-{end}:00 only'
    return True, name


def check_card(reader, master, db, door, uid, now):
    """Handle one tap. Returns the logged result."""
    try:
        person_id = BADGE.read(reader, keys=ring_for(master, uid))['person_id']
    except AuthenticationError:
        allowed, reason, person_id = False, 'card not issued by this system', None
    except GNetPlusError:
        print(f'{uid}: could not read the card; tap again')
        return None
    else:
        allowed, reason = decide(db, uid, person_id, now)
    result = ('OPEN ' if allowed else 'DENY ') + reason
    db.execute('INSERT INTO log VALUES (?, ?, ?, ?)', (now.isoformat(timespec='seconds'), uid, person_id, result))
    db.commit()
    print(f'{now:%Y-%m-%d %H:%M}  {uid}  {result}')
    if allowed:
        door.unlock(UNLOCK_SECONDS)
    return result


def run(reader, master, db, door):
    print('Waiting for cards (Ctrl+C to stop)...')
    for event in reader.card_events():
        if event.kind == 'arrived':
            check_card(reader, master, db, door, event.uid, dt.datetime.now())
        elif event.kind == 'disconnected':
            print('Reader disconnected; the door stays locked until it is back.')


def revoke(db, person_id):
    changed = db.execute('UPDATE people SET revoked = 1 WHERE person_id = ?', (person_id,)).rowcount
    db.commit()
    print(f'Revoked #{person_id}' if changed else f'#{person_id} is not enrolled')


def show_log(db, limit=20):
    rows = db.execute('SELECT at, uid, result FROM log ORDER BY rowid DESC LIMIT ?', (limit,)).fetchall()
    for at, uid, result in reversed(rows):
        print(f'{at}  {uid}  {result}')
    return rows


def reset(reader, master):
    """Put a spare card's sector back to factory keys and empty data."""
    uid = reader.get_uid()
    _, key_b = card_keys(master, uid)
    reader.authenticate_sector(SECTOR, key_b, 'B')
    reader.write_trailer(FACTORY, FACTORY, AccessBits.build())
    reader.authenticate_sector(SECTOR, FACTORY)
    for block in range(3):
        reader.write_block(block, bytes(16))
    print(f'Card {uid}: sector {SECTOR} back to factory keys and empty')


def demo():
    """Run the whole flow on the built-in simulator."""
    from mifarepy.simulator import SimulatedCard

    master = bytes(range(16))                       # demo only: use os.urandom(16)
    ayesha, bilal, stranger = (SimulatedCard(uid=u) for u in ('0x0D000001', '0x0D000002', '0x0D000003'))
    reader = MifareReader.simulated(ayesha)
    door = Door()
    with closing(open_db(':memory:')) as db:
        enrol(reader, master, db, 1042, 'Ayesha Khan', 'mon-fri', '8-18', '2027-06-30')
        reader.serial.place_card(bilal)
        enrol(reader, master, db, 1077, 'Bilal Ahmed', 'sat-sun', '10-14')
        print()

        taps = [
            (ayesha, dt.datetime(2026, 12, 7, 9, 0)),      # Monday 09:00: open
            (bilal, dt.datetime(2026, 12, 7, 9, 5)),       # Monday: not his day
            (ayesha, dt.datetime(2026, 12, 7, 19, 30)),    # after hours
            (stranger, dt.datetime(2026, 12, 7, 9, 10)),   # factory-key card
            (bilal, dt.datetime(2026, 12, 12, 11, 0)),     # Saturday 11:00: open
        ]
        for card, when in taps:
            reader.serial.place_card(card)
            check_card(reader, master, db, door, card.uid_str, when)
        revoke(db, 1042)
        reader.serial.place_card(ayesha)
        check_card(reader, master, db, door, ayesha.uid_str, dt.datetime(2026, 12, 8, 9, 0))
        print(f'\nDoor opened {door.opened} times.')
        return door


def main(argv=None):
    parser = argparse.ArgumentParser(description='Door access controller with mifarepy')
    parser.add_argument('--port', help='serial port (default: find the reader)')
    parser.add_argument('--db', default='door.db', help='SQLite file (default door.db)')
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('enrol', help='issue a card and add the person to the allow-list')
    p.add_argument('person_id', type=int)
    p.add_argument('name')
    p.add_argument('--days', default='mon-fri', help="e.g. 'mon-fri' or 'mon,wed,sat'")
    p.add_argument('--hours', default='8-18', help="e.g. '8-18' (from 8:00 to 18:00)")
    p.add_argument('--until', help='last valid day, YYYY-MM-DD')
    sub.add_parser('run', help='open the door for allowed cards')
    sub.add_parser('revoke', help='block a person at once').add_argument('person_id', type=int)
    sub.add_parser('log', help='recent attempts')
    sub.add_parser('reset', help='put a spare card back to factory settings')
    sub.add_parser('demo', help='run on the simulator, no reader needed')
    args = parser.parse_args(argv)

    if args.command == 'demo':
        demo()
        return
    with closing(open_db(args.db)) as db:
        if args.command == 'revoke':
            revoke(db, args.person_id)
            return
        if args.command == 'log':
            show_log(db)
            return
        text = os.environ.get('DOOR_MASTER_KEY')
        if not text:
            sys.exit('Set DOOR_MASTER_KEY to 32 hex digits (16 random bytes) first.')
        master = bytes.fromhex(text)
        with (MifareReader(args.port) if args.port else MifareReader.auto()) as reader:
            if args.command == 'run':
                try:
                    run(reader, master, db, Door())
                except KeyboardInterrupt:
                    print()
                return
            print('Place the card on the reader...')
            reader.wait_for_card(timeout=30)
            time.sleep(0.2)
            if args.command == 'enrol':
                enrol(reader, master, db, args.person_id, args.name, args.days, args.hours, args.until)
            else:
                reset(reader, master)


if __name__ == '__main__':
    main()
