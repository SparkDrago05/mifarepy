"""
Example 10 — RFID attendance
============================
A small attendance system: enrol cards with an employee number and name,
then log a check-in or check-out each time a card is tapped. Records go to a
SQLite file. Built on `card_events()` (which also reconnects if the USB cable
is pulled) and a `CardSchema`.

Tutorial: https://sparkdrago05.github.io/mifarepy/latest/tutorials/attendance/

Usage:
    python 10_attendance.py enrol 1042 "Ayesha Khan"   # write a card
    python 10_attendance.py run                        # log taps (Ctrl+C to stop)
    python 10_attendance.py report                     # today's records
    python 10_attendance.py demo                       # no reader needed

Options: --port PORT (default: find the reader), --db FILE (default attendance.db).

The card's sector 1 holds the employee number (block 0) and name (block 1).
This example uses the factory key FFFFFFFFFFFF; see the tutorial for locking
the cards with your own keys.
"""

import argparse
import datetime as dt
import sqlite3
from contextlib import closing

from mifarepy import MifareReader
from mifarepy.schema import CardSchema, Field

EMPLOYEE = CardSchema(
    Field('employee_id', sector=1, block=0, type='uint32'),
    Field('enrolled', sector=1, block=0, offset=4, type='date'),
    Field('name', sector=1, block=1, type='str', length=16),
)
KEY = bytes.fromhex('FFFFFFFFFFFF')
REPEAT_SECONDS = 60          # a second tap within a minute is ignored


def open_db(path):
    db = sqlite3.connect(path)
    db.execute('CREATE TABLE IF NOT EXISTS taps (uid TEXT, employee_id INTEGER, name TEXT, '
               'direction TEXT, at TEXT)')
    return db


def enrol(reader, employee_id, name):
    reader.wait_for_card(timeout=30)
    EMPLOYEE.write(reader, {'employee_id': employee_id, 'name': name,
                            'enrolled': dt.date.today()}, keys=KEY)
    print(f'Enrolled card {reader.get_uid()}: {employee_id} {name}')


def record_tap(db, reader, uid, now):
    """Log one tap as 'in' or 'out'. Returns the logged row, or None if ignored."""
    last = db.execute('SELECT direction, at FROM taps WHERE uid = ? ORDER BY at DESC LIMIT 1',
                      (uid,)).fetchone()
    if last and (now - dt.datetime.fromisoformat(last[1])).total_seconds() < REPEAT_SECONDS:
        return None
    try:
        card = EMPLOYEE.read(reader, keys=KEY)
    except Exception as exc:          # card taken away too soon, wrong keys, ...
        print(f'{uid}: could not read the card ({exc.__class__.__name__}); tap again')
        return None
    today = now.date().isoformat()
    direction = 'out' if last and last[0] == 'in' and last[1].startswith(today) else 'in'
    row = (uid, card['employee_id'], card['name'], direction, now.isoformat(timespec='seconds'))
    db.execute('INSERT INTO taps VALUES (?, ?, ?, ?, ?)', row)
    db.commit()
    print(f'{row[4]}  {card["name"]:<16} #{card["employee_id"]:<6} {direction.upper()}')
    return row


def run(reader, db, stop=None, now=dt.datetime.now):
    print('Tap a card (Ctrl+C to stop)...')
    for event in reader.card_events(stop=stop):
        if event.kind == 'arrived':
            record_tap(db, reader, event.uid, now())
        elif event.kind == 'disconnected':
            print('Reader disconnected; waiting for it to come back...')
        elif event.kind == 'reconnected':
            print('Reader back.')


def report(db, day=None):
    day = day or dt.date.today().isoformat()
    rows = db.execute('SELECT at, name, employee_id, direction FROM taps WHERE at LIKE ? ORDER BY at',
                      (day + '%',)).fetchall()
    for at, name, emp, direction in rows:
        print(f'{at}  {name:<16} #{emp:<6} {direction.upper()}')
    return rows


def demo():
    """Run the whole flow on the built-in simulator."""
    from mifarepy.simulator import SimulatedCard

    ayesha, bilal = SimulatedCard(uid='0x0A0B0C01'), SimulatedCard(uid='0x0A0B0C02')
    reader = MifareReader.simulated(ayesha)
    enrol(reader, 1042, 'Ayesha Khan')
    reader.serial.place_card(bilal)
    enrol(reader, 1077, 'Bilal Ahmed')
    reader.serial.remove_card()

    with closing(open_db(':memory:')) as db:
        clock = dt.datetime(2026, 12, 2, 8, 55)
        print('Tap a card (Ctrl+C to stop)...')
        events = reader.card_events(interval=0.01)
        # Ayesha in, Bilal in, Ayesha out (each tap two hours apart; None = card taken away)
        for card in (ayesha, None, bilal, None, ayesha):
            clock += dt.timedelta(hours=2)
            if card is None:
                reader.serial.remove_card()
            else:
                reader.serial.place_card(card)
            event = next(events)                 # the 'arrived' or 'removed' this caused
            if event.kind == 'arrived':
                record_tap(db, reader, event.uid, clock)
        print('\nReport for 2026-12-02:')
        return report(db, '2026-12-02')


def main(argv=None):
    parser = argparse.ArgumentParser(description='RFID attendance with mifarepy')
    parser.add_argument('--port', help='serial port (default: find the reader)')
    parser.add_argument('--db', default='attendance.db', help='SQLite file (default attendance.db)')
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('enrol', help='write an employee number and name to a card')
    p.add_argument('employee_id', type=int)
    p.add_argument('name')
    sub.add_parser('run', help='log taps')
    sub.add_parser('report', help="show today's records")
    sub.add_parser('demo', help='run on the simulator, no reader needed')
    args = parser.parse_args(argv)

    if args.command == 'demo':
        demo()
        return
    if args.command == 'report':
        with closing(open_db(args.db)) as db:
            report(db)
        return
    with (MifareReader(args.port) if args.port else MifareReader.auto()) as reader:
        if args.command == 'enrol':
            print('Place the card on the reader...')
            enrol(reader, args.employee_id, args.name)
        else:
            with closing(open_db(args.db)) as db:
                try:
                    run(reader, db)
                except KeyboardInterrupt:
                    print()


if __name__ == '__main__':
    main()
