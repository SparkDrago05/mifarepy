"""
Example 11 — Canteen wallet
===========================
A prepaid canteen card: issue cards with their own keys, top them up, pay at
the till, and check the balance. Each card's keys are derived from one master
secret and the card's UID, and every payment is also written to a ledger, so
a card whose balance doesn't match the ledger stands out.

Tutorial: https://sparkdrago05.github.io/mifarepy/latest/tutorials/canteen-wallet/

Usage:
    export CANTEEN_MASTER_KEY=$(python -c "import os; print(os.urandom(16).hex())")   # once; keep it safe
    python 11_canteen_wallet.py issue          # set keys and access bits, create the wallet
    python 11_canteen_wallet.py topup 500      # add 5.00 (amounts are in cents)
    python 11_canteen_wallet.py pay 120        # pay 1.20
    python 11_canteen_wallet.py balance
    python 11_canteen_wallet.py reset          # put a spare card back to factory settings
    python 11_canteen_wallet.py demo           # no reader needed

Options: --port PORT (default: find the reader), --ledger FILE (default ledger.db).

Wallet: sector 2, main copy in block 0, backup in block 1.
"""

import argparse
import datetime as dt
import os
import sqlite3
import sys
from contextlib import closing

from mifarepy import AccessBits, KeyRing, MifareReader
from mifarepy.keys import diversify_key
from mifarepy.wallet import InsufficientFundsError, Wallet

SECTOR = 2
FACTORY = bytes.fromhex('FFFFFFFFFFFF')
# Blocks 0-2: Key A reads, Key B writes. Trailer: only Key B changes keys and access bits.
ACCESS = AccessBits.build(data='write-b', trailer='key-b')


def master_key():
    text = os.environ.get('CANTEEN_MASTER_KEY')
    if not text:
        sys.exit('Set CANTEEN_MASTER_KEY to 32 hex digits (16 random bytes) first.')
    return bytes.fromhex(text)


def card_keys(master, uid):
    return (diversify_key(master, uid, SECTOR, 'A'), diversify_key(master, uid, SECTOR, 'B'))


def wallet_for(reader, master):
    uid = reader.get_uid()
    key_a, key_b = card_keys(master, uid)
    return uid, Wallet(reader, SECTOR, keys=KeyRing(keys=[], sectors={SECTOR: {'A': key_a, 'B': key_b}}))


def open_ledger(path):
    db = sqlite3.connect(path)
    db.execute('CREATE TABLE IF NOT EXISTS ledger (uid TEXT, change INTEGER, balance INTEGER, at TEXT)')
    return db


def ledger_balance(db, uid):
    row = db.execute('SELECT balance FROM ledger WHERE uid = ? ORDER BY rowid DESC LIMIT 1', (uid,)).fetchone()
    return row[0] if row else None


def log(db, uid, change, balance):
    db.execute('INSERT INTO ledger VALUES (?, ?, ?, ?)',
               (uid, change, balance, dt.datetime.now().isoformat(timespec='seconds')))
    db.commit()


def money(cents):
    return f'{cents // 100}.{cents % 100:02d}'


def issue(reader, master, db):
    uid = reader.get_uid()
    key_a, key_b = card_keys(master, uid)
    reader.authenticate_sector(SECTOR, FACTORY)
    reader.write_trailer(key_a, key_b, ACCESS)        # checked, then verified with the new key
    _, wallet = wallet_for(reader, master)
    wallet.create(0)
    log(db, uid, 0, 0)
    print(f'Issued card {uid}: balance 0.00')


def check(wallet, db, uid):
    """Read the balance and compare it with the ledger."""
    balance = wallet.balance()
    if wallet.last_recovery:
        print(f'  (repaired: {wallet.last_recovery.reason})')
    expected = ledger_balance(db, uid)
    if expected is None:
        print(f'  WARNING: card {uid} is not in the ledger')
    elif balance != expected:
        print(f'  WARNING: card says {money(balance)}, ledger says {money(expected)}')
    return balance


def topup(reader, master, db, cents):
    uid, wallet = wallet_for(reader, master)
    check(wallet, db, uid)
    balance = wallet.top_up(cents)
    log(db, uid, cents, balance)
    print(f'Card {uid}: +{money(cents)}, balance {money(balance)}')


def pay(reader, master, db, cents):
    uid, wallet = wallet_for(reader, master)
    check(wallet, db, uid)
    try:
        balance = wallet.spend(cents)
    except InsufficientFundsError as exc:
        print(f'Card {uid}: declined, balance {money(exc.balance)} is less than {money(cents)}')
        return None
    log(db, uid, -cents, balance)
    print(f'Card {uid}: paid {money(cents)}, balance {money(balance)}')
    return balance


def show_balance(reader, master, db):
    uid, wallet = wallet_for(reader, master)
    print(f'Card {uid}: balance {money(check(wallet, db, uid))}')


def reset(reader, master):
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
    from mifarepy import AuthenticationError, NoCardError
    from mifarepy.simulator import SimulatedCard

    master = bytes(range(16))                         # demo only: use os.urandom(16)
    card = SimulatedCard(uid='0x5A5A0001')
    reader = MifareReader.simulated(card)
    with closing(open_ledger(':memory:')) as db:
        issue(reader, master, db)
        topup(reader, master, db, 500)
        pay(reader, master, db, 120)
        pay(reader, master, db, 1000)                     # declined

        print('\nPulling the card away in the middle of a payment...')
        reader.serial.tear_next_write(keep=5)
        try:
            pay(reader, master, db, 80)
        except NoCardError:
            print('  card left mid-write')
        reader.serial.place_card(card)
        show_balance(reader, master, db)                  # repaired; still 3.80, the payment didn't happen

        print('\nWithout the right keys the wallet cannot be read or charged:')
        try:
            Wallet(reader, SECTOR).balance()             # factory key only
        except AuthenticationError as exc:
            print(f'  {exc.__class__.__name__}: {exc.code_description}')
        reset(reader, master)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Canteen wallet with mifarepy')
    parser.add_argument('--port', help='serial port (default: find the reader)')
    parser.add_argument('--ledger', default='ledger.db', help='SQLite ledger (default ledger.db)')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('issue', help='set keys and access bits, create the wallet')
    for name in ('topup', 'pay'):
        sub.add_parser(name).add_argument('cents', type=int)
    sub.add_parser('balance')
    sub.add_parser('reset', help='put a spare card back to factory settings')
    sub.add_parser('demo', help='run on the simulator, no reader needed')
    args = parser.parse_args(argv)

    if args.command == 'demo':
        demo()
        return
    master = master_key()
    with closing(open_ledger(args.ledger)) as db:
        with (MifareReader(args.port) if args.port else MifareReader.auto()) as reader:
            reader.wait_for_card(timeout=30)
            if args.command == 'issue':
                issue(reader, master, db)
            elif args.command == 'topup':
                topup(reader, master, db, args.cents)
            elif args.command == 'pay':
                pay(reader, master, db, args.cents)
            elif args.command == 'balance':
                show_balance(reader, master, db)
            else:
                reset(reader, master)


if __name__ == '__main__':
    main()
