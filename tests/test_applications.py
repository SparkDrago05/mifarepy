"""Tests for 3.5 application features: card events, reconnect, sessions,
card schemas and the stored-value wallet."""

import asyncio
import datetime as dt
import json
import threading

import pytest
import serial

from mifarepy import AccessBits, CardWriteError, KeyRing, MifareReader, NoCardError, ReaderConnectionError, cli
from mifarepy.reader import CardEvent
from mifarepy.schema import CardSchema, Field, SchemaError
from mifarepy.simulator import SimulatedCard
from mifarepy.wallet import (
    InsufficientFundsError,
    Wallet,
    WalletError,
    decode_value_block,
    encode_value_block,
)

KEY_A = bytes.fromhex('A0A1A2A3A4A5')
KEY_B = bytes.fromhex('B0B1B2B3B4B5')


def drive(monkeypatch, reader, script):
    """Run reader.card_events(), calling script[i](sim) before poll i+1; returns (kind, uid) pairs."""
    stop = threading.Event()
    step = {'n': 0}

    def fake_sleep(_):
        if step['n'] < len(script):
            action = script[step['n']]
            if action:
                action(reader.serial)
        else:
            stop.set()
        step['n'] += 1

    monkeypatch.setattr('mifarepy.reader.time.sleep', fake_sleep)
    return [(e.kind, e.uid) for e in reader.card_events(stop=stop)]


# --- card events --------------------------------------------------------------------

def test_card_events_arrive_once_and_leave(monkeypatch):
    reader = MifareReader.simulated(SimulatedCard(uid='0x00000001'))
    second = SimulatedCard(uid='0x00000002')
    events = drive(monkeypatch, reader, [
        None, None,                                 # resting card: reported once
        lambda sim: sim.remove_card(), None,        # gone for two polls
        lambda sim: sim.place_card(second), None,
        lambda sim: sim.place_card(SimulatedCard(uid='0x00000003')),   # swapped without a gap
    ])
    assert events == [('arrived', '0x00000001'), ('removed', '0x00000001'), ('arrived', '0x00000002'),
                      ('removed', '0x00000002'), ('arrived', '0x00000003')]


def test_card_events_ignore_a_flicker(monkeypatch):
    card = SimulatedCard(uid='0x00000001')
    reader = MifareReader.simulated(card)
    events = drive(monkeypatch, reader, [lambda sim: sim.remove_card(), lambda sim: sim.place_card(card), None])
    assert events == [('arrived', '0x00000001')]


def test_card_events_reconnect_after_unplug(monkeypatch):
    reader = MifareReader.simulated(SimulatedCard(uid='0x00000001'))
    events = drive(monkeypatch, reader, [
        lambda sim: sim.unplug(), None, None,       # still unplugged: reconnect fails quietly
        lambda sim: sim.replug(), None,
    ])
    assert events == [('arrived', '0x00000001'), ('removed', '0x00000001'), ('disconnected', None),
                      ('reconnected', None), ('arrived', '0x00000001')]


def test_card_events_without_reconnect_raise(monkeypatch):
    reader = MifareReader.simulated()
    reader.serial.unplug()
    with pytest.raises(serial.SerialException):
        next(reader.card_events(reconnect=False))
    with pytest.raises(ValueError, match='removal_polls'):
        next(reader.card_events(removal_polls=0))


def test_card_events_tolerate_a_few_bad_frames(monkeypatch):
    from mifarepy.protocol import InvalidMessage

    reader = MifareReader.simulated(empty=True)
    calls = {'n': 0}

    def flaky():
        calls['n'] += 1
        if calls['n'] in (1, 2, 4, 5, 6):
            raise InvalidMessage('no answer')
        raise NoCardError('none', b'\x1f')

    monkeypatch.setattr(reader, 'get_uid', flaky)
    monkeypatch.setattr(reader, 'reconnect', lambda: None)
    events = drive(monkeypatch, reader, [None] * 7)
    assert events == [('disconnected', None), ('reconnected', None)]


def test_cards_async():
    reader = MifareReader.simulated(SimulatedCard(uid='0x0000000A'))

    async def main():
        seen = []
        async for event in reader.cards(interval=0.001):
            seen.append(event)
            if event.kind == 'arrived' and len(seen) == 1:
                reader.serial.remove_card()
            if event.kind == 'removed':
                break
        return seen

    seen = asyncio.run(asyncio.wait_for(main(), 5))
    assert [(e.kind, e.uid) for e in seen] == [('arrived', '0x0000000A'), ('removed', '0x0000000A')]
    assert isinstance(seen[0], CardEvent) and isinstance(seen[0].time, dt.datetime)


def test_cards_async_reconnects():
    reader = MifareReader.simulated(empty=True)
    reader.serial.unplug()

    async def main():
        kinds = []
        async for event in reader.cards(interval=0.001, reconnect_interval=0.001):
            kinds.append(event.kind)
            if event.kind == 'disconnected':
                reader.serial.replug()
            if event.kind == 'reconnected':
                break
        return kinds

    assert asyncio.run(asyncio.wait_for(main(), 5)) == ['disconnected', 'reconnected']


# --- reconnect and sessions ---------------------------------------------------------

def test_reconnect_reopens_the_port():
    reader = MifareReader.simulated()
    sim = reader.serial
    sim.unplug()
    with pytest.raises(serial.SerialException):
        reader.get_uid()
    with pytest.raises(ReaderConnectionError, match='Check the USB cable'):
        reader.reconnect(attempts=2, interval=0)
    sim.replug()
    reader.reconnect()
    assert reader.get_uid() == '0xD39BC634'
    with pytest.raises(serial.SerialException):
        sim.unplug() or sim.open()


def test_reconnect_uses_reopen_and_reports_a_silent_reader(monkeypatch):
    reader = MifareReader.simulated()
    fresh = MifareReader.simulated(SimulatedCard(uid='0x01020304')).serial
    reader._reopen = lambda: fresh
    reader.reconnect()
    assert reader.serial is fresh and reader.get_uid() == '0x01020304'
    monkeypatch.setattr(reader, '_probe', lambda: False)
    with pytest.raises(ReaderConnectionError, match='did not answer'):
        reader.reconnect()


def test_auto_and_port_readers_know_how_to_reopen(monkeypatch):
    from mifarepy import reader as reader_module

    opened = []

    class FakeSerial:
        def __init__(self, port, **kwargs):
            opened.append(port)
            self.port, self.is_open, self.timeout = port, True, None

        def close(self):
            self.is_open = False

    monkeypatch.setattr(reader_module.serial, 'Serial', FakeSerial)
    reader = MifareReader('/dev/ttyFAKE0')
    assert reader._reopen().port == '/dev/ttyFAKE0'

    class Port:
        device, description, vid = '/dev/ttyFAKE1', 'fake', 0x067B

    monkeypatch.setattr('mifarepy.discovery.find_ports', lambda include_all=False: [Port()])
    found = MifareReader.auto(probe=False)
    assert found._reopen().port == '/dev/ttyFAKE1'


def test_session_keeps_other_threads_out():
    card = SimulatedCard()
    for sector in (1, 2):
        card.write(sector, 0, bytes([sector]) * 16)
    reader = MifareReader.simulated(card)
    errors = []

    def worker(sector):
        try:
            for _ in range(30):
                with reader.session():
                    reader.authenticate_sector(sector, b'\xff' * 6)
                    assert reader.read_block(0, raw=True) == bytes([sector]) * 16
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(s,)) for s in (1, 2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert hasattr(MifareReader.read_block, '__wrapped__')


# --- schema ---------------------------------------------------------------------------

SCHEMA = CardSchema(
    Field('student_id', 1, 0, type='uint32'),
    Field('balance', 1, 0, offset=4, type='int32'),
    Field('flags', 1, 0, offset=8, type='uint8'),
    Field('serial', 1, 0, offset=9, type='uint16', byteorder='big'),
    Field('active', 1, 0, offset=11, type='bool'),
    Field('name', 1, 1, type='str', length=16),
    Field('valid_until', 1, 2, type='date'),
    Field('issued', 1, 2, offset=2, type='datetime'),
    Field('tag', 1, 2, offset=6, type='bytes', length=4),
    Field('big', 2, 0, type='uint64'),
    Field('small', 2, 0, offset=8, type='int8'),
    Field('mid', 2, 0, offset=9, type='int16'),
    Field('w', 2, 1, type='int64'),
)

VALUES = {
    'student_id': 1042, 'balance': -5, 'flags': 255, 'serial': 0x1234, 'active': True,
    'name': 'Ayesha Khan', 'valid_until': dt.date(2027, 6, 30),
    'issued': dt.datetime(2026, 11, 30, 9, 15, 0), 'tag': b'\x01\x02',
    'big': 2**64 - 1, 'small': -128, 'mid': -300, 'w': -(2**63),
}


def test_schema_round_trip_on_a_card():
    card = SimulatedCard()
    card.write(1, 0, b'\xee' * 16)
    reader = MifareReader.simulated(card)
    SCHEMA.write(reader, VALUES)
    record = SCHEMA.read(reader)
    assert record == {**VALUES, 'tag': b'\x01\x02\x00\x00'}
    assert card.read(1, 0)[12:] == b'\xee' * 4             # bytes outside fields are kept
    assert card.read(1, 0)[9:11] == b'\x12\x34'            # big-endian
    assert SCHEMA.blocks == [(1, 0), (1, 1), (1, 2), (2, 0), (2, 1)] and SCHEMA.sectors == [1, 2]
    assert 'student_id' in repr(SCHEMA)


def test_schema_partial_write_and_keys():
    card = SimulatedCard(keys={1: (KEY_A, KEY_B)})
    reader = MifareReader.simulated(card)
    SCHEMA.write(reader, {'name': 'Bilal'}, keys=KeyRing(keys=[KEY_A]))
    SCHEMA.write(reader, {'name': 'Bilal'}, keys=[KEY_A])     # unchanged: nothing written
    assert card.read(1, 1) == b'Bilal'.ljust(16, b'\x00')
    assert card.read(1, 0) == bytes(16)


def test_schema_timezone_aware_datetime_is_stored_as_utc():
    f = Field('t', 1, 0, type='datetime')
    plus5 = dt.timezone(dt.timedelta(hours=5))
    assert f.decode(f.encode(dt.datetime(2026, 1, 1, 5, 0, tzinfo=plus5))) == dt.datetime(2026, 1, 1, 0, 0)


@pytest.mark.parametrize('fields, message', [
    ([Field('a', 1, 0, type='bool'), Field('a', 1, 1, type='bool')], 'used twice'),
    ([Field('a', 1, 0, type='uint32'), Field('b', 1, 0, offset=3, type='uint8')], 'overlap'),
    ([Field('a', 1, 3, type='bool')], 'trailers'),
    ([Field('a', 0, 0, type='bool')], 'manufacturer'),
    ([Field('a', 40, 0, type='bool')], 'sector'),
    ([Field('a', 1, 0, type='str')], 'needs a length'),
    ([Field('a', 1, 0, type='str', length=17)], '1-16'),
    ([Field('a', 1, 0, offset=14, type='uint32')], 'do not fit'),
    ([Field('a', 1, 0, type='float')], 'unknown type'),
    ([Field('a', 1, 0, type='uint8', byteorder='middle')], 'byteorder'),
])
def test_schema_rejects_bad_fields(fields, message):
    with pytest.raises(SchemaError, match=message):
        CardSchema(*fields)


@pytest.mark.parametrize('name, value, message', [
    ('student_id', -1, 'cannot hold'),
    ('flags', 256, 'cannot hold'),
    ('student_id', '12', 'cannot hold str'),
    ('active', 1, 'cannot hold int'),
    ('student_id', True, 'cannot hold bool'),
    ('name', 'x' * 17, 'holds 16 bytes'),
    ('name', b'raw', 'cannot hold bytes'),
    ('tag', 'text', 'cannot hold str'),
    ('tag', b'12345', 'holds 4 bytes'),
    ('valid_until', dt.datetime(2026, 1, 1), 'cannot hold datetime'),
    ('valid_until', dt.date(1999, 1, 1), 'cannot hold'),
    ('issued', dt.date(2026, 1, 1), 'cannot hold date'),
    ('nope', 1, 'unknown field'),
])
def test_schema_rejects_bad_values(name, value, message):
    reader = MifareReader.simulated()
    with pytest.raises(SchemaError, match=message):
        SCHEMA.write(reader, {name: value})


def test_schema_write_verifies(monkeypatch):
    reader = MifareReader.simulated()
    real_read = reader.read_block
    calls = {'n': 0}

    def lying_read(block, raw=False):
        calls['n'] += 1
        return bytes(16) if calls['n'] > 1 else real_read(block, raw)

    monkeypatch.setattr(reader, 'read_block', lying_read)
    with pytest.raises(CardWriteError, match='reads back'):
        SCHEMA.write(reader, {'name': 'x'})


# --- wallet ---------------------------------------------------------------------------

def test_nak_05_is_a_card_timeout():
    from mifarepy.protocol import CardTimeoutError, error_for_nak

    err = error_for_nak(b'\x05', 'block 0 of sector 5')
    assert isinstance(err, CardTimeoutError) and err.code_description == 'Card communication error'


def test_value_block_helpers():
    block = encode_value_block(1000, 7)
    assert decode_value_block(block) == (1000, 7)
    assert decode_value_block(encode_value_block(-1, 255)) == (-1, 255)
    assert decode_value_block(bytes(16)) is None
    assert decode_value_block(block[:12] + b'\x07\xf8\x07\x00') is None
    assert decode_value_block(b'short') is None
    for args in ((2**31, 0), (0, 256)):
        with pytest.raises(ValueError):
            encode_value_block(*args)


def test_wallet_basics():
    card = SimulatedCard()
    reader = MifareReader.simulated(card)
    wallet = Wallet(reader, sector=2)
    with pytest.raises(WalletError, match='neither block'):
        wallet.balance()
    wallet.create(100)
    assert wallet.top_up(400) == 500
    assert wallet.spend(120) == 380
    assert wallet.balance() == 380 and wallet.last_recovery is None
    assert decode_value_block(card.read(2, 0)) == (380, 2) == decode_value_block(card.read(2, 1))
    reader.authenticate_sector(2, b'\xff' * 6)
    assert reader.read_value(0) == 380                       # a real value block for the card too
    with pytest.raises(InsufficientFundsError) as info:
        wallet.spend(381)
    assert info.value.balance == 380 and wallet.balance() == 380
    for bad in (0, -5):
        with pytest.raises(ValueError, match='positive'):
            wallet.top_up(bad)
        with pytest.raises(ValueError, match='positive'):
            wallet.spend(bad)
    assert 'sector=2' in repr(wallet)


def test_wallet_limits_and_arguments():
    reader = MifareReader.simulated()
    wallet = Wallet(reader, sector=1, max_balance=1000)
    wallet.create(900)
    with pytest.raises(ValueError, match='0-1000'):
        wallet.top_up(101)
    with pytest.raises(ValueError, match='0-1000'):
        wallet.create(-1)
    for kwargs, message in [({'block': 3}, 'data blocks'), ({'backup_block': 0}, 'must differ'),
                            ({'sector': 0}, 'manufacturer'), ({'max_balance': 0}, 'max_balance')]:
        args = {'reader': reader, 'sector': 1, **kwargs}
        with pytest.raises(ValueError, match=message):
            Wallet(**args)


def test_wallet_counter_wraps():
    card = SimulatedCard()
    reader = MifareReader.simulated(card)
    wallet = Wallet(reader, sector=1)
    card.write(1, 0, encode_value_block(10, 255))
    card.write(1, 1, encode_value_block(10, 255))
    assert wallet.top_up(1) == 11
    assert decode_value_block(card.read(1, 0)) == (11, 0)
    assert wallet.balance() == 11 and wallet.last_recovery is None


def test_wallet_recovers_when_the_main_write_is_torn():
    card = SimulatedCard()
    reader = MifareReader.simulated(card)
    wallet = Wallet(reader, sector=1)
    wallet.create(500)
    reader.serial.tear_next_write(keep=6)
    with pytest.raises(NoCardError):
        wallet.spend(200)
    assert decode_value_block(card.read(1, 0)) is None      # half-written main block
    reader.serial.place_card(card)
    assert wallet.balance() == 500                           # the spend did not happen
    assert wallet.last_recovery.copied_to == 'main' and 'interrupted' in wallet.last_recovery.reason
    assert decode_value_block(card.read(1, 0)) == (500, 0)


def test_wallet_keeps_the_change_when_the_backup_write_is_torn(monkeypatch):
    card = SimulatedCard()
    reader = MifareReader.simulated(card)
    wallet = Wallet(reader, sector=1)
    wallet.create(500)
    real_write = wallet._write

    def write(block, value, counter):
        if block == wallet.backup_block:
            reader.serial.tear_next_write(keep=3)
        real_write(block, value, counter)

    monkeypatch.setattr(wallet, '_write', write)
    with pytest.raises(NoCardError):
        wallet.spend(200)
    monkeypatch.undo()
    reader.serial.place_card(card)
    assert wallet.balance() == 300                           # the spend happened
    assert wallet.last_recovery.copied_to == 'backup' and 'damaged' in wallet.last_recovery.reason
    assert decode_value_block(card.read(1, 1)) == (300, 1)


def test_wallet_resolves_older_and_newer_copies():
    card = SimulatedCard()
    reader = MifareReader.simulated(card)
    wallet = Wallet(reader, sector=1)
    card.write(1, 0, encode_value_block(300, 5))
    card.write(1, 1, encode_value_block(500, 4))
    assert wallet.balance() == 300 and 'older' in wallet.last_recovery.reason
    card.write(1, 0, encode_value_block(300, 5))
    card.write(1, 1, encode_value_block(700, 6))
    assert wallet.balance() == 700 and wallet.last_recovery.copied_to == 'main'
    card.write(1, 0, encode_value_block(300, 9))
    card.write(1, 1, encode_value_block(301, 9))
    assert wallet.balance() == 300 and wallet.last_recovery.copied_to == 'backup'


def test_wallet_with_value_access_bits_needs_key_b():
    card = SimulatedCard()
    card.set_trailer(1, KEY_A, KEY_B, AccessBits.build('value', 'key-b'))
    reader = MifareReader.simulated(card)
    Wallet(reader, 1, keys=KeyRing(keys=[], sectors={1: {'B': KEY_B}})).create(50)
    reader.authenticate_sector(1, KEY_A)
    assert reader.read_value(0) == 50
    from mifarepy import AccessDeniedError

    with pytest.raises(AccessDeniedError):
        Wallet(reader, 1, keys=[KEY_A]).spend(1)


def test_write_verification_in_wallet(monkeypatch):
    reader = MifareReader.simulated()
    wallet = Wallet(reader, sector=1)
    monkeypatch.setattr(reader, 'read_block', lambda block, raw=False: bytes(16))
    with pytest.raises(CardWriteError, match='reads back'):
        wallet.create(1)


# --- simulator and CLI ----------------------------------------------------------------

def test_simulator_unplug_controls():
    reader = MifareReader.simulated()
    sim = reader.serial
    sim.unplug()
    with pytest.raises(serial.SerialException):
        sim.write(b'\x01')
    with pytest.raises(serial.SerialException):
        sim.open()
    sim.replug()
    sim.open()
    assert reader.ping()
    with pytest.raises(ValueError):
        sim.tear_next_write(17)


@pytest.mark.parametrize('extra', [['--removals'], ['--json']])
def test_cli_watch_removals_and_reconnect(monkeypatch, capsys, extra):
    reader = MifareReader.simulated(SimulatedCard(uid='0x00000001'))
    monkeypatch.setattr(cli, 'open_reader', lambda args: reader)
    script = [lambda s: s.remove_card(), None, lambda s: s.unplug(), lambda s: s.replug(),
              lambda s: s.place_card(SimulatedCard(uid='0x00000002'))]
    step = {'n': 0}

    def fake_sleep(_):
        if step['n'] < len(script) and script[step['n']]:
            script[step['n']](reader.serial)
        step['n'] += 1
        assert step['n'] < 50, 'watch did not stop'

    monkeypatch.setattr('mifarepy.reader.time.sleep', fake_sleep)
    assert cli.main(['watch', '--count', '2', *extra]) == 0
    out = capsys.readouterr()
    if extra == ['--removals']:
        assert '0x00000001  removed' in out.out and out.out.count('0x0000000') == 3
        assert 'Reader disconnected' in out.err and 'Reader reconnected' in out.err
        return
    rows = [json.loads(line) for line in out.out.splitlines()]
    assert [r['event'] for r in rows] == ['arrived', 'disconnected', 'reconnected', 'arrived']


# --- try_keys: the right key for each command ------------------------------------------

def _write_b_card():
    card = SimulatedCard()
    card.set_trailer(2, KEY_A, KEY_B, AccessBits.build('write-b', 'key-b'))
    return card


def test_try_keys_switches_to_the_key_that_may_write():
    card = _write_b_card()
    reader = MifareReader.simulated(card)
    ring = KeyRing(keys=[], sectors={2: {'A': KEY_A, 'B': KEY_B}})
    reader.authenticate_sector(2, KEY_A)
    reader.try_keys(2, ring, lambda: reader.write_block(0, b'B writes this...'))
    assert card.read(2, 0) == b'B writes this...' and reader._auth_key_type == 'B'
    assert reader.try_keys(2, ring, lambda: reader.read_block(0, raw=True)) == b'B writes this...'


def test_try_keys_does_not_reuse_a_login_made_with_other_keys():
    card = _write_b_card()
    reader = MifareReader.simulated(card)
    reader.authenticate_sector(2, KEY_A)
    from mifarepy import AccessDeniedError, AuthenticationError

    with pytest.raises(AuthenticationError):
        reader.try_keys(2, None, lambda: reader.read_block(0, raw=True))      # factory key only
    with pytest.raises(AccessDeniedError):
        reader.try_keys(2, [KEY_A], lambda: reader.write_block(0, bytes(16)))
    with pytest.raises(ValueError, match='no keys'):
        reader.try_keys(2, KeyRing(keys=[]), lambda: None)


def test_wallet_and_schema_with_write_b_access():
    card = _write_b_card()
    reader = MifareReader.simulated(card)
    ring = KeyRing(keys=[], sectors={2: {'A': KEY_A, 'B': KEY_B}})
    wallet = Wallet(reader, 2, keys=ring)
    wallet.create(10)
    assert wallet.top_up(5) == 15 and Wallet(reader, 2, keys=[KEY_A]).balance() == 15
    schema = CardSchema(Field('n', 2, 2, type='uint16'))
    schema.write(reader, {'n': 7}, keys=ring)
    assert schema.read(reader, keys=[KEY_A]) == {'n': 7}


# --- tutorial examples run end to end on the simulator ---------------------------------

@pytest.mark.parametrize('script', ['10_attendance.py', '11_canteen_wallet.py', '13_door_access.py'])
def test_tutorial_demos(script, capsys):
    import importlib.util
    import pathlib

    path = pathlib.Path(__file__).parent.parent / 'examples' / script
    spec = importlib.util.spec_from_file_location(script[:-3], path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.main(['demo'])
    out = capsys.readouterr().out
    if script.startswith('10'):
        assert out.count('Ayesha Khan') >= 4 and 'OUT' in out and 'Bilal Ahmed' in out
    elif script.startswith('11'):
        assert 'balance 3.80' in out and 'declined' in out and 'repaired' in out and 'Key error' in out
    else:
        assert out.count('OPEN') == 2 and 'not allowed on mon' in out and '8:00-18:00 only' in out
        assert 'card not issued by this system' in out and 'card revoked' in out


def test_door_access_rules():
    import importlib.util
    import pathlib

    path = pathlib.Path(__file__).parent.parent / 'examples' / '13_door_access.py'
    spec = importlib.util.spec_from_file_location('door', path)
    door = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(door)
    assert door.parse_days('mon-fri') == 0b0011111 and door.parse_days('sat,sun') == 0b1100000
    assert door.parse_days('wed') == 0b0000100
    db = door.open_db(':memory:')
    db.execute("INSERT INTO people VALUES (1, 'A', '0x01', 127, 8, 18, '2026-12-31', 0)")
    monday = dt.datetime(2026, 12, 7, 9, 0)
    assert door.decide(db, '0x01', 1, monday) == (True, 'A')
    assert 'different card' in door.decide(db, '0x02', 1, monday)[1]
    assert 'expired' in door.decide(db, '0x01', 1, dt.datetime(2027, 1, 4, 9, 0))[1]
    assert 'allow-list' in door.decide(db, '0x01', 2, monday)[1]
    door.revoke(db, 9)
    assert door.show_log(db) == []
    db.close()
