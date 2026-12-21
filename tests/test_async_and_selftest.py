"""Tests for AsyncMifareReader, the selftest and the FastAPI example."""

import asyncio
import importlib.util
import json
import pathlib
import sys

import pytest

from mifarepy import AccessBits, GNetPlusError, MifareReader, cli
from mifarepy.aio import AsyncMifareReader
from mifarepy.keys import KeyRing
from mifarepy.selftest import _ranges, run_selftest
from mifarepy.simulator import SimulatedCard

KEY = b'\xff' * 6
SECRET = bytes.fromhex('A0A1A2A3A4A5')


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, 10))


# --- AsyncMifareReader ------------------------------------------------------------------

def test_async_reader_methods():
    card = SimulatedCard()
    card.write(1, 0, b'Hello, async....')

    async def main():
        async with AsyncMifareReader.simulated(card) as reader:
            assert await reader.get_uid() == '0xD39BC634'
            assert await reader.card_type() == '1K'
            await reader.authenticate_sector(1, KEY)
            assert await reader.read_block(0, raw=True) == b'Hello, async....'
            assert reader.port == 'simulated' and 'AsyncMifareReader' in repr(reader)
            assert await reader.wait_for_card_async(timeout=1) == '0xD39BC634'
            with pytest.raises(AttributeError, match='cards'):
                _ = reader.card_events
            return reader

    reader = run(main())
    assert reader._executor._shutdown


def test_async_session_keeps_other_tasks_out():
    card = SimulatedCard()
    for s in (1, 2):
        card.write(s, 0, bytes([s]) * 16)
    reader = AsyncMifareReader.simulated(card)

    async def worker(sector):
        for _ in range(15):
            async with reader.session():
                await reader.authenticate_sector(sector, KEY)
                await asyncio.sleep(0)            # let the other task try to get in
                assert await reader.read_block(0, raw=True) == bytes([sector]) * 16
                async with reader.session():      # nested in the same task: fine
                    await reader.ping()

    async def main():
        await asyncio.gather(worker(1), worker(2))
        await reader.close()

    run(main())


def test_async_run_and_cards():
    from mifarepy.wallet import Wallet

    sim_card = SimulatedCard(uid='0x0000000B')
    reader = AsyncMifareReader.simulated(sim_card)
    wallet = Wallet(reader.sync, sector=1)

    async def main():
        await reader.run(wallet.create, 50)
        assert await reader.run(wallet.spend, 20) == 30
        kinds = []
        async for event in reader.cards(interval=0.001):
            kinds.append((event.kind, event.uid))
            if event.kind == 'arrived':
                reader.sync.serial.remove_card()
            else:
                break
        await reader.close()
        return kinds

    assert run(main()) == [('arrived', '0x0000000B'), ('removed', '0x0000000B')]


def test_async_constructors(monkeypatch):
    made = []
    monkeypatch.setattr(MifareReader, 'auto', classmethod(lambda cls, **kw: made.append(kw) or
                                                          MifareReader.simulated()))

    class FakeReader:
        def __init__(self, port, **kwargs):
            made.append(port)

    async def main():
        a = await AsyncMifareReader.auto(include_all=True)
        assert isinstance(a.sync, MifareReader)
        monkeypatch.setattr('mifarepy.aio.MifareReader', FakeReader)
        b = await AsyncMifareReader.open('/dev/ttyFAKE')
        assert isinstance(b.sync, FakeReader)

    run(main())
    assert made == [{'include_all': True}, '/dev/ttyFAKE']


# --- selftest -----------------------------------------------------------------------------

def test_selftest_read_only_and_write():
    card = SimulatedCard()
    card.write(15, 1, b'keep this data!!')
    reader = MifareReader.simulated(card)
    report = run_selftest(reader)
    names = {c.name: c.status for c in report.checks}
    assert report.ok and names['read all sectors'] == 'PASS' and names['write test'] == 'SKIP'
    assert report.environment['card'] == '1K' and 'Result: all checks passed' in report.to_text()

    steps = []
    report = run_selftest(reader, write=True, progress=steps.append)
    names = {c.name: c.status for c in report.checks}
    assert report.ok and report.restored is True and names['value transfer'] == 'PASS'
    assert card.read(15, 1) == b'keep this data!!' and 'restoring the test sector' in steps
    assert report.to_dict()['ok'] is True


def test_selftest_4k_and_locked_sectors():
    card = SimulatedCard(size='4K')
    card.set_trailer(3, SECRET, SECRET)
    card.set_trailer(39, KEY, KEY, AccessBits.build('read-only', 'transport'))
    report = run_selftest(MifareReader.simulated(card), write=True)
    by_name = {c.name: c for c in report.checks}
    assert '39 of 40' in by_name['read all sectors'].detail and 'sector(s) 3' in by_name['read all sectors'].detail
    assert by_name['4K large sectors'].status == 'PASS'
    assert by_name['write test (sector 39)'].status == 'SKIP'
    report = run_selftest(MifareReader.simulated(card), write=True, sector=3)
    assert {c.name: c.status for c in report.checks}['write test (sector 3)'] == 'SKIP'
    report = run_selftest(MifareReader.simulated(card), write=True, sector=3,
                          keys=KeyRing(keys=[KEY, SECRET]))
    assert report.ok and report.restored


def test_selftest_failures():
    report = run_selftest(MifareReader.simulated(empty=True))
    assert not report.ok and report.checks[-1].name == 'card present'

    reader = MifareReader.simulated()
    reader.serial.unplug()
    report = run_selftest(reader)
    assert report.checks[0].status == 'FAIL'

    card = SimulatedCard()
    card.write(1, 3, KEY + bytes.fromhex('FF078169') + KEY)       # invalid access bits
    report = run_selftest(MifareReader.simulated(card))
    read_all = {c.name: c for c in report.checks}['read all sectors']
    assert 'sector(s) 1' in read_all.detail          # the card blocks a sector with invalid bits
    report.restored = False
    assert 'could not be restored' in report.to_text()


def test_selftest_rejects_non_classic(monkeypatch):
    reader = MifareReader.simulated()
    monkeypatch.setattr(reader, 'card_type', lambda: 'Ultralight')
    report = run_selftest(reader)
    assert not report.ok and 'needs a MIFARE Classic' in report.checks[-1].detail


def test_selftest_reports_a_failed_write(monkeypatch):
    reader = MifareReader.simulated()
    real = reader.read_value
    monkeypatch.setattr(reader, 'read_value', lambda block: real(block) + 1)
    report = run_selftest(reader, write=True)
    statuses = {c.name: c.status for c in report.checks}
    assert statuses['value block arithmetic'] == 'FAIL' and statuses['restore sector'] == 'PASS'


def test_ranges():
    assert _ranges([1, 2, 3, 7, 9, 10]) == '1-3, 7, 9-10' and _ranges([]) == ''


def test_cli_selftest(monkeypatch, capsys):
    monkeypatch.setattr(cli, 'open_reader', lambda args: MifareReader.simulated())
    assert cli.main(['selftest']) == 0
    out = capsys.readouterr()
    assert '[PASS] card type' in out.out and 'hardware-report.yml' in out.err
    assert cli.main(['selftest', '--json']) == 0
    assert json.loads(capsys.readouterr().out)['ok'] is True
    monkeypatch.setattr(sys.stdin, 'isatty', lambda: False)
    assert cli.main(['selftest', '--write']) == 1
    assert '--yes' in capsys.readouterr().err
    assert cli.main(['selftest', '--write', '-y']) == 0


# --- FastAPI example ---------------------------------------------------------------------

def _load_example():
    pytest.importorskip('fastapi.sse')
    pytest.importorskip('httpx')
    path = pathlib.Path(__file__).parent.parent / 'examples' / '12_fastapi_service.py'
    spec = importlib.util.spec_from_file_location('example12', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_fastapi_example():
    example = _load_example()                      # skips when FastAPI is not installed
    from fastapi.testclient import TestClient

    readers = []

    async def open_reader():
        readers.append(AsyncMifareReader.simulated())
        return readers[-1]

    with TestClient(example.create_app(open_reader)) as client:
        assert client.get('/reader').json()['port'] == 'simulated'
        assert client.get('/card').json() == {'uid': '0xD39BC634', 'type': '1K'}
        put = client.put('/card/fields', json={'member_id': 7, 'name': 'Ayesha'})
        assert put.status_code == 200 and put.json() == {'member_id': 7, 'points': 0, 'name': 'Ayesha'}
        assert client.get('/card/fields').json()['name'] == 'Ayesha'
        assert client.put('/card/fields', json={'points': -1}).status_code == 422
        assert 'EventSource' in client.get('/').text
        sim = readers[0].sync.serial
        card = sim.card
        card.set_trailer(1, SECRET, SECRET)
        sim.place_card(card)                       # a fresh tap: the old login is gone
        assert client.get('/card/fields').status_code == 409
        sim.remove_card()
        assert client.get('/card').status_code == 404
        assert client.get('/card/fields').status_code == 404
        assert client.put('/card/fields', json={'points': 1}).status_code == 404


def test_fastapi_example_event_hub():
    example = _load_example()
    from mifarepy.reader import CardEvent

    hub = example.Hub()

    async def main():
        stream = hub.subscribe()
        first = asyncio.ensure_future(stream.__anext__())
        await asyncio.sleep(0)
        reader = AsyncMifareReader.simulated(SimulatedCard(uid='0x0000000C'))
        watcher = asyncio.create_task(hub.watch(reader))
        event = await first
        watcher.cancel()
        await stream.aclose()
        await reader.close()
        return event

    event = run(main())
    assert isinstance(event, CardEvent) and event.kind == 'arrived' and event.uid == '0x0000000C'
    assert hub.listeners == set() and hub.present is event

    async def late_subscriber():               # connects after the card arrived
        stream = hub.subscribe()
        replay = await stream.__anext__()
        await stream.aclose()
        return replay

    assert run(late_subscriber()) is event


def test_selftest_interrupt_is_not_swallowed_when_restore_fails(monkeypatch):
    reader = MifareReader.simulated()

    def interrupted(block, value):
        def card_gone(*args):                         # the restore fails too
            raise GNetPlusError('no card')
        monkeypatch.setattr(reader, 'open_sector', card_gone)
        raise KeyboardInterrupt

    monkeypatch.setattr(reader, 'create_value_block', interrupted)
    with pytest.raises(KeyboardInterrupt):
        run_selftest(reader, write=True)
