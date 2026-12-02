# Cashless canteen wallet

Build a prepaid canteen card: issue cards with their own keys, top them up at
the office, pay at the till, and survive a card snatched away in the middle of
a payment. About 30 minutes.

The finished script is
[`examples/11_canteen_wallet.py`](https://github.com/SparkDrago05/mifarepy/blob/main/examples/11_canteen_wallet.py).
Try it without any hardware:

```text
$ python examples/11_canteen_wallet.py demo
Issued card 0x5A5A0001: balance 0.00
Card 0x5A5A0001: +5.00, balance 5.00
Card 0x5A5A0001: paid 1.20, balance 3.80
Card 0x5A5A0001: declined, balance 3.80 is less than 10.00

Pulling the card away in the middle of a payment...
  card left mid-write
  (repaired: the main block was damaged (an interrupted change); restored the balance from the backup)
Card 0x5A5A0001: balance 3.80

Without the right keys the wallet cannot be read or charged:
  AuthenticationError: Key error
Card 0x5A5A0001: sector 2 back to factory keys and empty
```

## The design

| Piece | What it does |
|---|---|
| [`Wallet`](../applications.md#a-wallet-that-survives-a-pulled-card) | Keeps the balance twice (main and backup block of sector 2) and repairs it after an interrupted payment |
| Per-card keys | `diversify_key()` derives each card's keys from one master secret and the card's UID, so copying one card's keys opens nothing else |
| Access bits | Key A may read, Key B may write; only Key B can change the keys |
| Ledger | Every top-up and payment is also saved in SQLite, so a card whose balance disagrees with the ledger is flagged |

Amounts are whole cents: 500 is 5.00.

## 1. Make a master secret

```bash
pip install mifarepy
export CANTEEN_MASTER_KEY=$(python -c "import os; print(os.urandom(16).hex())")
```

Every card key comes from this secret. Store it like a password (a secrets
manager, or an environment file only the till's user can read). If you lose
it, you can't open your own cards; if it leaks, anyone can.

## 2. Issue a card

```bash
python examples/11_canteen_wallet.py issue
```

What `issue` does:

```python
uid = reader.get_uid()
key_a = diversify_key(master, uid, sector=2, key_type='A')
key_b = diversify_key(master, uid, sector=2, key_type='B')

reader.authenticate_sector(2, FACTORY_KEY)
reader.write_trailer(key_a, key_b, AccessBits.build(data='write-b', trailer='key-b'))

ring = KeyRing(keys=[], sectors={2: {'A': key_a, 'B': key_b}})
Wallet(reader, 2, keys=ring).create(0)
```

`write_trailer()` refuses access bits that would lock the sector, writes the
new trailer, then logs in with the new key to check it took.

## 3. Top up and pay

```bash
python examples/11_canteen_wallet.py topup 500     # +5.00
python examples/11_canteen_wallet.py pay 120       # -1.20
python examples/11_canteen_wallet.py balance
```

```python
uid, wallet = wallet_for(reader, master)          # derives this card's keys
try:
    balance = wallet.spend(120)
except InsufficientFundsError as exc:
    print('Declined, balance', exc.balance)
```

The wallet reads with Key A and switches to Key B for the write, because the
access bits only let Key B write.

## 4. When the card is pulled away mid-payment

A payment writes the main block, checks it, then writes the backup block.
If the card leaves the field in between, the next read sees which copy is
whole and newer:

* main block damaged: the payment didn't happen; the backup is copied back;
* backup damaged or older: the payment happened; the main block is copied over.

On a real PCR310U this was tested by pulling the card away 8 times during
1,100 payments: every balance came out right.

To test your own code for this without a reader, the simulator can stop a
write part-way:

```python
reader.serial.tear_next_write(keep=5)      # the next block write stops after 5 bytes
```

## 5. Check against the ledger

The card is convenient, not authoritative: anyone with the tools can copy a
MIFARE Classic card, including its balance. The example logs every change in
SQLite and warns when a card disagrees:

```text
  WARNING: card says 9.50, ledger says 3.80
```

For a real canteen, keep the ledger on a server, reconcile it daily, and block
cards that disagree.

!!! warning "On a PCR310U, use Key B for every change"
    This reader's own increment and decrement commands get the arithmetic
    wrong, so mifarepy reads the value and writes the new one. That needs the
    write right, which the access bits give only to Key B. See
    [Keys and access bits](../keys-and-access.md#when-the-card-says-no).

## 6. Return a spare card to factory settings

```bash
python examples/11_canteen_wallet.py reset
```

This logs in with the card's Key B, writes the factory keys and access bits
back, and clears the wallet blocks.
