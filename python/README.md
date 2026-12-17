# Hash Zoo Python kit

Install the one pinned dependency, implement `def recover(oracle) -> bytes:` in
`starters/recover.py`, then run the game:

```sh
python3 -m pip install -r requirements.txt
python3 run_game.py starters/recover.py --trials 3
```

`oracle.info()` returns a fresh public 16-byte message block (the AES-128 key),
the 16-byte target, and the one-query budget. `oracle.inverse(block)` accepts
one 16-byte AES target and decrypts it under that trial's message block. Return
the unique 16-byte input whose encryption equals the published target.

Success requires exactly one info call and exactly one inverse call. The
included solution uses that call pattern. The runner independently
encrypts the returned block, compares it with the hidden preimage, and verifies
that Davies–Meyer feed-forward would change the target. Every trial samples a
fresh key and fresh non-zero preimage. This is a free-start attack on an
intentionally stripped teaching construction, not a preimage attack on AES or
on the fixed-IV hash.
