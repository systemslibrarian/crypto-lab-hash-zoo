# Hash Zoo Python kit

The same game as the Challenge on the Hash Zoo page, on your own computer.

## Start here

You need Python 3.10 or newer. The game uses one package for AES:

```sh
python3 -m pip install -r requirements.txt
python3 run_game.py starters/recover.py
```

The starter wins no game. Write your attack in `starters/recover.py` (or in a
copy) and run it again. `python3 run_game.py solutions/inverse_once.py` runs the
worked solution; open it only when you want to see one answer.

## The exercise

The broken hash step is `h'(m, x) = AES_m(x)`. The 16-byte message block `m`
is the AES-128 key and the 16-byte chaining value `x` is the AES input. The
Davies–Meyer step of Section D also XORs `x` into the output,
`h(m, x) = AES_m(x) XOR x`. Here that feed-forward XOR is missing.

Each game draws a new random message block `m` (Section D calls it `k`) and a
new random non-zero `x`, and computes the target `y = AES_m(x)`. Your program
gets `m` and `y`, and must return `x`. The game itself never shows `x` to your
program.

Write `def recover(oracle) -> bytes:`. The `oracle` has two methods:

- `oracle.info()` returns a dict: `message_block` (`m`, 16 bytes), `target`
  (`y`, 16 bytes), `block_bytes` (16), `info_budget` (1), `inverse_budget` (1)
  and `construction` (the text `h'(m, x) = AES_m(x)`).
- `oracle.inverse(block)` takes one 16-byte block and returns 16 bytes: one
  AES-128 decryption of the block under this game's key `m`.

Return exactly 16 bytes. Hex text is not the answer type:
`bytes.fromhex("00" * 16)` is 16 zero bytes, while `"00" * 16` is a string.
A list of 16 numbers from 0 to 255 also counts as bytes, as on the page.

## How to win

You win a game when all of these hold:

1. Your 16 bytes are exactly the hidden `x`.
2. AES under `m` maps your bytes to the target `y` (the checker encrypts them again).
3. With the feed-forward XOR put back, your bytes do not reach `y`
   (`AES_m(x) XOR x` differs from `y`, because `x` is never all zero).
4. Your program called `info()` exactly once and `inverse(block)` exactly once.

If your program skips one of these calls, the game is lost. A second call or a
block that is not 16 bytes ends the game as an error, even if your program
catches it. So does an exception that your program does not catch, `exit()`, a
wrong answer type, or more than 4 seconds in one game. An error is never a win
and is not counted as a loss: the whole batch stops, as on the page.

A random guess of `x` is right with probability about 2^-128, so a program
without the idea should win no game.

## What is in the kit

- `run_game.py` plays fresh games and counts the wins (`--trials 20` for 20
  games; the default is 10). Your program runs in a separate Python process: it
  gets the `oracle` and nothing else, as on the page. The helpers `hex`, `xor`,
  `blocks`, `concat`, `equal`, `complement` and `fill` are in scope, as on the
  page. Exit status: 0 when every game was won, 1 when a game was lost, 2 when
  the batch stopped at a broken rule.
- `oracle.py` is the game and its checker, with the same rules and texts as the page.
- `starters/recover.py` is where you start. `solutions/inverse_once.py` is a
  worked solution with comments.
- `labkit/helpers.py` holds the byte helpers.
- `fixtures/nist-block.json` is a published AES-128 block (NIST SP 800-38A,
  F.1.1, block 1). `fixtures/rules.json` lists games, refusals and result texts.
  The page's tests and `tests/test_kit.py` both check both files.
- `tests/test_kit.py` tests the kit: `python3 -m unittest discover -s tests`.

This is a free-start attack on a deliberately broken teaching step. It is not a
preimage attack on AES, on Davies–Meyer, or on the whole hash, which always
starts from a fixed IV.
