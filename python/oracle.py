"""The Hash Zoo Challenge game for your own computer, with the same rules as the page.

The broken hash step is h'(m, x) = AES_m(x): the 16-byte message block m is the
AES-128 key, the 16-byte chaining value x is the AES input, and the
feed-forward XOR of Davies-Meyer (AES_m(x) XOR x) is missing.

Each game draws a new random m and a new random non-zero x and computes the
target y = AES_m(x). Your program gets m and y from info(), may call
inverse(block) once, and must return x. run_game.py runs your program in a
separate Python process, so this game object is never in your program's reach.
"""
from __future__ import annotations

from dataclasses import dataclass
from secrets import token_bytes

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

EXERCISES = ("hash-zoo-free-start-preimage",)
BLOCK_BYTES = 16
INFO_BUDGET = 1
INVERSE_BUDGET = 1
CONSTRUCTION = "h'(m, x) = AES_m(x)"
WIN_TITLE = "Free-start preimage recovered"
LOSS_TITLE = "Preimage rejected"


def _kind(value: object) -> str:
    """The name JavaScript's typeof gives this value on the page."""
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    return "object"


def read_bytes(value: object, where: str, exact: int = BLOCK_BYTES) -> bytes:
    """Read a byte value exactly as the page does (bytes, or a list of numbers 0-255)."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        out = bytes(value)
    elif isinstance(value, (list, tuple)):
        items = []
        for index, item in enumerate(value):
            # As on the page: a number with no fraction part, from 0 to 255 (2.0 counts, True does not).
            if isinstance(item, bool):
                whole = False
            elif isinstance(item, int):
                whole = 0 <= item <= 255
            elif isinstance(item, float):
                whole = item.is_integer() and 0 <= item <= 255
            else:
                whole = False
            if not whole:
                raise ValueError(f"{where}: byte {index} is not a whole number from 0 to 255.")
            items.append(int(item))
        out = bytes(items)
    else:
        raise TypeError(
            f"{where} must be a byte array (Uint8Array or array of numbers 0–255), but it is {_kind(value)}."
        )
    if len(out) != exact:
        blocks = f" ({exact // 16} block{'' if exact == 16 else 's'})" if exact % 16 == 0 and exact > 0 else ""
        raise ValueError(f"Wrong length: {where} must be exactly {exact} bytes{blocks}, but you sent {len(out)}.")
    return out


def _key_block(value: bytes, where: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != BLOCK_BYTES:
        raise ValueError(f"{where} must be exactly {BLOCK_BYTES} bytes.")
    return value


def aes_encrypt_block(key: bytes, value: bytes) -> bytes:
    key = _key_block(key, "Message block / AES key")
    value = _key_block(value, "AES input")
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(value) + encryptor.finalize()


def aes_decrypt_block(key: bytes, value: bytes) -> bytes:
    key = _key_block(key, "Message block / AES key")
    value = _key_block(value, "AES target")
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return decryptor.update(value) + decryptor.finalize()


def davies_meyer(key: bytes, value: bytes) -> bytes:
    """The fixed step with the feed-forward wire: AES_m(x) XOR x."""
    return bytes(a ^ b for a, b in zip(aes_encrypt_block(key, value), value, strict=True))


def _nonzero_block() -> bytes:
    while True:
        value = token_bytes(BLOCK_BYTES)
        if any(value):
            return value


@dataclass(frozen=True)
class Evaluation:
    exact: bool
    target_matches: bool
    feed_forward_blocks_shortcut: bool
    info_calls: int
    inverse_calls: int
    won: bool


def evaluate(answer: bytes, preimage: bytes, message_block: bytes, target: bytes,
             info_calls: int, inverse_calls: int) -> Evaluation:
    """Each part of the win rule, checked on its own (as on the page)."""
    exact = answer == preimage
    target_matches = aes_encrypt_block(message_block, answer) == target
    feed_forward_blocks_shortcut = davies_meyer(message_block, answer) != target
    return Evaluation(
        exact=exact,
        target_matches=target_matches,
        feed_forward_blocks_shortcut=feed_forward_blocks_shortcut,
        info_calls=info_calls,
        inverse_calls=inverse_calls,
        won=(
            exact
            and target_matches
            and feed_forward_blocks_shortcut
            and info_calls == INFO_BUDGET
            and inverse_calls == INVERSE_BUDGET
        ),
    )


def explain(result: Evaluation) -> str:
    """The result text: why the game was won, or the first rule that the answer broke."""
    if result.won:
        return (
            "Your 16 bytes are the hidden input x: AES under the message block maps them to the target. "
            "With the feed-forward XOR put back (Davies–Meyer), the same x gives a different output, "
            "so the shortcut works only without the wire."
        )
    if not result.exact:
        return (
            "Your 16 bytes are not the hidden input x. Find the one block x with AES_m(x) = target "
            "for this game's message block m."
        )
    if not result.target_matches:
        return "AES under the message block does not map your 16 bytes to the target."
    if not result.feed_forward_blocks_shortcut:
        return (
            "With the feed-forward XOR put back, your 16 bytes still reach the target, "
            "so this game cannot show what the wire changes."
        )
    return (
        f"Call info() exactly {INFO_BUDGET} time and inverse(block) exactly {INVERSE_BUDGET} time. "
        f"Your program made {result.info_calls} info call{'' if result.info_calls == 1 else 's'} "
        f"and {result.inverse_calls} inverse call{'' if result.inverse_calls == 1 else 's'}."
    )


@dataclass(frozen=True)
class Outcome:
    won: bool
    title: str
    detail: str
    record: dict


class FreeStartGame:
    """One game. Only info and inverse are offered to your program; finish is the checker."""

    def __init__(self, *, message_block: bytes | None = None, preimage: bytes | None = None) -> None:
        self._message_block = _key_block(
            message_block if message_block is not None else token_bytes(BLOCK_BYTES), "Message block"
        )
        self._preimage = _key_block(preimage if preimage is not None else _nonzero_block(), "Preimage")
        if not any(self._preimage):
            raise ValueError("Preimage must be non-zero so the feed-forward control is a strict mismatch.")
        self._target = aes_encrypt_block(self._message_block, self._preimage)
        self._info_calls = 0
        self._inverse_calls = 0
        self._finished = False

    @classmethod
    def from_fixture(cls, fixture: dict) -> "FreeStartGame":
        return cls(
            message_block=bytes.fromhex(fixture["message_block_hex"]),
            preimage=bytes.fromhex(fixture["preimage_hex"]),
        )

    def _open(self) -> None:
        if self._finished:
            raise RuntimeError("This game has ended. Start a fresh game.")

    def info(self, argument: object = None) -> dict:
        """The public facts of this game. Call it with no argument."""
        self._open()
        self._info_calls += 1
        if self._info_calls > INFO_BUDGET:
            raise RuntimeError(f"This game allows at most {INFO_BUDGET} calls to its public helper oracles.")
        if not (argument is None or (isinstance(argument, list) and not argument)):
            raise TypeError("Call oracle.info() with no argument.")
        return {
            "message_block": self._message_block,
            "target": self._target,
            "block_bytes": BLOCK_BYTES,
            "info_budget": INFO_BUDGET,
            "inverse_budget": INVERSE_BUDGET,
            "construction": CONSTRUCTION,
        }

    def inverse(self, block: object) -> bytes:
        """One AES-128 decryption of a 16-byte block under this game's message block."""
        self._open()
        self._inverse_calls += 1
        if self._inverse_calls > INVERSE_BUDGET:
            raise RuntimeError(
                f"Over budget: this game allows {INVERSE_BUDGET} oracle call, and your program made "
                f"call number {self._inverse_calls} (oracle.inverse). The game ends as an error, never a win."
            )
        return aes_decrypt_block(self._message_block, read_bytes(block, "oracle.inverse(block)"))

    def finish(self, answer: object) -> Outcome:
        """Check the answer once. The game is over afterwards."""
        self._open()
        self._finished = True
        parsed = read_bytes(answer, "recover(oracle) result")
        result = evaluate(parsed, self._preimage, self._message_block, self._target,
                          self._info_calls, self._inverse_calls)
        return Outcome(
            won=result.won,
            title=WIN_TITLE if result.won else LOSS_TITLE,
            detail=explain(result),
            record={
                "exact_preimage": result.exact,
                "target_reproduced": result.target_matches,
                "feed_forward_blocks_shortcut": result.feed_forward_blocks_shortcut,
                "info_calls": result.info_calls,
                "info_budget": INFO_BUDGET,
                "inverse_calls": result.inverse_calls,
                "inverse_budget": INVERSE_BUDGET,
            },
        )


def create_game(exercise: str = EXERCISES[0]) -> FreeStartGame:
    if exercise not in EXERCISES:
        raise ValueError(f"Unknown exercise {exercise!r}; this kit has {', '.join(EXERCISES)}.")
    return FreeStartGame()
