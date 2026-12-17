"""Home-practice model of the Hash Zoo free-start preimage Challenge."""
from __future__ import annotations

from dataclasses import dataclass
from secrets import token_bytes

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BLOCK_BYTES = 16
INFO_BUDGET = 1
INVERSE_BUDGET = 1


def _block(value: object, where: str) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError(f"{where} must be bytes")
    if len(value) != BLOCK_BYTES:
        raise ValueError(f"{where} must be exactly {BLOCK_BYTES} bytes")
    return value


def aes_encrypt_block(key: bytes, value: bytes) -> bytes:
    key = _block(key, "message block")
    value = _block(value, "AES input")
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(value) + encryptor.finalize()


def aes_decrypt_block(key: bytes, value: bytes) -> bytes:
    key = _block(key, "message block")
    value = _block(value, "AES target")
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return decryptor.update(value) + decryptor.finalize()


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def _nonzero_block() -> bytes:
    while True:
        value = token_bytes(BLOCK_BYTES)
        if any(value):
            return value


@dataclass(frozen=True)
class TrialResult:
    won: bool
    exact: bool
    target_matches: bool
    feed_forward_blocks_shortcut: bool
    info_calls: int
    inverse_calls: int


class Oracle:
    def __init__(
        self,
        *,
        message_block: bytes | None = None,
        preimage: bytes | None = None,
    ) -> None:
        self._message_block = _block(
            message_block if message_block is not None else token_bytes(BLOCK_BYTES),
            "message block",
        )
        self._preimage = _block(
            preimage if preimage is not None else _nonzero_block(),
            "preimage",
        )
        if not any(self._preimage):
            raise ValueError("preimage must be non-zero so feed-forward is a strict mismatch")
        self._target = aes_encrypt_block(self._message_block, self._preimage)
        self._info_calls = 0
        self._inverse_calls = 0

    @classmethod
    def from_fixture(cls, fixture: dict) -> "Oracle":
        return cls(
            message_block=bytes.fromhex(fixture["message_block_hex"]),
            preimage=bytes.fromhex(fixture["preimage_hex"]),
        )

    def info(self) -> dict:
        self._info_calls += 1
        if self._info_calls > INFO_BUDGET:
            raise RuntimeError("call oracle.info() at most once")
        return {
            "message_block": self._message_block,
            "target": self._target,
            "block_bytes": BLOCK_BYTES,
            "info_budget": INFO_BUDGET,
            "inverse_budget": INVERSE_BUDGET,
            "construction": "h'(m, x) = AES_m(x)",
        }

    def inverse(self, block: bytes) -> bytes:
        block = _block(block, "oracle.inverse(block)")
        self._inverse_calls += 1
        if self._inverse_calls > INVERSE_BUDGET:
            raise RuntimeError(f"this game allows at most {INVERSE_BUDGET} inverse query")
        return aes_decrypt_block(self._message_block, block)

    def judge(self, returned: object) -> TrialResult:
        answer = _block(returned, "recover(oracle) result")
        exact = answer == self._preimage
        encrypted = aes_encrypt_block(self._message_block, answer)
        target_matches = encrypted == self._target
        feed_forward_blocks_shortcut = _xor(encrypted, answer) != self._target
        return TrialResult(
            won=(
                exact
                and target_matches
                and feed_forward_blocks_shortcut
                and self._info_calls == INFO_BUDGET
                and self._inverse_calls == INVERSE_BUDGET
            ),
            exact=exact,
            target_matches=target_matches,
            feed_forward_blocks_shortcut=feed_forward_blocks_shortcut,
            info_calls=self._info_calls,
            inverse_calls=self._inverse_calls,
        )
