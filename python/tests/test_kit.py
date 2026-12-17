from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import (  # noqa: E402
    BLOCK_BYTES,
    INFO_BUDGET,
    INVERSE_BUDGET,
    Oracle,
    aes_decrypt_block,
    aes_encrypt_block,
)


def _load_solution():
    path = ROOT / "solutions" / "inverse_once.py"
    spec = importlib.util.spec_from_file_location("hash_zoo_solution", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HashZooKitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture = json.loads((ROOT / "fixtures" / "nist-block.json").read_text())
        cls.solution = _load_solution()

    def test_contract_constants(self) -> None:
        self.assertEqual((BLOCK_BYTES, INFO_BUDGET, INVERSE_BUDGET), (16, 1, 1))

    def test_published_fixture_encrypts_and_decrypts(self) -> None:
        fixture = self.fixture
        key = bytes.fromhex(fixture["message_block_hex"])
        preimage = bytes.fromhex(fixture["preimage_hex"])
        target = bytes.fromhex(fixture["target_hex"])
        self.assertEqual(aes_encrypt_block(key, preimage), target)
        self.assertEqual(aes_decrypt_block(key, target), preimage)

    def test_known_solution_recovers_fixture_and_fresh_games(self) -> None:
        for oracle in [Oracle.from_fixture(self.fixture), Oracle(), Oracle()]:
            result = oracle.judge(self.solution.recover(oracle))
            self.assertTrue(result.won)
            self.assertTrue(result.exact)
            self.assertTrue(result.target_matches)
            self.assertTrue(result.feed_forward_blocks_shortcut)
            self.assertEqual(result.info_calls, 1)
            self.assertEqual(result.inverse_calls, 1)

    def test_wrong_shapes_repeats_and_result_types_fail_closed(self) -> None:
        with self.assertRaisesRegex(TypeError, "must be bytes"):
            Oracle.from_fixture(self.fixture).inverse("00" * 16)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "exactly 16 bytes"):
            Oracle.from_fixture(self.fixture).inverse(bytes(15))

        over = Oracle.from_fixture(self.fixture)
        target = over.info()["target"]
        over.inverse(target)
        with self.assertRaisesRegex(RuntimeError, "at most 1"):
            over.inverse(target)

        with self.assertRaisesRegex(TypeError, "must be bytes"):
            Oracle.from_fixture(self.fixture).judge("not bytes")
        with self.assertRaisesRegex(ValueError, "exactly 16 bytes"):
            Oracle.from_fixture(self.fixture).judge(bytes(15))
        with self.assertRaisesRegex(ValueError, "must be non-zero"):
            Oracle(message_block=bytes(16), preimage=bytes(16))

    def test_fixed_zero_control_is_rejected(self) -> None:
        result = Oracle.from_fixture(self.fixture).judge(bytes(16))
        self.assertFalse(result.won)
        self.assertFalse(result.exact)
        self.assertFalse(result.target_matches)

        fixture = self.fixture
        direct = Oracle.from_fixture(fixture).judge(bytes.fromhex(fixture["preimage_hex"]))
        self.assertFalse(direct.won)
        self.assertTrue(direct.exact)
        self.assertEqual((direct.info_calls, direct.inverse_calls), (0, 0))


if __name__ == "__main__":
    unittest.main()
