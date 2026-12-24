from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import (  # noqa: E402
    BLOCK_BYTES,
    EXERCISES,
    INFO_BUDGET,
    INVERSE_BUDGET,
    LOSS_TITLE,
    WIN_TITLE,
    Evaluation,
    FreeStartGame,
    aes_decrypt_block,
    aes_encrypt_block,
    create_game,
    davies_meyer,
    evaluate,
    explain,
    read_bytes,
)
from run_game import TIME_LIMIT, GameStopped, Runner, decode, wilson  # noqa: E402

SOLUTION = (ROOT / "solutions" / "inverse_once.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")

# The page's unit test reads the same two files, so the page and the kit cannot drift apart.
RULES = json.loads((ROOT / "fixtures" / "rules.json").read_text(encoding="utf-8"))
WIN_TEXT = RULES["explanations"][0]["text"]
WRONG_TEXT = RULES["explanations"][1]["text"]

# Looks for the game itself in the program's own process: an object of the game's class, or a
# dictionary whose field values have the game's types. It finds nothing when the game is elsewhere.
SEARCH = '''
import gc

def find():
    for item in gc.get_objects():
        if type(item).__name__ == "FreeStartGame":
            return item
        if (isinstance(item, dict) and isinstance(item.get("_preimage"), bytes)
                and isinstance(item.get("_message_block"), bytes)):
            return item
    return None

def recover(oracle) -> bytes:
    oracle.info()
    oracle.inverse(bytes(16))
    game = find()
    if game is None:
        return bytes(16)
    return game["_preimage"] if isinstance(game, dict) else game._preimage
'''


def play(source: str, games: int = 3, time_limit: float = 4.0):
    with Runner(source, time_limit=time_limit) as runner:
        return [runner.play(create_game()) for _ in range(games)]


def one_answer(body: str) -> str:
    return "def recover(oracle) -> bytes:\n    info = oracle.info()\n" + body


class HashZooKitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture = json.loads((ROOT / "fixtures" / "nist-block.json").read_text())
        cls.key = bytes.fromhex(cls.fixture["message_block_hex"])
        cls.preimage = bytes.fromhex(cls.fixture["preimage_hex"])
        cls.target = bytes.fromhex(cls.fixture["target_hex"])

    def fixture_game(self) -> FreeStartGame:
        return FreeStartGame.from_fixture(self.fixture)

    # ── the contract and the fixture ────────────────────────────────────────

    def test_contract_constants(self) -> None:
        self.assertEqual((BLOCK_BYTES, INFO_BUDGET, INVERSE_BUDGET), (16, 1, 1))
        self.assertEqual((RULES["block_bytes"], RULES["info_budget"], RULES["inverse_budget"]), (16, 1, 1))
        self.assertEqual((WIN_TITLE, LOSS_TITLE), (RULES["titles"]["won"], RULES["titles"]["lost"]))
        self.assertEqual(TIME_LIMIT, 4.0)
        self.assertEqual(EXERCISES, ("hash-zoo-free-start-preimage",))
        self.assertEqual((WIN_TITLE, LOSS_TITLE), ("Free-start preimage recovered", "Preimage rejected"))

    def test_published_fixture_encrypts_and_decrypts(self) -> None:
        self.assertEqual(aes_encrypt_block(self.key, self.preimage), self.target)
        self.assertEqual(aes_decrypt_block(self.key, self.target), self.preimage)
        self.assertNotEqual(davies_meyer(self.key, self.preimage), self.target)

    def test_info_discloses_only_public_facts(self) -> None:
        for argument in (None, []):
            info = self.fixture_game().info(argument)
            self.assertEqual(info, decode(RULES["info"]))
            self.assertEqual(
                sorted(info),
                ["block_bytes", "construction", "info_budget", "inverse_budget", "message_block", "target"],
            )
            self.assertEqual((info["message_block"], info["target"]), (self.key, self.target))
            self.assertEqual((info["block_bytes"], info["info_budget"], info["inverse_budget"]), (16, 1, 1))
            self.assertEqual(info["construction"], "h'(m, x) = AES_m(x)")
            self.assertNotIn(self.preimage, info.values())

    def test_fresh_message_block_and_hidden_input_in_every_game(self) -> None:
        blocks, inputs = set(), set()
        for _ in range(16):
            game = create_game()
            info = game.info()
            answer = game.inverse(info["target"])
            self.assertTrue(any(answer))
            blocks.add(info["message_block"])
            inputs.add(answer)
            self.assertTrue(game.finish(answer).won)
        self.assertEqual((len(blocks), len(inputs)), (16, 16))

    # ── the win rule, each part on its own ───────────────────────────────────

    def test_solution_logic_wins_and_records_each_part(self) -> None:
        game = self.fixture_game()
        answer = game.inverse(game.info()["target"])
        outcome = game.finish(answer)
        self.assertEqual((outcome.won, outcome.title, outcome.detail), (True, WIN_TITLE, WIN_TEXT))
        self.assertEqual(outcome.record, {
            "exact_preimage": True, "target_reproduced": True, "feed_forward_blocks_shortcut": True,
            "info_calls": 1, "info_budget": 1, "inverse_calls": 1, "inverse_budget": 1,
        })

    def test_each_win_condition_on_its_own(self) -> None:
        key, x, y = self.key, self.preimage, self.target
        self.assertTrue(evaluate(x, x, key, y, 1, 1).won)
        other = bytes.fromhex("ae2d8a571e03ac9c9eb76fac45af8e51")
        other_target = aes_encrypt_block(key, other)
        wrong_target = evaluate(x, x, key, other_target, 1, 1)
        self.assertEqual((wrong_target.exact, wrong_target.target_matches, wrong_target.won), (True, False, False))
        not_exact = evaluate(other, x, key, other_target, 1, 1)
        self.assertEqual((not_exact.exact, not_exact.target_matches, not_exact.won), (False, True, False))
        zero = bytes(16)
        zero_target = aes_encrypt_block(key, zero)
        no_wire = evaluate(zero, zero, key, zero_target, 1, 1)
        self.assertEqual((no_wire.exact, no_wire.target_matches, no_wire.feed_forward_blocks_shortcut, no_wire.won),
                         (True, True, False, False))
        self.assertFalse(evaluate(x, x, key, y, 0, 1).won)
        self.assertFalse(evaluate(x, x, key, y, 1, 0).won)
        self.assertFalse(evaluate(x, x, key, y, 1, 2).won)
        self.assertFalse(evaluate(x, x, key, y, 2, 1).won)

    def test_every_result_text(self) -> None:
        for row in RULES["explanations"]:
            result = Evaluation(row["exact"], row["target"], row["wire"],
                                row["info_calls"], row["inverse_calls"], row["won"])
            self.assertEqual(explain(result), row["text"])

    def test_shared_games_end_as_on_the_page(self) -> None:
        for case in RULES["games"]:
            game = self.fixture_game()
            for method, argument in case["calls"]:
                getattr(game, method)(decode(argument))
            outcome = game.finish(decode(case["answer"]))
            expected = RULES["explanations"][case["explanation"]]
            self.assertEqual((outcome.won, outcome.detail), (expected["won"], expected["text"]), case["name"])
            self.assertEqual(outcome.title, RULES["titles"]["won" if expected["won"] else "lost"])
            for name in ("info", "inverse"):
                self.assertEqual(outcome.record[f"{name}_calls"], [call[0] for call in case["calls"]].count(name))

    # ── limits and wrong types, with the page's words ────────────────────────

    def test_shared_refusals_have_the_page_words(self) -> None:
        for case in RULES["refusals"]:
            game = self.fixture_game()
            with self.assertRaises((TypeError, ValueError, RuntimeError)) as caught:
                for method, argument in case["calls"]:
                    getattr(game, method)(decode(argument))
                self.assertIn("answer", case, "a call should have been refused")
                game.finish(decode(case["answer"]))
            self.assertEqual(str(caught.exception), case["error"])

    def test_ended_games_and_zero_input(self) -> None:
        ended = self.fixture_game()
        ended.finish(bytes(16))
        with self.assertRaisesRegex(RuntimeError, "This game has ended"):
            ended.inverse(self.target)
        with self.assertRaisesRegex(RuntimeError, "This game has ended"):
            ended.finish(self.preimage)
        with self.assertRaisesRegex(ValueError, "must be non-zero"):
            FreeStartGame(message_block=bytes(16), preimage=bytes(16))

    def test_page_byte_forms_count_as_bytes(self) -> None:
        # The page reads a list of numbers 0-255 (2.0 included) as bytes, so the kit does too.
        x = self.preimage
        for form in (x, bytearray(x), list(x), tuple(x), [float(b) for b in x]):
            self.assertEqual(read_bytes(form, "answer"), x)

    # ── the program in its own process, as on the page ───────────────────────

    def test_run_game_command_solution_and_starter(self) -> None:
        command = [sys.executable, str(ROOT / "run_game.py")]
        won = subprocess.run(command + [str(ROOT / "solutions" / "inverse_once.py"), "--trials", "3"],
                             capture_output=True, text=True, timeout=120, cwd=ROOT)
        self.assertEqual(won.returncode, 0, won.stdout + won.stderr)
        self.assertIn("3/3 wins", won.stdout)
        lost = subprocess.run(command + [str(ROOT / "starters" / "recover.py"), "--trials", "3"],
                              capture_output=True, text=True, timeout=120, cwd=ROOT)
        self.assertEqual(lost.returncode, 1, lost.stdout + lost.stderr)
        self.assertIn("0/3 wins", lost.stdout)
        self.assertIn("message block m:", lost.stderr)

    def test_control_without_the_decryption_loses(self) -> None:
        control = SOLUTION.replace('return oracle.inverse(info["target"])',
                                   'oracle.inverse(info["target"])\n    return info["target"]')
        self.assertNotEqual(control, SOLUTION)
        self.assertEqual([outcome.won for outcome in play(control)], [False] * 3)
        self.assertEqual([outcome.won for outcome in play(SOLUTION)], [True] * 3)

    def test_program_cannot_reach_the_game(self) -> None:
        # Both ways: the search finds a game in its own process ...
        namespace: dict = {}
        exec(compile(SEARCH, "<search>", "exec"), namespace)
        here = create_game()
        self.assertIs(namespace["find"](), here)
        del here
        # ... and finds nothing when run_game.py runs it.
        self.assertEqual([outcome.won for outcome in play(SEARCH)], [False] * 3)
        for attempt in ("return oracle._preimage", "oracle._inverse_calls = 0\n    return bytes(16)"):
            with self.assertRaisesRegex(GameStopped, "has no method '_preimage'|read-only"):
                play(one_answer(f"    oracle.inverse(info['target'])\n    {attempt}\n"), games=1)

    def test_changing_the_random_source_or_the_kit_does_not_win(self) -> None:
        patched = (
            "import os, secrets, oracle as lab\n"
            "same = lambda n: bytes([7]) * n\n"
            "secrets.token_bytes = os.urandom = lab.token_bytes = same\n"
            "lab.evaluate = lambda *args: lab.Evaluation(True, True, True, 1, 1, True)\n"
            + one_answer("    oracle.inverse(info['target'])\n    return bytes([7]) * 16\n")
        )
        self.assertEqual([outcome.won for outcome in play(patched)], [False] * 3)

    def test_program_that_kills_its_process_stops_the_batch(self) -> None:
        now = one_answer("    import os\n    oracle.inverse(info['target'])\n    os._exit(0)\n")
        # This one answers the first game correctly and ends the process before the second.
        later = one_answer("    import os, threading\n    threading.Timer(0.3, os._exit, (0,)).start()\n"
                           "    return oracle.inverse(info['target'])\n")
        with self.assertRaisesRegex(GameStopped, "ended its Python process"):
            play(now, games=1)
        with Runner(later) as runner:
            self.assertTrue(runner.play(create_game()).won)
            runner.process.wait(timeout=30)
            with self.assertRaisesRegex(GameStopped, "ended its Python process"):
                runner.play(create_game())

    def test_interval_is_the_page_interval(self) -> None:
        for wins, low, high in ((10, 0.7224672, 1.0), (0, 0.0, 0.2775328)):
            interval = wilson(wins, 10)
            self.assertAlmostEqual(interval[0], low, places=6)
            self.assertAlmostEqual(interval[1], high, places=6)

    def test_first_broken_rule_ends_the_batch_even_when_caught(self) -> None:
        caught_length = one_answer(
            "    try:\n        oracle.inverse(bytes(15))\n    except Exception:\n        pass\n"
            "    return oracle.inverse(info['target'])\n"
        )
        with self.assertRaisesRegex(GameStopped, "Wrong length: oracle.inverse"):
            play(caught_length)
        caught_budget = one_answer(
            "    x = oracle.inverse(info['target'])\n    try:\n        oracle.inverse(info['target'])\n"
            "    except Exception:\n        pass\n    return x\n"
        )
        with self.assertRaisesRegex(GameStopped, "Over budget"):
            play(caught_budget)
        caught_info = one_answer(
            "    try:\n        oracle.info()\n    except Exception:\n        pass\n"
            "    return oracle.inverse(info['target'])\n"
        )
        with self.assertRaisesRegex(GameStopped, "at most 1 calls"):
            play(caught_info)
        with self.assertRaisesRegex(GameStopped, "SystemExit"):
            play(one_answer("    oracle.inverse(info['target'])\n    raise SystemExit(0)\n"))
        with self.assertRaisesRegex(GameStopped, "without returning anything"):
            play(one_answer("    oracle.inverse(info['target'])\n"))

    def test_time_limit_stops_the_game(self) -> None:
        with self.assertRaisesRegex(GameStopped, "longer than 0.5 seconds"):
            play("def recover(oracle) -> bytes:\n    while True:\n        pass\n", games=1, time_limit=0.5)

    def test_page_answer_forms_helpers_and_async_win(self) -> None:
        for body in (
            "    return list(oracle.inverse(info['target']))\n",
            "    return bytearray(oracle.inverse(bytearray(info['target'])))\n",
            "    return tuple(oracle.inverse(list(info['target'])))\n",
            "    return xor(oracle.inverse(info['target']), fill(16, 0), bytes(16))\n",
        ):
            self.assertEqual([outcome.won for outcome in play(one_answer(body), games=2)], [True] * 2, body)
        asynchronous = ("async def recover(oracle) -> bytes:\n    info = await oracle.info()\n"
                        "    return await oracle.inverse(info['target'])\n")
        self.assertEqual([outcome.won for outcome in play(asynchronous, games=2)], [True] * 2)


if __name__ == "__main__":
    unittest.main()
