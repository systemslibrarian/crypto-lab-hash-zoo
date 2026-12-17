#!/usr/bin/env python3
from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path

from oracle import INFO_BUDGET, INVERSE_BUDGET, Oracle


def _load_recover(path: Path):
    spec = importlib.util.spec_from_file_location("student_solution", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    recover = getattr(module, "recover", None)
    if not callable(recover):
        raise TypeError("solution must define callable recover(oracle)")
    return recover


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the Hash Zoo free-start preimage game")
    parser.add_argument(
        "solution", nargs="?", type=Path,
        default=Path(__file__).parent / "solutions" / "inverse_once.py",
    )
    parser.add_argument("--trials", type=int, default=3)
    args = parser.parse_args()
    if args.trials < 1 or args.trials > 100:
        parser.error("--trials must be from 1 through 100")

    recover = _load_recover(args.solution.resolve())
    wins = 0
    for index in range(args.trials):
        oracle = Oracle()
        result = oracle.judge(recover(oracle))
        wins += int(result.won)
        print(
            f"trial {index + 1}: {'RECOVERED' if result.won else 'REJECTED'} "
            f"(exact={result.exact}, target={result.target_matches}, "
            f"feed_forward_control={result.feed_forward_blocks_shortcut}, "
            f"info_calls={result.info_calls}/{INFO_BUDGET}, "
            f"inverse_calls={result.inverse_calls}/{INVERSE_BUDGET})"
        )
    print(f"successes: {wins}/{args.trials}")
    return 0 if wins == args.trials else 1


if __name__ == "__main__":
    raise SystemExit(main())
