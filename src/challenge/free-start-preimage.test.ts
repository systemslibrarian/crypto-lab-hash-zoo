/// <reference types="node" />

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { aesEncryptBlock, daviesMeyer, equalBytes } from '../blockcipher/dm.js';
import {
  BLOCK_BYTES,
  INFO_BUDGET,
  INVERSE_BUDGET,
  LOSS_TITLE,
  WIN_TITLE,
  createFreeStartPreimageChallenge,
  evaluateFreeStartPreimage,
  explainFreeStartPreimage,
  type FreeStartEvaluation,
} from './free-start-preimage.js';

const contractOwner = 'pins one info call, one inverse query and an exact 16-byte answer';
const recoveryOwner = 'accepts the one-decryption preimage and rejects a fixed control';
const schemaOwner = 'enforces strict info, inverse and result schemas';
const evidenceOwner = 'requires exact equality, target reproduction and a strict feed-forward mismatch';
const parityOwner = 'plays every shared case of python/fixtures/rules.json as the kit does';
const infoOwner = 'info() discloses only the public message block, target and limits';
const freshOwner = 'draws a fresh message block and a fresh hidden input in every game';
const explainOwner = 'explains every result with its own text and title';

const hexOf = (value: Uint8Array): string => Buffer.from(value).toString('hex');

const fromHex = (value: string): Uint8Array => Uint8Array.from(
  value.match(/../g) ?? [],
  (pair) => Number.parseInt(pair, 16),
);

// The kit reads the same two files.
const readFixture = (name: string): unknown =>
  JSON.parse(readFileSync(resolve('python/fixtures', name), 'utf8'));
const nist = readFixture('nist-block.json') as Record<string, string>;
const key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
const preimage = fromHex('6bc1bee22e409f96e93d7e117393172a');
const target = fromHex('3ad77bb40d7a3660a89ecaf32466ef97');

type Call = readonly ['info' | 'inverse', unknown];
interface Rules {
  readonly block_bytes: number;
  readonly info_budget: number;
  readonly inverse_budget: number;
  readonly titles: { readonly won: string; readonly lost: string };
  readonly info: unknown;
  readonly explanations: ReadonlyArray<{
    exact: boolean; target: boolean; wire: boolean; info_calls: number; inverse_calls: number; won: boolean; text: string;
  }>;
  readonly games: ReadonlyArray<{ name: string; explanation: number; calls: readonly Call[]; answer: unknown }>;
  readonly refusals: ReadonlyArray<{ calls: readonly Call[]; answer?: unknown; error: string }>;
}
const rules = readFixture('rules.json') as Rules;

/** Bytes are written as {"__bytes__": hex} in the fixture, as in the kit's messages. */
const revive = (value: unknown): unknown => {
  if (Array.isArray(value)) return value.map(revive);
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    if (typeof record.__bytes__ === 'string') return fromHex(record.__bytes__);
    return Object.fromEntries(Object.entries(record).map(([name, item]) => [name, revive(item)]));
  }
  return value;
};

describe('Hash Zoo free-start preimage Challenge', () => {
  it(contractOwner, () => {
    expect(BLOCK_BYTES).toBe(16);
    expect(INFO_BUDGET).toBe(1);
    expect(INVERSE_BUDGET).toBe(1);
    expect([rules.block_bytes, rules.info_budget, rules.inverse_budget]).toEqual([16, 1, 1]);
  });

  it('uses the published AES-128 block as a cross-language fixture', () => {
    expect([nist.message_block_hex, nist.preimage_hex, nist.target_hex])
      .toEqual([key, preimage, target].map(hexOf));
    expect(aesEncryptBlock(key, preimage)).toEqual(target);
    expect(equalBytes(daviesMeyer(key, preimage), target)).toBe(false);
  });

  it(recoveryOwner, async () => {
    const game = createFreeStartPreimageChallenge({ messageBlock: key, preimage });
    const info = await game.oracles.info(null) as unknown as { target: Uint8Array };
    const answer = await game.oracles.inverse(info.target) as Uint8Array;
    expect(answer).toEqual(preimage);
    await expect(game.finish(game.parseResult(answer))).resolves.toMatchObject({
      won: true,
      record: {
        exact_preimage: true,
        target_reproduced: true,
        feed_forward_blocks_shortcut: true,
        info_calls: 1,
        info_budget: 1,
        inverse_calls: 1,
        inverse_budget: 1,
      },
    });

    const control = createFreeStartPreimageChallenge({ messageBlock: key, preimage });
    await control.oracles.info(null);
    await expect(control.finish(control.parseResult(new Uint8Array(BLOCK_BYTES)))).resolves.toMatchObject({
      won: false,
    });
  });

  it(schemaOwner, async () => {
    const badInfo = createFreeStartPreimageChallenge({ messageBlock: key, preimage });
    await expect(badInfo.oracles.info('argument')).rejects.toThrow('with no argument');

    const repeatedInfo = createFreeStartPreimageChallenge({ messageBlock: key, preimage });
    await repeatedInfo.oracles.info(null);
    await expect(repeatedInfo.oracles.info(null)).rejects.toThrow('at most 1 calls');

    const malformed = createFreeStartPreimageChallenge({ messageBlock: key, preimage });
    await expect(malformed.oracles.inverse(new Uint8Array(15))).rejects.toThrow('oracle.inverse(block)');

    const over = createFreeStartPreimageChallenge({ messageBlock: key, preimage });
    await over.oracles.inverse(target);
    await expect(over.oracles.inverse(target)).rejects.toThrow('Over budget');

    const result = createFreeStartPreimageChallenge({ messageBlock: key, preimage });
    expect(() => result.parseResult(new Uint8Array(15))).toThrow('recover(oracle) result');
    expect(() => result.parseResult('6bc1bee22e409f96e93d7e117393172a')).toThrow('byte array');
    // A Python list of 16 numbers arrives as an array and counts as bytes, as in the kit.
    expect(result.parseResult(Array.from(preimage))).toEqual(preimage);
    expect(() => result.parseResult([true, ...Array.from(preimage).slice(1)])).toThrow('byte 0 is not a whole number');
    expect(() => createFreeStartPreimageChallenge({ messageBlock: key, preimage: new Uint8Array(16) }))
      .toThrow('must be non-zero');
  });

  it('samples fresh non-zero preimages whose public targets match', async () => {
    const seen = new Set<string>();
    for (let index = 0; index < 32; index += 1) {
      const game = createFreeStartPreimageChallenge();
      const info = await game.oracles.info(null) as unknown as {
        message_block: Uint8Array;
        target: Uint8Array;
      };
      const answer = await game.oracles.inverse(info.target) as Uint8Array;
      expect(answer.some((byte) => byte !== 0)).toBe(true);
      expect(aesEncryptBlock(info.message_block, answer)).toEqual(info.target);
      seen.add(Buffer.from(info.target).toString('hex'));
    }
    expect(seen.size).toBe(32);
  });

  it(evidenceOwner, () => {
    const oneEach = [
      { method: 'info' } as never,
      { method: 'inverse' } as never,
    ];
    const exact = evaluateFreeStartPreimage(preimage, preimage, key, target, oneEach);
    expect(exact).toMatchObject({
      exact: true,
      targetMatches: true,
      feedForwardBlocksShortcut: true,
      won: true,
    });

    const another = fromHex('ae2d8a571e03ac9c9eb76fac45af8e51');
    const anotherTarget = aesEncryptBlock(key, another);
    expect(evaluateFreeStartPreimage(preimage, preimage, key, anotherTarget, oneEach))
      .toMatchObject({ exact: true, targetMatches: false, won: false });
    expect(evaluateFreeStartPreimage(another, preimage, key, anotherTarget, oneEach))
      .toMatchObject({ exact: false, targetMatches: true, won: false });

    const zero = new Uint8Array(BLOCK_BYTES);
    const zeroTarget = aesEncryptBlock(key, zero);
    expect(evaluateFreeStartPreimage(zero, zero, key, zeroTarget, oneEach))
      .toMatchObject({
        exact: true,
        targetMatches: true,
        feedForwardBlocksShortcut: false,
        won: false,
      });

    expect(evaluateFreeStartPreimage(preimage, preimage, key, target, []))
      .toMatchObject({ infoCalls: 0, inverseCalls: 0, won: false });
    expect(evaluateFreeStartPreimage(
      preimage,
      preimage,
      key,
      target,
      [{ method: 'inverse' } as never],
    )).toMatchObject({ infoCalls: 0, inverseCalls: 1, won: false });

    const twoInverseCalls = [
      { method: 'info' } as never,
      { method: 'inverse' } as never,
      { method: 'inverse' } as never,
    ];
    expect(evaluateFreeStartPreimage(preimage, preimage, key, target, twoInverseCalls))
      .toMatchObject({ inverseCalls: 2, won: false });
  });

  it(infoOwner, async () => {
    for (const noArgument of [null, undefined, []]) {
      const game = createFreeStartPreimageChallenge({ messageBlock: key, preimage });
      const info = await game.oracles.info(noArgument) as unknown as Record<string, unknown>;
      expect(Object.keys(info).sort()).toEqual([
        'block_bytes', 'construction', 'info_budget', 'inverse_budget', 'message_block', 'target',
      ]);
      expect(info.message_block).toEqual(key);
      expect(info.target).toEqual(target);
      expect(info.block_bytes).toBe(BLOCK_BYTES);
      expect(info.info_budget).toBe(INFO_BUDGET);
      expect(info.inverse_budget).toBe(INVERSE_BUDGET);
      expect(info.construction).toBe("h'(m, x) = AES_m(x)");
      for (const value of Object.values(info)) {
        if (value instanceof Uint8Array) expect(equalBytes(value, preimage)).toBe(false);
      }
    }
  });

  it(freshOwner, async () => {
    const blocks = new Set<string>();
    const inputs = new Set<string>();
    for (let index = 0; index < 16; index += 1) {
      const game = createFreeStartPreimageChallenge();
      const info = await game.oracles.info(null) as unknown as { message_block: Uint8Array; target: Uint8Array };
      const answer = await game.oracles.inverse(info.target) as Uint8Array;
      expect(answer.some((byte) => byte !== 0)).toBe(true);
      blocks.add(hexOf(info.message_block));
      inputs.add(hexOf(answer));
      await expect(game.finish(game.parseResult(answer))).resolves.toMatchObject({ won: true });
    }
    expect(blocks.size).toBe(16);
    expect(inputs.size).toBe(16);
  });

  it(explainOwner, () => {
    expect([WIN_TITLE, LOSS_TITLE]).toEqual([rules.titles.won, rules.titles.lost]);
    for (const row of rules.explanations) {
      const evaluation: FreeStartEvaluation = {
        exact: row.exact,
        targetMatches: row.target,
        feedForwardBlocksShortcut: row.wire,
        infoCalls: row.info_calls,
        inverseCalls: row.inverse_calls,
        won: row.won,
      };
      expect(explainFreeStartPreimage(evaluation)).toBe(row.text);
    }
  });

  it(parityOwner, async () => {
    const infoGame = createFreeStartPreimageChallenge({ messageBlock: key, preimage });
    expect(await infoGame.oracles.info(null)).toEqual(revive(rules.info));

    for (const { name, explanation, calls, answer } of rules.games) {
      const game = createFreeStartPreimageChallenge({ messageBlock: key, preimage });
      for (const [method, argument] of calls) await game.oracles[method](revive(argument));
      const expected = rules.explanations[explanation]!;
      await expect(game.finish(game.parseResult(revive(answer))), name).resolves.toMatchObject({
        won: expected.won,
        title: expected.won ? rules.titles.won : rules.titles.lost,
        detail: expected.text,
        record: {
          info_calls: calls.filter(([method]) => method === 'info').length,
          inverse_calls: calls.filter(([method]) => method === 'inverse').length,
        },
      });
    }

    for (const { calls, answer, error } of rules.refusals) {
      const game = createFreeStartPreimageChallenge({ messageBlock: key, preimage });
      const play = async (): Promise<void> => {
        for (const [method, argument] of calls) await game.oracles[method](revive(argument));
        if (answer !== undefined) game.parseResult(revive(answer));
      };
      await expect(play().then(() => 'accepted', (cause: Error) => cause.message)).resolves.toBe(error);
      if (answer === undefined) {
        // A caught refusal does not help: the game is over.
        await expect(game.oracles.inverse(target)).rejects.toThrow('This game has ended');
        await expect(game.finish(preimage)).rejects.toThrow('This game has ended');
      }
    }
  });
});
