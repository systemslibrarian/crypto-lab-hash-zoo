/// <reference types="node" />

import { describe, expect, it } from 'vitest';

import { aesEncryptBlock, daviesMeyer, equalBytes } from '../blockcipher/dm.js';
import {
  BLOCK_BYTES,
  INFO_BUDGET,
  INVERSE_BUDGET,
  createFreeStartPreimageChallenge,
  evaluateFreeStartPreimage,
} from './free-start-preimage.js';

const contractOwner = 'pins one info call, one inverse query and an exact 16-byte answer';
const recoveryOwner = 'accepts the one-decryption preimage and rejects a fixed control';
const schemaOwner = 'enforces strict info, inverse and result schemas';
const evidenceOwner = 'requires exact equality, target reproduction and a strict feed-forward mismatch';

const fromHex = (value: string): Uint8Array => Uint8Array.from(
  value.match(/../g) ?? [],
  (pair) => Number.parseInt(pair, 16),
);

const key = fromHex('2b7e151628aed2a6abf7158809cf4f3c');
const preimage = fromHex('6bc1bee22e409f96e93d7e117393172a');
const target = fromHex('3ad77bb40d7a3660a89ecaf32466ef97');

describe('Hash Zoo free-start preimage Challenge', () => {
  it(contractOwner, () => {
    expect(BLOCK_BYTES).toBe(16);
    expect(INFO_BUDGET).toBe(1);
    expect(INVERSE_BUDGET).toBe(1);
  });

  it('uses the published AES-128 block as a cross-language fixture', () => {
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
});
