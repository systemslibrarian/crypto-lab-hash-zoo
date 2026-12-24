import {
  createBudgetedGame,
  readBytes,
  type KitJudgement,
  type KitLogEntry,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import {
  aesDecryptBlock,
  aesEncryptBlock,
  daviesMeyer,
  equalBytes,
} from '../blockcipher/dm.js';

export const BLOCK_BYTES = 16;
export const INFO_BUDGET = 1;
export const INVERSE_BUDGET = 1;

export interface FreeStartInfo {
  readonly message_block: Uint8Array;
  readonly target: Uint8Array;
  readonly block_bytes: number;
  readonly info_budget: number;
  readonly inverse_budget: number;
  readonly construction: string;
}

export interface FreeStartOptions {
  readonly messageBlock?: Uint8Array;
  readonly preimage?: Uint8Array;
}

export interface FreeStartEvaluation {
  readonly exact: boolean;
  readonly targetMatches: boolean;
  readonly feedForwardBlocksShortcut: boolean;
  readonly infoCalls: number;
  readonly inverseCalls: number;
  readonly won: boolean;
}

function noArgument(argument: unknown): boolean {
  return argument === null
    || argument === undefined
    || (Array.isArray(argument) && argument.length === 0);
}

function copyBlock(value: Uint8Array, where: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== BLOCK_BYTES) {
    throw new TypeError(`${where} must be exactly ${BLOCK_BYTES} bytes.`);
  }
  return value.slice();
}

function isZeroBlock(value: Uint8Array): boolean {
  return value.every((byte) => byte === 0);
}

function freshBlock(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(BLOCK_BYTES));
}

function freshNonZeroBlock(): Uint8Array {
  for (;;) {
    const value = freshBlock();
    if (!isZeroBlock(value)) return value;
  }
}

export function evaluateFreeStartPreimage(
  answer: Uint8Array,
  expectedPreimage: Uint8Array,
  messageBlock: Uint8Array,
  target: Uint8Array,
  log: readonly KitLogEntry[],
): FreeStartEvaluation {
  const exact = equalBytes(answer, expectedPreimage);
  const targetMatches = equalBytes(aesEncryptBlock(messageBlock, answer), target);
  const feedForwardBlocksShortcut = !equalBytes(daviesMeyer(messageBlock, answer), target);
  const infoCalls = log.filter((entry) => entry.method === 'info').length;
  const inverseCalls = log.filter((entry) => entry.method === 'inverse').length;
  return {
    exact,
    targetMatches,
    feedForwardBlocksShortcut,
    infoCalls,
    inverseCalls,
    won: exact
      && targetMatches
      && feedForwardBlocksShortcut
      && infoCalls === INFO_BUDGET
      && inverseCalls === INVERSE_BUDGET,
  };
}

export const WIN_TITLE = 'Free-start preimage recovered';
export const LOSS_TITLE = 'Preimage rejected';

/** The result text: why the game was won, or the first rule that the answer broke. */
export function explainFreeStartPreimage(result: FreeStartEvaluation): string {
  if (result.won) {
    return 'Your 16 bytes are the hidden input x: AES under the message block maps them to the target. With the feed-forward XOR put back (Davies–Meyer), the same x gives a different output, so the shortcut works only without the wire.';
  }
  if (!result.exact) {
    return 'Your 16 bytes are not the hidden input x. Find the one block x with AES_m(x) = target for this game\'s message block m.';
  }
  if (!result.targetMatches) {
    return 'AES under the message block does not map your 16 bytes to the target.';
  }
  if (!result.feedForwardBlocksShortcut) {
    return 'With the feed-forward XOR put back, your 16 bytes still reach the target, so this game cannot show what the wire changes.';
  }
  return `Call info() exactly ${INFO_BUDGET} time and inverse(block) exactly ${INVERSE_BUDGET} time. Your program made ${result.infoCalls} info call${result.infoCalls === 1 ? '' : 's'} and ${result.inverseCalls} inverse call${result.inverseCalls === 1 ? '' : 's'}.`;
}

export function createFreeStartPreimageChallenge(
  options: FreeStartOptions = {},
): StudentGame<Uint8Array> {
  const messageBlock = options.messageBlock === undefined
    ? freshBlock()
    : copyBlock(options.messageBlock, 'Message block');
  const expectedPreimage = options.preimage === undefined
    ? freshNonZeroBlock()
    : copyBlock(options.preimage, 'Preimage');
  if (isZeroBlock(expectedPreimage)) {
    throw new Error('Preimage must be non-zero so the feed-forward control is a strict mismatch.');
  }
  const target = aesEncryptBlock(messageBlock, expectedPreimage);
  const info: FreeStartInfo = {
    message_block: messageBlock.slice(),
    target: target.slice(),
    block_bytes: BLOCK_BYTES,
    info_budget: INFO_BUDGET,
    inverse_budget: INVERSE_BUDGET,
    construction: "h'(m, x) = AES_m(x)",
  };

  return createBudgetedGame<Uint8Array>({
    budget: INVERSE_BUDGET,
    publicLimit: INFO_BUDGET,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          if (!noArgument(argument)) throw new TypeError('Call oracle.info() with no argument.');
          return info as unknown as WireValue;
        },
      },
      inverse: {
        counted: true,
        run(argument: unknown): WireValue {
          const ciphertext = readBytes(argument, 'oracle.inverse(block)', { exact: BLOCK_BYTES });
          return aesDecryptBlock(messageBlock, ciphertext);
        },
      },
    },
    parseResult(raw: unknown): Uint8Array {
      return readBytes(raw, 'recover(oracle) result', { exact: BLOCK_BYTES });
    },
    judge(answer: Uint8Array, log: readonly KitLogEntry[]): KitJudgement {
      const result = evaluateFreeStartPreimage(
        answer,
        expectedPreimage,
        messageBlock,
        target,
        log,
      );
      return {
        won: result.won,
        title: result.won ? WIN_TITLE : LOSS_TITLE,
        detail: explainFreeStartPreimage(result),
        record: {
          exact_preimage: result.exact,
          target_reproduced: result.targetMatches,
          feed_forward_blocks_shortcut: result.feedForwardBlocksShortcut,
          info_calls: result.infoCalls,
          info_budget: INFO_BUDGET,
          inverse_calls: result.inverseCalls,
          inverse_budget: INVERSE_BUDGET,
        },
      };
    },
  });
}
