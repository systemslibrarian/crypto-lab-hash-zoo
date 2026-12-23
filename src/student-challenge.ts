import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/recover.py?raw';
import solution from '../python/solutions/inverse_once.py?raw';
import {
  BLOCK_BYTES,
  INFO_BUDGET,
  INVERSE_BUDGET,
  createFreeStartPreimageChallenge,
} from './challenge/free-start-preimage.js';

export const PYTHON_STARTER = starter;
export const PYTHON_INVERSE_ONCE = solution;

const exercise: StudentExercise<Uint8Array> = {
  id: 'hash-zoo-free-start-preimage',
  label: 'Invert the missing feed-forward wire',
  description:
    'Recover the AES input that reaches a fresh target when the compression function is stripped down to the block-cipher permutation.',
  inputHint:
    `Return exactly ${BLOCK_BYTES} bytes. Hex text is not the answer type: bytes.fromhex("00" * ${BLOCK_BYTES}) is ${BLOCK_BYTES} zero bytes, while "00" * ${BLOCK_BYTES} is a string.`,
  apiHint:
    `def recover(oracle) calls info() exactly ${INFO_BUDGET} time and inverse(block) exactly ${INVERSE_BUDGET} time. info() returns the public message_block/AES key and target; inverse() runs one AES-128 block decryption under that trial's key.`,
  metric: {
    kind: 'recovery',
    explanation:
      'Recovery success is the fraction of fresh message blocks and targets for which the exact 16-byte input independently reproduces the target and the restored feed-forward control does not. A blind 128-bit block succeeds with probability about 2^-128.',
  },
  card: {
    construction:
      "The broken compression is h'(m, x) = AES_m(x): the 16-byte message block is the AES key, the 16-byte chaining value is its input, and the feed-forward XOR is absent.",
    game:
      'Recover the unique input x for a fresh public message block m and target y. The input remains private until scoring.',
    budget:
      `Exactly ${INFO_BUDGET} free info call and exactly ${INVERSE_BUDGET} inverse AES-block query. The result must be exactly ${BLOCK_BYTES} bytes; missing or extra queries, malformed calls and wrong types fail closed.`,
    predict:
      'One inverse call should recover every eligible trial. A fixed 16-byte answer should almost never succeed.',
    // The card's reading note and link, as the shared withReadingNotes helper wrote them
    // before the Further reading list moved to src/reading.json (the same thesis is listed
    // there for Section D and the Challenge).
    notes: [
      'Read: Deniz Toz, “Cryptanalysis of Hash Functions,” KU Leuven doctoral dissertation, March 2013, ISBN 978-94-6018-641-7. The Challenge removes feed-forward completely, leaving the AES permutation that one inverse call can hit under a free start.',
    ],
    links: [
      {
        href: 'https://cosicdatabase.esat.kuleuven.be/backend/publications/files/these/223',
        label: 'Toz (2013); official KU Leuven thesis, no DOI, official source (no DOI)',
      },
    ],
  },
  starter: `async function attack(oracle) { const info = await oracle.info(); return oracle.inverse(info.target); }`,
  python: {
    starter,
    apiHint:
      'def recover(oracle) -> bytes returns the 16-byte preimage. info() returns message_block and target as bytes; inverse(block) accepts exactly one 16-byte AES target.',
  },
  worked: {
    source: `async function attack(oracle) { const info = await oracle.info(); return oracle.inverse(info.target); }`,
    pythonSource: solution,
    title: 'Use the inverse already exposed by the stripped construction',
    prediction: 'Exact recovery on every fresh non-zero preimage.',
    explanation:
      "AES under a fixed key is a permutation, so decrypting y returns the unique x with AES_m(x) = y. Davies–Meyer computes AES_m(x) XOR x instead; because eligible trials exclude x = 0, restoring that wire strictly changes the target and defeats this one-call shortcut.",
  },
  createGame: () => createFreeStartPreimageChallenge(),
};

export function mountHashZooChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Beginner',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover a fresh free-start preimage after the feed-forward wire is removed.',
    intro:
      'Section D shows the inverse for you. Here your own Python program receives a fresh AES message block and target, chooses the one permitted oracle call, and returns the block that reaches that target.',
    rules:
      `Every trial samples a fresh public 16-byte message block and a fresh non-zero hidden preimage, then publishes its AES target. Call info() exactly ${INFO_BUDGET} time, call inverse(block) exactly ${INVERSE_BUDGET} time, and return exactly ${BLOCK_BYTES} bytes. The checker requires exact equality, independently recomputes the stripped compression, and verifies that restoring feed-forward produces a strict mismatch. Missing or extra queries, exceptions, malformed values and timeouts fail closed.`,
    runtimeHint:
      'Every trial receives a fresh Python namespace, message block, target and hidden preimage. Python runs in an isolated worker with an external deadline; a timeout terminates it and a later Run starts clean.',
    traceHint:
      'The transcript shows public blocks and bounded oracle calls. It does not print the hidden preimage before scoring.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Read the fresh public target and message block.',
        'Use the single inverse query to reverse the AES permutation.',
        'Return the raw 16-byte input, not its hexadecimal text.',
        'Explain why XORing that input back into the AES output breaks the shortcut.',
      ],
      handIn:
        'Submit your Python program, completed run identifier and success interval, plus one sentence distinguishing a free-start compression preimage from a preimage of the fixed-IV hash.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'hash-zoo-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'hash-zoo-free-start-preimage.json',
  });
}
