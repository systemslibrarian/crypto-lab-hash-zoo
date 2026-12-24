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

export const freeStartExercise: StudentExercise<Uint8Array> = {
  id: 'hash-zoo-free-start-preimage',
  label: 'Undo AES when the feed-forward wire is missing',
  description:
    `Find the hidden ${BLOCK_BYTES}-byte input x of an AES step that no longer XORs x into its output.`,
  inputHint:
    `Return exactly ${BLOCK_BYTES} bytes. Hex text is not the answer type: bytes.fromhex("00" * ${BLOCK_BYTES}) is ${BLOCK_BYTES} zero bytes, while "00" * ${BLOCK_BYTES} is a string.`,
  apiHint:
    `def recover(oracle) calls info() exactly ${INFO_BUDGET} time and inverse(block) exactly ${INVERSE_BUDGET} time. info() gives the message block m (the AES key) and the target. inverse(block) decrypts one ${BLOCK_BYTES}-byte block with AES-128 under this game's key m.`,
  metric: {
    kind: 'recovery',
    explanation:
      `Success rate: the share of games in which your ${BLOCK_BYTES} bytes are exactly the hidden input x and you made exactly ${INFO_BUDGET} info call and ${INVERSE_BUDGET} inverse call. A random guess of x is right with probability about 2^-128, so a program without the idea should win no game.`,
  },
  card: {
    construction:
      "The broken step is h'(m, x) = AES_m(x): the 16-byte message block m (Section D calls it k) is the AES key and the 16-byte chaining value x is the AES input. Section D's Davies–Meyer step also XORs x into the output, h(m, x) = AES_m(x) XOR x. Here that feed-forward XOR is missing.",
    game:
      'Each game draws a new random message block m and a new random non-zero x, and computes the target y = AES_m(x). You get m and y. Return x. The game never shows x to your program.',
    budget:
      `Exactly ${INFO_BUDGET} info() call and exactly ${INVERSE_BUDGET} inverse(block) call. If your program skips one of them, the game is lost. A second info() or inverse(block) call, or a block that is not ${BLOCK_BYTES} bytes, ends the game as an error, even if your program catches it.`,
    predict:
      'In how many of 10 games will your program find x? And in how many will a program win that always returns bytes(16)?',
    // The card's reading note and link, as the shared withReadingNotes helper wrote them
    // before the Further reading list moved to src/reading.json (the same thesis is listed
    // there for Section D and the Challenge).
    notes: [
      'Read: Deniz Toz, “Cryptanalysis of Hash Functions,” KU Leuven doctoral dissertation, March 2013, ISBN 978-94-6018-641-7. The Challenge removes feed-forward completely, leaving the AES permutation that one inverse call can hit under a free start.',
    ],
    links: [
      {
        href: 'https://cosicdatabase.esat.kuleuven.be/backend/publications/files/these/223',
        label: 'Toz (2013), KU Leuven doctoral dissertation (official source, no DOI)',
      },
    ],
  },
  starter: `async function attack(oracle) { const info = await oracle.info(); return oracle.inverse(info.target); }`,
  python: {
    starter,
    apiHint:
      `def recover(oracle) -> bytes returns x as ${BLOCK_BYTES} bytes. info() returns a dict with message_block and target (both bytes). inverse(block) takes one ${BLOCK_BYTES}-byte block and returns ${BLOCK_BYTES} bytes.`,
  },
  worked: {
    source: `async function attack(oracle) { const info = await oracle.info(); return oracle.inverse(info.target); }`,
    pythonSource: solution,
    title: 'Decrypt the target once',
    prediction: 'Wins every game: 10 of 10. A program that always returns bytes(16) wins none.',
    explanation:
      "With a fixed key, AES is a permutation: every output block comes from exactly one input block, and decryption gives that input back. The key m is public, so decrypting y gives the one x with AES_m(x) = y. Davies–Meyer outputs AES_m(x) XOR x instead. Now x is both inside AES and outside it, so one decryption no longer gives x. Because x is never all zero in this game, AES_m(x) XOR x differs from y, so the checker can show that your x does not reach y through Davies–Meyer.",
  },
  createGame: () => createFreeStartPreimageChallenge(),
};

export function mountHashZooChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [freeStartExercise],
    kind: 'Recover',
    level: 'Beginner',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Find the hidden input of an AES hash step that has lost its feed-forward wire.',
    intro:
      'In Section D, the button “Find a preimage” finds such an input for you when the feed-forward XOR is switched off. Now your own Python program does it. Each game gives your program a new message block (the AES key) and a new target. Your program returns the 16-byte input that AES maps to that target.',
    rules:
      `Each game draws a new public 16-byte message block m and a new hidden non-zero input x, and gives you the target y = AES_m(x). Call info() exactly ${INFO_BUDGET} time, call inverse(block) exactly ${INVERSE_BUDGET} time, and return exactly ${BLOCK_BYTES} bytes. You win when your bytes are exactly x. The checker also encrypts your bytes again to check that they reach y, and checks that with the feed-forward XOR put back they do not. If your program skips one of the two calls, the game is lost. A second call or a wrong argument ends the game as an error, even if your program catches it. So does an exception that your program does not catch, a wrong answer type, or more than 4 seconds in one game. An error stops the whole run and is never a win.`,
    runtimeHint:
      'Every game starts your program again with a new message block, target and hidden input. Python runs in a separate worker. If a game takes longer than 4 seconds, the worker is stopped and the next Run starts a new one.',
    traceHint:
      'The record of the last game lists each oracle call: what your program sent and what it got back.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Run the starter and see that it wins no game.',
        'Look at the message block and the target that it prints: they are all that your program is given.',
        'Decide which block to send with your one inverse call. Return 16 bytes, not their hex text.',
        'Run 10 games and compare the success rate with your prediction.',
        'Explain in your own words why XORing x into the AES output (Davies–Meyer) stops this attack.',
      ],
      handIn:
        'Hand in your Python program, the success rate and 95% interval of one batch of 10 games, and one sentence on why this is only a free-start preimage: your program finds a chaining value x, but a preimage of the whole hash must start from the fixed IV.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'hash-zoo-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'hash-zoo-free-start-preimage.json',
    onMount: (mounted) => {
      // The starter prints what arrived. The printed-text box and its section share one name, which
      // axe reports as two landmarks with the same name; the box gets a name of its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text of the last game');
    },
  });
}
