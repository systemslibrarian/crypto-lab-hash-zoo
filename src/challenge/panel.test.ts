import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { PYTHON_INVERSE_ONCE, PYTHON_STARTER, freeStartExercise } from '../student-challenge.js';

const read = (path: string): string => readFileSync(resolve(path), 'utf8');

describe('Challenge panel and take-home kit', () => {
  it('shows the kit starter and worked solution, and the starter does not give the attack', () => {
    expect(PYTHON_STARTER).toBe(read('python/starters/recover.py'));
    expect(PYTHON_INVERSE_ONCE).toBe(read('python/solutions/inverse_once.py'));
    expect(freeStartExercise.python?.starter).toBe(PYTHON_STARTER);
    expect(freeStartExercise.worked?.pythonSource).toBe(PYTHON_INVERSE_ONCE);
    // The browser spec builds its control by replacing exactly this line.
    expect(PYTHON_INVERSE_ONCE.split('    return oracle.inverse(info["target"])\n')).toHaveLength(2);
    expect(PYTHON_STARTER).toContain('# TODO');
    expect(PYTHON_STARTER.replace(/#.*/g, '')).not.toContain('oracle.inverse');
  });

  it('asks for a prediction instead of giving it', () => {
    const predict = freeStartExercise.card?.predict ?? '';
    expect(predict.trim().endsWith('?')).toBe(true);
    expect(predict).not.toMatch(/every|never|decrypt|inverse/i);
    expect(freeStartExercise.metric.explanation).toContain('2^-128');
  });

  it('gives the kit the page helpers and the page time limit', () => {
    expect(read('python/labkit/helpers.py'))
      .toBe(read('node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py'));
    expect(read('node_modules/crypto-lab-hidden-bit/src/student/python/runtime.ts'))
      .toContain('DEFAULT_TIMEOUT_MS = 4_000;');
    expect(read('python/run_game.py')).toContain('TIME_LIMIT = 4.0 ');
  });
});
