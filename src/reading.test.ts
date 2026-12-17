import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { READING_DATA, readingSectionMarkup, withReading } from './reading.js';

const EXPECTED = [
  '10.6028/NIST.FIPS.180-4',
  '10.6028/NIST.FIPS.202',
  '10.46586/tosc.v2026.i1.31-75',
  'https://c2sp.org/BLAKE3',
  'https://cosicdatabase.esat.kuleuven.be/backend/publications/files/these/223',
] as const;

describe('Hash Zoo Further reading data', () => {
  it('pins exactly the reviewed five-source set and registry check date', () => {
    const entries = Object.values(READING_DATA.papers);
    expect(entries.map((paper) => 'doi' in paper ? paper.doi : paper.url)).toEqual(EXPECTED);
    expect(entries.map((paper) => paper.library)).toEqual([
      'CL18621', 'CL11472', 'CL1410', 'C2SP-BLAKE3', 'CL30693',
    ]);
    expect(entries.every((paper) => paper.checkedUtc === '2026-12-16')).toBe(true);
  });

  it('maps only to real exhibits and keeps card-note prose free of decimal fractions', () => {
    const sources = [
      readFileSync(new URL('./ui.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./blockcipher/panel.ts', import.meta.url), 'utf8'),
      readFileSync(new URL('./student-challenge.ts', import.meta.url), 'utf8'),
    ].join('\n');
    for (const [id, notes] of Object.entries(READING_DATA.exhibits)) {
      expect(sources).toContain(id);
      for (const note of notes) expect(note.why).not.toMatch(/\b\d+\.\d+\b/);
    }
  });

  it('renders visible DOI text from the shared renderer in first-use order', () => {
    const markup = readingSectionMarkup();
    expect(markup).toContain('Further reading');
    const visible = [
      `doi:${EXPECTED[0]}`,
      `doi:${EXPECTED[1]}`,
      `doi:${EXPECTED[2]}`,
      'Official source (no DOI)',
      'Official source (no DOI)',
    ];
    let previous = -1;
    for (const value of visible) {
      const index = markup.indexOf(value, previous + 1);
      expect(index).toBeGreaterThan(previous);
      previous = index;
    }
  });

  it('derives the Challenge note and official thesis link from the same module', () => {
    const card = withReading('challenge', {
      construction: 'construction', game: 'game', budget: 'budget', predict: 'predict',
    });
    expect(card.notes).toHaveLength(1);
    expect(card.links?.map((link) => link.href)).toEqual([EXPECTED[4]]);
  });
});
