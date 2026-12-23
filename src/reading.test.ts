import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * The Further reading list lives in src/reading.json. scripts/reading-sync.mjs writes it into the static
 * section in index.html and into the README; `npm run reading:write` rewrites both from the data.
 *
 * Each entry's label names the exhibits that draw on the source, separated by ", ". The five sources
 * that came from the earlier exhibit-grouped list keep their per-exhibit notes ("Exhibit: why").
 */

interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly note: string;
}

const read = (path: string): string => readFileSync(new URL(path, import.meta.url), 'utf8');
const records = JSON.parse(read('./reading.json')) as ReadingRecord[];

const EXPECTED = [
  '10.6028/NIST.FIPS.180-4',
  '10.6028/NIST.FIPS.202',
  '10.46586/tosc.v2026.i1.31-75',
  'https://c2sp.org/BLAKE3',
  '10.1007/11426639_2',
  '10.1007/0-387-34805-0_39',
  '10.1007/3-540-45708-9_21',
  'https://cosicdatabase.esat.kuleuven.be/backend/publications/files/these/223',
  '10.1007/11426639_28',
] as const;

/** The page exhibits, by element id, in the order the page shows them. */
const PAGE_ORDER = [
  'hash-intro',
  'hash-comparison',
  'avalanche-section',
  'construction-section',
  'blockcipher-section',
  'info-panel',
  'challenge',
] as const;

/** The page exhibits each label part names, by element id. */
const EXHIBIT_IDS: Readonly<Record<string, readonly (typeof PAGE_ORDER)[number][]>> = {
  'Start here — what is a hash?': ['hash-intro'],
  'Section A — hash comparison': ['hash-comparison'],
  'Section A — MD5 collision attack': ['hash-comparison'],
  'Section C — construction comparison': ['construction-section'],
  'Sections C and D — the Merkle–Damgård design': ['construction-section', 'blockcipher-section'],
  'Section D and Challenge — block-cipher compression functions': ['blockcipher-section', 'challenge'],
  'Section D — a hash from a block cipher': ['blockcipher-section'],
  'Section D — fixed points and second preimages': ['blockcipher-section'],
  Challenge: ['challenge'],
};

const START = '<!-- BEGIN GENERATED FURTHER READING -->';
const END = '<!-- END GENERATED FURTHER READING -->';
function between(text: string): string {
  const a = text.indexOf(START);
  const b = text.indexOf(END);
  if (a < 0 || b < a) throw new Error(`markers ${START} … ${END} not found`);
  return text.slice(a + START.length, b);
}
const identifier = (record: ReadingRecord): string => record.doi ?? record.officialSource!;

describe('Hash Zoo Further reading data', () => {
  it('pins the reviewed nine-source set, its catalog records and check dates', () => {
    expect(records.map(identifier)).toEqual(EXPECTED);
    // The BLAKE3 specification and the Toz dissertation have no Master Catalog row.
    expect(records.map((record) => record.catalogId)).toEqual([
      'CL18621',
      'CL11472',
      'CL1410',
      null,
      'CL10149',
      'CL14681',
      'EP2002-0066',
      null,
      'EP2004-0304',
    ]);
    // The five sources reviewed earlier keep their 16 December 2026 check; the four added on
    // 23 December 2026 were checked against OpenAlex that day.
    expect(records.map((record) => record.checkedUtc)).toEqual([
      '2026-12-16',
      '2026-12-16',
      '2026-12-16',
      '2026-12-16',
      '2026-12-23',
      '2026-12-23',
      '2026-12-23',
      '2026-12-16',
      '2026-12-23',
    ]);
    const noDoi = records.filter((record) => record.doi === null);
    expect(noDoi.map((record) => record.linkLabel)).toEqual([
      'Official source (no DOI)',
      'Official source (no DOI)',
    ]);
    for (const record of noDoi) expect(record.noDoiReason?.length).toBeGreaterThan(20);
  });

  it('maps only to real exhibits, in page order, and keeps note prose free of decimal fractions', () => {
    const sources = [
      read('./ui.ts'),
      read('./blockcipher/panel.ts'),
      read('./student-challenge.ts'),
    ].join('\n');
    const firstUse: number[] = [];
    for (const record of records) {
      const ids = record.label.split(', ').flatMap((part) => {
        const mapped = EXHIBIT_IDS[part];
        expect(mapped, `${record.label} names a known exhibit`).toBeDefined();
        return mapped ?? [];
      });
      for (const id of ids) expect(sources).toContain(id);
      firstUse.push(PAGE_ORDER.indexOf(ids[0]!));
      expect(record.note).not.toMatch(/\b\d+\.\d+\b/);
    }
    // Reading order follows the page: each source is listed by the first exhibit that draws on it.
    expect(firstUse).toEqual([...firstUse].sort((a, b) => a - b));
  });

  it('renders visible DOI text in data order in the page and the README, and both copies are current', () => {
    expect(() =>
      execFileSync('node', [new URL('../scripts/reading-sync.mjs', import.meta.url).pathname, 'check'], { stdio: 'pipe' }),
    ).not.toThrow();
    const html = read('../index.html');
    expect(between(html)).toContain('<h2 id="further-reading-title">Further reading</h2>');
    for (const block of [between(html), between(read('../README.md'))]) {
      let previous = -1;
      for (const value of EXPECTED) {
        const visible = value.startsWith('http') ? 'Official source (no DOI)' : `doi:${value}`;
        const index = block.indexOf(visible, previous + 1);
        expect(index, visible).toBeGreaterThan(previous);
        previous = index;
      }
    }
  });

  it('keeps the Challenge card note and official thesis link on the listed Toz source', () => {
    const challenge = read('./student-challenge.ts');
    const notes = [...challenge.matchAll(/'(Read: [^']+)'/g)].map((match) => match[1]!);
    expect(notes).toHaveLength(1);
    expect(notes[0]).not.toMatch(/\b\d+\.\d+\b/);
    const toz = records.find((record) => record.officialSource === EXPECTED[7])!;
    expect(toz.label.split(', ')).toContain('Challenge');
    expect(notes[0]).toContain(toz.citation.replace(/\.$/, ''));
    expect(challenge).toContain(`href: '${EXPECTED[7]}'`);
  });
});
