import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Exactly five primary or governing sources were reviewed under the rollout
 * source cap. DOI metadata and the two official no-DOI records were rechecked
 * on 16 December 2026. */
export const READING_DATA = {
  papers: {
    fips180: {
      doi: '10.6028/NIST.FIPS.180-4',
      cite: 'National Institute of Standards and Technology, “Secure Hash Standard (SHS),” FIPS PUB 180-4, August 2015',
      short: 'NIST FIPS 180-4 (2015)',
      library: 'CL18621',
      checkedUtc: '2026-12-16',
    },
    fips202: {
      doi: '10.6028/NIST.FIPS.202',
      cite: 'National Institute of Standards and Technology, “SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions,” FIPS PUB 202, August 2015',
      short: 'NIST FIPS 202 (2015)',
      library: 'CL11472',
      checkedUtc: '2026-12-16',
    },
    sponge: {
      doi: '10.46586/tosc.v2026.i1.31-75',
      cite: 'Hongli Li, Changlun Li, Honggang Hu and Fengmei Liu, “Indifferentiability of the Sponge Hash Family: New Attacks and the Optimal Construction,” IACR Transactions on Symmetric Cryptology 2026(1), pp. 31–75',
      short: 'Li, Li, Hu and Liu (2026)',
      library: 'CL1410',
      checkedUtc: '2026-12-16',
    },
    blake3: {
      url: 'https://c2sp.org/BLAKE3',
      cite: 'C2SP, “The BLAKE3 Hashing Framework,” version 1.0.0',
      short: 'C2SP BLAKE3 v1.0.0; official specification, no DOI',
      library: 'C2SP-BLAKE3',
      checkedUtc: '2026-12-16',
    },
    toz: {
      url: 'https://cosicdatabase.esat.kuleuven.be/backend/publications/files/these/223',
      cite: 'Deniz Toz, “Cryptanalysis of Hash Functions,” KU Leuven doctoral dissertation, March 2013, ISBN 978-94-6018-641-7',
      short: 'Toz (2013); official KU Leuven thesis, no DOI',
      library: 'CL30693',
      checkedUtc: '2026-12-16',
    },
  },
  exhibits: {
    'hash-intro': [
      { paper: 'fips180', why: 'The standard governs the SHA-256 construction, padding and fixed-length digest facts used by the on-ramp and length-extension exhibit.' },
    ],
    'hash-comparison': [
      { paper: 'fips202', why: 'The standard defines SHA3-256, its domain separation, rate, capacity and output length.' },
      { paper: 'sponge', why: 'The paper supplies the modern generic-security context for sponge-family bounds without turning a capacity number into a universal security claim.' },
      { paper: 'blake3', why: 'The official specification defines the fixed chunking, tree mode and update-boundary-independent digest used by the BLAKE3 column.' },
    ],
    'construction-section': [
      { paper: 'fips180', why: 'The sequential SHA-256 state update and length padding are the construction facts exercised by the forgery.' },
    ],
    'blockcipher-section': [
      { paper: 'toz', why: 'The thesis states the Davies–Meyer fixed-point equation and separates easy internal fixed points from reaching one from a prescribed IV.' },
    ],
    challenge: [
      { paper: 'toz', why: 'The Challenge removes feed-forward completely, leaving the AES permutation that one inverse call can hit under a free start.' },
    ],
  },
  labels: {
    'hash-intro': 'Start here — what is a hash?',
    'hash-comparison': 'Section A — hash comparison',
    'construction-section': 'Section C — construction comparison',
    'blockcipher-section': 'Section D — a hash from a block cipher',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA, {
    exhibitOrder: [
      'hash-intro',
      'hash-comparison',
      'construction-section',
      'blockcipher-section',
      'challenge',
    ],
  });
}
